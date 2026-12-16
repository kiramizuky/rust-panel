use std::process::Stdio;

use serde_json::{json, Value};
use sqlx::SqlitePool;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::{AppError, SecretVault};

#[derive(Debug, Clone)]
pub struct UserAiConfig {
    pub provider: String,
    pub model: String,
    pub api_key: String,
}

pub async fn load_user_ai_config(
    db: &SqlitePool,
    vault: &SecretVault,
    user_id: &str,
) -> Result<Option<UserAiConfig>, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(user_id)
            .fetch_optional(db)
            .await?;

    let cfg: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let provider = cfg["provider"]
        .as_str()
        .unwrap_or("openai")
        .trim()
        .to_lowercase();
    let model = cfg["model"]
        .as_str()
        .unwrap_or(match provider.as_str() {
            "gemini" => "gemini-2.0-flash",
            "anthropic" => "claude-3-5-sonnet-latest",
            "ollama" => "llama3.1",
            _ => "gpt-4o-mini",
        })
        .trim()
        .to_string();

    let raw_key = cfg["apiKey"].as_str().unwrap_or("").trim();
    if raw_key.is_empty() && provider != "ollama" {
        return Ok(None);
    }

    let api_key = if raw_key.is_empty() {
        String::new()
    } else {
        vault.decrypt(raw_key).unwrap_or_else(|_| raw_key.to_string())
    };

    Ok(Some(UserAiConfig {
        provider,
        model,
        api_key,
    }))
}

pub async fn ask_user_ai(
    db: &SqlitePool,
    vault: &SecretVault,
    user_id: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String, AppError> {
    let cfg = load_user_ai_config(db, vault, user_id).await?.ok_or_else(|| {
        AppError::BadRequest(
            "AI API key is not configured. Please set your AI Provider & API Key in Settings -> Profile.".into(),
        )
    })?;

    let (url, headers, body): (String, Vec<String>, Value) = match cfg.provider.as_str() {
        "gemini" => (
            format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                cfg.model
            ),
            vec![
                "Content-Type: application/json".into(),
                format!("x-goog-api-key: {}", cfg.api_key),
            ],
            json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }]
            }),
        ),
        "anthropic" => (
            "https://api.anthropic.com/v1/messages".into(),
            vec![
                "Content-Type: application/json".into(),
                format!("x-api-key: {}", cfg.api_key),
                "anthropic-version: 2023-06-01".into(),
            ],
            json!({
                "model": cfg.model,
                "max_tokens": 1024,
                "system": system_prompt,
                "messages": [{ "role": "user", "content": user_prompt }]
            }),
        ),
        "ollama" => (
            "http://127.0.0.1:11434/api/chat".into(),
            vec!["Content-Type: application/json".into()],
            json!({
                "model": cfg.model,
                "stream": false,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            }),
        ),
        "openrouter" => (
            "https://openrouter.ai/api/v1/chat/completions".into(),
            vec![
                "Content-Type: application/json".into(),
                format!("Authorization: Bearer {}", cfg.api_key),
            ],
            json!({
                "model": cfg.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            }),
        ),
        "groq" => (
            "https://api.groq.com/openai/v1/chat/completions".into(),
            vec![
                "Content-Type: application/json".into(),
                format!("Authorization: Bearer {}", cfg.api_key),
            ],
            json!({
                "model": cfg.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            }),
        ),
        _ => (
            "https://api.openai.com/v1/chat/completions".into(),
            vec![
                "Content-Type: application/json".into(),
                format!("Authorization: Bearer {}", cfg.api_key),
            ],
            json!({
                "model": cfg.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            }),
        ),
    };

    // Pass URL & headers via curl --config - on stdin so API keys never appear in `ps` args.
    let mut cfg_txt = format!("url = \"{url}\"\nsilent\nshow-error\nmax-time = 35\n");
    for h in headers {
        let escaped = h.replace('\\', "\\\\").replace('"', "\\\"");
        cfg_txt.push_str(&format!("header = \"{escaped}\"\n"));
    }
    let body_bytes = body.to_string();
    let escaped_body = body_bytes.replace('\\', "\\\\").replace('"', "\\\"");
    cfg_txt.push_str(&format!("data = \"{escaped_body}\"\n"));

    let mut child = Command::new("curl")
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to invoke curl for AI request: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(cfg_txt.as_bytes()).await;
    }

    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::Internal(format!("AI request failed: {e}")))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(AppError::Internal(format!("AI provider request error: {err}")));
    }

    let resp: Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| AppError::Internal(format!("Invalid AI provider JSON response: {e}")))?;

    if let Some(err_msg) = resp["error"]["message"].as_str() {
        return Err(AppError::BadRequest(format!("AI provider error: {err_msg}")));
    }

    let text = match cfg.provider.as_str() {
        "gemini" => resp["candidates"][0]["content"]["parts"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        "anthropic" => resp["content"][0]["text"].as_str().unwrap_or("").to_string(),
        "ollama" => resp["message"]["content"]
            .as_str()
            .or_else(|| resp["response"].as_str())
            .unwrap_or("")
            .to_string(),
        _ => resp["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    };

    if text.trim().is_empty() {
        return Err(AppError::Internal("AI provider returned an empty response".into()));
    }

    Ok(text)
}
