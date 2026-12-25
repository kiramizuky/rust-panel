use serde_json::{json, Value};
use sqlx::SqlitePool;

use crate::{AppError, SecretVault};

#[derive(Debug, Clone)]
pub struct UserAiConfig {
    pub provider: String,
    pub model: String,
    pub api_key: String,
}

fn default_model_for_provider(provider: &str) -> &'static str {
    match provider {
        "gemini" => "gemini-2.0-flash",
        "anthropic" => "claude-3-5-sonnet-latest",
        "ollama" => "llama3.1",
        "groq" => "llama-3.3-70b-versatile",
        _ => "gpt-4o-mini",
    }
}

fn parse_ai_entry(vault: &SecretVault, entry: &Value) -> Option<UserAiConfig> {
    if entry.get("enabled").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let provider = entry["provider"]
        .as_str()
        .unwrap_or("openai")
        .trim()
        .to_lowercase();
    if provider == "built-in" {
        return None;
    }
    let model = entry["model"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| default_model_for_provider(&provider))
        .trim()
        .to_string();

    let raw_key = entry["apiKey"].as_str().unwrap_or("").trim();
    if raw_key.is_empty() && provider != "ollama" {
        return None;
    }

    let api_key = if raw_key.is_empty() {
        String::new()
    } else {
        vault.decrypt(raw_key).unwrap_or_else(|_| raw_key.to_string())
    };

    Some(UserAiConfig {
        provider,
        model,
        api_key,
    })
}

pub async fn load_user_ai_configs(
    db: &SqlitePool,
    vault: &SecretVault,
    user_id: &str,
) -> Result<Vec<UserAiConfig>, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(user_id)
            .fetch_optional(db)
            .await?;

    let cfg: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let mut out: Vec<UserAiConfig> = Vec::new();
    if let Some(arr) = cfg.get("keys").and_then(|v| v.as_array()) {
        let mut ordered: Vec<&Value> = arr.iter().collect();
        ordered.sort_by_key(|v| {
            let is_def = v.get("isDefault").and_then(|b| b.as_bool()).unwrap_or(false);
            let prio = v.get("priority").and_then(|n| n.as_i64()).unwrap_or(999);
            (if is_def { 0 } else { 1 }, prio)
        });
        for item in ordered {
            if let Some(parsed) = parse_ai_entry(vault, item) {
                out.push(parsed);
            }
        }
    }

    if out.is_empty() {
        if let Some(primary) = parse_ai_entry(vault, &cfg) {
            out.push(primary);
        }
    }

    Ok(out)
}

pub async fn load_user_ai_config(
    db: &SqlitePool,
    vault: &SecretVault,
    user_id: &str,
) -> Result<Option<UserAiConfig>, AppError> {
    Ok(load_user_ai_configs(db, vault, user_id).await?.into_iter().next())
}

pub async fn ask_user_ai(
    db: &SqlitePool,
    vault: &SecretVault,
    user_id: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String, AppError> {
    let configs = load_user_ai_configs(db, vault, user_id).await?;
    if configs.is_empty() {
        return Err(AppError::BadRequest(
            "AI API key is not configured. Please set your AI Provider & API Key in Settings -> Profile.".into(),
        ));
    }

    let mut last_err: Option<AppError> = None;
    for (idx, cfg) in configs.iter().enumerate() {
        match ask_single_ai(cfg, system_prompt, user_prompt).await {
            Ok(text) => return Ok(text),
            Err(err) => {
                tracing::warn!(
                    provider = %cfg.provider,
                    model = %cfg.model,
                    attempt = idx + 1,
                    total = configs.len(),
                    error = %err,
                    "AI key attempt failed; trying fallback if available"
                );
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| AppError::Internal("All AI providers failed".into())))
}

async fn ask_single_ai(
    cfg: &UserAiConfig,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String, AppError> {

    let (url, headers, body): (String, Vec<(&'static str, String)>, Value) = match cfg.provider.as_str() {
        "gemini" => (
            format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                cfg.model
            ),
            vec![("x-goog-api-key", cfg.api_key.clone())],
            json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": [{ "role": "user", "parts": [{ "text": user_prompt }] }]
            }),
        ),
        "anthropic" => (
            "https://api.anthropic.com/v1/messages".into(),
            vec![
                ("x-api-key", cfg.api_key.clone()),
                ("anthropic-version", "2023-06-01".into()),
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
            vec![],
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
            vec![("Authorization", format!("Bearer {}", cfg.api_key))],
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
            vec![("Authorization", format!("Bearer {}", cfg.api_key))],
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
            vec![("Authorization", format!("Bearer {}", cfg.api_key))],
            json!({
                "model": cfg.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            }),
        ),
    };

    let hdr_refs: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let (status, resp_text) = crate::http::request_json("POST", &url, &hdr_refs, Some(&body), 35)
        .await
        .map_err(AppError::Internal)?;

    let resp: Value = serde_json::from_str(&resp_text).map_err(|e| {
        AppError::Internal(format!(
            "Invalid AI provider JSON response (HTTP {status}): {e}"
        ))
    })?;

    if let Some(err_msg) = resp["error"]["message"].as_str() {
        return Err(AppError::BadRequest(format!("AI provider error: {err_msg}")));
    }

    if !(200..300).contains(&status) {
        return Err(AppError::Internal(format!(
            "AI provider returned HTTP {status}: {resp_text}"
        )));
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
