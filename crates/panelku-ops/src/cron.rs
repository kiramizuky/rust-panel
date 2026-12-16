use axum::extract::Path;
use axum::response::IntoResponse;
use axum::Json;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CronEntry {
    pub id: usize,
    pub name: String,
    pub schedule: String,
    pub command: String,
    pub enabled: bool,
    pub status: &'static str,
    pub last_run: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateCronBody {
    pub name: Option<String>,
    pub schedule: String,
    pub command: String,
}

async fn read_crontab_lines() -> Vec<String> {
    let out = run_safe_command("crontab", &["-l"], 5000).await;
    if out.ok {
        out.stdout.lines().map(|l| l.to_string()).collect()
    } else {
        Vec::new()
    }
}

async fn write_crontab_lines(lines: &[String]) -> Result<(), AppError> {
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to run crontab: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let mut content = lines.join("\n");
        if !content.is_empty() {
            content.push('\n');
        }
        stdin
            .write_all(content.as_bytes())
            .await
            .map_err(|e| AppError::Internal(format!("Failed to write crontab: {e}")))?;
    }

    let out = child
        .wait_with_output()
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if !out.status.success() {
        return Err(AppError::Internal(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    Ok(())
}

pub async fn list_crons(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cron", "read")?;
    let lines = read_crontab_lines().await;
    let mut jobs = Vec::new();

    let mut pending_name: Option<String> = None;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            pending_name = None;
            continue;
        }
        if let Some(n) = trimmed.strip_prefix("#PANELKU_NAME:") {
            pending_name = Some(n.trim().to_string());
            continue;
        }
        let (enabled, body) = if let Some(rest) = trimmed.strip_prefix("#DISABLED# ") {
            (false, rest.trim())
        } else if trimmed.starts_with('#') {
            pending_name = None;
            continue;
        } else {
            (true, trimmed)
        };
        let parts: Vec<&str> = body.splitn(6, char::is_whitespace).collect();
        if parts.len() == 6 {
            let cmd = parts[5].to_string();
            let fallback_name = cmd
                .split_whitespace()
                .next()
                .and_then(|s| s.rsplit('/').next())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("Cron #{idx}"));
            let name = pending_name.take().unwrap_or(fallback_name);
            jobs.push(CronEntry {
                id: idx,
                name,
                schedule: parts[..5].join(" "),
                command: cmd,
                enabled,
                status: if enabled { "active" } else { "paused" },
                last_run: None,
            });
        } else {
            pending_name = None;
        }
    }

    Ok(ok(jobs, "Cron jobs retrieved"))
}

pub async fn create_cron(
    user: AuthUser,
    Json(body): Json<CreateCronBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cron", "manage")?;
    let sched = body.schedule.trim();
    let cmd = body.command.trim();
    if sched.split_whitespace().count() != 5 || cmd.is_empty() || cmd.contains('\n') {
        return Err(AppError::BadRequest("Invalid cron schedule or command".into()));
    }

    let mut lines = read_crontab_lines().await;
    if let Some(name) = body.name.as_deref().map(str::trim).filter(|n| !n.is_empty() && !n.contains('\n')) {
        lines.push(format!("#PANELKU_NAME: {name}"));
    }
    lines.push(format!("{sched} {cmd}"));
    write_crontab_lines(&lines).await?;

    Ok(ok(json!({ "schedule": sched, "command": cmd }), "Cron job created"))
}

pub async fn delete_cron(
    user: AuthUser,
    Path(id): Path<usize>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cron", "manage")?;
    let mut lines = read_crontab_lines().await;
    if id >= lines.len() {
        return Err(AppError::NotFound("Cron job not found".into()));
    }
    lines.remove(id);
    if id > 0 && lines.get(id - 1).map(|l| l.trim_start().starts_with("#PANELKU_NAME:")).unwrap_or(false) {
        lines.remove(id - 1);
    }
    write_crontab_lines(&lines).await?;
    Ok(ok(json!({ "id": id, "deleted": true }), "Cron job deleted"))
}

pub async fn toggle_cron(
    user: AuthUser,
    Path(id): Path<usize>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cron", "manage")?;
    let mut lines = read_crontab_lines().await;
    let line = lines
        .get_mut(id)
        .ok_or_else(|| AppError::NotFound("Cron job not found".into()))?;
    let trimmed = line.trim().to_string();
    let enabled = if let Some(rest) = trimmed.strip_prefix("#DISABLED# ") {
        *line = rest.to_string();
        true
    } else {
        *line = format!("#DISABLED# {trimmed}");
        false
    };
    write_crontab_lines(&lines).await?;
    Ok(ok(json!({ "id": id, "enabled": enabled }), "Cron job toggled"))
}
