use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::PluginsCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateSettingBody {
    pub key: String,
    pub value: String,
    pub group_name: Option<String>,
}

pub async fn get_settings(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;

    let rows: Vec<(String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT key, value, type, group_name FROM settings
         WHERE key NOT LIKE 'dns_provider_%'
           AND key NOT LIKE 'backup_remote_%'
           AND key != 'fim_baseline'
         ORDER BY group_name, key",
    )
    .fetch_all(&ctx.db)
    .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|(key, value, r#type, group_name)| {
            json!({
                "key": key,
                "value": value,
                "type": r#type,
                "groupName": group_name,
            })
        })
        .collect();

    Ok(ok(
        json!({ "settings": items }),
        "Daftar pengaturan berhasil diambil",
    ))
}

pub async fn update_setting(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<UpdateSettingBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;

    let key = body.key.trim();
    if key.is_empty()
        || key.starts_with("dns_provider_")
        || key.starts_with("backup_remote_")
        || key == "fim_baseline"
    {
        return Err(AppError::BadRequest("Kunci pengaturan tidak valid".into()));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let group_name = body.group_name.unwrap_or_else(|| "general".into());

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'string', ?4, ?5, ?5)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(key)
    .bind(&body.value)
    .bind(&group_name)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "key": key, "value": body.value }),
        "Pengaturan berhasil disimpan",
    ))
}

pub async fn get_changelog(
    _user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    Ok(ok(
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "engine": "rust-axum",
            "entries": [
                {
                    "version": "4.0.0-alpha.1",
                    "title": "Migrasi Backend Rust (Axum + SQLx + Tokio)",
                    "highlights": [
                        "Core security: AES-256-GCM SecretVault, ResourceLocks, ProcessRunner",
                        "Auth & RBAC: JWT HS256, bcrypt, TOTP 2FA, Audit Logs, CSP Nonce",
                        "Operations: FileManager, WebSocket PTY Terminal, sysinfo Monitor, Cron",
                        "Infra: Docker, Websites/Nginx, Caddy, Apache, Node.js/Python, SSL, DNS",
                        "Data: Streaming SQL Dump (anti-OOM/timeout), MongoDB, Redis, Backup S3/Rclone",
                        "Security: Vulnerability Scanner, Baseline Hardening, FIM SHA-256, UFW/nftables, WAF, Cluster mTLS",
                        "Plugins: Katalog & proses instalasi/update asinkron dengan popup progress"
                    ]
                }
            ]
        }),
        "Changelog berhasil diambil",
    ))
}
