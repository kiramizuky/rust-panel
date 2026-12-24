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
           AND key NOT LIKE 'backup_%'
           AND key NOT LIKE 'vault_secret_%'
           AND key NOT LIKE 'website_%'
           AND key NOT LIKE 'db_cred%'
           AND key NOT LIKE 'plugin_cfg_%'
           AND key NOT LIKE 'ai_%'
           AND key NOT LIKE 'cloudflare_%'
           AND key NOT LIKE 'cf_%'
           AND key NOT LIKE 'rclone_%'
           AND key NOT LIKE 'whatsapp_%'
           AND key NOT LIKE 'gateway_%'
           AND key NOT LIKE 'ldap_%'
           AND key NOT LIKE 'password_policy%'
           AND key NOT LIKE 'soar_%'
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
    const BLOCKED_PREFIXES: &[&str] = &[
        "dns_provider_",
        "backup_",
        "vault_secret_",
        "website_",
        "db_cred",
        "plugin_cfg_",
        "ai_",
        "cloudflare_",
        "cf_",
        "rclone_",
        "whatsapp_",
        "gateway_",
        "ldap_",
        "password_policy",
        "soar_",
    ];
    if key.is_empty()
        || key == "fim_baseline"
        || BLOCKED_PREFIXES.iter().any(|p| key.starts_with(p))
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
            "version": "4.6.0",
            "packageVersion": env!("CARGO_PKG_VERSION"),
            "engine": "rust-axum",
            "entries": [
                {
                    "version": "4.6.0",
                    "date": "2026-12-21",
                    "title": "GitOps Deploy UI, Multi-Profile Database Explorer, Docker Hub Search & Resilient Terminal",
                    "highlights": [
                        "GitOps & Zero-Downtime Deploy (/deploy): HMAC-SHA256 webhook, release history, 1-click rollback, dan Encrypted .env Vault",
                        "Multi-Profile Database Explorer (/database): multi-kredensial PostgreSQL & MySQL, live Test Connection, show/hide password (/database & /login)",
                        "Docker App Store (/docker): diperluas menjadi 31 aplikasi kurasi + live Docker Hub API v2 Search & 1-click deploy",
                        "Cloudflare Tunnel Resilient Terminal (/terminal): keepalive 10s/30s, bypass gzip & PoW pada /socket.io/, 128 KB PTY scrollback resume",
                        "Command Palette Pro (Ctrl+K) & Dashboard Pro: live entity search, Security Posture card, Quick Actions, dan Recent Activity feed"
                    ]
                },
                {
                    "version": "4.4.0",
                    "date": "2026-12-20",
                    "title": "Test Suite, Packaging (.deb/.rpm), RAM Cleaner & Solid UI Polish",
                    "highlights": [
                        "Unit & Axum HTTP integration test suite serta packaging .tar.gz/.deb/.rpm + panelku-cli & panelku-agent",
                        "RAM & System Cleaner + Smart Process Killer dengan penjelasan konfirmasi di /monitor",
                        "Perbaikan pencarian /firewall (LP.callRaw), posisi & warna solid context menu /filemanager, serta dropdown menu solid"
                    ]
                },
                {
                    "version": "4.3.0",
                    "date": "2026-12-19",
                    "title": "Security Hardening (S0-S2), File Manager Pro & Modular Sidebar",
                    "highlights": [
                        "Hardening menyeluruh S0-S2: native reqwest+rustls tanpa subprocess curl, proteksi SSRF, path canonicalization, dan CI security gates",
                        "File Manager Pro (Paket 1-3): Recycle Bin, Global Grep, Bookmarks, Disk Usage, Share Link, Live Log Tail, Diff, Git & SHA-256",
                        "Konsolidasi 35 menu sidebar menjadi 21 menu dengan Module Hub Switcher serta perbaikan orkestrasi & reverse-proxy Plugins"
                    ]
                },
                {
                    "version": "4.2.0",
                    "date": "2026-12-18",
                    "title": "Cyber Defense Suite (V1-V6) & Security Center",
                    "highlights": [
                        "Adaptive Edge Gateway, Coraza/OWASP CRS WAF, XDR Telemetry, Anti-Ransomware, Session Anti-Hijacking & Ephemeral SSH CA",
                        "SOAR Playbooks, Fleet Mesh Bans, SIEM/Sigma Rule Engine, Forensic Bundle Export, dan Hash-Chained Audit Trail"
                    ]
                },
                {
                    "version": "4.0.0",
                    "date": "2026-12-16",
                    "title": "Migrasi Backend Rust (Axum + SQLx + Tokio)",
                    "highlights": [
                        "Arsitektur 11-crate Rust dengan AES-256-GCM SecretVault, JWT HS256, TOTP 2FA, dan CSP Nonce",
                        "Abstraksi multi-distro Linux (apt, dnf, pacman, apk) untuk Web Servers, Runtimes, Databases, Docker, dan Backup"
                    ]
                }
            ]
        }),
        "Changelog berhasil diambil",
    ))
}
