use std::collections::HashMap;

use axum::{extract::State, response::IntoResponse};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

const CRITICAL_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/crontab",
    "/etc/hosts",
    "/etc/ssh/sshd_config",
    "/etc/nginx/nginx.conf",
    "/root/.ssh/authorized_keys",
];

async fn hash_critical_files() -> HashMap<String, String> {
    let mut map = HashMap::new();
    for path in CRITICAL_FILES {
        if let Ok(bytes) = tokio::fs::read(path).await {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            map.insert((*path).to_string(), hex::encode(hasher.finalize()));
        }
    }
    map
}

pub async fn get_baseline(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("fim", "read")?;

    let row: Option<(Option<String>, String)> =
        sqlx::query_as("SELECT value, updated_at FROM settings WHERE key = 'fim_baseline'")
            .fetch_optional(&ctx.db)
            .await?;

    let (baseline, updated_at) = match row {
        Some((Some(v), ts)) => (
            serde_json::from_str::<Value>(&v).unwrap_or_else(|_| json!({})),
            Some(ts),
        ),
        Some((None, ts)) => (json!({}), Some(ts)),
        None => (json!({}), None),
    };

    Ok(ok(
        json!({
            "monitoredFiles": CRITICAL_FILES,
            "baseline": baseline,
            "updatedAt": updated_at,
        }),
        "Baseline FIM berhasil diambil",
    ))
}

pub async fn update_baseline(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("fim", "manage")?;

    let hashes = hash_critical_files().await;
    let payload = serde_json::to_string(&hashes).unwrap_or_else(|_| "{}".into());
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'fim_baseline', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "hashes": hashes, "updatedAt": now }),
        "Baseline FIM SHA-256 berhasil diperbarui",
    ))
}

pub async fn scan_drift(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("fim", "read")?;

    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'fim_baseline'")
            .fetch_optional(&ctx.db)
            .await?;

    let baseline: HashMap<String, String> = row
        .and_then(|(v,)| v)
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();

    let current = hash_critical_files().await;
    let mut drifts: Vec<Value> = Vec::new();

    for (path, expected_hash) in &baseline {
        match current.get(path) {
            None => drifts.push(json!({ "path": path, "status": "missing", "expected": expected_hash })),
            Some(actual) if actual != expected_hash => drifts.push(json!({
                "path": path,
                "status": "modified",
                "expected": expected_hash,
                "actual": actual,
            })),
            _ => {}
        }
    }

    Ok(ok(
        json!({
            "hasBaseline": !baseline.is_empty(),
            "driftCount": drifts.len(),
            "drifts": drifts,
        }),
        "Pemeriksaan drift FIM selesai",
    ))
}

pub async fn get_events(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("fim", "read")?;

    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'fim_baseline'")
            .fetch_optional(&ctx.db)
            .await?;

    let baseline: HashMap<String, String> = row
        .and_then(|(v,)| v)
        .and_then(|v| serde_json::from_str(&v).ok())
        .unwrap_or_default();

    let mut events = Vec::with_capacity(CRITICAL_FILES.len());
    for path in CRITICAL_FILES {
        let meta_res = tokio::fs::metadata(path).await;
        let bytes_res = tokio::fs::read(path).await;

        let exists = meta_res.is_ok();
        let size_bytes = meta_res.as_ref().ok().map(|m| m.len());
        let modified_at = meta_res
            .as_ref()
            .ok()
            .and_then(|m| m.modified().ok())
            .map(|st| chrono::DateTime::<chrono::Utc>::from(st).to_rfc3339());

        #[cfg(unix)]
        let mode_octal: Option<String> = meta_res.as_ref().ok().map(|m| {
            use std::os::unix::fs::PermissionsExt;
            format!("{:04o}", m.permissions().mode() & 0o7777)
        });
        #[cfg(not(unix))]
        let mode_octal: Option<String> = None;

        let actual_hash = bytes_res.ok().map(|b| {
            let mut hasher = Sha256::new();
            hasher.update(&b);
            hex::encode(hasher.finalize())
        });

        let status = match (baseline.get(*path), actual_hash.as_ref()) {
            (Some(_), None) => "missing",
            (Some(exp), Some(act)) if act != exp => "modified",
            (Some(_), Some(_)) => "ok",
            (None, _) => "untracked",
        };

        events.push(json!({
            "path": path,
            "exists": exists,
            "sha256": actual_hash,
            "expectedSha256": baseline.get(*path),
            "sizeBytes": size_bytes,
            "modifiedAt": modified_at,
            "modeOctal": mode_octal,
            "status": status,
        }));
    }

    Ok(ok(
        json!({
            "hasBaseline": !baseline.is_empty(),
            "events": events,
            "count": events.len(),
        }),
        "Event metadata integritas FIM berhasil diambil",
    ))
}

/// Background File Integrity Monitoring loop checking SHA-256 drift every 60s.
pub fn start_fim_watcher(db: sqlx::SqlitePool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            interval.tick().await;
            let row: Option<(Option<String>,)> =
                sqlx::query_as("SELECT value FROM settings WHERE key = 'fim_baseline'")
                    .fetch_optional(&db)
                    .await
                    .ok()
                    .flatten();

            let baseline: HashMap<String, String> = row
                .and_then(|(v,)| v)
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or_default();

            if baseline.is_empty() {
                continue;
            }

            let current = hash_critical_files().await;
            let mut changed = Vec::new();
            for (path, expected) in &baseline {
                match current.get(path) {
                    None => changed.push(format!("{path} (missing)")),
                    Some(actual) if actual != expected => changed.push(format!("{path} (modified)")),
                    _ => {}
                }
            }

            if !changed.is_empty() {
                let now = chrono::Utc::now().to_rfc3339();
                let id = uuid::Uuid::new_v4().to_string();
                let summary = format!("FIM Drift detected: {}", changed.join(", "));
                let _ = sqlx::query(
                    "INSERT INTO notifications (id, user_id, title, message, type, is_read, is_global, created_at, updated_at)
                     VALUES (?1, NULL, 'FIM Integrity Alert', ?2, 'warning', 0, 1, ?3, ?3)",
                )
                .bind(&id)
                .bind(&summary)
                .bind(&now)
                .execute(&db)
                .await;
            }
        }
    });
}
