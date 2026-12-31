//! Litestream continuous SQLite HA replication config & DR helper (Fase v8-6).
//!
//! Enables sub-60-second RPO streaming replication of `panelku.db` to S3,
//! Cloudflare R2, or Backblaze B2 with credentials stored encrypted in
//! `SecretVault`.

use axum::{extract::State, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::DataCtx;

const LITESTREAM_KEY: &str = "litestream_ha_config";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LitestreamConfig {
    pub enabled: bool,
    pub provider: String, // "s3" | "r2" | "b2"
    pub bucket: String,
    pub path: String,
    pub region: Option<String>,
    pub endpoint: Option<String>,
    pub sync_interval_secs: u64,
    pub retention_hours: u64,
    pub access_key_id: Option<String>,
    #[serde(default, skip_serializing)]
    pub secret_access_key: Option<String>,
}

impl Default for LitestreamConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "s3".into(),
            bucket: String::new(),
            path: "panelku/panelku.db".into(),
            region: Some("us-east-1".into()),
            endpoint: None,
            sync_interval_secs: 10,
            retention_hours: 168,
            access_key_id: None,
            secret_access_key: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreDryRunBody {
    pub output_path: String,
}

pub fn validate_bucket_name(bucket: &str) -> Result<&str, String> {
    let b = bucket.trim();
    if b.is_empty() || b.len() > 63 {
        return Err("Bucket name must be 1..=63 characters".into());
    }
    if !b
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'))
    {
        return Err("Bucket name must contain only lowercase ASCII, digits, '-' or '.'".into());
    }
    Ok(b)
}

pub fn render_litestream_yaml(db_path: &str, cfg: &LitestreamConfig) -> String {
    let interval = cfg.sync_interval_secs.clamp(1, 300);
    let retention = cfg.retention_hours.clamp(1, 8760);
    let mut lines = vec![
        "dbs:".to_string(),
        format!("  - path: {db_path}"),
        "    replicas:".to_string(),
        "      - type: s3".to_string(),
        format!("        bucket: {}", cfg.bucket.trim()),
        format!("        path: {}", cfg.path.trim().trim_start_matches('/')),
        format!("        sync-interval: {interval}s"),
        format!("        retention: {retention}h"),
    ];
    if let Some(region) = cfg.region.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("        region: {region}"));
    }
    if let Some(ep) = cfg.endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        lines.push(format!("        endpoint: {ep}"));
    }
    lines.join("\n") + "\n"
}

async fn load_stored_raw(db: &sqlx::SqlitePool) -> serde_json::Value {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(LITESTREAM_KEY)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::to_value(LitestreamConfig::default()).unwrap_or_default())
}

pub async fn get_status(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let mut stored = load_stored_raw(&ctx.db).await;
    let has_secret = stored
        .get("encryptedSecretKey")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.is_empty());
    if let Some(obj) = stored.as_object_mut() {
        obj.remove("encryptedSecretKey");
        obj.insert("hasSecretAccessKey".into(), json!(has_secret));
    }

    let cfg: LitestreamConfig = serde_json::from_value(stored.clone()).unwrap_or_default();
    let db_path = ctx
        .storage_dir
        .join("panelku.db")
        .to_string_lossy()
        .into_owned();
    let yaml_preview = render_litestream_yaml(&db_path, &cfg);

    let bin = run_safe_command("litestream", &["version"], 3000).await;
    let svc = run_safe_command("systemctl", &["is-active", "litestream"], 3000).await;

    Ok(ok(
        json!({
            "installed": bin.ok,
            "version": bin.stdout.trim(),
            "serviceActive": svc.ok && svc.stdout.trim() == "active",
            "config": stored,
            "yamlPreview": yaml_preview,
            "rpoTargetSeconds": 60,
        }),
        "Litestream HA status retrieved",
    ))
}

pub async fn save_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<LitestreamConfig>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let provider = body.provider.trim().to_ascii_lowercase();
    if !matches!(provider.as_str(), "s3" | "r2" | "b2") {
        return Err(AppError::BadRequest(
            "provider must be 's3', 'r2', or 'b2'".into(),
        ));
    }
    if body.enabled {
        validate_bucket_name(&body.bucket).map_err(AppError::BadRequest)?;
    }

    let existing = load_stored_raw(&ctx.db).await;
    let enc_secret = if let Some(sec) = body
        .secret_access_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ctx.vault.encrypt(sec)?)
    } else {
        existing
            .get("encryptedSecretKey")
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };

    let clean_cfg = LitestreamConfig {
        enabled: body.enabled,
        provider,
        bucket: body.bucket.trim().to_string(),
        path: body.path.trim().to_string(),
        region: body.region.map(|s| s.trim().to_string()),
        endpoint: body.endpoint.map(|s| s.trim().to_string()),
        sync_interval_secs: body.sync_interval_secs.clamp(1, 300),
        retention_hours: body.retention_hours.clamp(1, 8760),
        access_key_id: body.access_key_id.map(|s| s.trim().to_string()),
        secret_access_key: None,
    };

    let mut stored_val = serde_json::to_value(&clean_cfg)
        .map_err(|e| AppError::Internal(format!("Serialize failed: {e}")))?;
    if let Some(obj) = stored_val.as_object_mut() {
        if let Some(enc) = enc_secret {
            obj.insert("encryptedSecretKey".into(), json!(enc));
        }
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'backup', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(LITESTREAM_KEY)
    .bind(stored_val.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let db_path = ctx
        .storage_dir
        .join("panelku.db")
        .to_string_lossy()
        .into_owned();
    let yaml = render_litestream_yaml(&db_path, &clean_cfg);
    let wrote_etc = tokio::fs::write("/etc/litestream.yml", &yaml).await.is_ok();

    Ok(ok(
        json!({
            "saved": true,
            "config": clean_cfg,
            "yamlPreview": yaml,
            "wroteSystemConfig": wrote_etc,
        }),
        "Litestream HA configuration saved",
    ))
}

pub async fn restore_dry_run(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<RestoreDryRunBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let out_path = body.output_path.trim();
    if out_path.is_empty() || out_path.contains("..") {
        return Err(AppError::BadRequest("Invalid restore output path".into()));
    }
    let stored = load_stored_raw(&ctx.db).await;
    let cfg: LitestreamConfig = serde_json::from_value(stored).unwrap_or_default();
    let bin = run_safe_command("litestream", &["version"], 3000).await;
    let replica_url = format!(
        "s3://{}/{}",
        cfg.bucket.trim(),
        cfg.path.trim().trim_start_matches('/')
    );
    Ok(ok(
        json!({
            "dryRun": true,
            "litestreamInstalled": bin.ok,
            "replicaUrl": replica_url,
            "outputPath": out_path,
            "commandPreview": format!("litestream restore -o '{out_path}' '{replica_url}'"),
            "rtoTargetMinutes": 5,
        }),
        "Litestream restore dry-run generated",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_s3_and_r2_litestream_yaml() {
        let cfg = LitestreamConfig {
            enabled: true,
            provider: "r2".into(),
            bucket: "panelku-dr-bucket".into(),
            path: "prod/panelku.db".into(),
            region: Some("auto".into()),
            endpoint: Some("https://acct.r2.cloudflarestorage.com".into()),
            sync_interval_secs: 10,
            retention_hours: 168,
            access_key_id: None,
            secret_access_key: None,
        };
        let yaml = render_litestream_yaml("/opt/panelku-rust/storage/panelku.db", &cfg);
        assert!(yaml.contains("bucket: panelku-dr-bucket"));
        assert!(yaml.contains("sync-interval: 10s"));
        assert!(yaml.contains("endpoint: https://acct.r2.cloudflarestorage.com"));
    }

    #[test]
    fn rejects_invalid_bucket_names() {
        assert!(validate_bucket_name("panelku-backups-2026").is_ok());
        assert!(validate_bucket_name("BAD_BUCKET").is_err());
        assert!(validate_bucket_name("").is_err());
    }
}
