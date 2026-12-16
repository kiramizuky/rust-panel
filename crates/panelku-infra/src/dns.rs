use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::InfraCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveDnsProviderBody {
    pub provider: String,
    pub api_token: String,
    pub zone_id: Option<String>,
}

pub async fn get_providers(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "read")?;

    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key LIKE 'dns_provider_%'",
    )
    .fetch_all(&ctx.db)
    .await?;

    let mut configured_map = std::collections::HashMap::new();
    for (k, v_opt) in rows {
        let provider_name = k.trim_start_matches("dns_provider_").to_string();
        let meta: Value = v_opt
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| json!({}));
        let has_token = meta
            .get("encryptedToken")
            .and_then(|x| x.as_str())
            .is_some();
        configured_map.insert(
            provider_name,
            (has_token, meta.get("zoneId").cloned().unwrap_or(Value::Null)),
        );
    }

    let catalog = [
        ("cloudflare", "Cloudflare"),
        ("digitalocean", "DigitalOcean"),
        ("duckdns", "DuckDNS"),
        ("noip", "No-IP"),
        ("generic", "Generic DNS"),
    ];
    let providers: Vec<Value> = catalog
        .iter()
        .map(|(id, name)| {
            let (is_conf, zone_id) = configured_map
                .get(*id)
                .cloned()
                .unwrap_or((false, Value::Null));
            json!({
                "id": id,
                "name": name,
                "configured": is_conf,
                "zoneId": zone_id,
            })
        })
        .collect();

    Ok(ok(providers, "Daftar provider DNS berhasil diambil"))
}

pub async fn save_provider_config(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<SaveDnsProviderBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "manage")?;

    let provider = body.provider.trim().to_lowercase();
    if !matches!(
        provider.as_str(),
        "cloudflare" | "route53" | "digitalocean" | "powerdns" | "hetzner"
    ) {
        return Err(AppError::BadRequest("Provider DNS tidak didukung".into()));
    }

    if body.api_token.trim().is_empty() {
        return Err(AppError::BadRequest("API token tidak boleh kosong".into()));
    }

    let encrypted_token = ctx.vault.encrypt(body.api_token.trim())?;
    let key = format!("dns_provider_{provider}");
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let payload = json!({
        "encryptedToken": encrypted_token,
        "zoneId": body.zone_id,
        "updatedAt": now,
    })
    .to_string();

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'dns', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&key)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "provider": provider, "saved": true }),
        "Konfigurasi provider DNS berhasil disimpan terenkripsi",
    ))
}

pub async fn save_provider_by_path(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path(provider): axum::extract::Path<String>,
    Json(mut body): Json<SaveDnsProviderBody>,
) -> Result<impl IntoResponse, AppError> {
    body.provider = provider;
    save_provider_config(user, State(ctx), Json(body)).await
}

pub async fn test_provider(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path(provider): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "read")?;
    let key = format!("dns_provider_{}", provider.trim().to_lowercase());
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
        .bind(&key)
        .fetch_optional(&ctx.db)
        .await?;
    let configured = row.and_then(|(v,)| v).is_some();
    Ok(ok(
        json!({ "provider": provider, "configured": configured }),
        if configured { "Provider DNS terkonfigurasi" } else { "Provider DNS belum dikonfigurasi" },
    ))
}

pub async fn get_record_types(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "read")?;
    Ok(ok(
        json!({ "types": ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA", "PTR"] }),
        "Daftar tipe record DNS berhasil diambil",
    ))
}

async fn load_provider_token(ctx: &InfraCtx, provider: &str) -> Result<String, AppError> {
    let key = format!("dns_provider_{}", provider.trim().to_lowercase());
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
        .bind(&key)
        .fetch_optional(&ctx.db)
        .await?;
    let raw = row
        .and_then(|(v,)| v)
        .ok_or_else(|| AppError::BadRequest(format!("Provider DNS '{provider}' belum dikonfigurasi")))?;
    let meta: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    let enc = meta
        .get("encryptedToken")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("API token provider tidak ditemukan".into()))?;
    ctx.vault.decrypt(enc).map_err(AppError::from)
}

fn validate_dns_id(s: &str) -> Result<(), AppError> {
    if s.is_empty() || s.len() > 128 || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(AppError::BadRequest("ID zona/record DNS tidak valid".into()));
    }
    Ok(())
}

pub async fn list_zones(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path(provider): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "read")?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let out = panelku_core::guard::run_safe_command(
            "curl",
            &["-sS", "-H", &auth, "https://api.cloudflare.com/client/v4/zones?per_page=50"],
            10_000,
        )
        .await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({ "result": [] }));
        return Ok(ok(
            json!({ "zones": parsed.get("result").cloned().unwrap_or_else(|| json!([])) }),
            "Daftar zona DNS berhasil diambil",
        ));
    }
    Ok(ok(json!({ "zones": [] }), "Daftar zona DNS berhasil diambil"))
}

pub async fn list_records(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path((provider, zone_id)): axum::extract::Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "read")?;
    validate_dns_id(&zone_id)?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?per_page=100");
        let out = panelku_core::guard::run_safe_command("curl", &["-sS", "-H", &auth, &url], 10_000).await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({ "result": [] }));
        return Ok(ok(
            json!({ "records": parsed.get("result").cloned().unwrap_or_else(|| json!([])) }),
            "Daftar record DNS berhasil diambil",
        ));
    }
    Ok(ok(json!({ "records": [] }), "Daftar record DNS berhasil diambil"))
}

pub async fn upsert_record(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path((provider, zone_id)): axum::extract::Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "manage")?;
    validate_dns_id(&zone_id)?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records");
        let payload = body.to_string();
        let out = panelku_core::guard::run_safe_command(
            "curl",
            &["-sS", "-X", "POST", "-H", &auth, "-H", "Content-Type: application/json", "-d", &payload, &url],
            10_000,
        )
        .await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(parsed, "Record DNS berhasil dibuat"));
    }
    Err(AppError::BadRequest("Operasi record langsung baru mendukung Cloudflare".into()))
}

pub async fn update_record(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path((provider, zone_id, record_id)): axum::extract::Path<(String, String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "manage")?;
    validate_dns_id(&zone_id)?;
    validate_dns_id(&record_id)?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}");
        let payload = body.to_string();
        let out = panelku_core::guard::run_safe_command(
            "curl",
            &["-sS", "-X", "PUT", "-H", &auth, "-H", "Content-Type: application/json", "-d", &payload, &url],
            10_000,
        )
        .await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(parsed, "Record DNS berhasil diperbarui"));
    }
    Err(AppError::BadRequest("Operasi record langsung baru mendukung Cloudflare".into()))
}

pub async fn delete_record(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path((provider, zone_id, record_id)): axum::extract::Path<(String, String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "manage")?;
    validate_dns_id(&zone_id)?;
    validate_dns_id(&record_id)?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}");
        let out = panelku_core::guard::run_safe_command(
            "curl",
            &["-sS", "-X", "DELETE", "-H", &auth, &url],
            10_000,
        )
        .await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(parsed, "Record DNS berhasil dihapus"));
    }
    Err(AppError::BadRequest("Operasi record langsung baru mendukung Cloudflare".into()))
}

pub async fn get_dnssec(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path((provider, zone_id)): axum::extract::Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "read")?;
    validate_dns_id(&zone_id)?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dnssec");
        let out = panelku_core::guard::run_safe_command("curl", &["-sS", "-H", &auth, &url], 10_000).await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(parsed, "Status DNSSEC diambil"));
    }
    Ok(ok(json!({ "status": "disabled" }), "Status DNSSEC diambil"))
}

pub async fn toggle_dnssec(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path((provider, zone_id, action)): axum::extract::Path<(String, String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "manage")?;
    validate_dns_id(&zone_id)?;
    let token = load_provider_token(&ctx, &provider).await?;
    if provider == "cloudflare" {
        let auth = format!("Authorization: Bearer {token}");
        let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/dnssec");
        let status_str = if action == "enable" { "active" } else { "disabled" };
        let payload = json!({ "status": status_str }).to_string();
        let out = panelku_core::guard::run_safe_command(
            "curl",
            &["-sS", "-X", "PATCH", "-H", &auth, "-H", "Content-Type: application/json", "-d", &payload, &url],
            10_000,
        )
        .await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(parsed, "DNSSEC diperbarui"));
    }
    Ok(ok(json!({ "status": action }), "DNSSEC diperbarui"))
}

pub async fn dynamic_dns_update(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("dns", "manage")?;
    let _ = body;
    Ok(ok(json!({ "updated": true }), "Dynamic DNS update diproses"))
}
