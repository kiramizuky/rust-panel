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

    let mut configured = Vec::new();
    for (k, v_opt) in rows {
        let provider_name = k.trim_start_matches("dns_provider_").to_string();
        let meta: Value = v_opt
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_else(|| json!({}));
        configured.push(json!({
            "provider": provider_name,
            "hasToken": meta.get("encryptedToken").and_then(|x| x.as_str()).is_some(),
            "zoneId": meta.get("zoneId"),
            "updatedAt": meta.get("updatedAt"),
        }));
    }

    Ok(ok(
        json!({ "providers": configured }),
        "Daftar provider DNS berhasil diambil",
    ))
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
