use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::InfraCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueCertBody {
    pub domain: String,
    pub email: Option<String>,
    pub provider: Option<String>,
}

fn validate_domain(domain: &str) -> Result<(), AppError> {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('-')
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Format domain tidak valid".into()));
    }
    Ok(())
}

fn validate_email(email: &str) -> Result<(), AppError> {
    if email.is_empty() || email.len() > 254 {
        return Err(AppError::BadRequest("Format email tidak valid".into()));
    }
    let Some((local, host)) = email.split_once('@') else {
        return Err(AppError::BadRequest("Format email tidak valid".into()));
    };
    if local.is_empty()
        || host.is_empty()
        || !host.contains('.')
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Format email tidak valid".into()));
    }
    Ok(())
}

pub async fn list_certificates(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "read")?;

    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites ORDER BY domain ASC")
            .fetch_all(&ctx.db)
            .await?;

    let certs: Vec<Value> = rows
        .into_iter()
        .map(|(id, domain, ssl_json)| {
            let ssl: Value = serde_json::from_str(&ssl_json).unwrap_or_else(|_| json!({}));
            json!({
                "id": id,
                "domain": domain,
                "sslEnabled": ssl.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                "expiresAt": ssl.get("expiresAt").cloned().unwrap_or(Value::Null),
                "provider": ssl.get("provider").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();

    Ok(ok(
        json!({ "certificates": certs }),
        "Daftar sertifikat SSL berhasil diambil",
    ))
}

pub async fn issue_certificate(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<IssueCertBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;
    validate_domain(&body.domain)?;

    let email = body
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .unwrap_or("admin@localhost.localdomain");
    validate_email(email)?;

    let lock_key = format!("ssl_issue:{}", body.domain);
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let domain = body.domain.clone();
    let provider = body.provider.unwrap_or_else(|| "letsencrypt".into());

    // Invoke certbot directly without shell interpolation (fixes command injection S1)
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Issue SSL ({provider}) for {domain}"),
            "certbot",
            vec![
                "--nginx".into(),
                "-d".into(),
                domain.clone(),
                "--non-interactive".into(),
                "--agree-tos".into(),
                "-m".into(),
                email.to_string(),
            ],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({
            "processId": process_id,
            "domain": domain,
            "provider": provider,
        }),
        "Proses penerbitan sertifikat SSL dimulai",
    ))
}

pub async fn get_details(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "read")?;
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites WHERE id = ?1")
            .bind(&website_id)
            .fetch_optional(&ctx.db)
            .await?;
    let (id, domain, ssl_json) =
        row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;
    let ssl: Value = serde_json::from_str(&ssl_json).unwrap_or_else(|_| json!({}));
    Ok(ok(json!({ "id": id, "domain": domain, "ssl": ssl }), "Detail SSL berhasil diambil"))
}

pub async fn renew_certificate(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&website_id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;
    validate_domain(&domain)?;

    let guard = ctx
        .locks
        .try_acquire_owned(&format!("ssl_renew:{domain}"))
        .map_err(AppError::Conflict)?;

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Renew SSL for {domain}"),
            "certbot",
            vec!["renew".into(), "--cert-name".into(), domain.clone()],
            Some(guard),
        )
        .await;

    Ok(ok(json!({ "processId": process_id, "domain": domain }), "Pembaruan SSL dimulai"))
}

pub async fn disable_ssl(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("UPDATE websites SET ssl = '{\"enabled\":false}', updated_at = ?1 WHERE id = ?2")
        .bind(&now)
        .bind(&website_id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "id": website_id, "sslEnabled": false }), "SSL dinonaktifkan"))
}
