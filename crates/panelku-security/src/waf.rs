use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct AddWafRuleBody {
    pub r#type: String,
    pub value: String,
    pub action: String,
    pub description: Option<String>,
}

pub async fn list_rules(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, type, value, action, description, created_at FROM waf_rules ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let rules: Vec<Value> = rows
        .into_iter()
        .map(|(id, r#type, value, action, description, created_at)| {
            json!({
                "id": id,
                "type": r#type,
                "value": value,
                "action": action,
                "description": description,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "rules": rules }),
        "Daftar aturan WAF berhasil diambil",
    ))
}

pub async fn add_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddWafRuleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    if !matches!(body.r#type.as_str(), "ip" | "cidr" | "ua" | "path") {
        return Err(AppError::BadRequest("Tipe aturan WAF tidak valid".into()));
    }
    if !matches!(body.action.as_str(), "block" | "allow" | "log") {
        return Err(AppError::BadRequest("Aksi WAF tidak valid".into()));
    }
    if body.value.trim().is_empty() {
        return Err(AppError::BadRequest("Nilai aturan WAF wajib diisi".into()));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    )
    .bind(&id)
    .bind(&body.r#type)
    .bind(body.value.trim())
    .bind(&body.action)
    .bind(&body.description)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "id": id, "type": body.r#type, "value": body.value.trim(), "action": body.action }),
        "Aturan WAF berhasil ditambahkan",
    ))
}

pub async fn delete_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    sqlx::query("DELETE FROM waf_rules WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "deleted": true }),
        "Aturan WAF berhasil dihapus",
    ))
}

pub async fn list_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, user_agent, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await?;

    let hits: Vec<Value> = rows
        .into_iter()
        .map(|(id, ip, path, user_agent, action, created_at)| {
            json!({
                "id": id,
                "ip": ip,
                "path": path,
                "userAgent": user_agent,
                "action": action,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "hits": hits }),
        "Log honeypot berhasil diambil",
    ))
}

pub async fn clear_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    sqlx::query("DELETE FROM honeypot_hits")
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "cleared": true }), "Log honeypot berhasil dibersihkan"))
}
