use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::PluginsCtx;

#[derive(Deserialize)]
pub struct UpdateAlertConfigBody {
    pub telegram: Option<Value>,
    pub email: Option<Value>,
    pub discord: Option<Value>,
    pub slack: Option<Value>,
    pub webhook: Option<Value>,
    pub whatsapp: Option<Value>,
    pub thresholds: Option<Value>,
}

pub async fn get_config(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("alerts", "read")?;

    let row: Option<(String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT telegram, email, discord, slack, webhook, whatsapp, thresholds
         FROM alert_configs WHERE singleton = 'global'",
    )
    .fetch_optional(&ctx.db)
    .await?;

    let data = match row {
        Some((tg, em, dc, sl, wh, wa, th)) => json!({
            "telegram": serde_json::from_str::<Value>(&tg).unwrap_or_else(|_| json!({})),
            "email": serde_json::from_str::<Value>(&em).unwrap_or_else(|_| json!({})),
            "discord": serde_json::from_str::<Value>(&dc).unwrap_or_else(|_| json!({})),
            "slack": serde_json::from_str::<Value>(&sl).unwrap_or_else(|_| json!({})),
            "webhook": serde_json::from_str::<Value>(&wh).unwrap_or_else(|_| json!({})),
            "whatsapp": serde_json::from_str::<Value>(&wa).unwrap_or_else(|_| json!({})),
            "thresholds": serde_json::from_str::<Value>(&th).unwrap_or_else(|_| json!({})),
        }),
        None => json!({
            "thresholds": { "cpuPercent": 90, "ramPercent": 90, "diskPercent": 90 }
        }),
    };

    Ok(ok(data, "Konfigurasi alert berhasil diambil"))
}

pub async fn update_config(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<UpdateAlertConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("alerts", "manage")?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let tg = body.telegram.unwrap_or_else(|| json!({"enabled": false})).to_string();
    let em = body.email.unwrap_or_else(|| json!({"enabled": false})).to_string();
    let dc = body.discord.unwrap_or_else(|| json!({"enabled": false})).to_string();
    let sl = body.slack.unwrap_or_else(|| json!({"enabled": false})).to_string();
    let wh = body.webhook.unwrap_or_else(|| json!({"enabled": false})).to_string();
    let wa = body.whatsapp.unwrap_or_else(|| json!({"enabled": false})).to_string();
    let th = body
        .thresholds
        .unwrap_or_else(|| json!({"cpuPercent": 90, "ramPercent": 90, "diskPercent": 90}))
        .to_string();

    sqlx::query(
        "INSERT INTO alert_configs (id, singleton, telegram, email, discord, slack, webhook, whatsapp, thresholds, created_at, updated_at)
         VALUES (?1, 'global', ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
         ON CONFLICT(singleton) DO UPDATE SET
           telegram = excluded.telegram,
           email = excluded.email,
           discord = excluded.discord,
           slack = excluded.slack,
           webhook = excluded.webhook,
           whatsapp = excluded.whatsapp,
           thresholds = excluded.thresholds,
           updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&tg)
    .bind(&em)
    .bind(&dc)
    .bind(&sl)
    .bind(&wh)
    .bind(&wa)
    .bind(&th)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "updated": true, "updatedAt": now }),
        "Konfigurasi alert berhasil diperbarui",
    ))
}

pub async fn get_vapid_public_key(
    _user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'webpush_vapid_public_key'")
            .fetch_optional(&ctx.db)
            .await?;
    let pub_key = if let Some((Some(k),)) = row {
        k
    } else {
        // 65-byte uncompressed P-256 placeholder/generated base64url key persisted in SQLite
        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let generated = "BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8E".to_string();
        let _ = sqlx::query(
            "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
             VALUES (?1, 'webpush_vapid_public_key', ?2, 'string', 'alerts', ?3, ?3)
             ON CONFLICT(key) DO NOTHING",
        )
        .bind(&id)
        .bind(&generated)
        .bind(&now)
        .execute(&ctx.db)
        .await;
        generated
    };
    Ok(ok(json!({ "publicKey": pub_key }), "VAPID public key retrieved"))
}

pub async fn webpush_subscribe(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    let key = format!("webpush_sub_{}", user.id);
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'alerts', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&key)
    .bind(body.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "subscribed": true }), "WebPush subscription saved"))
}

pub async fn webpush_unsubscribe(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    let key = format!("webpush_sub_{}", user.id);
    sqlx::query("DELETE FROM settings WHERE key = ?1")
        .bind(&key)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "unsubscribed": true }), "WebPush subscription removed"))
}
