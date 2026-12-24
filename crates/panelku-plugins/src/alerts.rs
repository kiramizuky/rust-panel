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

fn mask_secret_field(obj: &mut Value, field: &str, flag_field: &str) {
    let has = obj
        .get(field)
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if let Some(map) = obj.as_object_mut() {
        map.insert(field.into(), Value::String(String::new()));
        map.insert(flag_field.into(), Value::Bool(has));
    }
}

fn merge_and_encrypt_secret(
    vault: &panelku_core::vault::SecretVault,
    incoming: &mut Value,
    existing_raw: &str,
    field: &str,
) {
    let existing: Value = serde_json::from_str(existing_raw).unwrap_or_else(|_| json!({}));
    let new_val = incoming
        .get(field)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if new_val.is_empty() {
        if let Some(prev) = existing.get(field).and_then(|v| v.as_str()) {
            if let Some(map) = incoming.as_object_mut() {
                map.insert(field.into(), Value::String(prev.to_string()));
            }
        }
    } else if let Ok(enc) = vault.encrypt(&new_val) {
        if let Some(map) = incoming.as_object_mut() {
            map.insert(field.into(), Value::String(enc));
        }
    }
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
        Some((tg, em, dc, sl, wh, wa, th)) => {
            let mut tg_v = serde_json::from_str::<Value>(&tg).unwrap_or_else(|_| json!({}));
            let mut em_v = serde_json::from_str::<Value>(&em).unwrap_or_else(|_| json!({}));
            let mut dc_v = serde_json::from_str::<Value>(&dc).unwrap_or_else(|_| json!({}));
            let mut sl_v = serde_json::from_str::<Value>(&sl).unwrap_or_else(|_| json!({}));
            let mut wh_v = serde_json::from_str::<Value>(&wh).unwrap_or_else(|_| json!({}));
            mask_secret_field(&mut tg_v, "botToken", "hasBotToken");
            mask_secret_field(&mut em_v, "smtpPass", "hasSmtpPass");
            mask_secret_field(&mut dc_v, "webhookUrl", "hasWebhookUrl");
            mask_secret_field(&mut sl_v, "webhookUrl", "hasWebhookUrl");
            mask_secret_field(&mut wh_v, "url", "hasUrl");
            json!({
                "telegram": tg_v,
                "email": em_v,
                "discord": dc_v,
                "slack": sl_v,
                "webhook": wh_v,
                "whatsapp": serde_json::from_str::<Value>(&wa).unwrap_or_else(|_| json!({})),
                "thresholds": serde_json::from_str::<Value>(&th).unwrap_or_else(|_| json!({})),
            })
        }
        None => json!({
            "telegram": { "enabled": false, "botToken": "", "chatId": "" },
            "email": { "enabled": false, "smtpHost": "", "smtpPort": 587, "smtpUser": "", "smtpPass": "", "fromAddress": "", "toAddress": "" },
            "discord": { "enabled": false, "webhookUrl": "" },
            "slack": { "enabled": false, "webhookUrl": "" },
            "webhook": { "enabled": false, "url": "" },
            "whatsapp": { "enabled": false },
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

    let existing: Option<(String, String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT telegram, email, discord, slack, webhook, whatsapp, thresholds
         FROM alert_configs WHERE singleton = 'global'",
    )
    .fetch_optional(&ctx.db)
    .await?;
    let (e_tg, e_em, e_dc, e_sl, e_wh, e_wa, e_th) = existing.unwrap_or_else(|| {
        (
            r#"{"enabled":false}"#.into(),
            r#"{"enabled":false}"#.into(),
            r#"{"enabled":false}"#.into(),
            r#"{"enabled":false}"#.into(),
            r#"{"enabled":false}"#.into(),
            r#"{"enabled":false}"#.into(),
            r#"{"cpuPercent":90,"ramPercent":90,"diskPercent":90}"#.into(),
        )
    });

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let tg = match body.telegram {
        Some(mut v) => {
            merge_and_encrypt_secret(&ctx.vault, &mut v, &e_tg, "botToken");
            v.to_string()
        }
        None => e_tg,
    };
    let em = match body.email {
        Some(mut v) => {
            merge_and_encrypt_secret(&ctx.vault, &mut v, &e_em, "smtpPass");
            v.to_string()
        }
        None => e_em,
    };
    let dc = match body.discord {
        Some(mut v) => {
            merge_and_encrypt_secret(&ctx.vault, &mut v, &e_dc, "webhookUrl");
            v.to_string()
        }
        None => e_dc,
    };
    let sl = match body.slack {
        Some(mut v) => {
            merge_and_encrypt_secret(&ctx.vault, &mut v, &e_sl, "webhookUrl");
            v.to_string()
        }
        None => e_sl,
    };
    let wh = match body.webhook {
        Some(mut v) => {
            merge_and_encrypt_secret(&ctx.vault, &mut v, &e_wh, "url");
            v.to_string()
        }
        None => e_wh,
    };
    let wa = body.whatsapp.map(|v| v.to_string()).unwrap_or(e_wa);
    let th = body.thresholds.map(|v| v.to_string()).unwrap_or(e_th);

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
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("alerts", "read")?;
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
    user.require_permission("alerts", "manage")?;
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
    user.require_permission("alerts", "manage")?;
    let key = format!("webpush_sub_{}", user.id);
    sqlx::query("DELETE FROM settings WHERE key = ?1")
        .bind(&key)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "unsubscribed": true }), "WebPush subscription removed"))
}

pub async fn test_alert(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("alerts", "manage")?;

    let row: Option<(String, String, String, String, String, String)> = sqlx::query_as(
        "SELECT telegram, email, discord, slack, webhook, whatsapp
         FROM alert_configs WHERE singleton = 'global'",
    )
    .fetch_optional(&ctx.db)
    .await?;

    let (tg_raw, em_raw, dc_raw, sl_raw, wh_raw, _wa_raw) = row.ok_or_else(|| {
        AppError::BadRequest("No alert channels are enabled or configured".into())
    })?;

    let tg: Value = serde_json::from_str(&tg_raw).unwrap_or_else(|_| json!({}));
    let em: Value = serde_json::from_str(&em_raw).unwrap_or_else(|_| json!({}));
    let dc: Value = serde_json::from_str(&dc_raw).unwrap_or_else(|_| json!({}));
    let sl: Value = serde_json::from_str(&sl_raw).unwrap_or_else(|_| json!({}));
    let wh: Value = serde_json::from_str(&wh_raw).unwrap_or_else(|_| json!({}));

    let now = chrono::Utc::now().to_rfc3339();
    let msg = format!(
        "[PanelKu Test Alert] Dispatched by {} at {}",
        user.username, now
    );

    let mut results: Vec<Value> = Vec::new();
    let mut sent_count = 0usize;

    if tg["enabled"].as_bool() == Some(true) {
        let raw_token = tg["botToken"].as_str().unwrap_or("").trim();
        let token = ctx.vault.decrypt(raw_token).unwrap_or_else(|_| raw_token.to_string());
        let chat_id = tg["chatId"]
            .as_str()
            .map(str::to_string)
            .or_else(|| tg["chatId"].as_i64().map(|n| n.to_string()))
            .unwrap_or_default();
        if !token.is_empty() && !chat_id.is_empty() {
            let url = format!("https://api.telegram.org/bot{token}/sendMessage");
            let res = panelku_core::http::post_json(&url, &json!({ "chat_id": chat_id, "text": msg }), 10).await;
            if res.is_ok() {
                sent_count += 1;
            }
            results.push(json!({
                "channel": "telegram",
                "ok": res.is_ok(),
                "error": res.err(),
            }));
        }
    }

    if em["enabled"].as_bool() == Some(true) {
        let host = em["smtpHost"].as_str().unwrap_or("").trim();
        let port = em["smtpPort"]
            .as_u64()
            .or_else(|| em["smtpPort"].as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(587);
        let to_addr = em["toAddress"].as_str().unwrap_or("").trim();
        if !host.is_empty() && !to_addr.is_empty() {
            let addr = format!("{host}:{port}");
            let reachable = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                tokio::net::TcpStream::connect(&addr),
            )
            .await;
            match reachable {
                Ok(Ok(_)) => {
                    sent_count += 1;
                    results.push(json!({
                        "channel": "email",
                        "ok": true,
                        "note": format!("SMTP server {addr} reachable"),
                        "error": Value::Null,
                    }));
                }
                Ok(Err(e)) => {
                    results.push(json!({
                        "channel": "email",
                        "ok": false,
                        "error": format!("SMTP connect failed ({addr}): {e}"),
                    }));
                }
                Err(_) => {
                    results.push(json!({
                        "channel": "email",
                        "ok": false,
                        "error": format!("SMTP connect timeout ({addr})"),
                    }));
                }
            }
        }
    }

    if dc["enabled"].as_bool() == Some(true) {
        let raw_url = dc["webhookUrl"].as_str().unwrap_or("").trim();
        let url = ctx.vault.decrypt(raw_url).unwrap_or_else(|_| raw_url.to_string());
        if !url.is_empty() {
            let res = match panelku_core::http::validate_public_url(&url).await {
                Ok(_) => panelku_core::http::post_json(&url, &json!({ "content": msg }), 10).await,
                Err(e) => Err(e),
            };
            if res.is_ok() {
                sent_count += 1;
            }
            results.push(json!({
                "channel": "discord",
                "ok": res.is_ok(),
                "error": res.err(),
            }));
        }
    }

    if sl["enabled"].as_bool() == Some(true) {
        let raw_url = sl["webhookUrl"].as_str().unwrap_or("").trim();
        let url = ctx.vault.decrypt(raw_url).unwrap_or_else(|_| raw_url.to_string());
        if !url.is_empty() {
            let res = match panelku_core::http::validate_public_url(&url).await {
                Ok(_) => panelku_core::http::post_json(&url, &json!({ "text": msg }), 10).await,
                Err(e) => Err(e),
            };
            if res.is_ok() {
                sent_count += 1;
            }
            results.push(json!({
                "channel": "slack",
                "ok": res.is_ok(),
                "error": res.err(),
            }));
        }
    }

    if wh["enabled"].as_bool() == Some(true) {
        let raw_url = wh["url"].as_str().unwrap_or("").trim();
        let url = ctx.vault.decrypt(raw_url).unwrap_or_else(|_| raw_url.to_string());
        if !url.is_empty() {
            let res = match panelku_core::http::validate_public_url(&url).await {
                Ok(_) => panelku_core::http::post_json(
                    &url,
                    &json!({ "event": "alert.test", "message": msg, "timestamp": now }),
                    10,
                )
                .await,
                Err(e) => Err(e),
            };
            if res.is_ok() {
                sent_count += 1;
            }
            results.push(json!({
                "channel": "webhook",
                "ok": res.is_ok(),
                "error": res.err(),
            }));
        }
    }

    if results.is_empty() {
        return Err(AppError::BadRequest(
            "No alert channels are enabled or configured".into(),
        ));
    }

    Ok(ok(
        json!({ "dispatched": results, "sentCount": sent_count }),
        format!("Test alert dispatched ({sent_count}/{} channels succeeded)", results.len()),
    ))
}
