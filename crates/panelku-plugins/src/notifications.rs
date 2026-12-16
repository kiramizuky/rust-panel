use axum::{
    extract::{Path, State},
    response::IntoResponse,
};
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::PluginsCtx;

pub async fn list_notifications(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    let rows: Vec<(String, String, String, String, Option<String>, Option<String>, i64, i64, String)> =
        sqlx::query_as(
            "SELECT id, title, message, type, icon, link, is_read, is_global, created_at
             FROM notifications
             WHERE user_id = ?1 OR is_global = 1
             ORDER BY created_at DESC LIMIT 50",
        )
        .bind(&user.id)
        .fetch_all(&ctx.db)
        .await?;

    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, message, r#type, icon, link, is_read, is_global, created_at)| {
            json!({
                "id": id,
                "title": title,
                "message": message,
                "type": r#type,
                "icon": icon,
                "link": link,
                "isRead": is_read != 0,
                "isGlobal": is_global != 0,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "notifications": items }),
        "Daftar notifikasi berhasil diambil",
    ))
}

pub async fn mark_read(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE notifications SET is_read = 1, updated_at = ?1 WHERE id = ?2 AND (user_id = ?3 OR is_global = 1)",
    )
    .bind(&now)
    .bind(&id)
    .bind(&user.id)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "id": id, "isRead": true }),
        "Notifikasi ditandai sudah dibaca",
    ))
}

pub async fn mark_all_read(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE notifications SET is_read = 1, updated_at = ?1 WHERE user_id = ?2 OR is_global = 1",
    )
    .bind(&now)
    .bind(&user.id)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "markedAll": true }),
        "Semua notifikasi ditandai sudah dibaca",
    ))
}
