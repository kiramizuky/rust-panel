use chrono::Utc;
use sqlx::SqlitePool;
use uuid::Uuid;

/// Record an audit event into `audit_logs` (best-effort, non-blocking).
pub fn record_audit(
    db: &SqlitePool,
    user_id: impl Into<String>,
    username: impl Into<String>,
    action: impl Into<String>,
    resource: impl Into<String>,
    resource_id: Option<String>,
    details: Option<String>,
) {
    let db = db.clone();
    let id = Uuid::new_v4().to_string();
    let user_id = user_id.into();
    let username = username.into();
    let action = action.into();
    let resource = resource.into();
    let now = Utc::now().to_rfc3339();

    tokio::spawn(async move {
        let _ = sqlx::query(
            "INSERT INTO audit_logs (id, user_id, username, action, resource, resource_id, details, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'success', ?8)",
        )
        .bind(&id)
        .bind(&user_id)
        .bind(&username)
        .bind(&action)
        .bind(&resource)
        .bind(&resource_id)
        .bind(&details)
        .bind(&now)
        .execute(&db)
        .await;
    });
}
