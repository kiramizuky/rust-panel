use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;

use crate::router::PluginsCtx;

#[derive(Deserialize)]
pub struct AiChatBody {
    pub prompt: String,
}

pub async fn analytics_overview(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;

    let audit_total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let monitor_total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM monitor_history")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let honeypot_total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM honeypot_hits")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));

    Ok(ok(
        json!({
            "auditEvents": audit_total.0,
            "monitorSamples": monitor_total.0,
            "honeypotHits": honeypot_total.0,
        }),
        "Analytics overview retrieved",
    ))
}

pub async fn analytics_services(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let mut services = Vec::new();
    for svc in ["nginx", "caddy", "apache2", "mariadb", "mysql", "postgresql", "redis-server", "docker", "ssh"] {
        let out = panelku_core::guard::run_safe_command("systemctl", &["is-active", svc], 2000).await;
        services.push(json!({
            "name": svc,
            "active": out.ok && out.stdout.trim() == "active",
            "status": out.stdout.trim(),
        }));
    }
    Ok(ok(json!({ "services": services }), "Analytics services retrieved"))
}

pub async fn list_tasks(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let _ = &ctx.processes;
    Ok(ok(
        json!({ "tasks": [], "engine": "ProcessRunner" }),
        "Tasks list retrieved",
    ))
}

pub async fn get_task(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let proc = ctx
        .processes
        .get(&id)
        .ok_or_else(|| AppError::NotFound("Task not found".into()))?;
    Ok(ok(proc, "Task status retrieved"))
}

pub async fn ai_status(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;

    let cfg: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "provider": "openai", "model": "gpt-4o-mini" }));
    let configured = cfg
        .get("apiKey")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);

    Ok(ok(
        json!({
            "configured": configured,
            "provider": cfg.get("provider").cloned().unwrap_or(json!("openai")),
            "model": cfg.get("model").cloned().unwrap_or(json!("gpt-4o-mini")),
        }),
        "AI status retrieved",
    ))
}

pub async fn ai_chat(
    user: AuthUser,
    Json(body): Json<AiChatBody>,
) -> Result<impl IntoResponse, AppError> {
    if body.prompt.trim().is_empty() {
        return Err(AppError::BadRequest("Prompt cannot be empty".into()));
    }
    Ok(ok(
        json!({
            "user": user.username,
            "reply": "AI assistant provider dispatch ready; configure your provider API key in Profile -> AI Settings.",
        }),
        "AI response",
    ))
}

pub async fn ai_repair_anomalies(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, title, severity, summary, created_at FROM incident_reports ORDER BY created_at DESC LIMIT 20",
    )
    .fetch_all(&ctx.db)
    .await?;

    let anomalies: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, severity, summary, created_at)| {
            json!({
                "id": id,
                "title": title,
                "severity": severity,
                "summary": summary,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(json!({ "anomalies": anomalies }), "Anomalies retrieved"))
}

pub async fn api_docs_spec(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let _ = user;
    Ok(ok(
        json!({
            "openapi": "3.0.3",
            "info": {
                "title": "PanelKu Rust Engine API",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "tags": ["auth", "users", "ops", "infra", "data", "security", "plugins"],
        }),
        "API specification retrieved",
    ))
}
