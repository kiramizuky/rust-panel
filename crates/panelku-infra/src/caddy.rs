use axum::extract::State;
use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::Deserialize;
use serde_json::json;

use crate::router::InfraCtx;

#[derive(Deserialize)]
pub struct ServiceActionRequest {
    pub action: String,
}

#[derive(Deserialize)]
pub struct SaveCaddyfileRequest {
    pub content: String,
}

pub async fn get_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let ver = run_safe_command("caddy", &["version"], 4000).await;
    let svc = run_safe_command("systemctl", &["is-active", "caddy"], 4000).await;
    Ok(ok(
        json!({
            "installed": ver.ok,
            "version": ver.stdout.trim(),
            "running": svc.ok && svc.stdout.trim() == "active",
        }),
        "Caddy status retrieved",
    ))
}

pub async fn service_action(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ServiceActionRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "execute")?;
    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "reload") {
        return Err(AppError::BadRequest("Invalid action".into()));
    }
    let _guard = ctx.locks.try_acquire("caddy:service").map_err(AppError::Conflict)?;
    let out = run_safe_command("systemctl", &[&body.action, "caddy"], 15000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({}), format!("Caddy {}ed", body.action)))
}

pub async fn save_caddyfile(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<SaveCaddyfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "update")?;
    let _guard = ctx.locks.try_acquire("caddy:service").map_err(AppError::Conflict)?;
    let proc = ctx.processes.create(
        "Apply Caddyfile Configuration",
        "Validating syntax and reloading Caddy",
        vec!["Write Caddyfile".into(), "Validate & reload Caddy".into()],
    );
    proc.start_step(0, "Writing /etc/caddy/Caddyfile...");
    tokio::fs::write("/etc/caddy/Caddyfile", body.content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    proc.complete_step(0, "Written");
    proc.start_step(1, "Validating Caddyfile...");
    let val = run_safe_command("caddy", &["validate", "--config", "/etc/caddy/Caddyfile"], 10000).await;
    if val.ok {
        let _ = run_safe_command("systemctl", &["reload", "caddy"], 10000).await;
        proc.complete_step(1, "Reloaded");
        proc.finish("Caddyfile applied & reloaded.");
        Ok(ok(json!({ "processId": proc.id() }), "Caddyfile saved & reloaded"))
    } else {
        proc.fail(&val.stderr);
        Err(AppError::BadRequest(val.stderr))
    }
}
