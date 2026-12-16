use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::InfraCtx;

#[derive(Deserialize)]
pub struct ApacheActionBody {
    pub action: String,
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;

    let installed = run_safe_command("which", &["apache2"], 3000).await.ok
        || run_safe_command("which", &["httpd"], 3000).await.ok;

    if !installed {
        return Ok(ok(
            json!({ "installed": false, "running": false }),
            "Apache tidak terpasang",
        ));
    }

    let svc = run_safe_command("systemctl", &["is-active", "apache2"], 3000).await;
    let running = svc.ok && svc.stdout.trim() == "active";
    let ver = run_safe_command("apache2", &["-v"], 3000).await;

    Ok(ok(
        json!({
            "installed": true,
            "running": running,
            "version": ver.stdout.lines().next().unwrap_or("").trim(),
        }),
        "Status Apache berhasil diambil",
    ))
}

pub async fn service_action(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<ApacheActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;

    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "reload") {
        return Err(AppError::BadRequest("Aksi Apache tidak valid".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire("apache_service")
        .map_err(AppError::Conflict)?;

    let out = run_safe_command("systemctl", &[&body.action, "apache2"], 15_000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal {} Apache: {}",
            body.action, out.stderr
        )));
    }

    Ok(ok(
        json!({ "action": body.action, "status": "ok" }),
        format!("Apache berhasil di-{}", body.action),
    ))
}

pub async fn test_config(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;

    let out = run_safe_command("apachectl", &["-t"], 10_000).await;
    Ok(ok(
        json!({
            "valid": out.ok,
            "stdout": out.stdout,
            "stderr": out.stderr,
        }),
        if out.ok {
            "Konfigurasi Apache valid"
        } else {
            "Konfigurasi Apache memiliki error"
        },
    ))
}
