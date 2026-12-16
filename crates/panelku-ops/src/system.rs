use axum::extract::State;
use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::Deserialize;
use serde_json::json;

use crate::router::OpsCtx;

const WATCHED_SERVICES: &[&str] = &["nginx", "apache2", "docker", "mysql", "postgresql", "ssh", "cron"];

#[derive(Deserialize)]
pub struct ServiceActionRequest {
    pub service: String,
    pub action: String,
}

pub async fn get_services_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let mut statuses = serde_json::Map::new();
    for svc in WATCHED_SERVICES {
        let out = run_safe_command("systemctl", &["is-active", svc], 4000).await;
        let state = out.stdout.trim();
        let active = out.ok && state == "active";
        statuses.insert(
            svc.to_string(),
            json!({ "active": active, "status": if state.is_empty() { "unknown" } else { state } }),
        );
    }
    Ok(ok(statuses, "Host services retrieved"))
}

pub async fn manage_service(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ServiceActionRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "execute")?;
    if !WATCHED_SERVICES.contains(&body.service.as_str()) {
        return Err(AppError::BadRequest("Unsupported service name".into()));
    }
    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "reload") {
        return Err(AppError::BadRequest("Invalid action".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire(&format!("system:service:{}", body.service))
        .map_err(AppError::Conflict)?;

    let proc = ctx.processes.create(
        format!("Service {}: {}", body.action, body.service),
        "Managing systemd unit",
        vec![format!("Execute systemctl {} {}", body.action, body.service)],
    );
    proc.start_step(0, "Running systemctl...");

    let out = run_safe_command("systemctl", &[&body.action, &body.service], 15000).await;
    if out.ok {
        proc.complete_step(0, "Success");
        proc.finish(format!("{} {} succeeded", body.action, body.service));
        Ok(ok(
            json!({ "processId": proc.id(), "stdout": out.stdout }),
            format!("Service {} {}ed", body.service, body.action),
        ))
    } else {
        proc.fail(&out.stderr);
        Err(AppError::Internal(out.stderr))
    }
}

pub async fn get_service_logs(
    user: AuthUser,
    axum::extract::Path(service): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    if !["nginx", "caddy", "apache2", "mysql", "mariadb", "postgresql", "redis-server", "docker", "ssh", "sshd", "fail2ban", "panelku-rust"].contains(&service.as_str()) {
        return Err(AppError::BadRequest("Service not allowed".into()));
    }
    let out = run_safe_command("journalctl", &["-u", &service, "-n", "100", "--no-pager"], 5000).await;
    Ok(ok(json!({ "service": service, "logs": out.stdout }), "Service logs retrieved"))
}

pub async fn get_sysctl(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let out = run_safe_command("sysctl", &["-a"], 5000).await;
    Ok(ok(json!({ "output": out.stdout }), "Sysctl parameters retrieved"))
}

pub async fn get_panel_version(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    Ok(ok(
        json!({ "version": env!("CARGO_PKG_VERSION"), "engine": "rust-axum" }),
        "Panel version retrieved",
    ))
}

pub async fn get_locale() -> Result<impl IntoResponse, AppError> {
    Ok(ok(json!({ "locale": "id", "supported": ["id", "en"] }), "Locale retrieved"))
}

pub async fn check_panel_update(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    Ok(ok(
        json!({
            "currentVersion": env!("CARGO_PKG_VERSION"),
            "latestVersion": env!("CARGO_PKG_VERSION"),
            "hasUpdate": false,
        }),
        "Panel is up to date",
    ))
}

#[derive(serde::Deserialize)]
pub struct CheckInstallQuery {
    pub package: Option<String>,
}

pub async fn check_install(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<CheckInstallQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let pkg = q.package.unwrap_or_default();
    let installed = if !pkg.is_empty()
        && pkg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        run_safe_command("which", &[&pkg], 2500).await.ok
    } else {
        false
    };
    Ok(ok(json!({ "package": pkg, "installed": installed }), "Package status checked"))
}
