use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::InfraCtx;

#[derive(Deserialize)]
pub struct InstallRuntimeBody {
    pub version: String,
}

fn validate_version_string(v: &str) -> Result<(), AppError> {
    if v.is_empty()
        || v.len() > 32
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err(AppError::BadRequest("Format versi tidak valid".into()));
    }
    Ok(())
}

pub async fn nodejs_status(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "read")?;

    let node = run_safe_command("node", &["-v"], 3000).await;
    let npm = run_safe_command("npm", &["-v"], 3000).await;
    let pm2 = run_safe_command("pm2", &["jlist"], 5000).await;

    let pm2_apps: Value = if pm2.ok {
        serde_json::from_str(&pm2.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };

    Ok(ok(
        json!({
            "installed": node.ok,
            "nodeVersion": node.stdout.trim(),
            "npmVersion": npm.stdout.trim(),
            "pm2Installed": pm2.ok,
            "pm2Apps": pm2_apps,
        }),
        "Status Node.js berhasil diambil",
    ))
}

pub async fn nodejs_install_version(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<InstallRuntimeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    validate_version_string(&body.version)?;

    let guard = ctx
        .locks
        .try_acquire_owned("nodejs_install")
        .map_err(AppError::Conflict)?;

    let version = body.version.clone();
    let script = format!(
        "export NVM_DIR=\"$HOME/.nvm\"; [ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"; nvm install {version} && nvm alias default {version}"
    );
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Install Node.js {version}"),
            "bash",
            vec!["-c".into(), script],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({ "processId": process_id, "version": version }),
        "Proses instalasi Node.js dimulai",
    ))
}

pub async fn python_status(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;

    let py3 = run_safe_command("python3", &["--version"], 3000).await;
    let pip3 = run_safe_command("pip3", &["--version"], 3000).await;
    let uv = run_safe_command("uv", &["--version"], 3000).await;

    Ok(ok(
        json!({
            "installed": py3.ok,
            "pythonVersion": py3.stdout.trim(),
            "pipVersion": pip3.stdout.trim(),
            "uvInstalled": uv.ok,
            "uvVersion": uv.stdout.trim(),
        }),
        "Status Python berhasil diambil",
    ))
}

pub async fn python_install_version(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<InstallRuntimeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_version_string(&body.version)?;

    let guard = ctx
        .locks
        .try_acquire_owned("python_install")
        .map_err(AppError::Conflict)?;

    let version = body.version.clone();
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Install Python {version}"),
            "uv",
            vec!["python".into(), "install".into(), version.clone()],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({ "processId": process_id, "version": version }),
        "Proses instalasi Python dimulai",
    ))
}
