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

#[derive(Deserialize)]
pub struct PackageNameBody {
    pub name: String,
    pub global: Option<bool>,
}

#[derive(Deserialize)]
pub struct Pm2StartBody {
    pub script: String,
    pub name: Option<String>,
}

#[derive(Deserialize)]
pub struct Pm2ActionBody {
    pub name: String,
    pub action: String,
}

#[derive(Deserialize)]
pub struct VenvCreateBody {
    pub name: String,
    pub python: Option<String>,
}

fn validate_pkg_name(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@' | '/'))
    {
        return Err(AppError::BadRequest("Nama paket tidak valid".into()));
    }
    Ok(())
}

// --- Node.js extended ---
pub async fn install_nvm(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    let guard = ctx.locks.try_acquire_owned("nodejs_install").map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install NVM",
            "bash",
            vec![
                "-c".into(),
                "curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.1/install.sh | bash".into(),
            ],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Instalasi NVM dimulai"))
}

pub async fn nodejs_remote_versions(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "read")?;
    Ok(ok(
        json!({ "versions": ["v22.12.0", "v20.18.1", "v18.20.5"] }),
        "Daftar versi Node.js LTS",
    ))
}

pub async fn nodejs_use_version(
    user: AuthUser,
    Json(body): Json<InstallRuntimeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    validate_version_string(&body.version)?;
    let script = format!(
        "export NVM_DIR=\"$HOME/.nvm\"; [ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"; nvm alias default {}",
        body.version
    );
    let out = run_safe_command("bash", &["-c", &script], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "version": body.version }), "Versi default Node.js diperbarui"))
}

pub async fn nodejs_uninstall_version(
    user: AuthUser,
    Json(body): Json<InstallRuntimeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    validate_version_string(&body.version)?;
    let script = format!(
        "export NVM_DIR=\"$HOME/.nvm\"; [ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"; nvm uninstall {}",
        body.version
    );
    let out = run_safe_command("bash", &["-c", &script], 15_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "version": body.version, "uninstalled": true }), "Versi Node.js dihapus"))
}

pub async fn nodejs_list_packages(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "read")?;
    let out = run_safe_command("npm", &["ls", "-g", "--depth=0", "--json"], 10_000).await;
    let pkgs: Value = if out.ok {
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    Ok(ok(json!({ "packages": pkgs }), "Daftar paket npm global"))
}

pub async fn nodejs_install_package(
    user: AuthUser,
    Json(body): Json<PackageNameBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    validate_pkg_name(&body.name)?;
    let out = run_safe_command("npm", &["install", "-g", &body.name], 60_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "package": body.name, "installed": true }), "Paket npm terinstal"))
}

pub async fn nodejs_uninstall_package(
    user: AuthUser,
    Json(body): Json<PackageNameBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    validate_pkg_name(&body.name)?;
    let out = run_safe_command("npm", &["uninstall", "-g", &body.name], 30_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "package": body.name, "uninstalled": true }), "Paket npm dihapus"))
}

pub async fn pm2_start(
    user: AuthUser,
    Json(body): Json<Pm2StartBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    if body.script.trim().is_empty() || body.script.contains("..") {
        return Err(AppError::BadRequest("Path script tidak valid".into()));
    }
    let mut args = vec!["start", body.script.trim()];
    if let Some(n) = &body.name {
        if !n.trim().is_empty() {
            args.push("--name");
            args.push(n.trim());
        }
    }
    let out = run_safe_command("pm2", &args, 15_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "started": true }), "Aplikasi PM2 dijalankan"))
}

pub async fn pm2_action(
    user: AuthUser,
    Json(body): Json<Pm2ActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "manage")?;
    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "delete") {
        return Err(AppError::BadRequest("Aksi PM2 tidak valid".into()));
    }
    let out = run_safe_command("pm2", &[&body.action, body.name.trim()], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "name": body.name, "action": body.action }), "Aksi PM2 berhasil"))
}

pub async fn pm2_logs(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "read")?;
    let out = run_safe_command("pm2", &["logs", "--nostream", "--lines", "100"], 5000).await;
    Ok(ok(json!({ "logs": out.stdout }), "Log PM2 diambil"))
}

// --- Python extended ---
pub async fn install_pyenv(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    let guard = ctx.locks.try_acquire_owned("python_install").map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install uv / Python manager",
            "bash",
            vec!["-c".into(), "curl -LsSf https://astral.sh/uv/install.sh | sh".into()],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Instalasi Python manager dimulai"))
}

pub async fn python_remote_versions(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;
    Ok(ok(
        json!({ "versions": ["3.13.1", "3.12.8", "3.11.11", "3.10.16"] }),
        "Daftar versi Python",
    ))
}

pub async fn python_uninstall_version(
    user: AuthUser,
    Json(body): Json<InstallRuntimeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_version_string(&body.version)?;
    let out = run_safe_command("uv", &["python", "uninstall", &body.version], 15_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "version": body.version, "uninstalled": true }), "Versi Python dihapus"))
}

pub async fn python_list_venvs(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;
    let dir = ctx.storage_dir.join("venvs");
    let mut venvs = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            if entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false) {
                venvs.push(json!({ "name": entry.file_name().to_string_lossy(), "path": entry.path().to_string_lossy() }));
            }
        }
    }
    Ok(ok(json!({ "venvs": venvs }), "Daftar virtualenv Python"))
}

pub async fn python_create_venv(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<VenvCreateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_version_string(&body.name)?;
    let dir = ctx.storage_dir.join("venvs");
    tokio::fs::create_dir_all(&dir).await.map_err(|e| AppError::Internal(e.to_string()))?;
    let target = dir.join(&body.name);
    let t_str = target.to_string_lossy().to_string();
    let py = body.python.as_deref().unwrap_or("python3");
    let out = run_safe_command(py, &["-m", "venv", &t_str], 30_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "name": body.name, "path": t_str }), "Virtualenv Python dibuat"))
}

pub async fn python_delete_venv(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_version_string(&name)?;
    let _ = tokio::fs::remove_dir_all(ctx.storage_dir.join("venvs").join(&name)).await;
    Ok(ok(json!({ "name": name, "deleted": true }), "Virtualenv Python dihapus"))
}

pub async fn python_list_packages(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;
    let out = run_safe_command("pip3", &["list", "--format=json"], 10_000).await;
    let pkgs: Value = if out.ok {
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };
    Ok(ok(json!({ "packages": pkgs }), "Daftar paket pip"))
}

pub async fn python_install_package(
    user: AuthUser,
    Json(body): Json<PackageNameBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_pkg_name(&body.name)?;
    let out = run_safe_command("pip3", &["install", &body.name], 60_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "package": body.name, "installed": true }), "Paket pip terinstal"))
}

pub async fn python_uninstall_package(
    user: AuthUser,
    Json(body): Json<PackageNameBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_pkg_name(&body.name)?;
    let out = run_safe_command("pip3", &["uninstall", "-y", &body.name], 30_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "package": body.name, "uninstalled": true }), "Paket pip dihapus"))
}

pub async fn python_wsgi_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;
    let gunicorn = run_safe_command("which", &["gunicorn"], 2000).await.ok;
    let uvicorn = run_safe_command("which", &["uvicorn"], 2000).await.ok;
    Ok(ok(
        json!({ "gunicorn": gunicorn, "uvicorn": uvicorn, "apps": [] }),
        "Status WSGI/ASGI Python",
    ))
}

pub async fn python_supervisor_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;
    let out = run_safe_command("supervisorctl", &["status"], 3000).await;
    Ok(ok(
        json!({ "installed": out.ok, "status": out.stdout }),
        "Status Supervisor",
    ))
}
