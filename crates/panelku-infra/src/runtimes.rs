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

fn detect_nvm_dir() -> Option<String> {
    let mut candidates = vec!["/root/.nvm".to_string(), "/usr/local/nvm".to_string()];
    if let Ok(home) = std::env::var("HOME") {
        candidates.insert(0, format!("{home}/.nvm"));
    }
    if let Ok(rd) = std::fs::read_dir("/home") {
        for entry in rd.flatten() {
            candidates.push(entry.path().join(".nvm").to_string_lossy().into_owned());
        }
    }
    candidates
        .into_iter()
        .find(|d| std::path::Path::new(&format!("{d}/nvm.sh")).exists())
}

pub async fn nodejs_status(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "read")?;

    let nvm_dir = detect_nvm_dir();
    let nvm_installed = nvm_dir.is_some();

    let node = run_safe_command("node", &["-v"], 3000).await;
    let npm = run_safe_command("npm", &["-v"], 3000).await;
    let pm2 = run_safe_command("pm2", &["jlist"], 5000).await;
    let pm2_ver = run_safe_command("pm2", &["-v"], 3000).await;

    let mut installed_versions: Vec<String> = Vec::new();
    let mut default_ver = String::new();
    if let Some(ref dir) = nvm_dir {
        if let Ok(mut rd) = tokio::fs::read_dir(format!("{dir}/versions/node")).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                installed_versions.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        installed_versions.sort();
        default_ver = tokio::fs::read_to_string(format!("{dir}/alias/default"))
            .await
            .unwrap_or_default()
            .trim()
            .to_string();
    }
    let current_ver = if node.ok {
        node.stdout.trim().to_string()
    } else {
        installed_versions.last().cloned().unwrap_or_default()
    };
    if installed_versions.is_empty() && !current_ver.is_empty() {
        installed_versions.push(current_ver.clone());
    }
    if default_ver.is_empty() && !current_ver.is_empty() {
        default_ver = current_ver.clone();
    }

    let pm2_apps: Value = if pm2.ok {
        serde_json::from_str(&pm2.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };

    Ok(ok(
        json!({
            "installed": installed_versions,
            "current": current_ver,
            "default": default_ver,
            "nvmInstalled": nvm_installed,
            "nvmDir": nvm_dir.as_deref().unwrap_or(""),
            "status": {
                "currentVersion": if current_ver.is_empty() { "N/A" } else { &current_ver },
                "nvmInstalled": nvm_installed,
                "nvmDir": nvm_dir.as_deref().unwrap_or(""),
            },
            "nodeInfo": {
                "npmVersion": if npm.ok { npm.stdout.trim() } else { "N/A" },
                "pm2Installed": pm2.ok || pm2_ver.ok,
                "pm2Version": pm2_ver.stdout.trim(),
            },
            "nodeVersion": current_ver,
            "npmVersion": npm.stdout.trim(),
            "pm2Installed": pm2.ok || pm2_ver.ok,
            "pm2Apps": pm2_apps,
            "apps": pm2_apps,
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

fn detect_python_manager() -> Option<(bool, String)> {
    let mut pyenv_dirs = vec!["/root/.pyenv".to_string(), "/usr/local/pyenv".to_string()];
    let mut uv_bins = vec![
        "/root/.local/bin/uv".to_string(),
        "/root/.cargo/bin/uv".to_string(),
        "/usr/local/bin/uv".to_string(),
    ];
    if let Ok(home) = std::env::var("HOME") {
        pyenv_dirs.insert(0, format!("{home}/.pyenv"));
        uv_bins.insert(0, format!("{home}/.local/bin/uv"));
    }
    for d in pyenv_dirs {
        if std::path::Path::new(&format!("{d}/bin/pyenv")).exists() {
            return Some((true, d));
        }
    }
    for b in uv_bins {
        if std::path::Path::new(&b).exists() {
            return Some((false, b));
        }
    }
    None
}

pub async fn python_status(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;

    let py3 = run_safe_command("python3", &["--version"], 3000).await;
    let pip3 = run_safe_command("pip3", &["--version"], 3000).await;
    let gunicorn = run_safe_command("which", &["gunicorn"], 2000).await.ok;
    let uvicorn = run_safe_command("which", &["uvicorn"], 2000).await.ok;

    let mgr = detect_python_manager();
    let pyenv_installed = mgr.is_some();
    let pyenv_root = mgr
        .as_ref()
        .map(|(_, p)| p.clone())
        .unwrap_or_default();

    let mut installed_versions: Vec<String> = Vec::new();
    if let Some((is_pyenv, ref path)) = mgr {
        if is_pyenv {
            let pyenv_bin = format!("{path}/bin/pyenv");
            let out = run_safe_command(&pyenv_bin, &["versions", "--bare"], 3000).await;
            if out.ok {
                installed_versions = out
                    .stdout
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
            }
        } else {
            let out = run_safe_command(path, &["python", "list", "--only-installed"], 3000).await;
            if out.ok {
                for line in out.stdout.lines() {
                    if let Some(tok) = line.split_whitespace().next() {
                        if let Some(ver) = tok.strip_prefix("cpython-") {
                            let v = ver.split('-').next().unwrap_or(ver).to_string();
                            if !installed_versions.contains(&v) {
                                installed_versions.push(v);
                            }
                        }
                    }
                }
            }
        }
    }

    let current_ver = py3
        .stdout
        .trim()
        .strip_prefix("Python ")
        .unwrap_or(py3.stdout.trim())
        .to_string();
    if installed_versions.is_empty() && !current_ver.is_empty() {
        installed_versions.push(current_ver.clone());
    }
    let pip_ver = pip3
        .stdout
        .split_whitespace()
        .nth(1)
        .unwrap_or(pip3.stdout.trim())
        .to_string();

    Ok(ok(
        json!({
            "installed": installed_versions,
            "current": current_ver,
            "pyenvInstalled": pyenv_installed,
            "pyenvRoot": pyenv_root,
            "status": {
                "currentVersion": if current_ver.is_empty() { "N/A" } else { &current_ver },
                "pyenvInstalled": pyenv_installed,
                "pyenvRoot": pyenv_root,
            },
            "info": {
                "pipVersion": if pip_ver.is_empty() { "N/A" } else { &pip_ver },
                "gunicornInstalled": gunicorn,
                "uvicornInstalled": uvicorn,
            },
            "pythonVersion": py3.stdout.trim(),
            "pipVersion": pip_ver,
            "uvInstalled": pyenv_installed,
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
    let out = run_safe_command(
        "curl",
        &["-fsSL", "--max-time", "8", "https://nodejs.org/dist/index.json"],
        10_000,
    )
    .await;

    let mut versions: Vec<Value> = Vec::new();
    if out.ok {
        if let Ok(list) = serde_json::from_str::<Vec<Value>>(&out.stdout) {
            for item in list.into_iter() {
                if let Some(lts) = item["lts"].as_str() {
                    if let Some(ver) = item["version"].as_str() {
                        versions.push(json!({
                            "version": ver.trim_start_matches('v'),
                            "lts": lts,
                            "date": item["date"].as_str().unwrap_or(""),
                        }));
                        if versions.len() >= 20 {
                            break;
                        }
                    }
                }
            }
            // nodejs.js calls versions.slice(-20).reverse(), so reverse so newest ends up first
            versions.reverse();
        }
    }

    if versions.is_empty() {
        versions = vec![
            json!({ "version": "18.20.5", "lts": "Hydrogen" }),
            json!({ "version": "20.18.1", "lts": "Iron" }),
            json!({ "version": "22.12.0", "lts": "Jod" }),
        ];
    }

    Ok(ok(json!({ "versions": versions }), "Daftar versi Node.js LTS"))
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
    let mut list: Vec<Value> = Vec::new();
    if out.ok {
        if let Ok(parsed) = serde_json::from_str::<Value>(&out.stdout) {
            if let Some(deps) = parsed["dependencies"].as_object() {
                for (name, info) in deps {
                    list.push(json!({
                        "name": name,
                        "version": info["version"].as_str().unwrap_or("—"),
                    }));
                }
            }
        }
    }
    Ok(ok(json!({ "packages": list }), "Daftar paket npm global"))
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
