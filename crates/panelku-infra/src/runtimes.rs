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
        || v.starts_with('/')
        || v.ends_with('/')
        || v.contains("..")
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '/'))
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
    let node_which = run_safe_command("which", &["node"], 2000).await;
    let node_path = if node_which.ok {
        node_which.stdout.trim().to_string()
    } else {
        String::new()
    };
    let npm = run_safe_command("npm", &["-v"], 3000).await;
    let pm2 = run_safe_command("pm2", &["jlist"], 5000).await;
    let pm2_ver = run_safe_command("pm2", &["-v"], 3000).await;
    let pm2_installed = pm2.ok || pm2_ver.ok;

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

    let raw_pm2: Value = if pm2.ok {
        serde_json::from_str(&pm2.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };
    let normalized_processes: Vec<Value> = raw_pm2
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|item| {
                    let name = item["name"].as_str().unwrap_or("");
                    let pid = item["pid"].as_u64().unwrap_or(0);
                    let status = item["pm2_env"]["status"]
                        .as_str()
                        .or_else(|| item["status"].as_str())
                        .unwrap_or("stopped");
                    let cpu = item["monit"]["cpu"]
                        .as_f64()
                        .or_else(|| item["cpu"].as_f64())
                        .unwrap_or(0.0);
                    let memory = item["monit"]["memory"]
                        .as_u64()
                        .or_else(|| item["memory"].as_u64())
                        .unwrap_or(0);
                    let restarts = item["pm2_env"]["restart_time"]
                        .as_u64()
                        .or_else(|| item["restarts"].as_u64())
                        .unwrap_or(0);
                    let uptime = item["pm2_env"]["pm_uptime"]
                        .as_u64()
                        .or_else(|| item["uptime"].as_u64())
                        .unwrap_or(0);
                    json!({
                        "name": name,
                        "pid": pid,
                        "status": status,
                        "cpu": cpu,
                        "memory": memory,
                        "restarts": restarts,
                        "uptime": uptime,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let npm_str = if npm.ok {
        npm.stdout.trim().to_string()
    } else {
        "N/A".to_string()
    };
    let pm2_ver_str = pm2_ver.stdout.trim().to_string();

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
                "npmVersion": npm_str,
                "pm2Installed": pm2_installed,
                "pm2Version": pm2_ver_str,
            },
            "info": {
                "version": if current_ver.is_empty() { "N/A" } else { &current_ver },
                "npmVersion": npm_str,
                "nodePath": node_path,
                "arch": std::env::consts::ARCH,
                "platform": std::env::consts::OS,
                "nvmInstalled": nvm_installed,
                "nvmDir": nvm_dir.as_deref().unwrap_or(""),
                "pm2Installed": pm2_installed,
                "pm2Version": pm2_ver_str,
            },
            "nodeVersion": current_ver,
            "npmVersion": npm_str,
            "pm2Installed": pm2_installed,
            "isInstalled": pm2_installed,
            "processes": normalized_processes,
            "pm2Apps": normalized_processes,
            "apps": normalized_processes,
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
    let nvm_dir = detect_nvm_dir().unwrap_or_else(|| "$HOME/.nvm".into());
    let script = format!(
        "export NVM_DIR=\"{nvm_dir}\"; [ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"; nvm install {version} && nvm alias default {version}"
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
    let process_id = match detect_python_manager() {
        Some((true, pyenv_root)) => {
            let pyenv_bin = format!("{pyenv_root}/bin/pyenv");
            ctx.processes
                .spawn_command(
                    format!("Install Python {version}"),
                    pyenv_bin,
                    vec!["install".into(), "-s".into(), version.clone()],
                    Some(guard),
                )
                .await
        }
        Some((false, uv_bin)) => {
            ctx.processes
                .spawn_command(
                    format!("Install Python {version}"),
                    uv_bin,
                    vec!["python".into(), "install".into(), version.clone()],
                    Some(guard),
                )
                .await
        }
        None => {
            ctx.processes
                .spawn_command(
                    format!("Install Python {version}"),
                    "uv",
                    vec!["python".into(), "install".into(), version.clone()],
                    Some(guard),
                )
                .await
        }
    };

    Ok(ok(
        json!({ "processId": process_id, "version": version }),
        "Proses instalasi Python dimulai",
    ))
}

pub async fn python_set_global_version(
    user: AuthUser,
    Json(body): Json<InstallRuntimeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    validate_version_string(&body.version)?;
    let out = match detect_python_manager() {
        Some((true, pyenv_root)) => {
            let pyenv_bin = format!("{pyenv_root}/bin/pyenv");
            run_safe_command(&pyenv_bin, &["global", &body.version], 10_000).await
        }
        Some((false, uv_bin)) => {
            run_safe_command(&uv_bin, &["python", "pin", &body.version], 10_000).await
        }
        None => {
            return Err(AppError::BadRequest(
                "Tidak ada pyenv atau uv yang terpasang".into(),
            ));
        }
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(
        json!({ "version": body.version, "global": true }),
        "Versi global Python diperbarui",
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
    pub cwd: Option<String>,
    pub args: Option<String>,
}

#[derive(Deserialize)]
pub struct Pm2ActionBody {
    pub name: String,
    pub action: String,
}

#[derive(Deserialize)]
pub struct VenvCreateBody {
    pub name: String,
    #[serde(alias = "pythonVersion")]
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
    let mut versions: Vec<Value> = Vec::new();
    if let Ok((status, body)) = panelku_core::http::request_json(
        "GET",
        "https://nodejs.org/dist/index.json",
        &[],
        None,
        8,
    )
    .await
    {
        if (200..300).contains(&status) {
            if let Ok(list) = serde_json::from_str::<Vec<Value>>(&body) {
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
    let nvm_dir = detect_nvm_dir().unwrap_or_else(|| "$HOME/.nvm".into());
    let script = format!(
        "export NVM_DIR=\"{nvm_dir}\"; [ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"; nvm alias default {}",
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
    let nvm_dir = detect_nvm_dir().unwrap_or_else(|| "$HOME/.nvm".into());
    let script = format!(
        "export NVM_DIR=\"{nvm_dir}\"; [ -s \"$NVM_DIR/nvm.sh\" ] && . \"$NVM_DIR/nvm.sh\"; nvm uninstall {}",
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
    let mut cmd_args: Vec<&str> = vec!["start", body.script.trim()];
    if let Some(n) = &body.name {
        if !n.trim().is_empty() {
            cmd_args.push("--name");
            cmd_args.push(n.trim());
        }
    }
    if let Some(cwd) = &body.cwd {
        let cwd_t = cwd.trim();
        if !cwd_t.is_empty() {
            if cwd_t.contains("..") {
                return Err(AppError::BadRequest("Path cwd tidak valid".into()));
            }
            cmd_args.push("--cwd");
            cmd_args.push(cwd_t);
        }
    }
    let extra_args: Vec<&str> = body
        .args
        .as_deref()
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    if !extra_args.is_empty() {
        cmd_args.push("--");
        cmd_args.extend(extra_args);
    }
    let out = run_safe_command("pm2", &cmd_args, 15_000).await;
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

#[derive(Deserialize)]
pub struct Pm2LogsQuery {
    pub name: Option<String>,
}

pub async fn pm2_logs(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<Pm2LogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("nodejs", "read")?;
    let name_opt = q
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')));
    let out = if let Some(n) = name_opt {
        run_safe_command("pm2", &["logs", n, "--nostream", "--lines", "100"], 5000).await
    } else {
        run_safe_command("pm2", &["logs", "--nostream", "--lines", "100"], 5000).await
    };
    let logs = if out.stdout.trim().is_empty() {
        out.stderr
    } else if out.stderr.trim().is_empty() {
        out.stdout
    } else {
        format!("{}\n{}", out.stdout, out.stderr)
    };
    Ok(ok(json!({ "logs": logs }), "Log PM2 diambil"))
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
    let out = match detect_python_manager() {
        Some((true, pyenv_root)) => {
            let pyenv_bin = format!("{pyenv_root}/bin/pyenv");
            run_safe_command(&pyenv_bin, &["uninstall", "-f", &body.version], 15_000).await
        }
        Some((false, uv_bin)) => {
            run_safe_command(&uv_bin, &["python", "uninstall", &body.version], 15_000).await
        }
        None => run_safe_command("uv", &["python", "uninstall", &body.version], 15_000).await,
    };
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
                let cfg_path = entry.path().join("pyvenv.cfg");
                let cfg = tokio::fs::read_to_string(&cfg_path).await.unwrap_or_default();
                let py_ver = cfg
                    .lines()
                    .find_map(|l| {
                        let t = l.trim();
                        t.strip_prefix("version =")
                            .or_else(|| t.strip_prefix("version_info ="))
                    })
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                venvs.push(json!({
                    "name": entry.file_name().to_string_lossy(),
                    "path": entry.path().to_string_lossy(),
                    "pythonVersion": py_ver,
                }));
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
    let py_spec = body.python.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let out = match (py_spec, detect_python_manager()) {
        (Some(ver), Some((true, pyenv_root)))
            if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) =>
        {
            let py_bin = format!("{pyenv_root}/versions/{ver}/bin/python");
            if std::path::Path::new(&py_bin).exists() {
                run_safe_command(&py_bin, &["-m", "venv", &t_str], 30_000).await
            } else {
                let minor = ver.split('.').take(2).collect::<Vec<_>>().join(".");
                run_safe_command(&format!("python{minor}"), &["-m", "venv", &t_str], 30_000).await
            }
        }
        (Some(ver), Some((false, uv_bin)))
            if ver.chars().next().is_some_and(|c| c.is_ascii_digit()) =>
        {
            run_safe_command(&uv_bin, &["venv", "--python", ver, &t_str], 30_000).await
        }
        (Some(py), _) => {
            if py.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                let minor = py.split('.').take(2).collect::<Vec<_>>().join(".");
                run_safe_command(&format!("python{minor}"), &["-m", "venv", &t_str], 30_000).await
            } else {
                run_safe_command(py, &["-m", "venv", &t_str], 30_000).await
            }
        }
        (None, _) => run_safe_command("python3", &["-m", "venv", &t_str], 30_000).await,
    };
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
    let ps = run_safe_command("ps", &["-eo", "pid,user,%cpu,%mem,args"], 2000).await;
    let apps: Vec<Value> = ps
        .stdout
        .lines()
        .skip(1)
        .filter_map(|line| {
            let trimmed = line.trim();
            if !(trimmed.contains("gunicorn") || trimmed.contains("uvicorn")) {
                return None;
            }
            let mut parts = trimmed.split_whitespace();
            let pid = parts.next()?.parse::<u32>().ok()?;
            let proc_user = parts.next().unwrap_or("");
            let cpu = parts.next().unwrap_or("0");
            let mem = parts.next().unwrap_or("0");
            let cmd = parts.collect::<Vec<_>>().join(" ");
            let server = if cmd.contains("uvicorn") { "uvicorn" } else { "gunicorn" };
            Some(json!({
                "pid": pid,
                "type": server,
                "server": server,
                "name": cmd,
                "command": cmd,
                "user": proc_user,
                "cpu": cpu,
                "mem": mem,
            }))
        })
        .collect();
    Ok(ok(
        json!({ "gunicorn": gunicorn, "uvicorn": uvicorn, "apps": apps }),
        "Status WSGI/ASGI Python",
    ))
}

#[derive(Deserialize)]
pub struct PythonWsgiStartBody {
    pub name: Option<String>,
    #[serde(alias = "module", alias = "appModule")]
    pub app: String,
    #[serde(alias = "type")]
    pub server: Option<String>,
    pub workers: Option<serde_json::Value>,
    pub bind: Option<String>,
    pub host: Option<String>,
    pub port: Option<serde_json::Value>,
    pub cwd: Option<String>,
    #[serde(alias = "venvPath")]
    pub venv: Option<String>,
}

pub async fn python_wsgi_start(
    user: AuthUser,
    Json(body): Json<PythonWsgiStartBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    let app = body.app.trim();
    if app.is_empty()
        || !app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ":._-".contains(c))
    {
        return Err(AppError::BadRequest("Entrypoint WSGI/ASGI tidak valid".into()));
    }
    let server = body.server.as_deref().unwrap_or("gunicorn");
    if server != "gunicorn" && server != "uvicorn" {
        return Err(AppError::BadRequest("Server harus gunicorn atau uvicorn".into()));
    }
    let computed_bind = match body.bind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(b) => b.to_string(),
        None => {
            let h = body
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("127.0.0.1");
            let p = body
                .port
                .as_ref()
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .unwrap_or(8000);
            format!("{h}:{p}")
        }
    };
    let bind = computed_bind.as_str();
    if !bind.chars().all(|c| c.is_ascii_alphanumeric() || ".:[]".contains(c)) {
        return Err(AppError::BadRequest("Bind address tidak valid".into()));
    }
    let workers_num = body
        .workers
        .as_ref()
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .unwrap_or(2)
        .clamp(1, 32);
    let workers = workers_num.to_string();
    let bin = if let Some(v) = body.venv.as_deref().filter(|s| !s.trim().is_empty()) {
        format!("{}/bin/{server}", v.trim().trim_end_matches('/'))
    } else {
        server.to_string()
    };
    let mut cmd = tokio::process::Command::new(&bin);
    if server == "gunicorn" {
        cmd.args(["-w", &workers, "-b", bind, "-D", app]);
    } else {
        let mut hp = bind.rsplitn(2, ':');
        let port = hp.next().unwrap_or("8000");
        let host = hp.next().unwrap_or("127.0.0.1");
        cmd.args([app, "--host", host, "--port", port, "--workers", &workers]);
    }
    if let Some(cwd) = body.cwd.as_deref().filter(|s| !s.trim().is_empty()) {
        cmd.current_dir(cwd.trim());
    }
    let safe_name = body
        .name
        .as_deref()
        .unwrap_or("app")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect::<String>();
    let log_path = format!("/var/log/panelku-python-{}.log", if safe_name.is_empty() { "app" } else { &safe_name });
    let log_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .ok();
    cmd.stdin(std::process::Stdio::null());
    if let Some(f) = log_file {
        if let Ok(f2) = f.try_clone() {
            cmd.stdout(std::process::Stdio::from(f));
            cmd.stderr(std::process::Stdio::from(f2));
        }
    } else {
        cmd.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    }
    let child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("Gagal menjalankan {bin}: {e}")))?;
    Ok(ok(
        json!({ "started": true, "pid": child.id(), "server": server, "app": app, "bind": bind, "log": log_path }),
        "WSGI/ASGI server dimulai",
    ))
}

#[derive(Deserialize)]
pub struct PythonWsgiStopBody {
    pub pid: Option<serde_json::Value>,
    pub app: Option<String>,
}

pub async fn python_wsgi_stop(
    user: AuthUser,
    Json(body): Json<PythonWsgiStopBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    let parsed_pid = body.pid.as_ref().and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            .map(|n| n as u32)
    });
    if let Some(pid) = parsed_pid {
        if pid <= 1 {
            return Err(AppError::BadRequest("PID tidak diizinkan".into()));
        }
        let pid_str = pid.to_string();
        let out = run_safe_command("kill", &["-TERM", &pid_str], 3000).await;
        if !out.ok {
            return Err(AppError::Internal(out.stderr));
        }
        return Ok(ok(json!({ "stopped": true, "pid": pid }), "Proses WSGI/ASGI dihentikan"));
    }
    if let Some(app) = body.app.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if !app.chars().all(|c| c.is_ascii_alphanumeric() || ":._-".contains(c)) {
            return Err(AppError::BadRequest("Nama app tidak valid".into()));
        }
        let out = run_safe_command("pkill", &["-f", app], 3000).await;
        if !out.ok {
            return Err(AppError::Internal(out.stderr));
        }
        return Ok(ok(json!({ "stopped": true, "app": app }), "Proses WSGI/ASGI dihentikan"));
    }
    Err(AppError::BadRequest("pid atau app wajib diisi".into()))
}

pub async fn python_supervisor_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "read")?;
    let installed = run_safe_command("which", &["supervisorctl"], 2000).await.ok;
    let out = if installed {
        run_safe_command("supervisorctl", &["status"], 3000).await
    } else {
        return Ok(ok(
            json!({ "installed": false, "status": "", "programs": [] }),
            "Supervisor tidak terpasang",
        ));
    };
    let programs: Vec<Value> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let mut cols = l.split_whitespace();
            let name = cols.next().unwrap_or("");
            let state = cols.next().unwrap_or("");
            let detail = cols.collect::<Vec<_>>().join(" ");
            let pid = detail
                .strip_prefix("pid ")
                .and_then(|rest| rest.split(',').next())
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let uptime = detail
                .split("uptime ")
                .nth(1)
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            json!({
                "name": name,
                "status": state,
                "state": state,
                "pid": pid,
                "uptime": uptime,
                "detail": detail,
            })
        })
        .collect();
    Ok(ok(
        json!({ "installed": installed, "status": out.stdout, "programs": programs }),
        "Status Supervisor",
    ))
}

#[derive(Deserialize)]
pub struct SupervisorConfigBody {
    pub name: String,
    pub command: String,
    pub directory: Option<String>,
    pub user: Option<String>,
    pub autostart: Option<bool>,
    pub autorestart: Option<bool>,
    pub numprocs: Option<u8>,
    pub environment: Option<String>,
}

pub async fn python_supervisor_save_config(
    user: AuthUser,
    Json(body): Json<SupervisorConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    let name = body.name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AppError::BadRequest("Nama program supervisor tidak valid".into()));
    }
    if body.command.trim().is_empty() || body.command.contains('\n') || body.command.contains('\r') {
        return Err(AppError::BadRequest("Command supervisor tidak valid".into()));
    }
    let env_line = match body.environment.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(env) => {
            if env.contains('\n') || env.contains('\r') {
                return Err(AppError::BadRequest("Environment supervisor tidak valid".into()));
            }
            format!("environment={env}\n")
        }
        None => String::new(),
    };
    let dir = body.directory.as_deref().unwrap_or("/var/www");
    let run_user = body.user.as_deref().unwrap_or("www-data");
    let autostart = body.autostart.unwrap_or(true);
    let autorestart = body.autorestart.unwrap_or(true);
    let numprocs = body.numprocs.unwrap_or(1).clamp(1, 32);
    let conf = format!(
        "[program:{name}]\ncommand={}\ndirectory={dir}\nuser={run_user}\nautostart={autostart}\nautorestart={autorestart}\nnumprocs={numprocs}\n{env_line}redirect_stderr=true\nstdout_logfile=/var/log/supervisor/{name}.log\n",
        body.command.trim()
    );
    let conf_dir = "/etc/supervisor/conf.d";
    tokio::fs::create_dir_all(conf_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    tokio::fs::write(format!("{conf_dir}/{name}.conf"), conf.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let reread = run_safe_command("supervisorctl", &["reread"], 5000).await;
    let update = run_safe_command("supervisorctl", &["update"], 5000).await;
    Ok(ok(
        json!({
            "saved": true,
            "name": name,
            "reread": reread.stdout,
            "update": update.stdout,
        }),
        "Konfigurasi Supervisor disimpan",
    ))
}

#[derive(Deserialize)]
pub struct SupervisorActionBody {
    pub name: String,
    pub action: String,
}

pub async fn python_supervisor_action(
    user: AuthUser,
    Json(body): Json<SupervisorActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("python", "manage")?;
    let action = body.action.trim();
    if !matches!(action, "start" | "stop" | "restart" | "status" | "tail") {
        return Err(AppError::BadRequest("Aksi supervisor tidak valid".into()));
    }
    let name = body.name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ':')
    {
        return Err(AppError::BadRequest("Nama program supervisor tidak valid".into()));
    }
    let out = run_safe_command("supervisorctl", &[action, name], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(if out.stderr.is_empty() { out.stdout } else { out.stderr }));
    }
    Ok(ok(
        json!({ "name": name, "action": action, "output": out.stdout }),
        "Aksi Supervisor dijalankan",
    ))
}
