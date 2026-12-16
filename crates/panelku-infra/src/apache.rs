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

    let has_apache2 = run_safe_command("which", &["apache2"], 3000).await.ok;
    let has_httpd = run_safe_command("which", &["httpd"], 3000).await.ok;
    let installed = has_apache2 || has_httpd;

    if !installed {
        return Ok(ok(
            json!({
                "installed": false,
                "running": false,
                "status": { "installed": false, "running": false }
            }),
            "Apache tidak terpasang",
        ));
    }

    let (_unit, running, _state) = panelku_core::distro::service_is_active("apache").await;
    let bin = if has_apache2 { "apache2" } else { "httpd" };
    let ver = run_safe_command(bin, &["-v"], 3000).await;
    let version = ver.stdout.lines().next().unwrap_or("").trim().to_string();

    Ok(ok(
        json!({
            "installed": true,
            "running": running,
            "version": version,
            "status": {
                "installed": true,
                "running": running,
                "version": version,
            }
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

    let out = panelku_core::distro::service_control("apache", &body.action).await;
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

    let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
        "apachectl"
    } else {
        "httpd"
    };
    let out = run_safe_command(bin, &["-t"], 10_000).await;
    Ok(ok(
        json!({
            "valid": out.ok,
            "stdout": out.stdout,
            "stderr": out.stderr,
            "output": format!("{}\n{}", out.stdout, out.stderr).trim().to_string(),
        }),
        if out.ok {
            "Konfigurasi Apache valid"
        } else {
            "Konfigurasi Apache memiliki error"
        },
    ))
}

pub async fn install_apache(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let guard = ctx
        .locks
        .try_acquire_owned("apache:install")
        .map_err(AppError::Conflict)?;
    let install_cmd = panelku_core::distro::pkg_install_cmd("apache").await;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Apache",
            "bash",
            vec!["-c".into(), install_cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Apache installation started"))
}

fn sanitize_name(name: &str) -> Result<String, AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(AppError::BadRequest("Invalid name".into()));
    }
    Ok(trimmed.to_string())
}

pub async fn list_vhosts(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let mut vhosts = Vec::new();
    let (avail_str, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    let avail_dir = std::path::Path::new(avail_str);
    let enabled_dir = enabled_opt.map(std::path::Path::new);
    if let Ok(mut rd) = tokio::fs::read_dir(avail_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let is_disabled = fname.ends_with(".conf.disabled");
            if !fname.ends_with(".conf") && !is_disabled {
                continue;
            }
            let display_name = fname.trim_end_matches(".disabled").to_string();
            let enabled = match enabled_dir {
                Some(ed) => ed.join(&display_name).exists(),
                None => !is_disabled,
            };
            let content = tokio::fs::read_to_string(entry.path()).await.unwrap_or_default();
            let server_name = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("ServerName "))
                .unwrap_or(display_name.trim_end_matches(".conf"))
                .trim()
                .to_string();
            let doc_root = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("DocumentRoot "))
                .unwrap_or("/var/www/html")
                .trim()
                .to_string();
            vhosts.push(json!({
                "name": display_name,
                "enabled": enabled,
                "serverName": server_name,
                "rootDirectory": doc_root,
                "port": if content.contains(":443>") { 443 } else { 80 },
            }));
        }
    }
    Ok(ok(json!({ "vhosts": vhosts }), "Apache vhosts retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVhostBody {
    pub server_name: String,
    pub aliases: Option<String>,
    pub root_directory: Option<String>,
    pub port: Option<u16>,
}

pub async fn create_vhost(
    user: AuthUser,
    Json(body): Json<CreateVhostBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let domain = sanitize_name(&body.server_name)?;
    let port = body.port.unwrap_or(80);
    let root = body
        .root_directory
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/var/www/html");
    let alias_line = body
        .aliases
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|a| format!("    ServerAlias {a}\n"))
        .unwrap_or_default();
    let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    let log_dir_var = if std::path::Path::new("/var/log/apache2").exists() {
        "${APACHE_LOG_DIR}"
    } else {
        "/var/log/httpd"
    };
    let conf = format!(
        "<VirtualHost *:{port}>\n    ServerName {domain}\n{alias_line}    DocumentRoot {root}\n    ErrorLog {log_dir_var}/{domain}-error.log\n    CustomLog {log_dir_var}/{domain}-access.log combined\n</VirtualHost>\n"
    );
    let fname = format!("{domain}.conf");
    let path = format!("{avail_dir}/{fname}");
    tokio::fs::create_dir_all(avail_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to prepare vhost dir: {e}")))?;
    tokio::fs::write(&path, conf)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write vhost: {e}")))?;
    if enabled_opt.is_some() {
        let _ = run_safe_command("a2ensite", &[&fname], 5000).await;
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": fname }), "Apache vhost created"))
}

pub async fn get_vhost(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let safe = sanitize_name(&name)?;
    let (avail_dir, _, _) = panelku_core::distro::apache_vhost_dir();
    let path = format!("{avail_dir}/{safe}");
    let disabled_path = format!("{avail_dir}/{safe}.disabled");
    let content = match tokio::fs::read_to_string(&path).await {
        Ok(c) => c,
        Err(_) => tokio::fs::read_to_string(&disabled_path)
            .await
            .map_err(|_| AppError::NotFound("Vhost config not found".into()))?,
    };
    Ok(ok(json!({ "vhost": { "name": safe, "content": content } }), "Apache vhost retrieved"))
}

pub async fn delete_vhost(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&name)?;
    let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    if enabled_opt.is_some() {
        let _ = run_safe_command("a2dissite", &[&safe], 5000).await;
    }
    let _ = tokio::fs::remove_file(format!("{avail_dir}/{safe}")).await;
    let _ = tokio::fs::remove_file(format!("{avail_dir}/{safe}.disabled")).await;
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "deleted": true }), "Apache vhost deleted"))
}

#[derive(Deserialize)]
pub struct ToggleVhostBody {
    pub name: String,
    pub enable: bool,
}

pub async fn toggle_vhost(
    user: AuthUser,
    Json(body): Json<ToggleVhostBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&body.name)?;
    let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    if enabled_opt.is_some() {
        let cmd = if body.enable { "a2ensite" } else { "a2dissite" };
        let out = run_safe_command(cmd, &[&safe], 5000).await;
        if !out.ok {
            return Err(AppError::Internal(out.stderr));
        }
    } else {
        let active_path = format!("{avail_dir}/{safe}");
        let disabled_path = format!("{avail_dir}/{safe}.disabled");
        let (from, to) = if body.enable {
            (&disabled_path, &active_path)
        } else {
            (&active_path, &disabled_path)
        };
        if std::path::Path::new(from).exists() {
            tokio::fs::rename(from, to)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": safe, "enabled": body.enable }), "Apache vhost toggled"))
}

pub async fn list_modules(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let mut enabled = Vec::new();
    let mut available = Vec::new();
    if std::path::Path::new("/etc/apache2/mods-available").exists() {
        if let Ok(mut rd) = tokio::fs::read_dir("/etc/apache2/mods-enabled").await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(base) = n.strip_suffix(".load") {
                    enabled.push(base.to_string());
                }
            }
        }
        if let Ok(mut rd) = tokio::fs::read_dir("/etc/apache2/mods-available").await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(base) = n.strip_suffix(".load") {
                    available.push(base.to_string());
                }
            }
        }
    } else {
        let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
            "apachectl"
        } else {
            "httpd"
        };
        let out = run_safe_command(bin, &["-M"], 5000).await;
        for line in out.stdout.lines() {
            if let Some(m) = line.trim().strip_suffix("_module (shared)").or_else(|| line.trim().strip_suffix("_module (static)")) {
                let name = m.trim().to_string();
                enabled.push(name.clone());
                available.push(name);
            }
        }
    }
    enabled.sort();
    available.sort();
    Ok(ok(
        json!({ "modules": { "enabled": enabled, "available": available } }),
        "Apache modules retrieved",
    ))
}

#[derive(Deserialize)]
pub struct ModuleActionBody {
    pub name: String,
}

pub async fn enable_module(
    user: AuthUser,
    Json(body): Json<ModuleActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&body.name)?;
    if !run_safe_command("which", &["a2enmod"], 1500).await.ok {
        return Err(AppError::BadRequest(
            "a2enmod hanya tersedia pada distro berbasis Debian/Ubuntu; edit LoadModule pada httpd.conf.d untuk distro lain.".into(),
        ));
    }
    let out = run_safe_command("a2enmod", &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": safe, "enabled": true }), "Module enabled"))
}

pub async fn disable_module(
    user: AuthUser,
    Json(body): Json<ModuleActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&body.name)?;
    if !run_safe_command("which", &["a2dismod"], 1500).await.ok {
        return Err(AppError::BadRequest(
            "a2dismod hanya tersedia pada distro berbasis Debian/Ubuntu; edit LoadModule pada httpd.conf.d untuk distro lain.".into(),
        ));
    }
    let out = run_safe_command("a2dismod", &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": safe, "enabled": false }), "Module disabled"))
}

pub async fn get_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let (_, _, path) = panelku_core::distro::apache_vhost_dir();
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    Ok(ok(
        json!({ "config": { "path": path, "content": content } }),
        "Apache config retrieved",
    ))
}

#[derive(Deserialize)]
pub struct SaveConfigBody {
    pub content: String,
}

pub async fn save_config(
    user: AuthUser,
    Json(body): Json<SaveConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let (_, _, path) = panelku_core::distro::apache_vhost_dir();
    tokio::fs::write(path, &body.content)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write {path}: {e}")))?;
    let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
        "apachectl"
    } else {
        "httpd"
    };
    let test = run_safe_command(bin, &["-t"], 10_000).await;
    if !test.ok {
        return Err(AppError::BadRequest(format!("Invalid Apache config: {}", test.stderr)));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "saved": true }), "Apache config saved and reloaded"))
}

#[derive(Deserialize)]
pub struct ApacheLogsQuery {
    #[serde(rename = "type")]
    pub log_type: Option<String>,
}

pub async fn get_logs(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<ApacheLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let log_dir = if std::path::Path::new("/var/log/apache2").exists() {
        "/var/log/apache2"
    } else {
        "/var/log/httpd"
    };
    let log_file = if q.log_type.as_deref() == Some("access") {
        format!("{log_dir}/access.log")
    } else if std::path::Path::new(&format!("{log_dir}/error.log")).exists() {
        format!("{log_dir}/error.log")
    } else {
        format!("{log_dir}/error_log")
    };
    let raw = tokio::fs::read_to_string(&log_file).await.unwrap_or_default();
    let lines: Vec<String> = raw
        .lines()
        .rev()
        .take(150)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| s.to_string())
        .collect();
    Ok(ok(json!({ "logFile": log_file, "lines": lines }), "Apache logs retrieved"))
}
