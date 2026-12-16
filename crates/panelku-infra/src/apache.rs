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
            json!({
                "installed": false,
                "running": false,
                "status": { "installed": false, "running": false }
            }),
            "Apache tidak terpasang",
        ));
    }

    let svc = run_safe_command("systemctl", &["is-active", "apache2"], 3000).await;
    let running = svc.ok && svc.stdout.trim() == "active";
    let ver = run_safe_command("apache2", &["-v"], 3000).await;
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
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Apache2",
            "bash",
            vec![
                "-c".into(),
                "DEBIAN_FRONTEND=noninteractive apt-get update && apt-get install -y apache2".into(),
            ],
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
    let avail_dir = std::path::Path::new("/etc/apache2/sites-available");
    let enabled_dir = std::path::Path::new("/etc/apache2/sites-enabled");
    if let Ok(mut rd) = tokio::fs::read_dir(avail_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.ends_with(".conf") {
                continue;
            }
            let enabled = enabled_dir.join(&fname).exists();
            let content = tokio::fs::read_to_string(entry.path()).await.unwrap_or_default();
            let server_name = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("ServerName "))
                .unwrap_or(fname.trim_end_matches(".conf"))
                .trim()
                .to_string();
            let doc_root = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("DocumentRoot "))
                .unwrap_or("/var/www/html")
                .trim()
                .to_string();
            vhosts.push(json!({
                "name": fname,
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
    let conf = format!(
        "<VirtualHost *:{port}>\n    ServerName {domain}\n{alias_line}    DocumentRoot {root}\n    ErrorLog ${{APACHE_LOG_DIR}}/{domain}-error.log\n    CustomLog ${{APACHE_LOG_DIR}}/{domain}-access.log combined\n</VirtualHost>\n"
    );
    let fname = format!("{domain}.conf");
    let path = format!("/etc/apache2/sites-available/{fname}");
    tokio::fs::write(&path, conf)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write vhost: {e}")))?;
    let _ = run_safe_command("a2ensite", &[&fname], 5000).await;
    let _ = run_safe_command("systemctl", &["reload", "apache2"], 5000).await;
    Ok(ok(json!({ "name": fname }), "Apache vhost created"))
}

pub async fn get_vhost(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let safe = sanitize_name(&name)?;
    let path = format!("/etc/apache2/sites-available/{safe}");
    let content = tokio::fs::read_to_string(&path)
        .await
        .map_err(|_| AppError::NotFound("Vhost config not found".into()))?;
    Ok(ok(json!({ "vhost": { "name": safe, "content": content } }), "Apache vhost retrieved"))
}

pub async fn delete_vhost(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&name)?;
    let _ = run_safe_command("a2dissite", &[&safe], 5000).await;
    let path = format!("/etc/apache2/sites-available/{safe}");
    let _ = tokio::fs::remove_file(&path).await;
    let _ = run_safe_command("systemctl", &["reload", "apache2"], 5000).await;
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
    let cmd = if body.enable { "a2ensite" } else { "a2dissite" };
    let out = run_safe_command(cmd, &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = run_safe_command("systemctl", &["reload", "apache2"], 5000).await;
    Ok(ok(json!({ "name": safe, "enabled": body.enable }), "Apache vhost toggled"))
}

pub async fn list_modules(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let mut enabled = Vec::new();
    let mut available = Vec::new();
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
    let out = run_safe_command("a2enmod", &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = run_safe_command("systemctl", &["reload", "apache2"], 5000).await;
    Ok(ok(json!({ "name": safe, "enabled": true }), "Module enabled"))
}

pub async fn disable_module(
    user: AuthUser,
    Json(body): Json<ModuleActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&body.name)?;
    let out = run_safe_command("a2dismod", &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = run_safe_command("systemctl", &["reload", "apache2"], 5000).await;
    Ok(ok(json!({ "name": safe, "enabled": false }), "Module disabled"))
}

pub async fn get_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let path = "/etc/apache2/apache2.conf";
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
    let path = "/etc/apache2/apache2.conf";
    tokio::fs::write(path, &body.content)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write {path}: {e}")))?;
    let test = run_safe_command("apachectl", &["-t"], 10_000).await;
    if !test.ok {
        return Err(AppError::BadRequest(format!("Invalid Apache config: {}", test.stderr)));
    }
    let _ = run_safe_command("systemctl", &["reload", "apache2"], 5000).await;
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
    let log_file = if q.log_type.as_deref() == Some("access") {
        "/var/log/apache2/access.log"
    } else {
        "/var/log/apache2/error.log"
    };
    let raw = tokio::fs::read_to_string(log_file).await.unwrap_or_default();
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
