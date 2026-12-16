use axum::extract::State;
use axum::response::IntoResponse;
use axum::Json;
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

#[derive(serde::Deserialize)]
pub struct PackageBody {
    pub package: String,
}

pub async fn install_package(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<PackageBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let pkg = body.package.trim();
    if pkg.is_empty() || !pkg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(AppError::BadRequest("Invalid package name".into()));
    }
    let guard = ctx
        .locks
        .try_acquire_owned(&format!("apt:install:{pkg}"))
        .map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Install {pkg}"),
            "apt-get",
            vec!["install".into(), "-y".into(), pkg.to_string()],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id, "package": pkg }), "Package installation started"))
}

pub async fn package_manager_info(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let apt = run_safe_command("which", &["apt-get"], 2000).await.ok;
    let dnf = run_safe_command("which", &["dnf"], 2000).await.ok;
    Ok(ok(
        json!({ "manager": if apt { "apt" } else if dnf { "dnf" } else { "unknown" } }),
        "Package manager info retrieved",
    ))
}

pub async fn package_manager_action(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::extract::Path(action): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    if !matches!(action.as_str(), "update" | "upgrade") {
        return Err(AppError::BadRequest("Invalid package manager action".into()));
    }
    let guard = ctx
        .locks
        .try_acquire_owned("apt:system")
        .map_err(AppError::Conflict)?;
    let cmd_str = if action == "update" {
        "DEBIAN_FRONTEND=noninteractive apt-get update"
    } else {
        "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y"
    };
    let process_id = ctx
        .processes
        .spawn_command(
            format!("System {action}"),
            "bash",
            vec!["-c".into(), cmd_str.into()],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "System package operation started"))
}

pub async fn list_ssh_keys(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let path = "/root/.ssh/authorized_keys";
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let keys: Vec<_> = content
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|(idx, line)| json!({ "index": idx, "key": line.trim() }))
        .collect();
    Ok(ok(json!({ "keys": keys }), "SSH keys retrieved"))
}

pub async fn get_ssh_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let content = tokio::fs::read_to_string("/etc/ssh/sshd_config").await.unwrap_or_default();
    Ok(ok(json!({ "config": content }), "SSH config retrieved"))
}

pub async fn panel_auto_update(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    Ok(ok(json!({ "enabled": false }), "Panel auto-update status"))
}

pub async fn panel_restart(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let _ = run_safe_command("systemctl", &["restart", "panelku-rust"], 5000).await;
    });
    Ok(ok(json!({ "restarting": true }), "Panel restart scheduled"))
}

pub async fn optional_service_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    Ok(ok(json!({ "installed": false, "running": false }), "Service status retrieved"))
}

#[derive(serde::Deserialize)]
pub struct SaveVaultSecretBody {
    pub name: String,
    pub value: String,
}

pub async fn list_vault_secrets(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT key, updated_at FROM settings WHERE key LIKE 'vault_secret_%' ORDER BY key ASC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let secrets: Vec<_> = rows
        .into_iter()
        .map(|(k, updated_at)| {
            json!({
                "name": k.trim_start_matches("vault_secret_"),
                "updatedAt": updated_at,
                "encrypted": true,
            })
        })
        .collect();

    Ok(ok(json!({ "secrets": secrets }), "Vault secrets retrieved"))
}

pub async fn save_vault_secret(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<SaveVaultSecretBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let name = body.name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::BadRequest("Invalid secret name".into()));
    }
    if body.value.is_empty() {
        return Err(AppError::BadRequest("Secret value cannot be empty".into()));
    }

    let encrypted = ctx.vault.encrypt(&body.value)?;
    let key = format!("vault_secret_{name}");
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'secret', 'vault', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&key)
    .bind(&encrypted)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "upsert",
        "vault",
        Some(name.to_string()),
        None,
    );

    Ok(ok(json!({ "name": name, "saved": true }), "Secret stored in AES-256-GCM vault"))
}

pub async fn delete_vault_secret(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let key = format!("vault_secret_{}", name.trim());
    sqlx::query("DELETE FROM settings WHERE key = ?1")
        .bind(&key)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "name": name, "deleted": true }), "Secret deleted from vault"))
}

#[derive(serde::Deserialize)]
pub struct AutoUpdateBody {
    pub enabled: bool,
}

pub async fn get_auto_update(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'system_auto_update'")
            .fetch_optional(&ctx.db)
            .await?;
    let enabled = row.map(|(v,)| v == "true" || v == "1").unwrap_or(false);
    Ok(ok(json!({ "enabled": enabled }), "Auto-update setting retrieved"))
}

pub async fn set_auto_update(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Json(body): Json<AutoUpdateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let val = if body.enabled { "true" } else { "false" };

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'system_auto_update', ?2, 'boolean', 'system', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(val)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let msg = if body.enabled {
        "System auto-update enabled"
    } else {
        "System auto-update disabled"
    };
    Ok(ok(json!({ "enabled": body.enabled }), msg))
}

#[derive(serde::Deserialize)]
pub struct PhpConfigQuery {
    pub version: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct PhpConfigBody {
    pub version: String,
    pub max_children: u32,
    pub start_servers: u32,
    pub min_spare_servers: u32,
    pub max_spare_servers: u32,
}

fn sanitize_php_version(v: &str) -> Result<String, AppError> {
    let trimmed = v.trim();
    if trimmed.is_empty()
        || !trimmed.chars().all(|c| c.is_ascii_digit() || c == '.')
        || trimmed.contains("..")
    {
        return Err(AppError::BadRequest("Invalid PHP version".into()));
    }
    Ok(trimmed.to_string())
}

pub async fn get_php_config(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<PhpConfigQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let ver = sanitize_php_version(q.version.as_deref().unwrap_or("8.2"))?;
    let path = format!("/etc/php/{ver}/fpm/pool.d/www.conf");
    let content = tokio::fs::read_to_string(&path).await.unwrap_or_default();

    let mut max_children = 5u32;
    let mut start_servers = 2u32;
    let mut min_spare_servers = 1u32;
    let mut max_spare_servers = 3u32;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let val = v.trim().parse::<u32>().ok();
            match (k.trim(), val) {
                ("pm.max_children", Some(n)) => max_children = n,
                ("pm.start_servers", Some(n)) => start_servers = n,
                ("pm.min_spare_servers", Some(n)) => min_spare_servers = n,
                ("pm.max_spare_servers", Some(n)) => max_spare_servers = n,
                _ => {}
            }
        }
    }

    Ok(ok(
        json!({
            "version": ver,
            "max_children": max_children,
            "start_servers": start_servers,
            "min_spare_servers": min_spare_servers,
            "max_spare_servers": max_spare_servers,
            "exists": !content.is_empty(),
        }),
        "PHP-FPM configuration retrieved",
    ))
}

pub async fn save_php_config(
    user: AuthUser,
    Json(body): Json<PhpConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let ver = sanitize_php_version(&body.version)?;
    let path = format!("/etc/php/{ver}/fpm/pool.d/www.conf");
    let content = tokio::fs::read_to_string(&path)
        .await
        .map_err(|_| AppError::NotFound(format!("PHP {ver}-FPM config not found at {path}")))?;

    let mut seen = [false; 4];
    let mut out_lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with(';') && !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=') {
                match k.trim() {
                    "pm.max_children" => {
                        out_lines.push(format!("pm.max_children = {}", body.max_children));
                        seen[0] = true;
                        continue;
                    }
                    "pm.start_servers" => {
                        out_lines.push(format!("pm.start_servers = {}", body.start_servers));
                        seen[1] = true;
                        continue;
                    }
                    "pm.min_spare_servers" => {
                        out_lines.push(format!("pm.min_spare_servers = {}", body.min_spare_servers));
                        seen[2] = true;
                        continue;
                    }
                    "pm.max_spare_servers" => {
                        out_lines.push(format!("pm.max_spare_servers = {}", body.max_spare_servers));
                        seen[3] = true;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        out_lines.push(line.to_string());
    }
    if !seen[0] {
        out_lines.push(format!("pm.max_children = {}", body.max_children));
    }
    if !seen[1] {
        out_lines.push(format!("pm.start_servers = {}", body.start_servers));
    }
    if !seen[2] {
        out_lines.push(format!("pm.min_spare_servers = {}", body.min_spare_servers));
    }
    if !seen[3] {
        out_lines.push(format!("pm.max_spare_servers = {}", body.max_spare_servers));
    }

    let mut final_content = out_lines.join("\n");
    final_content.push('\n');
    tokio::fs::write(&path, final_content)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write {path}: {e}")))?;

    let svc = format!("php{ver}-fpm");
    let _ = run_safe_command("systemctl", &["reload", &svc], 5000).await;

    Ok(ok(json!({ "version": ver, "saved": true }), "PHP-FPM configuration saved"))
}
