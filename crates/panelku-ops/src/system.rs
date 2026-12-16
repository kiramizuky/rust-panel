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

const WATCHED_SERVICES: &[&str] = &["nginx", "apache2", "caddy", "docker", "mysql", "postgresql", "ssh", "cron"];

#[derive(Deserialize)]
pub struct ServiceActionRequest {
    pub service: String,
    pub action: String,
}

pub async fn get_services_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let mut statuses = serde_json::Map::new();
    for svc in WATCHED_SERVICES {
        let (_unit, active, state) = panelku_core::distro::service_is_active(svc).await;
        statuses.insert(
            svc.to_string(),
            json!({ "active": active, "status": state }),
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

    let out = panelku_core::distro::service_control(&body.service, &body.action).await;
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
    if !["nginx", "caddy", "apache", "apache2", "httpd", "mysql", "mariadb", "mysqld", "postgresql", "redis", "redis-server", "docker", "ssh", "sshd", "fail2ban", "firewalld", "nftables", "panelku-rust"].contains(&service.as_str()) {
        return Err(AppError::BadRequest("Service not allowed".into()));
    }
    let unit = panelku_core::distro::resolve_service_name(&service).await;
    let out = run_safe_command("journalctl", &["-u", &unit, "-n", "100", "--no-pager"], 5000).await;
    Ok(ok(json!({ "service": service, "logs": out.stdout }), "Service logs retrieved"))
}

pub async fn get_sysctl(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let keys = [
        "vm.swappiness",
        "net.ipv4.ip_forward",
        "net.ipv4.tcp_syncookies",
        "net.core.somaxconn",
        "fs.file-max",
        "kernel.randomize_va_space",
        "fs.suid_dumpable",
    ];
    let mut map = serde_json::Map::new();
    for k in keys {
        let out = run_safe_command("sysctl", &["-n", k], 2000).await;
        if out.ok {
            let val = out.stdout.trim();
            if !val.is_empty() {
                map.insert(k.to_string(), json!(val));
            }
        }
    }
    Ok(ok(map, "Sysctl parameters retrieved"))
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
    if pkg.is_empty() {
        let mysql = run_safe_command("which", &["mysql"], 2000).await.ok
            || run_safe_command("which", &["mariadb"], 2000).await.ok;
        let postgres = run_safe_command("which", &["psql"], 2000).await.ok;
        let sqlite = run_safe_command("which", &["sqlite3"], 2000).await.ok;
        let docker = run_safe_command("which", &["docker"], 2000).await.ok;
        let nginx = run_safe_command("which", &["nginx"], 2000).await.ok;
        let apache2 = run_safe_command("which", &["apache2"], 2000).await.ok;
        let caddy = run_safe_command("which", &["caddy"], 2000).await.ok;
        let redis = run_safe_command("which", &["redis-server"], 2000).await.ok;
        let mongodb = run_safe_command("which", &["mongod"], 2000).await.ok;
        return Ok(ok(
            json!({
                "mysql": mysql,
                "postgres": postgres,
                "sqlite": sqlite,
                "docker": docker,
                "nginx": nginx,
                "apache2": apache2,
                "caddy": caddy,
                "redis": redis,
                "mongodb": mongodb,
            }),
            "Package statuses checked",
        ));
    }
    let installed = if pkg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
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
    let pm = panelku_core::distro::detect_pm().await;
    let mapped_pkg = panelku_core::distro::map_package(pm, pkg);
    let guard = ctx
        .locks
        .try_acquire_owned(&format!("pkg:install:{pkg}"))
        .map_err(AppError::Conflict)?;
    let cmd = panelku_core::distro::pkg_install_cmd(pkg).await;
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Install {mapped_pkg}"),
            "bash",
            vec!["-c".into(), cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id, "package": mapped_pkg }), "Package installation started"))
}

pub async fn package_manager_info(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let pm = panelku_core::distro::detect_pm().await;
    let (manager, name, update_name, upgrade_name) = panelku_core::distro::pm_metadata(pm);
    Ok(ok(
        json!({
            "manager": manager,
            "name": name,
            "updateName": update_name,
            "upgradeName": upgrade_name,
        }),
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
        .try_acquire_owned("pkg:system")
        .map_err(AppError::Conflict)?;
    let cmd_str = if action == "update" {
        panelku_core::distro::pkg_update_cmd().await
    } else {
        panelku_core::distro::pkg_upgrade_cmd().await
    };
    let process_id = ctx
        .processes
        .spawn_command(
            format!("System {action}"),
            "bash",
            vec!["-c".into(), cmd_str.clone()],
            Some(guard),
        )
        .await;
    Ok(ok(
        json!({
            "processId": process_id,
            "log": format!("Operation '{cmd_str}' started in background (Process ID: {process_id})."),
        }),
        "System package operation started",
    ))
}

pub async fn list_ssh_keys(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let path = "/root/.ssh/authorized_keys";
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let keys: Vec<_> = content
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty() && !l.trim().starts_with('#'))
        .map(|(idx, line)| {
            let trimmed = line.trim();
            let mut parts = trimmed.splitn(3, char::is_whitespace);
            let key_type = parts.next().unwrap_or("ssh-rsa");
            let key_body = parts.next().unwrap_or(trimmed);
            let comment = parts.next().unwrap_or("authorized-key");
            json!({
                "id": idx,
                "index": idx,
                "type": key_type,
                "key": key_body,
                "comment": comment,
            })
        })
        .collect();
    Ok(ok(keys, "SSH keys retrieved"))
}

#[derive(serde::Deserialize)]
pub struct AddSshKeyBody {
    pub key: String,
}

pub async fn add_ssh_key(
    user: AuthUser,
    Json(body): Json<AddSshKeyBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let key = body.key.trim();
    if key.is_empty() || key.contains('\n') || key.contains('\r') {
        return Err(AppError::BadRequest("Invalid SSH public key".into()));
    }
    let dir = std::path::Path::new("/root/.ssh");
    let _ = tokio::fs::create_dir_all(dir).await;
    let path = "/root/.ssh/authorized_keys";
    let mut existing = tokio::fs::read_to_string(path).await.unwrap_or_default();
    if !existing.is_empty() && !existing.ends_with('\n') {
        existing.push('\n');
    }
    existing.push_str(key);
    existing.push('\n');
    tokio::fs::write(path, existing)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write authorized_keys: {e}")))?;
    Ok(ok(json!({ "added": true }), "SSH public key added"))
}

#[derive(serde::Deserialize)]
pub struct DeleteSshKeyBody {
    pub id: usize,
}

pub async fn delete_ssh_key(
    user: AuthUser,
    Json(body): Json<DeleteSshKeyBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let path = "/root/.ssh/authorized_keys";
    let content = tokio::fs::read_to_string(path)
        .await
        .map_err(|_| AppError::NotFound("authorized_keys not found".into()))?;
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    if body.id >= lines.len() {
        return Err(AppError::NotFound("SSH key not found".into()));
    }
    lines.remove(body.id);
    let mut updated = lines.join("\n");
    if !updated.is_empty() {
        updated.push('\n');
    }
    tokio::fs::write(path, updated)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write authorized_keys: {e}")))?;
    Ok(ok(json!({ "deleted": true }), "SSH key deleted"))
}

pub async fn get_ssh_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let content = tokio::fs::read_to_string("/etc/ssh/sshd_config").await.unwrap_or_default();
    let mut port: u16 = 22;
    let mut password_auth = true;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k.eq_ignore_ascii_case("Port") {
                if let Ok(p) = v.parse::<u16>() {
                    port = p;
                }
            } else if k.eq_ignore_ascii_case("PasswordAuthentication") {
                password_auth = !v.eq_ignore_ascii_case("no");
            }
        }
    }
    Ok(ok(
        json!({
            "port": port,
            "passwordAuth": password_auth,
            "config": content,
        }),
        "SSH config retrieved",
    ))
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSshConfigBody {
    pub port: u16,
    pub password_auth: bool,
}

pub async fn save_ssh_config(
    user: AuthUser,
    Json(body): Json<SaveSshConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    if body.port == 0 {
        return Err(AppError::BadRequest("Invalid SSH port".into()));
    }
    let path = "/etc/ssh/sshd_config";
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let mut saw_port = false;
    let mut saw_pw = false;
    let mut out_lines: Vec<String> = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            let first = trimmed.split_whitespace().next().unwrap_or("");
            if first.eq_ignore_ascii_case("Port") {
                out_lines.push(format!("Port {}", body.port));
                saw_port = true;
                continue;
            }
            if first.eq_ignore_ascii_case("PasswordAuthentication") {
                out_lines.push(format!(
                    "PasswordAuthentication {}",
                    if body.password_auth { "yes" } else { "no" }
                ));
                saw_pw = true;
                continue;
            }
        }
        out_lines.push(line.to_string());
    }
    if !saw_port {
        out_lines.push(format!("Port {}", body.port));
    }
    if !saw_pw {
        out_lines.push(format!(
            "PasswordAuthentication {}",
            if body.password_auth { "yes" } else { "no" }
        ));
    }
    let mut final_content = out_lines.join("\n");
    final_content.push('\n');
    tokio::fs::write(path, final_content)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write sshd_config: {e}")))?;

    let test = run_safe_command("sshd", &["-t"], 5000).await;
    if !test.ok {
        return Err(AppError::BadRequest(format!(
            "Invalid sshd_config: {}",
            test.stderr
        )));
    }
    let reload = run_safe_command("systemctl", &["restart", "ssh"], 5000).await;
    if !reload.ok {
        let _ = run_safe_command("systemctl", &["restart", "sshd"], 5000).await;
    }
    Ok(ok(
        json!({ "port": body.port, "passwordAuth": body.password_auth, "saved": true }),
        "SSH configuration saved and restarted",
    ))
}

pub async fn system_reboot(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let _ = run_safe_command("systemctl", &["reboot"], 5000).await;
    });
    Ok(ok(json!({ "rebooting": true }), "System reboot initiated"))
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

pub async fn tailscale_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let ts_installed = run_safe_command("which", &["tailscale"], 2000).await.ok;
    let ts_status = if ts_installed {
        run_safe_command("tailscale", &["status", "--json"], 3000).await
    } else {
        panelku_core::guard::CommandOutput {
            ok: false,
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 1,
        }
    };
    let ts_json: serde_json::Value = if ts_status.ok {
        serde_json::from_str(&ts_status.stdout).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let running = ts_json["BackendState"].as_str() == Some("Running");
    Ok(ok(
        json!({
            "installed": ts_installed,
            "running": running,
            "backendState": ts_json["BackendState"].as_str().unwrap_or("Stopped"),
            "self": ts_json["Self"],
            "ips": ts_json["TailscaleIPs"],
            "status": ts_json,
        }),
        "Tailscale status retrieved",
    ))
}

pub async fn cloudflare_status(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let installed = run_safe_command("which", &["cloudflared"], 2000).await.ok;
    let (_unit, running, svc_state) = panelku_core::distro::service_is_active("cloudflared").await;
    let version = if installed {
        run_safe_command("cloudflared", &["--version"], 2000)
            .await
            .stdout
            .trim()
            .to_string()
    } else {
        String::new()
    };
    let has_token: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM settings WHERE key IN ('cloudflare_api_token','cf_api_token') AND value IS NOT NULL AND value != ''",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    Ok(ok(
        json!({
            "installed": installed,
            "running": running,
            "serviceState": svc_state,
            "version": version,
            "apiConfigured": has_token > 0,
        }),
        "Cloudflare status retrieved",
    ))
}

pub async fn n8n_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let bin_installed = run_safe_command("which", &["n8n"], 2000).await.ok;
    let (_unit, svc_running, svc_state) = panelku_core::distro::service_is_active("n8n").await;
    let docker_ps = run_safe_command(
        "docker",
        &["ps", "--filter", "name=n8n", "--format", "{{.Names}}|{{.Status}}|{{.Ports}}"],
        3000,
    )
    .await;
    let containers: Vec<serde_json::Value> = docker_ps
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let parts: Vec<&str> = l.splitn(3, '|').collect();
            json!({
                "name": parts.first().copied().unwrap_or(""),
                "status": parts.get(1).copied().unwrap_or(""),
                "ports": parts.get(2).copied().unwrap_or(""),
            })
        })
        .collect();
    let probe = panelku_core::http::probe_url("GET", "http://127.0.0.1:5678/healthz", 2).await;
    let running = svc_running || !containers.is_empty() || probe.is_ok();
    Ok(ok(
        json!({
            "installed": bin_installed || !containers.is_empty(),
            "running": running,
            "serviceState": svc_state,
            "containers": containers,
            "port": 5678,
            "healthy": probe.is_ok(),
        }),
        "n8n status retrieved",
    ))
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

    if std::path::Path::new("/etc/apt/apt.conf.d").exists() {
        let apt_val = if body.enabled { "1" } else { "0" };
        let conf = format!(
            "APT::Periodic::Update-Package-Lists \"{apt_val}\";\nAPT::Periodic::Unattended-Upgrade \"{apt_val}\";\n"
        );
        let _ = tokio::fs::write("/etc/apt/apt.conf.d/20auto-upgrades", conf).await;
    }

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
    let (path, _svc) = panelku_core::distro::php_fpm_pool_path(&ver);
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
    let (path, svc) = panelku_core::distro::php_fpm_pool_path(&ver);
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

    let _ = panelku_core::distro::service_control(&svc, "reload").await;

    Ok(ok(json!({ "version": ver, "saved": true }), "PHP-FPM configuration saved"))
}
