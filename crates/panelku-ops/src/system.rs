use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::Json;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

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

#[derive(Deserialize, Default)]
pub struct LocaleQuery {
    pub lang: Option<String>,
}

const LOCALE_EN_JSON: &str = include_str!("../../../locales/en.json");
const LOCALE_ID_JSON: &str = include_str!("../../../locales/id.json");

pub async fn get_locale(
    Query(q): Query<LocaleQuery>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let accept = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let requested = q
        .lang
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(accept)
        .to_ascii_lowercase();
    let locale = if requested.starts_with("id") || requested.starts_with("in") {
        "id"
    } else {
        "en"
    };
    let raw = if locale == "id" {
        LOCALE_ID_JSON
    } else {
        LOCALE_EN_JSON
    };
    let messages: Value = serde_json::from_str(raw).unwrap_or_else(|_| json!({}));
    Ok(ok(
        json!({
            "locale": locale,
            "supported": ["en", "id"],
            "messages": messages,
        }),
        "Locale retrieved",
    ))
}

pub async fn privd_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let client = panelku_core::privd::PrivdClient::from_env();
    let socket_exists = client.is_available();
    let reachable = if socket_exists {
        client
            .send(panelku_core::privd::PrivdCommand::Ping, 1500)
            .await
            .map(|r| r.ok)
            .unwrap_or(false)
    } else {
        false
    };

    let uid: Option<u32> = tokio::fs::read_to_string("/proc/self/status")
        .await
        .ok()
        .and_then(|txt| {
            txt.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|s| s.parse::<u32>().ok())
        });
    let running_as_root = uid.map(|u| u == 0).unwrap_or(false);
    let mode = match (reachable, running_as_root) {
        (true, false) => "privsep",
        (true, true) => "privsep-hybrid",
        (false, true) => "legacy-root",
        (false, false) => "non-root-no-privd",
    };

    Ok(ok(
        json!({
            "socketPath": client.socket_path().to_string_lossy(),
            "socketExists": socket_exists,
            "reachable": reachable,
            "runningAsRoot": running_as_root,
            "uid": uid,
            "mode": mode,
        }),
        "Privilege separation daemon status retrieved",
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmActionBody {
    pub confirm: Option<bool>,
}

/// Reclaim Linux page/dentry/inode caches safely (`sync` + `vm.drop_caches=3`).
pub async fn clean_memory(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "execute")?;
    let (before_used, total_mem) = tokio::task::spawn_blocking(|| {
        use sysinfo::{MemoryRefreshKind, RefreshKind, System};
        let s = System::new_with_specifics(
            RefreshKind::nothing().with_memory(MemoryRefreshKind::everything()),
        );
        (s.used_memory(), s.total_memory())
    })
    .await
    .unwrap_or((0, 0));

    let _ = run_safe_command("sync", &[], 5000).await;
    let mut dropped = tokio::fs::write("/proc/sys/vm/drop_caches", b"3\n")
        .await
        .is_ok();
    if !dropped {
        let privd = panelku_core::privd::PrivdClient::from_env();
        if privd.is_available() {
            dropped = privd
                .send(
                    panelku_core::privd::PrivdCommand::SysctlSet {
                        key: "vm.drop_caches".into(),
                        value: "3".into(),
                    },
                    5000,
                )
                .await
                .map(|r| r.ok)
                .unwrap_or(false);
        }
    }

    if !dropped {
        return Err(AppError::Internal(
            "Unable to write /proc/sys/vm/drop_caches (requires root or panelku-privd)".into(),
        ));
    }

    let after_used = tokio::task::spawn_blocking(|| {
        use sysinfo::{MemoryRefreshKind, RefreshKind, System};
        let s = System::new_with_specifics(
            RefreshKind::nothing().with_memory(MemoryRefreshKind::everything()),
        );
        s.used_memory()
    })
    .await
    .unwrap_or(before_used);
    let freed_bytes = before_used.saturating_sub(after_used);

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "system.memory.clean",
        "system",
        None,
        Some(json!({ "freedBytes": freed_bytes }).to_string()),
    );

    Ok(ok(
        json!({
            "cleaned": true,
            "freedBytes": freed_bytes,
            "usedBytes": after_used,
            "totalBytes": total_mem,
        }),
        "System memory caches reclaimed",
    ))
}

/// Confirmed system reboot endpoint for mobile/CLI clients.
pub async fn power_reboot(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    body: Option<Json<ConfirmActionBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "execute")?;
    let confirmed = body.and_then(|Json(b)| b.confirm).unwrap_or(false);
    if !confirmed {
        return Err(AppError::BadRequest(
            "Reboot requires { \"confirm\": true }".into(),
        ));
    }
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "system.power.reboot",
        "system",
        None,
        None,
    );
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let _ = run_safe_command("systemctl", &["reboot"], 5000).await;
    });
    Ok(ok(json!({ "rebooting": true }), "System reboot initiated"))
}

/// Single round-trip mobile overview aggregating host resources + security posture.
pub async fn mobile_overview(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let (cpu_pct, cores, mem_used, mem_total, uptime, hostname) =
        tokio::task::spawn_blocking(|| {
            use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};
            let mut s = System::new_with_specifics(
                RefreshKind::nothing()
                    .with_cpu(CpuRefreshKind::everything())
                    .with_memory(MemoryRefreshKind::everything()),
            );
            std::thread::sleep(std::time::Duration::from_millis(120));
            s.refresh_cpu_usage();
            let host = System::host_name().unwrap_or_else(|| "localhost".into());
            (
                s.global_cpu_usage(),
                s.cpus().len(),
                s.used_memory(),
                s.total_memory(),
                System::uptime(),
                host,
            )
        })
        .await
        .unwrap_or((0.0, 1, 0, 0, 0, "localhost".into()));

    let load = sysinfo::System::load_average();
    let blocked_ips: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM gateway_blocked_ips")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let open_xdr_alerts: i64 = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM xdr_alerts WHERE status IN ('open', 'new')",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let honeypot_hits: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM honeypot_hits")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);

    Ok(ok(
        json!({
            "hostname": hostname,
            "panelVersion": env!("CARGO_PKG_VERSION"),
            "engine": "rust-axum",
            "uptimeSeconds": uptime,
            "cpu": {
                "usagePercent": (cpu_pct * 10.0).round() / 10.0,
                "cores": cores,
                "loadAvg": [load.one, load.five, load.fifteen],
            },
            "memory": {
                "usedBytes": mem_used,
                "totalBytes": mem_total,
                "usedPercent": if mem_total > 0 { ((mem_used as f64 / mem_total as f64) * 100.0).round() } else { 0.0 },
            },
            "security": {
                "blockedIps": blocked_ips,
                "openXdrAlerts": open_xdr_alerts,
                "honeypotHits": honeypot_hits,
            }
        }),
        "Mobile overview retrieved",
    ))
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

async fn docker_inspect_named(candidates: &[&str]) -> (bool, Option<serde_json::Value>) {
    let docker_ok = run_safe_command("docker", &["info", "--format", "{{.ServerVersion}}"], 4000)
        .await
        .ok;
    if !docker_ok {
        return (false, None);
    }
    let ps = run_safe_command(
        "docker",
        &[
            "ps",
            "-a",
            "--format",
            "{{.ID}}|{{.Names}}|{{.Status}}|{{.State}}|{{.Ports}}",
        ],
        4000,
    )
    .await;
    if !ps.ok {
        return (true, None);
    }
    for target in candidates {
        for line in ps.stdout.lines() {
            let parts: Vec<&str> = line.splitn(5, '|').collect();
            let name = parts.get(1).copied().unwrap_or("").trim();
            if name == *target {
                return (
                    true,
                    Some(json!({
                        "id": parts.first().copied().unwrap_or("").trim(),
                        "name": name,
                        "status": parts.get(2).copied().unwrap_or("").trim(),
                        "state": parts.get(3).copied().unwrap_or("").trim().to_ascii_lowercase(),
                        "ports": parts.get(4).copied().unwrap_or("").trim(),
                    })),
                );
            }
        }
    }
    (true, None)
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
    let self_ip = ts_json["Self"]["TailscaleIPs"]
        .as_array()
        .or_else(|| ts_json["TailscaleIPs"].as_array())
        .and_then(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .find(|ip| !ip.contains(':'))
                .or_else(|| arr.first().and_then(|v| v.as_str()))
        })
        .unwrap_or("")
        .to_string();

    let mut peers: Vec<serde_json::Value> = Vec::new();
    if let Some(peer_map) = ts_json["Peer"].as_object() {
        for (id, p) in peer_map {
            let host = p["HostName"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| p["DNSName"].as_str())
                .unwrap_or(id.as_str())
                .trim_end_matches('.');
            let ip = p["TailscaleIPs"]
                .as_array()
                .and_then(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str())
                        .find(|s| !s.contains(':'))
                        .or_else(|| arr.first().and_then(|v| v.as_str()))
                })
                .unwrap_or("");
            let online = p["Online"].as_bool().unwrap_or(false);
            let active = p["Active"].as_bool().unwrap_or(false);
            let status_label = if active {
                "active"
            } else if online {
                "idle"
            } else {
                "offline"
            };
            peers.push(json!({
                "id": id,
                "host": host,
                "hostName": p["HostName"].as_str().unwrap_or(""),
                "dnsName": p["DNSName"].as_str().unwrap_or(""),
                "user": p["UserID"].as_i64().map(|u| format!("uid:{u}")).unwrap_or_default(),
                "ip": ip,
                "ips": p["TailscaleIPs"],
                "os": p["OS"].as_str().unwrap_or("linux"),
                "online": online,
                "active": active,
                "status": status_label,
            }));
        }
    }

    Ok(ok(
        json!({
            "installed": ts_installed,
            "running": running,
            "connected": running,
            "ip": self_ip,
            "peers": peers,
            "backendState": ts_json["BackendState"].as_str().unwrap_or("Stopped"),
            "self": ts_json["Self"],
            "ips": ts_json["TailscaleIPs"],
            "status": ts_json,
        }),
        "Tailscale status retrieved",
    ))
}

pub async fn tailscale_install(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let guard = ctx
        .locks
        .try_acquire_owned("pkg:install:tailscale")
        .map_err(AppError::Conflict)?;
    let cmd = "curl -fsSL https://tailscale.com/install.sh | sh && (systemctl enable --now tailscaled >/dev/null 2>&1 || rc-service tailscaled start >/dev/null 2>&1 || true)".to_string();
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Tailscale VPN",
            "bash",
            vec!["-c".into(), cmd],
            Some(guard),
        )
        .await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "tailscale.install",
        "system",
        Some("tailscale".into()),
        None,
    );
    Ok(ok(
        json!({ "processId": process_id, "installing": true }),
        "Tailscale installation started",
    ))
}

#[derive(Deserialize, Default)]
pub struct TailscaleUpBody {
    #[serde(default)]
    pub authkey: Option<String>,
}

pub async fn tailscale_up(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    body: Option<Json<TailscaleUpBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let authkey = body
        .and_then(|Json(b)| b.authkey)
        .unwrap_or_default()
        .trim()
        .to_string();
    let out = if !authkey.is_empty() {
        if authkey.len() > 256
            || !authkey
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(AppError::BadRequest("Invalid Tailscale authkey format".into()));
        }
        let key_path = std::env::temp_dir()
            .join(format!("panelku-ts-key-{}.txt", uuid::Uuid::new_v4()));
        tokio::fs::write(&key_path, &authkey)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to write temp authkey: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        let key_arg = format!("file:{}", key_path.display());
        let res = run_safe_command(
            "tailscale",
            &["up", "--authkey", &key_arg, "--timeout=20s"],
            25000,
        )
        .await;
        let _ = tokio::fs::remove_file(&key_path).await;
        res
    } else {
        run_safe_command("tailscale", &["up", "--timeout=10s"], 15000).await
    };

    let combined = format!("{}\n{}", out.stdout, out.stderr);
    let login_url = combined
        .split_whitespace()
        .find(|w| w.starts_with("https://login.tailscale.com/"))
        .map(|s| s.trim_end_matches(['.', ',', ';']).to_string());

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "tailscale.up",
        "system",
        Some("tailscale".into()),
        None,
    );

    if out.ok || login_url.is_some() {
        Ok(ok(
            json!({
                "connected": out.ok,
                "loginUrl": login_url,
                "stdout": out.stdout.trim(),
                "stderr": out.stderr.trim(),
            }),
            if login_url.is_some() {
                "Tailscale authentication URL ready"
            } else {
                "Tailscale connected"
            },
        ))
    } else {
        let msg = if out.stderr.trim().is_empty() {
            out.stdout.trim().to_string()
        } else {
            out.stderr.trim().to_string()
        };
        Err(AppError::Internal(if msg.is_empty() {
            "Failed to start Tailscale".into()
        } else {
            msg
        }))
    }
}

pub async fn tailscale_down(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let out = run_safe_command("tailscale", &["down"], 10000).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "tailscale.down",
        "system",
        Some("tailscale".into()),
        None,
    );
    if out.ok {
        Ok(ok(json!({ "connected": false }), "Tailscale disconnected"))
    } else {
        Err(AppError::Internal(out.stderr))
    }
}

pub async fn cloudflare_status(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let installed = run_safe_command("which", &["cloudflared"], 2000).await.ok;
    let (_unit, svc_running, svc_state) = panelku_core::distro::service_is_active("cloudflared").await;
    let (docker_ok, container_info) =
        docker_inspect_named(&["cloudflared", "panelku-cloudflared"]).await;
    let container_state = container_info
        .as_ref()
        .and_then(|c| c["state"].as_str())
        .unwrap_or("")
        .to_string();
    let running = svc_running || container_state == "running";
    let status = if running {
        "running".to_string()
    } else if !docker_ok && !installed {
        "docker_not_running".to_string()
    } else if !container_state.is_empty() {
        container_state
    } else if installed {
        "stopped".to_string()
    } else {
        "not_installed".to_string()
    };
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
    let info_val = container_info.or_else(|| {
        if svc_running {
            Some(json!({
                "id": "systemd",
                "name": "cloudflared",
                "status": format!("active ({svc_state})"),
                "state": "running",
            }))
        } else {
            None
        }
    });
    let has_info = info_val.is_some();
    Ok(ok(
        json!({
            "status": status,
            "info": info_val,
            "installed": installed || has_info,
            "running": running,
            "serviceState": svc_state,
            "version": version,
            "apiConfigured": has_token > 0,
        }),
        "Cloudflare status retrieved",
    ))
}

#[derive(Deserialize)]
pub struct CloudflareStartBody {
    pub token: String,
}

pub async fn cloudflare_start(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    Json(body): Json<CloudflareStartBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let token = body.token.trim();
    if token.is_empty()
        || token.len() > 2048
        || !token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '=' | '+' | '/'))
    {
        return Err(AppError::BadRequest(
            "Invalid Cloudflare Tunnel token format".into(),
        ));
    }
    let docker_ok = run_safe_command("docker", &["info", "--format", "{{.ServerVersion}}"], 4000)
        .await
        .ok;
    if !docker_ok {
        return Err(AppError::BadRequest(
            "Docker is not running. Start Docker first to run Cloudflare Tunnel.".into(),
        ));
    }
    let _ = run_safe_command("docker", &["rm", "-f", "cloudflared", "panelku-cloudflared"], 8000).await;
    let env_path = std::env::temp_dir()
        .join(format!("panelku-cf-env-{}.env", uuid::Uuid::new_v4()));
    tokio::fs::write(&env_path, format!("TUNNEL_TOKEN={token}\n"))
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write temp tunnel env: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600));
    }
    let env_str = env_path.to_string_lossy().into_owned();
    let out = run_safe_command(
        "docker",
        &[
            "run",
            "-d",
            "--name",
            "cloudflared",
            "--network",
            "host",
            "--restart",
            "unless-stopped",
            "--env-file",
            &env_str,
            "cloudflare/cloudflared:latest",
            "tunnel",
            "--no-autoupdate",
            "run",
        ],
        60000,
    )
    .await;
    let _ = tokio::fs::remove_file(&env_path).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "cloudflare.start",
        "system",
        Some("cloudflared".into()),
        None,
    );
    if out.ok {
        Ok(ok(
            json!({
                "status": "running",
                "container": "cloudflared",
                "id": out.stdout.trim(),
            }),
            "Cloudflare Tunnel started",
        ))
    } else {
        Err(AppError::Internal(out.stderr))
    }
}

pub async fn cloudflare_stop(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let _ = run_safe_command(
        "docker",
        &["rm", "-f", "cloudflared", "panelku-cloudflared"],
        10000,
    )
    .await;
    let _ = panelku_core::distro::service_control("cloudflared", "stop").await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "cloudflare.stop",
        "system",
        Some("cloudflared".into()),
        None,
    );
    Ok(ok(
        json!({ "status": "not_installed" }),
        "Cloudflare Tunnel stopped and removed",
    ))
}

pub async fn n8n_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let bin_installed = run_safe_command("which", &["n8n"], 2000).await.ok;
    let (_unit, svc_running, svc_state) = panelku_core::distro::service_is_active("n8n").await;
    let (docker_ok, container_info) = docker_inspect_named(&["n8n-container", "n8n"]).await;
    let containers: Vec<serde_json::Value> = match &container_info {
        Some(c) => vec![c.clone()],
        None => Vec::new(),
    };
    let container_state = container_info
        .as_ref()
        .and_then(|c| c["state"].as_str())
        .unwrap_or("")
        .to_string();
    let probe = panelku_core::http::probe_url("GET", "http://127.0.0.1:5678/healthz", 2).await;
    let running = svc_running || container_state == "running" || probe.is_ok();
    let status = if running {
        "running".to_string()
    } else if !docker_ok && !bin_installed {
        "docker_not_running".to_string()
    } else if !container_state.is_empty() {
        container_state
    } else if bin_installed {
        "stopped".to_string()
    } else {
        "not_installed".to_string()
    };
    let info_val = container_info.or_else(|| {
        if running {
            Some(json!({
                "id": if svc_running { "systemd" } else { "local" },
                "name": "n8n",
                "status": if svc_running { "active (systemd)" } else { "listening on :5678" },
                "state": "running",
            }))
        } else {
            None
        }
    });
    Ok(ok(
        json!({
            "status": status,
            "info": info_val,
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

pub async fn n8n_start(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let (docker_ok, existing) = docker_inspect_named(&["n8n-container", "n8n"]).await;
    if !docker_ok {
        return Err(AppError::BadRequest(
            "Docker is not running. Start Docker first to deploy n8n.".into(),
        ));
    }
    let out = if let Some(info) = existing {
        let name = info["name"].as_str().unwrap_or("n8n-container");
        run_safe_command("docker", &["start", name], 30000).await
    } else {
        run_safe_command(
            "docker",
            &[
                "run",
                "-d",
                "--name",
                "n8n-container",
                "--restart",
                "unless-stopped",
                "-p",
                "5678:5678",
                "-v",
                "n8n-data:/home/node/.n8n",
                "--memory=512m",
                "-e",
                "N8N_SECURE_COOKIE=false",
                "docker.n8n.io/n8nio/n8n:latest",
            ],
            120000,
        )
        .await
    };
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "n8n.start",
        "system",
        Some("n8n-container".into()),
        None,
    );
    if out.ok {
        Ok(ok(
            json!({ "status": "running", "port": 5678 }),
            "n8n started successfully",
        ))
    } else {
        Err(AppError::Internal(out.stderr))
    }
}

pub async fn n8n_stop(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let (_ok, existing) = docker_inspect_named(&["n8n-container", "n8n"]).await;
    if let Some(info) = existing {
        let name = info["name"].as_str().unwrap_or("n8n-container");
        let _ = run_safe_command("docker", &["stop", name], 15000).await;
    } else {
        let _ = run_safe_command("docker", &["stop", "n8n-container"], 10000).await;
    }
    let _ = panelku_core::distro::service_control("n8n", "stop").await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "n8n.stop",
        "system",
        Some("n8n-container".into()),
        None,
    );
    Ok(ok(json!({ "status": "exited" }), "n8n stopped"))
}

pub async fn n8n_uninstall(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let _ = run_safe_command("docker", &["rm", "-f", "n8n-container", "n8n"], 15000).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "n8n.uninstall",
        "system",
        Some("n8n-container".into()),
        None,
    );
    Ok(ok(
        json!({ "status": "not_installed" }),
        "n8n container deleted",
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

async fn unit_is_active(candidates: &[&str]) -> (bool, Option<String>) {
    for unit in candidates {
        let out = run_safe_command("systemctl", &["is-active", unit], 1500).await;
        let state = out.stdout.trim();
        if state == "active" {
            return (true, Some((*unit).to_string()));
        }
    }
    (false, None)
}

pub async fn get_topology(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    if user.require_permission("monitor", "read").is_err() {
        user.require_permission("system", "read")?;
    }

    let mut nodes: Vec<Value> = Vec::new();
    let mut edges: Vec<Value> = Vec::new();

    // Tier 0: Edge & Ingress
    nodes.push(json!({
        "id": "edge-internet",
        "label": "Public Internet",
        "sub": "HTTPS / Clients",
        "tier": "edge",
        "icon": "bi-globe",
        "status": "healthy",
        "href": "/waf"
    }));

    let (cf_active, _) = unit_is_active(&["cloudflared"]).await;
    if cf_active {
        nodes.push(json!({
            "id": "edge-cf",
            "label": "Cloudflare Tunnel",
            "sub": "cloudflared",
            "tier": "edge",
            "icon": "bi-cloud-fill",
            "status": "healthy",
            "href": "/cloudflare"
        }));
        edges.push(json!({ "from": "edge-internet", "to": "edge-cf", "label": "QUIC/TLS" }));
    }

    let (ts_active, _) = unit_is_active(&["tailscaled"]).await;
    if ts_active {
        nodes.push(json!({
            "id": "edge-ts",
            "label": "Tailscale VPN",
            "sub": "WireGuard Mesh",
            "tier": "edge",
            "icon": "bi-shield-shaded",
            "status": "healthy",
            "href": "/tailscale"
        }));
        edges.push(json!({ "from": "edge-internet", "to": "edge-ts", "label": "Mesh" }));
    }

    let (fw_active, fw_unit) = unit_is_active(&["ufw", "nftables", "firewalld"]).await;
    nodes.push(json!({
        "id": "edge-fw",
        "label": "Edge Shield & FW",
        "sub": fw_unit.unwrap_or_else(|| "WAF / Tarpit".into()),
        "tier": "edge",
        "icon": "bi-shield-fill-check",
        "status": if fw_active { "healthy" } else { "degraded" },
        "href": "/security-center"
    }));
    edges.push(json!({ "from": "edge-internet", "to": "edge-fw", "label": "HTTP/S" }));
    if cf_active {
        edges.push(json!({ "from": "edge-cf", "to": "edge-fw", "label": "Ingress" }));
    }

    // Tier 1: Reverse Proxies & Domains
    let mut primary_proxy_id: Option<String> = None;
    for (id, label, units, href) in [
        ("proxy-nginx", "Nginx", &["nginx"][..], "/websites"),
        ("proxy-caddy", "Caddy", &["caddy"][..], "/caddy"),
        ("proxy-apache", "Apache", &["apache2", "httpd"][..], "/apache"),
    ] {
        let (active, _) = unit_is_active(units).await;
        if active {
            if primary_proxy_id.is_none() {
                primary_proxy_id = Some(id.to_string());
            }
            nodes.push(json!({
                "id": id,
                "label": label,
                "sub": "Reverse Proxy",
                "tier": "proxy",
                "icon": "bi-signpost-split",
                "status": "healthy",
                "href": href
            }));
            edges.push(json!({ "from": "edge-fw", "to": id, "label": "80/443" }));
        }
    }

    let web_rows: Vec<(String, String, String, Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT id, domain, target_host, port, status FROM websites ORDER BY created_at DESC LIMIT 16",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let mut website_ports: Vec<(String, String)> = Vec::new();
    for (wid, domain, target_host, port_opt, status) in web_rows {
        let nid = format!("site-{wid}");
        let st = match status.as_deref().unwrap_or("active").to_lowercase().as_str() {
            "active" | "running" | "enabled" => "healthy",
            "stopped" | "disabled" => "stopped",
            _ => "degraded",
        };
        let sub = match port_opt {
            Some(p) if p > 0 => format!("{target_host}:{p}"),
            _ => "Static / Vhost".into(),
        };
        nodes.push(json!({
            "id": nid,
            "label": domain,
            "sub": sub,
            "tier": "proxy",
            "icon": "bi-globe2",
            "status": st,
            "href": "/websites"
        }));
        let from_id = primary_proxy_id.as_deref().unwrap_or("edge-fw");
        edges.push(json!({ "from": from_id, "to": nid, "label": "vhost" }));
        if let Some(p) = port_opt {
            if p > 0 {
                website_ports.push((nid, p.to_string()));
            }
        }
    }

    // Tier 2: Compute (PanelKu Core + Docker Containers)
    nodes.push(json!({
        "id": "compute-panel",
        "label": "PanelKu Core",
        "sub": format!("Rust v{}", env!("CARGO_PKG_VERSION")),
        "tier": "compute",
        "icon": "bi-speedometer2",
        "status": "healthy",
        "href": "/dashboard"
    }));
    edges.push(json!({
        "from": primary_proxy_id.as_deref().unwrap_or("edge-fw"),
        "to": "compute-panel",
        "label": "Control API"
    }));

    let docker_out = run_safe_command(
        "docker",
        &[
            "ps",
            "-a",
            "--format",
            "{{.ID}}|{{.Names}}|{{.Image}}|{{.State}}|{{.Ports}}",
        ],
        2500,
    )
    .await;
    if docker_out.ok {
        for line in docker_out.stdout.lines().take(20) {
            let parts: Vec<&str> = line.splitn(5, '|').collect();
            if parts.len() < 4 {
                continue;
            }
            let cid = parts[0].trim();
            let name = parts[1].trim();
            let image = parts[2].trim();
            let state = parts[3].trim().to_lowercase();
            let ports = parts.get(4).copied().unwrap_or("").trim();
            let nid = format!("ctr-{cid}");
            let st = if state == "running" { "healthy" } else { "stopped" };
            nodes.push(json!({
                "id": nid,
                "label": name,
                "sub": image,
                "tier": "compute",
                "icon": "bi-box-seam",
                "status": st,
                "ports": ports,
                "href": "/docker"
            }));
            let mut matched_site = false;
            for (site_id, port) in &website_ports {
                if ports.contains(&format!(":{port}->")) || ports.contains(&format!(":{port}/")) {
                    edges.push(json!({ "from": site_id, "to": nid, "label": format!(":{port}") }));
                    matched_site = true;
                }
            }
            if !matched_site {
                edges.push(json!({ "from": "compute-panel", "to": nid, "label": "Docker" }));
            }
        }
    }

    // Tier 3: Data Layer
    nodes.push(json!({
        "id": "data-sqlite",
        "label": "PanelKu SQLite",
        "sub": "Embedded DB",
        "tier": "data",
        "icon": "bi-database-fill",
        "status": "healthy",
        "href": "/database"
    }));
    edges.push(json!({ "from": "compute-panel", "to": "data-sqlite", "label": "SQLx" }));

    for (id, label, units, href) in [
        ("data-postgres", "PostgreSQL", &["postgresql", "postgresql@16", "postgresql@15"][..], "/database"),
        ("data-mysql", "MySQL / MariaDB", &["mysql", "mariadb"][..], "/database"),
        ("data-mongo", "MongoDB", &["mongod", "mongodb"][..], "/mongodb"),
        ("data-redis", "Redis", &["redis-server", "redis"][..], "/redis-manager"),
    ] {
        let (active, unit) = unit_is_active(units).await;
        if active {
            nodes.push(json!({
                "id": id,
                "label": label,
                "sub": unit.unwrap_or_else(|| "active".into()),
                "tier": "data",
                "icon": "bi-database",
                "status": "healthy",
                "href": href
            }));
            edges.push(json!({ "from": "compute-panel", "to": id, "label": "TCP" }));
        }
    }

    let healthy = nodes.iter().filter(|n| n["status"] == "healthy").count();
    let degraded = nodes.iter().filter(|n| n["status"] == "degraded").count();
    let stopped = nodes.iter().filter(|n| n["status"] == "stopped").count();

    Ok(ok(
        json!({
            "nodes": nodes,
            "edges": edges,
            "summary": {
                "totalNodes": nodes.len(),
                "healthy": healthy,
                "degraded": degraded,
                "stopped": stopped,
                "edgeCount": edges.len(),
            }
        }),
        "Infrastructure topology retrieved",
    ))
}

// ── Fase 3: Enterprise Multi-Tenant Resource Quotas ──────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantQuotaBody {
    pub user_id: String,
    #[serde(default = "default_quota_cpu")]
    pub max_cpu_percent: u32,
    #[serde(default = "default_quota_ram")]
    pub max_ram_mb: u64,
    #[serde(default = "default_quota_disk")]
    pub max_disk_gb: u64,
    #[serde(default = "default_quota_count")]
    pub max_websites: u32,
    #[serde(default = "default_quota_count")]
    pub max_containers: u32,
    pub billing_webhook_url: Option<String>,
}

fn default_quota_cpu() -> u32 { 100 }
fn default_quota_ram() -> u64 { 2048 }
fn default_quota_disk() -> u64 { 20 }
fn default_quota_count() -> u32 { 5 }

async fn load_settings_json(db: &sqlx::SqlitePool, key: &str) -> Value {
    let raw: Option<Option<String>> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = ?1")
            .bind(key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    raw.flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!([]))
}

async fn save_settings_json(
    db: &sqlx::SqlitePool,
    key: &str,
    category: &str,
    val: &Value,
) -> Result<(), AppError> {
    let now = chrono::Utc::now().to_rfc3339();
    let encoded = serde_json::to_string(val).unwrap_or_else(|_| "{}".into());
    let id = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, category, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', ?4, ?5, ?5)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(id)
    .bind(key)
    .bind(encoded)
    .bind(category)
    .bind(now)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn list_tenant_quotas(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let val = load_settings_json(&ctx.db, "enterprise_tenant_quotas").await;
    let quotas = if val.is_array() { val } else { json!([]) };
    Ok(ok(json!({ "quotas": quotas }), "Tenant quotas retrieved"))
}

pub async fn upsert_tenant_quota(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    Json(body): Json<TenantQuotaBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let uid = body.user_id.trim();
    if uid.is_empty() {
        return Err(AppError::BadRequest("userId is required".into()));
    }
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "userId": uid,
        "maxCpuPercent": body.max_cpu_percent.clamp(10, 6400),
        "maxRamMb": body.max_ram_mb.clamp(128, 1_048_576),
        "maxDiskGb": body.max_disk_gb.clamp(1, 100_000),
        "maxWebsites": body.max_websites.clamp(1, 10_000),
        "maxContainers": body.max_containers.clamp(1, 10_000),
        "billingWebhookUrl": body.billing_webhook_url.unwrap_or_default().trim(),
        "updatedAt": now,
    });
    let mut items = load_settings_json(&ctx.db, "enterprise_tenant_quotas")
        .await
        .as_array()
        .cloned()
        .unwrap_or_default();
    if let Some(pos) = items
        .iter()
        .position(|v| v["userId"].as_str() == Some(uid))
    {
        items[pos] = entry.clone();
    } else {
        items.push(entry.clone());
    }
    save_settings_json(&ctx.db, "enterprise_tenant_quotas", "enterprise", &Value::Array(items)).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "tenant.quota.upsert",
        "settings",
        Some(uid.to_string()),
        Some(entry.to_string()),
    );
    Ok(ok(entry, "Tenant quota saved"))
}

pub async fn delete_tenant_quota(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    Path(user_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let mut items = load_settings_json(&ctx.db, "enterprise_tenant_quotas")
        .await
        .as_array()
        .cloned()
        .unwrap_or_default();
    let before = items.len();
    items.retain(|v| v["userId"].as_str() != Some(user_id.as_str()));
    if items.len() == before {
        return Err(AppError::NotFound("Tenant quota not found".into()));
    }
    save_settings_json(&ctx.db, "enterprise_tenant_quotas", "enterprise", &Value::Array(items)).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "tenant.quota.delete",
        "settings",
        Some(user_id.clone()),
        None,
    );
    Ok(ok(json!({ "userId": user_id, "deleted": true }), "Tenant quota deleted"))
}

// ── Fase 3: Blue/Green & PR Preview Deployments ──────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlueGreenConfigBody {
    pub domain: String,
    #[serde(default = "default_bg_slot")]
    pub active_slot: String,
    #[serde(default = "default_blue_port")]
    pub blue_port: u16,
    #[serde(default = "default_green_port")]
    pub green_port: u16,
    #[serde(default = "default_health_path")]
    pub health_check_path: String,
    pub pr_preview_prefix: Option<String>,
}

fn default_bg_slot() -> String { "blue".into() }
fn default_blue_port() -> u16 { 3001 }
fn default_green_port() -> u16 { 3002 }
fn default_health_path() -> String { "/health".into() }

async fn load_bluegreen(db: &sqlx::SqlitePool) -> Value {
    let v = load_settings_json(db, "enterprise_bluegreen_config").await;
    if v.is_object() {
        v
    } else {
        json!({
            "domain": "",
            "activeSlot": "blue",
            "previousSlot": "green",
            "bluePort": 3001,
            "greenPort": 3002,
            "healthCheckPath": "/health",
            "prPreviewPrefix": "pr-",
            "lastSwitchedAt": null
        })
    }
}

pub async fn get_bluegreen_config(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    Ok(ok(load_bluegreen(&ctx.db).await, "Blue/Green deployment config retrieved"))
}

pub async fn save_bluegreen_config(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    Json(body): Json<BlueGreenConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let slot = if body.active_slot.eq_ignore_ascii_case("green") {
        "green"
    } else {
        "blue"
    };
    let prev = if slot == "blue" { "green" } else { "blue" };
    let cfg = json!({
        "domain": body.domain.trim(),
        "activeSlot": slot,
        "previousSlot": prev,
        "bluePort": body.blue_port,
        "greenPort": body.green_port,
        "healthCheckPath": body.health_check_path.trim(),
        "prPreviewPrefix": body.pr_preview_prefix.unwrap_or_else(|| "pr-".into()).trim(),
        "updatedAt": chrono::Utc::now().to_rfc3339(),
    });
    save_settings_json(&ctx.db, "enterprise_bluegreen_config", "deploy", &cfg).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "deploy.bluegreen.save",
        "websites",
        Some(body.domain.trim().to_string()),
        Some(cfg.to_string()),
    );
    Ok(ok(cfg, "Blue/Green deployment config saved"))
}

pub async fn switch_bluegreen_slot(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let mut cfg = load_bluegreen(&ctx.db).await;
    let current = cfg["activeSlot"].as_str().unwrap_or("blue").to_string();
    let next = if current == "blue" { "green" } else { "blue" };
    cfg["previousSlot"] = json!(current);
    cfg["activeSlot"] = json!(next);
    cfg["lastSwitchedAt"] = json!(chrono::Utc::now().to_rfc3339());
    save_settings_json(&ctx.db, "enterprise_bluegreen_config", "deploy", &cfg).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "deploy.bluegreen.switch",
        "websites",
        cfg["domain"].as_str().map(str::to_string),
        Some(json!({ "from": current, "to": next }).to_string()),
    );
    Ok(ok(cfg, "Blue/Green active slot switched"))
}

pub async fn rollback_bluegreen_slot(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let mut cfg = load_bluegreen(&ctx.db).await;
    let current = cfg["activeSlot"].as_str().unwrap_or("blue").to_string();
    let prev = cfg["previousSlot"]
        .as_str()
        .unwrap_or(if current == "blue" { "green" } else { "blue" })
        .to_string();
    cfg["previousSlot"] = json!(current);
    cfg["activeSlot"] = json!(prev);
    cfg["lastSwitchedAt"] = json!(chrono::Utc::now().to_rfc3339());
    save_settings_json(&ctx.db, "enterprise_bluegreen_config", "deploy", &cfg).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "deploy.bluegreen.rollback",
        "websites",
        cfg["domain"].as_str().map(str::to_string),
        Some(json!({ "restored": prev }).to_string()),
    );
    Ok(ok(cfg, "Blue/Green slot rolled back"))
}
