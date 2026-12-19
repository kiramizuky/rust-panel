use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::json;
use sysinfo::System;

use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;

#[derive(Deserialize)]
pub struct AgentExecBody {
    pub command: String,
    pub args: Option<Vec<String>>,
}

pub async fn health(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    Ok(ok(
        json!({
            "status": "ok",
            "agent": "panelku-rust-agent",
            "version": env!("CARGO_PKG_VERSION"),
            "authenticatedAs": user.username,
        }),
        "Agent healthy",
    ))
}

pub async fn stats(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let data = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(120));
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let disk_list: Vec<serde_json::Value> = disks
            .list()
            .iter()
            .map(|d| {
                let total = d.total_space();
                let used = total.saturating_sub(d.available_space());
                let used_pct = if total > 0 {
                    ((used as f64 / total as f64) * 100.0 * 10.0).round() / 10.0
                } else {
                    0.0
                };
                json!({
                    "mount": d.mount_point().to_string_lossy(),
                    "fs": d.file_system().to_string_lossy(),
                    "total": total,
                    "used": used,
                    "usedPercent": used_pct,
                })
            })
            .collect();
        json!({
            "cpuPercent": sys.global_cpu_usage(),
            "memoryTotal": sys.total_memory(),
            "memoryUsed": sys.used_memory(),
            "disk": disk_list,
            "uptime": System::uptime(),
            "hostname": System::host_name(),
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(data, "Agent stats retrieved"))
}

pub async fn services(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let mut results = Vec::new();
    for svc in ["nginx", "caddy", "apache", "mariadb", "postgresql", "redis", "docker"] {
        let (unit, active, state) = panelku_core::distro::service_is_active(svc).await;
        results.push(json!({
            "name": unit,
            "active": active,
            "state": state,
        }));
    }
    Ok(ok(json!({ "services": results }), "Agent services retrieved"))
}

pub async fn docker_containers(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command("docker", &["ps", "-a", "--format", "{{json .}}"], 5000).await;
    let list: Vec<serde_json::Value> = if out.ok {
        out.stdout
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    } else {
        Vec::new()
    };
    Ok(ok(json!({ "containers": list }), "Agent docker containers retrieved"))
}

pub async fn exec(
    user: AuthUser,
    Json(body): Json<AgentExecBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let cmd = body.command.trim();
    let args_vec = body.args.unwrap_or_default();
    let arg_refs: Vec<&str> = args_vec.iter().map(String::as_str).collect();

    let valid_unit = |u: &str| {
        !u.is_empty()
            && u.len() <= 80
            && !u.starts_with('-')
            && u.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
    };

    let allowed = match (cmd, arg_refs.as_slice()) {
        ("df", []) | ("df", ["-h"]) => true,
        ("free", []) | ("free", ["-m"]) | ("free", ["-b"]) | ("free", ["-h"]) => true,
        ("uptime", []) | ("uptime", ["-p"]) => true,
        ("nginx", ["-t"]) | ("nginx", ["-v"]) => true,
        ("ufw", ["status"]) | ("ufw", ["status", "numbered"]) => true,
        ("docker", ["ps"]) | ("docker", ["ps", "-a"]) | ("docker", ["info"]) | ("docker", ["version"]) => true,
        ("systemctl", ["is-active", unit]) if valid_unit(unit) => true,
        ("systemctl", ["status", unit, "--no-pager"]) if valid_unit(unit) => true,
        _ => false,
    };

    if !allowed {
        return Err(AppError::Forbidden(format!(
            "Command '{cmd}' with supplied arguments is not in agent allowlist"
        )));
    }
    let out = run_safe_command(cmd, &arg_refs, 15_000).await;
    Ok(ok(
        json!({
            "ok": out.ok,
            "exitCode": out.exit_code,
            "stdout": out.stdout,
            "stderr": out.stderr,
        }),
        "Agent command executed",
    ))
}
