use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde_json::json;
use sysinfo::{Disks, Networks, System};

pub async fn get_stats(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let data = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        sys.refresh_all();

        let total_mem = sys.total_memory();
        let used_mem = sys.used_memory();
        let cpu_usage = sys.global_cpu_usage();
        let load = System::load_average();

        let disks_info = Disks::new_with_refreshed_list();
        let disks: Vec<_> = disks_info
            .list()
            .iter()
            .map(|d| {
                let total = d.total_space();
                let avail = d.available_space();
                let used = total.saturating_sub(avail);
                let used_pct = if total > 0 { (used as f64 / total as f64) * 100.0 } else { 0.0 };
                json!({
                    "name": d.name().to_string_lossy(),
                    "fs": d.name().to_string_lossy(),
                    "mount": d.mount_point().to_string_lossy(),
                    "totalBytes": total,
                    "availableBytes": avail,
                    "total": total,
                    "used": used,
                    "available": avail,
                    "usedPercent": used_pct,
                })
            })
            .collect();

        let nets = Networks::new_with_refreshed_list();
        let mut rx_bytes: u64 = 0;
        let mut tx_bytes: u64 = 0;
        for (_, net) in nets.list() {
            rx_bytes += net.total_received();
            tx_bytes += net.total_transmitted();
        }

        let cores = sys.cpus().len();
        json!({
            "cpu": {
                "usage": cpu_usage,
                "cores": cores,
            },
            "cpuPercent": cpu_usage,
            "cpuCores": cores,
            "memory": {
                "total": total_mem,
                "used": used_mem,
                "percent": if total_mem > 0 { (used_mem as f64 / total_mem as f64) * 100.0 } else { 0.0 }
            },
            "loadAvg": [load.one, load.five, load.fifteen],
            "loadavg": [load.one, load.five, load.fifteen],
            "uptimeSeconds": System::uptime(),
            "uptime": System::uptime(),
            "hostname": System::host_name(),
            "os": System::long_os_version(),
            "disk": disks,
            "disks": disks,
            "network": { "rxBytes": rx_bytes, "txBytes": tx_bytes }
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(data, "System metrics retrieved"))
}

pub async fn get_processes(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let list = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut procs: Vec<_> = sys
            .processes()
            .values()
            .map(|p| {
                json!({
                    "pid": p.pid().as_u32(),
                    "name": p.name().to_string_lossy(),
                    "cpuPercent": p.cpu_usage(),
                    "memoryBytes": p.memory(),
                })
            })
            .collect();
        procs.sort_by(|a, b| {
            b["cpuPercent"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["cpuPercent"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        procs.truncate(50);
        procs
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(list, "Processes retrieved"))
}

pub async fn get_history(
    axum::extract::State(ctx): axum::extract::State<crate::router::OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, timestamp, metrics FROM monitor_history ORDER BY timestamp DESC LIMIT 120",
    )
    .fetch_all(&ctx.db)
    .await?;

    let history: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, timestamp, metrics)| {
            json!({
                "id": id,
                "timestamp": timestamp,
                "metrics": serde_json::from_str::<serde_json::Value>(&metrics).unwrap_or_else(|_| json!({})),
            })
        })
        .collect();

    Ok(ok(json!({ "history": history }), "Monitor history retrieved"))
}

pub async fn get_dashboard(
    axum::extract::State(ctx): axum::extract::State<crate::router::OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    let websites_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM websites")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let users_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let snapshots_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM backup_snapshots")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));

    Ok(ok(
        json!({
            "user": { "id": user.id, "username": user.username },
            "counts": {
                "websites": websites_count.0,
                "users": users_count.0,
                "backups": snapshots_count.0,
            }
        }),
        "Dashboard summary retrieved",
    ))
}

pub async fn kill_process(
    user: AuthUser,
    axum::extract::Path(pid): axum::extract::Path<u32>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "delete")?;
    if pid <= 1 {
        return Err(AppError::BadRequest("Cannot kill PID <= 1".into()));
    }
    let pid_str = pid.to_string();
    let out = panelku_core::guard::run_safe_command("kill", &["-15", &pid_str], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(format!("Failed to kill process: {}", out.stderr)));
    }
    Ok(ok(json!({ "pid": pid, "killed": true }), "Process signaled"))
}
