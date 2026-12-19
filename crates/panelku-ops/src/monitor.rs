use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde_json::json;
use sysinfo::{Disks, Networks, System};

static MONITOR_NET_PREV: std::sync::OnceLock<
    std::sync::Mutex<(std::time::Instant, std::collections::HashMap<String, (u64, u64)>)>,
> = std::sync::OnceLock::new();

pub async fn get_stats(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let data = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        let mut nets = Networks::new_with_refreshed_list();
        let has_prev = MONITOR_NET_PREV
            .get()
            .and_then(|m| m.lock().ok())
            .map(|g| !g.1.is_empty() && g.0.elapsed().as_secs_f64() < 60.0)
            .unwrap_or(false);

        std::thread::sleep(std::time::Duration::from_millis(250));
        sys.refresh_cpu_all();
        sys.refresh_memory();
        if !has_prev {
            nets.refresh(true);
        }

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
                let used_pct = if total > 0 {
                    (((used as f64 / total as f64) * 100.0) * 10.0).round() / 10.0
                } else {
                    0.0
                };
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

        let now = std::time::Instant::now();
        let mut cur_map = std::collections::HashMap::new();
        let lock = MONITOR_NET_PREV.get_or_init(|| {
            std::sync::Mutex::new((now, std::collections::HashMap::new()))
        });
        let mut guard = lock.lock().ok();
        let dt = guard
            .as_ref()
            .map(|g| g.0.elapsed().as_secs_f64())
            .unwrap_or(0.0);

        let mut rx_bytes: u64 = 0;
        let mut tx_bytes: u64 = 0;
        let mut rx_sec_total: u64 = 0;
        let mut tx_sec_total: u64 = 0;
        let mut networks_list = Vec::new();
        for (name, net) in nets.list() {
            let tr = net.total_received();
            let tt = net.total_transmitted();
            rx_bytes += tr;
            tx_bytes += tt;
            if name == "lo" {
                continue;
            }
            cur_map.insert(name.clone(), (tr, tt));
            let (rx_sec, tx_sec) = if !has_prev {
                (
                    ((net.received() as f64) / 0.25).round() as u64,
                    ((net.transmitted() as f64) / 0.25).round() as u64,
                )
            } else if dt >= 0.05 {
                let (pr, pt) = guard
                    .as_ref()
                    .and_then(|g| g.1.get(name).copied())
                    .unwrap_or((tr, tt));
                (
                    ((tr.saturating_sub(pr) as f64) / dt).round() as u64,
                    ((tt.saturating_sub(pt) as f64) / dt).round() as u64,
                )
            } else {
                (0, 0)
            };
            rx_sec_total += rx_sec;
            tx_sec_total += tx_sec;

            let ip4 = net
                .ip_networks()
                .iter()
                .find(|ip| ip.addr.is_ipv4())
                .map(|ip| ip.addr.to_string())
                .unwrap_or_default();
            let mac = net.mac_address().to_string();
            let is_up = !ip4.is_empty() || tr > 0 || tt > 0;
            networks_list.push(json!({
                "iface": name,
                "operstate": if is_up { "up" } else { "down" },
                "ip4": if ip4.is_empty() { "No IP".to_string() } else { ip4 },
                "mac": mac,
                "rxSec": rx_sec,
                "txSec": tx_sec,
                "rx_sec": rx_sec,
                "tx_sec": tx_sec,
                "rxBytes": tr,
                "txBytes": tt,
            }));
        }
        if let Some(ref mut g) = guard {
            g.0 = now;
            g.1 = cur_map;
        }

        let cores = sys.cpus().len();
        let cpu_brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default();
        let cpu_vendor = sys
            .cpus()
            .first()
            .map(|c| c.vendor_id().trim().to_string())
            .unwrap_or_default();
        let mem_pct = if total_mem > 0 {
            (((used_mem as f64 / total_mem as f64) * 100.0) * 10.0).round() / 10.0
        } else {
            0.0
        };
        let cpu_rounded = (cpu_usage * 10.0).round() / 10.0;

        json!({
            "cpu": {
                "usage": cpu_rounded,
                "cores": cores,
                "brand": cpu_brand,
                "manufacturer": cpu_vendor,
            },
            "cpuPercent": cpu_rounded,
            "cpuCores": cores,
            "memory": {
                "total": total_mem,
                "used": used_mem,
                "percent": mem_pct,
            },
            "ramTotal": total_mem,
            "ramUsed": used_mem,
            "ramPercent": mem_pct,
            "loadAvg": [load.one, load.five, load.fifteen],
            "loadavg": [load.one, load.five, load.fifteen],
            "uptimeSeconds": System::uptime(),
            "uptime": System::uptime(),
            "hostname": System::host_name(),
            "os": {
                "hostname": System::host_name(),
                "distro": System::long_os_version(),
                "platform": std::env::consts::OS,
                "kernel": System::kernel_version(),
                "arch": std::env::consts::ARCH,
            },
            "disk": disks,
            "disks": disks,
            "networks": networks_list,
            "network": { "rxBytes": rx_bytes, "txBytes": tx_bytes, "rxSec": rx_sec_total, "txSec": tx_sec_total }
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
        std::thread::sleep(std::time::Duration::from_millis(250));
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.refresh_memory();
        let total_mem = sys.total_memory().max(1) as f64;
        let mut procs: Vec<_> = sys
            .processes()
            .values()
            .map(|p| {
                let cpu = ((p.cpu_usage() as f64) * 10.0).round() / 10.0;
                let mem_pct = ((p.memory() as f64 / total_mem) * 100.0 * 10.0).round() / 10.0;
                let state = match p.status() {
                    sysinfo::ProcessStatus::Run => "running",
                    sysinfo::ProcessStatus::Sleep | sysinfo::ProcessStatus::Idle => "sleeping",
                    sysinfo::ProcessStatus::Stop => "stopped",
                    sysinfo::ProcessStatus::Zombie => "zombie",
                    _ => "sleeping",
                };
                json!({
                    "pid": p.pid().as_u32(),
                    "name": p.name().to_string_lossy(),
                    "cpu": cpu,
                    "cpuPercent": cpu,
                    "mem": mem_pct,
                    "memRss": p.memory() / 1024,
                    "memoryBytes": p.memory(),
                    "user": p.user_id().map(|u| u.to_string()).unwrap_or_else(|| "root".to_string()),
                    "state": state,
                })
            })
            .collect();
        procs.sort_by(|a, b| {
            b["cpu"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["cpu"].as_f64().unwrap_or(0.0))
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

#[derive(serde::Deserialize)]
pub struct KillProcessBody {
    pub signal: Option<String>,
}

pub async fn kill_process(
    user: AuthUser,
    axum::extract::Path(pid): axum::extract::Path<u32>,
    body: Option<axum::Json<KillProcessBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "delete")?;
    if pid <= 1 {
        return Err(AppError::BadRequest("Cannot kill PID <= 1".into()));
    }
    if pid == std::process::id() {
        return Err(AppError::BadRequest(
            "Cannot kill the Panelku server process itself".into(),
        ));
    }
    let raw_sig = body
        .and_then(|b| b.0.signal)
        .unwrap_or_else(|| "SIGTERM".into());
    let (flag, sig_name) = match raw_sig.trim().to_ascii_uppercase().as_str() {
        "SIGKILL" | "9" | "KILL" => ("-9", "SIGKILL"),
        "SIGHUP" | "1" | "HUP" => ("-1", "SIGHUP"),
        _ => ("-15", "SIGTERM"),
    };
    let pid_str = pid.to_string();
    let out = panelku_core::guard::run_safe_command("kill", &[flag, &pid_str], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Failed to send {sig_name} to process {pid}: {}",
            out.stderr
        )));
    }
    Ok(ok(
        json!({ "pid": pid, "signal": sig_name, "killed": true }),
        format!("Sent {sig_name} to process {pid}"),
    ))
}
