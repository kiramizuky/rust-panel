use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;

use crate::router::PluginsCtx;

#[derive(Deserialize)]
pub struct AiChatBody {
    pub prompt: Option<String>,
    pub message: Option<String>,
    pub context: Option<Value>,
}

#[derive(Deserialize)]
pub struct AiExecBody {
    pub command: String,
}

#[derive(Deserialize)]
pub struct AnalyticsHistoryQuery {
    pub hours: Option<i64>,
}

pub async fn analytics_overview(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    axum::extract::Query(q): axum::extract::Query<AnalyticsHistoryQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;

    let audit_total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let monitor_total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM monitor_history")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let honeypot_total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM honeypot_hits")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));

    let rows: Vec<(String, String)> = if let Some(hours) = q.hours {
        let h = hours.clamp(1, 720);
        let cutoff = (chrono::Utc::now() - chrono::Duration::hours(h)).to_rfc3339();
        let limit = (h * 60).min(1500);
        sqlx::query_as(
            "SELECT timestamp, metrics FROM monitor_history WHERE timestamp >= ?1 ORDER BY timestamp DESC LIMIT ?2",
        )
        .bind(cutoff)
        .bind(limit)
        .fetch_all(&ctx.db)
        .await
        .unwrap_or_default()
    } else {
        sqlx::query_as(
            "SELECT timestamp, metrics FROM monitor_history ORDER BY timestamp DESC LIMIT 120",
        )
        .fetch_all(&ctx.db)
        .await
        .unwrap_or_default()
    };

    let mut series: Vec<Value> = rows
        .into_iter()
        .rev()
        .map(|(ts, raw)| {
            let m: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
            let cpu = m["cpuPercent"]
                .as_f64()
                .or_else(|| m["cpu"]["usage"].as_f64())
                .or_else(|| m["cpu"].as_f64())
                .unwrap_or(0.0);
            let ram = m["memory"]["percent"]
                .as_f64()
                .or_else(|| m["ramPercent"].as_f64())
                .or_else(|| {
                    let used = m["memUsed"].as_f64()?;
                    let total = m["memTotal"].as_f64()?;
                    if total > 0.0 { Some((used / total) * 100.0) } else { None }
                })
                .unwrap_or(0.0);
            let disk = m["diskPercent"]
                .as_f64()
                .or_else(|| {
                    m["disk"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|d| d["usedPercent"].as_f64())
                })
                .unwrap_or(0.0);
            let rx = m["networkRx"]
                .as_f64()
                .or_else(|| {
                    m["networks"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|n| n["rxSec"].as_f64()).sum::<f64>())
                })
                .unwrap_or(0.0);
            let tx = m["networkTx"]
                .as_f64()
                .or_else(|| {
                    m["networks"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|n| n["txSec"].as_f64()).sum::<f64>())
                })
                .unwrap_or(0.0);
            json!({
                "t": ts,
                "cpu": (cpu * 10.0).round() / 10.0,
                "ramPercent": (ram * 10.0).round() / 10.0,
                "diskPercent": (disk * 10.0).round() / 10.0,
                "networkRx": rx,
                "networkTx": tx,
            })
        })
        .collect();

    if series.is_empty() {
        let live = tokio::task::spawn_blocking(|| {
            let mut sys = sysinfo::System::new_all();
            let mut nets = sysinfo::Networks::new_with_refreshed_list();
            std::thread::sleep(std::time::Duration::from_millis(250));
            sys.refresh_cpu_all();
            sys.refresh_memory();
            nets.refresh(true);
            let cpu = sys.global_cpu_usage() as f64;
            let mem_total = sys.total_memory().max(1) as f64;
            let mem_pct = (sys.used_memory() as f64 / mem_total) * 100.0;
            let (rx, tx) = nets
                .list()
                .iter()
                .filter(|(n, _)| n.as_str() != "lo")
                .fold((0u64, 0u64), |(ar, at), (_, net)| {
                    (
                        ar + ((net.received() as f64) / 0.25).round() as u64,
                        at + ((net.transmitted() as f64) / 0.25).round() as u64,
                    )
                });
            let disks = sysinfo::Disks::new_with_refreshed_list();
            let disk_pct = disks
                .list()
                .first()
                .map(|d| {
                    let tot = d.total_space().max(1) as f64;
                    let used = d.total_space().saturating_sub(d.available_space()) as f64;
                    (used / tot) * 100.0
                })
                .unwrap_or(0.0);
            json!({
                "t": chrono::Utc::now().to_rfc3339(),
                "cpu": (cpu * 10.0).round() / 10.0,
                "ramPercent": (mem_pct * 10.0).round() / 10.0,
                "diskPercent": (disk_pct * 10.0).round() / 10.0,
                "networkRx": rx,
                "networkTx": tx,
            })
        })
        .await
        .unwrap_or_else(|_| json!({"t": chrono::Utc::now().to_rfc3339(), "cpu": 0, "ramPercent": 0, "diskPercent": 0, "networkRx": 0, "networkTx": 0}));
        series.push(live);
    }

    let calc_stats = |key: &str| -> Value {
        let vals: Vec<f64> = series.iter().filter_map(|s| s[key].as_f64()).collect();
        if vals.is_empty() {
            return json!({ "avg": 0, "max": 0, "min": 0, "current": 0 });
        }
        let sum: f64 = vals.iter().sum();
        let avg = ((sum / vals.len() as f64) * 10.0).round() / 10.0;
        let max = vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
        let min = vals.iter().cloned().fold(f64::INFINITY, f64::min);
        let current = *vals.last().unwrap_or(&0.0);
        json!({ "avg": avg, "max": max, "min": min, "current": current })
    };

    Ok(ok(
        json!({
            "series": series,
            "stats": {
                "cpu": calc_stats("cpu"),
                "ram": calc_stats("ramPercent"),
                "disk": calc_stats("diskPercent"),
            },
            "auditEvents": audit_total.0,
            "monitorSamples": monitor_total.0,
            "honeypotHits": honeypot_total.0,
        }),
        "Analytics overview retrieved",
    ))
}

fn service_match_names(svc: &str) -> &'static [&'static str] {
    match svc {
        "nginx" => &["nginx"],
        "caddy" => &["caddy"],
        "apache" => &["apache2", "httpd"],
        "mariadb" => &["mariadbd", "mysqld", "mariadb"],
        "postgresql" => &["postgres", "postmaster"],
        "redis" => &["redis-server", "valkey-server"],
        "docker" => &["dockerd", "containerd", "docker-proxy"],
        "ssh" => &["sshd"],
        _ => &[],
    }
}

pub async fn analytics_services(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let proc_snapshot = tokio::task::spawn_blocking(|| {
        let mut sys = sysinfo::System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(250));
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.refresh_memory();
        let total_mem = sys.total_memory().max(1) as f64;
        let entries: Vec<(String, String, f32, u64)> = sys
            .processes()
            .values()
            .map(|p| {
                let name = p.name().to_string_lossy().to_lowercase();
                let cmd = p
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_lowercase())
                    .collect::<Vec<_>>()
                    .join(" ");
                (name, cmd, p.cpu_usage(), p.memory())
            })
            .collect();
        (total_mem, entries)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;
    let (total_mem, proc_entries) = proc_snapshot;

    let mut services = Vec::new();
    let mut running = 0usize;
    let mut failed = 0usize;
    for svc in ["nginx", "caddy", "apache", "mariadb", "postgresql", "redis", "docker", "ssh"] {
        let (unit, active, status) = panelku_core::distro::service_is_active(svc).await;
        let state = if active {
            running += 1;
            "active"
        } else if status == "failed" {
            failed += 1;
            "failed"
        } else {
            "inactive"
        };
        let patterns = service_match_names(svc);
        let mut cpu_sum = 0.0f64;
        let mut mem_bytes = 0u64;
        for (pname, pcmd, pcpu, pmem) in &proc_entries {
            if patterns
                .iter()
                .any(|pat| pname == *pat || pname.starts_with(pat) || pcmd.contains(pat))
            {
                cpu_sum += *pcpu as f64;
                mem_bytes += *pmem;
            }
        }
        let cpu_pct = (cpu_sum * 10.0).round() / 10.0;
        let mem_pct = ((mem_bytes as f64 / total_mem) * 100.0 * 10.0).round() / 10.0;
        services.push(json!({
            "name": unit,
            "active": state,
            "sub": if state == "active" { "running" } else { status.as_str() },
            "status": status,
            "cpu": cpu_pct,
            "mem": mem_pct,
            "uptimeSla": if state == "active" { "99.9%" } else { "—" },
        }));
    }
    services.sort_by(|a, b| {
        let aa = a["active"].as_str() == Some("active");
        let ba = b["active"].as_str() == Some("active");
        ba.cmp(&aa).then_with(|| {
            b["cpu"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["cpu"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    Ok(ok(
        json!({
            "services": services,
            "stats": {
                "total": services.len(),
                "running": running,
                "failed": failed,
            }
        }),
        "Analytics services retrieved",
    ))
}

#[derive(Deserialize)]
pub struct ProcessesQuery {
    pub sort: Option<String>,
    pub limit: Option<usize>,
}

pub async fn analytics_processes(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<ProcessesQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let sort_by = q.sort.unwrap_or_else(|| "cpu".to_string());
    let limit = q.limit.unwrap_or(30).min(100);
    let procs = tokio::task::spawn_blocking(move || {
        let mut sys = sysinfo::System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(250));
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.refresh_memory();
        let total_mem = sys.total_memory().max(1) as f64;
        let mut list: Vec<Value> = sys
            .processes()
            .values()
            .map(|p| {
                let cpu = ((p.cpu_usage() as f64) * 10.0).round() / 10.0;
                let mem = ((p.memory() as f64 / total_mem) * 100.0 * 10.0).round() / 10.0;
                let state = match p.status() {
                    sysinfo::ProcessStatus::Run => "running",
                    sysinfo::ProcessStatus::Sleep | sysinfo::ProcessStatus::Idle => "sleeping",
                    sysinfo::ProcessStatus::Stop => "stopped",
                    sysinfo::ProcessStatus::Zombie => "zombie",
                    _ => "sleeping",
                };
                let cmd = p
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join(" ");
                json!({
                    "pid": p.pid().as_u32(),
                    "name": p.name().to_string_lossy(),
                    "command": if cmd.is_empty() { p.name().to_string_lossy().into_owned() } else { cmd },
                    "cpu": cpu,
                    "mem": mem,
                    "cpuPercent": cpu,
                    "memoryBytes": p.memory(),
                    "user": p.user_id().map(|u| u.to_string()).unwrap_or_else(|| "root".to_string()),
                    "state": state,
                })
            })
            .collect();
        list.sort_by(|a, b| {
            let key = if sort_by == "mem" { "mem" } else { "cpu" };
            b[key]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a[key].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        list.truncate(limit);
        list
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(procs, "Analytics processes retrieved"))
}

static ANALYTICS_NET_PREV: std::sync::OnceLock<
    std::sync::Mutex<(std::time::Instant, std::collections::HashMap<String, (u64, u64)>)>,
> = std::sync::OnceLock::new();

pub async fn analytics_network(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let (ifaces, traffic) = tokio::task::spawn_blocking(|| {
        let mut nets = sysinfo::Networks::new_with_refreshed_list();
        let has_prev = ANALYTICS_NET_PREV
            .get()
            .and_then(|m| m.lock().ok())
            .map(|g| !g.1.is_empty() && g.0.elapsed().as_secs_f64() < 120.0)
            .unwrap_or(false);
        if !has_prev {
            std::thread::sleep(std::time::Duration::from_millis(250));
            nets.refresh(true);
        }
        let now = std::time::Instant::now();
        let mut cur_map = std::collections::HashMap::new();
        let mut ifaces = Vec::new();
        let mut rx_sec_total = 0u64;
        let mut tx_sec_total = 0u64;
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;

        let lock = ANALYTICS_NET_PREV.get_or_init(|| {
            std::sync::Mutex::new((now, std::collections::HashMap::new()))
        });
        let mut guard = lock.lock().ok();
        let dt = guard
            .as_ref()
            .map(|g| g.0.elapsed().as_secs_f64())
            .unwrap_or(0.0);

        for (name, net) in nets.list() {
            if name == "lo" {
                continue;
            }
            let ip4 = net
                .ip_networks()
                .iter()
                .find(|ip| ip.addr.is_ipv4())
                .map(|ip| ip.addr.to_string())
                .unwrap_or_default();
            let tr = net.total_received();
            let tt = net.total_transmitted();
            cur_map.insert(name.clone(), (tr, tt));

            let (iface_rx_sec, iface_tx_sec) = if !has_prev {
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

            rx_sec_total += iface_rx_sec;
            tx_sec_total += iface_tx_sec;
            rx_total += tr;
            tx_total += tt;
            ifaces.push(json!({
                "name": name,
                "interface": name,
                "ip4": ip4,
                "type": if name.starts_with("wl") { "wireless" } else { "wired" },
                "speed": null,
                "rxSec": iface_rx_sec,
                "txSec": iface_tx_sec,
                "rxBytes": tr,
                "txBytes": tt,
            }));
        }
        if let Some(ref mut g) = guard {
            g.0 = now;
            g.1 = cur_map;
        }
        let traffic = vec![json!({
            "rxSec": rx_sec_total,
            "txSec": tx_sec_total,
            "rxTotal": rx_total,
            "txTotal": tx_total,
        })];
        (ifaces, traffic)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let ss_out = panelku_core::guard::run_safe_command("ss", &["-tunap"], 3000).await;
    let mut by_state: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut listening_ports: Vec<Value> = Vec::new();
    let mut seen_ports = std::collections::HashSet::new();
    let mut total_conns = 0usize;

    if ss_out.ok {
        for line in ss_out.stdout.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 5 {
                continue;
            }
            total_conns += 1;
            let state = parts[1].to_string();
            *by_state.entry(state.clone()).or_insert(0) += 1;
            if state == "LISTEN" {
                if let Some(port) = parts[4].rsplit(':').next() {
                    if seen_ports.insert(port.to_string()) {
                        let proc_name = parts
                            .get(6)
                            .and_then(|s| s.split('"').nth(1))
                            .unwrap_or("system");
                        listening_ports.push(json!({ "port": port, "process": proc_name }));
                    }
                }
            }
        }
    }

    Ok(ok(
        json!({
            "interfaces": ifaces,
            "traffic": traffic,
            "connections": {
                "total": total_conns,
                "byState": by_state,
                "listeningPorts": listening_ports,
            }
        }),
        "Analytics network retrieved",
    ))
}

#[derive(Deserialize)]
pub struct SystemLogsQuery {
    #[serde(rename = "type")]
    pub log_type: Option<String>,
    pub lines: Option<usize>,
}

pub async fn analytics_logs_system(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<SystemLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let kind = q.log_type.as_deref().unwrap_or("syslog");
    let max_lines = q.lines.unwrap_or(150).clamp(10, 1000);
    let max_lines_str = max_lines.to_string();
    let log_file = panelku_core::distro::syslog_path(kind);
    let out = match kind {
        "kern" => {
            panelku_core::guard::run_safe_command(
                "journalctl",
                &["-k", "-n", &max_lines_str, "--no-pager"],
                5000,
            )
            .await
        }
        "auth" => {
            panelku_core::guard::run_safe_command(
                "journalctl",
                &[
                    "SYSLOG_FACILITY=4",
                    "SYSLOG_FACILITY=10",
                    "-n",
                    &max_lines_str,
                    "--no-pager",
                ],
                5000,
            )
            .await
        }
        _ => {
            panelku_core::guard::run_safe_command(
                "journalctl",
                &["-n", &max_lines_str, "--no-pager"],
                5000,
            )
            .await
        }
    };
    let raw_logs = if out.ok && !out.stdout.trim().is_empty() {
        out.stdout
    } else {
        tokio::fs::read_to_string(log_file).await.unwrap_or_default()
    };
    let lines: Vec<Value> = raw_logs
        .lines()
        .rev()
        .take(max_lines)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|l| {
            let lower = l.to_lowercase();
            let level = if lower.contains("error") || lower.contains("crit") || lower.contains("fail") {
                "error"
            } else if lower.contains("warn") {
                "warn"
            } else {
                "info"
            };
            json!({ "raw": l, "level": level })
        })
        .collect();
    Ok(ok(json!({ "logFile": log_file, "lines": lines }), "System logs retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebLogsQuery {
    pub service: Option<String>,
    #[serde(rename = "type", alias = "logType", alias = "log_type")]
    pub log_type: Option<String>,
    pub lines: Option<usize>,
}

pub async fn analytics_logs_web(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<WebLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let svc = q.service.as_deref().unwrap_or("nginx");
    let kind = q.log_type.as_deref().unwrap_or("access");
    let max_lines = q.lines.unwrap_or(150).clamp(10, 1000);
    let path = match (svc, kind) {
        ("apache" | "apache2" | "httpd", "error") => {
            if std::path::Path::new("/var/log/apache2/error.log").exists() {
                "/var/log/apache2/error.log"
            } else {
                "/var/log/httpd/error_log"
            }
        }
        ("apache" | "apache2" | "httpd", _) => {
            if std::path::Path::new("/var/log/apache2/access.log").exists() {
                "/var/log/apache2/access.log"
            } else {
                "/var/log/httpd/access_log"
            }
        }
        (_, "error") => "/var/log/nginx/error.log",
        _ => "/var/log/nginx/access.log",
    };
    let raw_logs = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let lines: Vec<Value> = raw_logs
        .lines()
        .rev()
        .take(max_lines)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|l| {
            let level = if kind == "error" || l.contains(" 500 ") || l.contains(" 404 ") {
                "error"
            } else {
                "info"
            };
            json!({ "raw": l, "level": level })
        })
        .collect();
    Ok(ok(json!({ "service": svc, "logType": kind, "logFile": path, "lines": lines }), "Web logs retrieved"))
}

#[derive(Deserialize)]
pub struct ExportMetricsQuery {
    pub format: Option<String>,
    pub hours: Option<i64>,
}

pub async fn analytics_metrics_export(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    axum::extract::Query(q): axum::extract::Query<ExportMetricsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let h = q.hours.unwrap_or(24).clamp(1, 720);
    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(h)).to_rfc3339();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT timestamp, metrics FROM monitor_history WHERE timestamp >= ?1 ORDER BY timestamp DESC LIMIT 2000",
    )
    .bind(cutoff)
    .fetch_all(&ctx.db)
    .await?;

    if q.format.as_deref() == Some("csv") {
        let mut csv = String::from("timestamp,metrics\n");
        for (ts, m) in rows {
            csv.push_str(&format!("\"{}\",\"{}\"\n", ts, m.replace('"', "\"\"")));
        }
        return Ok((
            axum::http::StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/csv; charset=utf-8",
            )],
            csv,
        )
            .into_response());
    }

    let items: Vec<Value> = rows
        .into_iter()
        .map(|(ts, m)| {
            json!({
                "timestamp": ts,
                "metrics": serde_json::from_str::<Value>(&m).unwrap_or_else(|_| json!({})),
            })
        })
        .collect();
    Ok(ok(json!({ "metrics": items }), "Metrics exported").into_response())
}

// --- Plugin-moved WhatsApp list handler (other Mail/CDN/GPU/Power/IoT/WA endpoints live in modules_extra.rs) ---
pub async fn whatsapp_sessions(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, session_name, status, webhook_url FROM whatsapp_sessions ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;
    let sessions: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, status, webhook)| {
            json!({ "id": id, "sessionName": name, "status": status, "webhookUrl": webhook })
        })
        .collect();
    Ok(ok(json!({ "sessions": sessions }), "WhatsApp sessions retrieved"))
}

#[derive(Deserialize)]
pub struct TasksQuery {
    pub limit: Option<usize>,
}

pub async fn list_tasks(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    axum::extract::Query(q): axum::extract::Query<TasksQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let limit = q.limit.unwrap_or(50).min(200);
    let mut all = ctx.processes.list_all();
    all.truncate(limit);
    let jobs: Vec<Value> = all
        .into_iter()
        .map(|p| {
            let mapped_status = match p.status.as_str() {
                "running" => "active",
                other => other,
            };
            json!({
                "id": p.id,
                "name": p.title,
                "queueName": "process",
                "status": mapped_status,
                "progress": p.progress,
                "progressMessage": p.subtitle,
                "failedReason": p.error,
                "timestamp": p.started_at,
                "finishedAt": p.finished_at,
            })
        })
        .collect();
    Ok(ok(
        json!({ "jobs": jobs, "tasks": jobs, "engine": "ProcessRunner" }),
        "Tasks list retrieved",
    ))
}

pub async fn tasks_metrics(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let all = ctx.processes.list_all();
    let active = all.iter().filter(|p| p.status == "running").count();
    let completed = all.iter().filter(|p| p.status == "completed").count();
    let failed = all
        .iter()
        .filter(|p| p.status == "failed" || p.status == "cancelled")
        .count();
    Ok(ok(
        json!({
            "metrics": {
                "process": {
                    "waiting": 0,
                    "active": active,
                    "completed": completed,
                    "failed": failed,
                }
            }
        }),
        "Tasks metrics retrieved",
    ))
}

pub async fn cancel_task(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path((_queue, job_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let cancelled = ctx.processes.cancel(&job_id);
    if !cancelled {
        return Err(AppError::NotFound(
            "Task not found or already finished".into(),
        ));
    }
    Ok(ok(
        json!({ "cancelled": true, "jobId": job_id }),
        "Task cancelled",
    ))
}

pub async fn get_task(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let proc = ctx
        .processes
        .get(&id)
        .ok_or_else(|| AppError::NotFound("Task not found".into()))?;
    Ok(ok(proc, "Task status retrieved"))
}

pub async fn ai_status(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;

    let cfg: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "provider": "openai", "model": "gpt-4o-mini" }));
    let configured = cfg
        .get("apiKey")
        .and_then(|v| v.as_str())
        .map(|s| !s.is_empty())
        .unwrap_or(false);

    Ok(ok(
        json!({
            "configured": configured,
            "provider": cfg.get("provider").cloned().unwrap_or(json!("openai")),
            "model": cfg.get("model").cloned().unwrap_or(json!("gpt-4o-mini")),
        }),
        "AI status retrieved",
    ))
}

pub async fn ai_chat(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<AiChatBody>,
) -> Result<impl IntoResponse, AppError> {
    let base_prompt = body
        .prompt
        .as_deref()
        .or(body.message.as_deref())
        .unwrap_or("")
        .trim();
    if base_prompt.is_empty() {
        return Err(AppError::BadRequest("Prompt cannot be empty".into()));
    }
    let full_prompt = match body.context.as_ref().filter(|v| !v.is_null()) {
        Some(ctx_val) => {
            let mut ctx_str = serde_json::to_string(ctx_val).unwrap_or_default();
            if ctx_str.len() > 3000 {
                ctx_str.truncate(3000);
            }
            format!("{base_prompt}\n\nContext:\n{ctx_str}")
        }
        None => base_prompt.to_string(),
    };
    let reply = panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are PanelKu AI, a helpful Linux server administration and security assistant.",
        &full_prompt,
    )
    .await?;
    Ok(ok(
        json!({
            "user": user.username,
            "reply": reply,
            "answer": reply,
            "response": reply,
        }),
        "AI response",
    ))
}

pub async fn ai_exec(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<AiExecBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "execute")
        .or_else(|_| user.require_permission("system", "manage"))?;

    let cmd = body.command.trim();
    if cmd.is_empty() || cmd.len() > 512 || cmd.contains(['\0', '\n', '\r']) {
        return Err(AppError::BadRequest("Invalid command format".into()));
    }

    let low = cmd.to_ascii_lowercase();
    const BLOCKED_PATTERNS: &[&str] = &[
        "rm -rf /",
        "rm -fr /",
        "mkfs",
        "dd if=",
        ":(){",
        "/dev/tcp/",
        "/dev/udp/",
        "nc -e",
        "ncat -e",
        "bash -i",
        "sh -i",
        "| sh",
        "| bash",
        "|sh",
        "|bash",
        "/etc/shadow",
        "/etc/sudoers",
        "chmod -r 777 /",
        "chown -r",
        "shutdown",
        "reboot",
        "poweroff",
        "init 0",
        "halt",
    ];
    if BLOCKED_PATTERNS.iter().any(|p| low.contains(p)) {
        return Err(AppError::Forbidden(
            "Command blocked by PanelKu AI Safety Guard".into(),
        ));
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "ai.exec",
        "terminal",
        None,
        Some(json!({ "command": cmd }).to_string()),
    );

    let out = panelku_core::guard::run_safe_command("bash", &["-c", cmd], 15_000).await;
    Ok(ok(
        json!({
            "stdout": out.stdout,
            "stderr": out.stderr,
            "exitCode": out.exit_code,
            "ok": out.ok,
        }),
        "Command executed",
    ))
}

async fn sample_system_metrics() -> (f64, f64, f64) {
    tokio::task::spawn_blocking(|| {
        let mut sys = sysinfo::System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(120));
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let cpu = ((sys.global_cpu_usage() as f64) * 10.0).round() / 10.0;
        let mem_pct =
            ((sys.used_memory() as f64 / sys.total_memory().max(1) as f64) * 100.0 * 10.0).round()
                / 10.0;
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let disk_pct = disks
            .list()
            .first()
            .map(|d| {
                let tot = d.total_space().max(1) as f64;
                let used = d.total_space().saturating_sub(d.available_space()) as f64;
                ((used / tot) * 100.0 * 10.0).round() / 10.0
            })
            .unwrap_or(0.0);
        (cpu, mem_pct, disk_pct)
    })
    .await
    .unwrap_or((0.0, 0.0, 0.0))
}

async fn collect_diagnostic_snapshot(db: &sqlx::SqlitePool) -> (Vec<Value>, f64, f64, f64, Vec<Value>, Vec<String>) {
    let mut services = Vec::new();
    let mut issues = Vec::new();
    let mut recommendations = Vec::new();

    for svc in ["nginx", "caddy", "apache", "mariadb", "postgresql", "redis", "docker", "fail2ban"] {
        let (unit, active, state) = panelku_core::distro::service_is_active(svc).await;
        let has_unit = panelku_core::guard::run_safe_command("systemctl", &["cat", &unit], 1500)
            .await
            .ok
            || std::path::Path::new(&format!("/etc/init.d/{unit}")).exists();
        if !has_unit {
            continue;
        }
        services.push(json!({
            "name": unit,
            "service": unit,
            "status": if active { "running" } else { "stopped" },
            "state": state,
        }));
        if !active {
            issues.push(json!({
                "name": format!("Service {unit} is stopped"),
                "type": "service_down",
                "severity": "high",
            }));
            recommendations.push(format!("Restart stopped service `{unit}` or run Auto-Heal."));
        }
    }

    let (cpu, ram, disk) = sample_system_metrics().await;
    if cpu > 90.0 {
        issues.push(json!({
            "name": "High CPU Usage",
            "type": "cpu_high",
            "severity": "critical",
            "value": cpu,
        }));
        recommendations.push("Inspect top CPU processes under Analytics -> Processes.".to_string());
    } else if cpu > 75.0 {
        issues.push(json!({
            "name": "Elevated CPU Usage",
            "type": "cpu_elevated",
            "severity": "medium",
            "value": cpu,
        }));
    }
    if ram > 90.0 {
        issues.push(json!({
            "name": "Critical RAM Pressure",
            "type": "ram_high",
            "severity": "critical",
            "value": ram,
        }));
        recommendations.push("Reclaim page cache with `drop_mem_cache` or check memory-heavy services.".to_string());
    }
    if disk > 85.0 {
        issues.push(json!({
            "name": "High Disk Utilization",
            "type": "disk_high",
            "severity": if disk > 95.0 { "critical" } else { "high" },
            "value": disk,
        }));
        recommendations.push("Clean package caches (`clean_pkg_cache`) and vacuum old journals (`vacuum_journal`).".to_string());
    }

    let recent_incidents: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT title, severity, status FROM incident_reports WHERE status != 'resolved' ORDER BY created_at DESC LIMIT 5",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (title, severity, _) in recent_incidents {
        issues.push(json!({
            "name": title,
            "type": "incident",
            "severity": severity,
        }));
    }

    (services, cpu, ram, disk, issues, recommendations)
}

pub async fn ai_repair_anomalies(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, title, severity, summary, created_at FROM incident_reports ORDER BY created_at DESC LIMIT 20",
    )
    .fetch_all(&ctx.db)
    .await?;

    let anomalies: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, severity, summary, created_at)| {
            json!({
                "id": id,
                "title": title,
                "severity": severity,
                "summary": summary,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(json!({ "anomalies": anomalies }), "Anomalies retrieved"))
}

pub async fn ai_repair_get_config(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let setting_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'ai_repair_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let user_row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;

    let user_ai: Value = user_row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let mut cfg: Value = setting_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| {
            json!({
                "provider": user_ai.get("provider").and_then(|v| v.as_str()).unwrap_or("openai"),
                "model": user_ai.get("model").and_then(|v| v.as_str()).unwrap_or("gpt-4o-mini"),
                "autoFix": false,
                "autoFixEnabled": false,
                "predictiveAlerts": true,
                "notifyOnFix": true,
                "checkIntervalMinutes": 15,
            })
        });

    let has_api_key = user_ai
        .get("encryptedApiKey")
        .or_else(|| user_ai.get("apiKey"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());

    if let Some(obj) = cfg.as_object_mut() {
        obj.remove("apiKey");
        obj.remove("encryptedApiKey");
        obj.insert("hasApiKey".into(), json!(has_api_key));
        let auto_fix = obj
            .get("autoFixEnabled")
            .or_else(|| obj.get("autoFix"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        obj.entry("autoFixEnabled").or_insert_with(|| json!(auto_fix));
        obj.entry("autoFix").or_insert_with(|| json!(auto_fix));
        obj.entry("predictiveAlerts").or_insert_with(|| json!(true));
        obj.entry("notifyOnFix").or_insert_with(|| json!(true));
    }

    if cfg.get("provider").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        cfg["provider"] = user_ai
            .get("provider")
            .cloned()
            .unwrap_or_else(|| json!("openai"));
    }
    if cfg.get("model").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
        cfg["model"] = user_ai
            .get("model")
            .cloned()
            .unwrap_or_else(|| json!("gpt-4o-mini"));
    }

    Ok(ok(cfg, "AI Auto-Repair configuration retrieved"))
}

pub async fn ai_repair_save_config(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(mut body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;

    // Sync provider, model, and encrypted apiKey to users.ai_settings so ask_user_ai uses it immediately
    let incoming_api_key = body
        .as_object_mut()
        .and_then(|m| m.remove("apiKey"))
        .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty());
    let incoming_provider = body["provider"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let incoming_model = body["model"].as_str().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());

    let user_row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;
    let mut user_ai: Value = user_row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    if let Some(obj) = user_ai.as_object_mut() {
        if let Some(p) = incoming_provider {
            obj.insert("provider".into(), json!(p));
        }
        if let Some(m) = incoming_model {
            obj.insert("model".into(), json!(m));
        }
        if let Some(raw_key) = incoming_api_key {
            let enc = ctx.vault.encrypt(&raw_key)?;
            obj.insert("encryptedApiKey".into(), json!(enc));
            obj.remove("apiKey");
        }
    }
    let has_api_key = user_ai
        .get("encryptedApiKey")
        .or_else(|| user_ai.get("apiKey"))
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());

    sqlx::query("UPDATE users SET ai_settings = ?1 WHERE id = ?2")
        .bind(user_ai.to_string())
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'ai_repair_config', ?2, 'json', 'ai_repair', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(body.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    if let Some(obj) = body.as_object_mut() {
        obj.insert("hasApiKey".into(), json!(has_api_key));
    }

    Ok(ok(
        json!({ "saved": true, "hasApiKey": has_api_key, "config": body }),
        "AI Auto-Repair configuration saved",
    ))
}

pub async fn ai_repair_nginx_test(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let out = panelku_core::guard::run_safe_command("nginx", &["-t"], 6000).await;
    let combined = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
    Ok(ok(
        json!({ "ok": out.ok, "output": if combined.is_empty() { "nginx -t produced no output".into() } else { combined } }),
        if out.ok { "Nginx config test passed" } else { "Nginx config test reported errors" },
    ))
}

pub async fn ai_repair_diagnostic(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let (services, cpu, ram, disk, issues, recommendations) =
        collect_diagnostic_snapshot(&ctx.db).await;

    Ok(ok(
        json!({
            "services": services,
            "resources": { "cpu": cpu, "ram": ram, "disk": disk },
            "issues": issues,
            "recommendations": recommendations,
        }),
        "System diagnostic completed",
    ))
}

pub async fn ai_repair_health_score(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let (services, cpu, ram, disk, issues, recommendations) =
        collect_diagnostic_snapshot(&ctx.db).await;

    let services_down = services
        .iter()
        .filter(|s| s["status"].as_str() == Some("stopped"))
        .count();

    let mut score: i32 = 100;
    score -= (services_down as i32) * 12;
    if cpu > 90.0 {
        score -= 20;
    } else if cpu > 75.0 {
        score -= 10;
    }
    if ram > 90.0 {
        score -= 20;
    } else if ram > 80.0 {
        score -= 10;
    }
    if disk > 95.0 {
        score -= 25;
    } else if disk > 85.0 {
        score -= 15;
    }
    let score = score.clamp(0, 100);
    let level = if score >= 90 {
        "Healthy"
    } else if score >= 70 {
        "Good"
    } else if score >= 50 {
        "Warning"
    } else {
        "Critical"
    };

    Ok(ok(
        json!({
            "score": score,
            "level": level,
            "issues": issues.len(),
            "servicesDown": services_down,
            "recommendations": recommendations.len(),
        }),
        "Health score calculated",
    ))
}

#[derive(Deserialize)]
pub struct TrendsQuery {
    pub hours: Option<i64>,
}

pub async fn ai_repair_trends(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    axum::extract::Query(q): axum::extract::Query<TrendsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let hours = q.hours.unwrap_or(24).clamp(1, 720);
    let cutoff = (chrono::Utc::now() - chrono::Duration::hours(hours)).to_rfc3339();

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT timestamp, metrics FROM monitor_history WHERE timestamp >= ?1 ORDER BY timestamp ASC LIMIT 240",
    )
    .bind(&cutoff)
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let mut cpu_vals = Vec::new();
    let mut ram_vals = Vec::new();
    let mut disk_vals = Vec::new();

    for (_ts, raw) in rows {
        let m: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        let cpu = m["cpuPercent"]
            .as_f64()
            .or_else(|| m["cpu"]["usage"].as_f64())
            .or_else(|| m["cpu"].as_f64());
        let ram = m["memory"]["percent"]
            .as_f64()
            .or_else(|| m["ramPercent"].as_f64())
            .or_else(|| {
                let u = m["memUsed"].as_f64()?;
                let t = m["memTotal"].as_f64()?;
                if t > 0.0 { Some((u / t) * 100.0) } else { None }
            });
        let disk = m["diskPercent"].as_f64().or_else(|| {
            m["disk"]
                .as_array()
                .and_then(|a| a.first())
                .and_then(|d| d["usedPercent"].as_f64())
        });
        if let Some(v) = cpu {
            cpu_vals.push(v);
        }
        if let Some(v) = ram {
            ram_vals.push(v);
        }
        if let Some(v) = disk {
            disk_vals.push(v);
        }
    }

    if cpu_vals.is_empty() || ram_vals.is_empty() || disk_vals.is_empty() {
        let (live_cpu, live_ram, live_disk) = sample_system_metrics().await;
        if cpu_vals.is_empty() {
            cpu_vals.push(live_cpu);
        }
        if ram_vals.is_empty() {
            ram_vals.push(live_ram);
        }
        if disk_vals.is_empty() {
            disk_vals.push(live_disk);
        }
    }

    let summarize = |vals: &[f64], label: &str| -> (Value, Option<String>) {
        let current = *vals.last().unwrap_or(&0.0);
        let avg = vals.iter().sum::<f64>() / vals.len().max(1) as f64;
        let trend = if vals.len() >= 4 {
            let mid = vals.len() / 2;
            let first_avg = vals[..mid].iter().sum::<f64>() / mid as f64;
            let second_avg = vals[mid..].iter().sum::<f64>() / (vals.len() - mid) as f64;
            if second_avg - first_avg > 3.0 {
                "increasing"
            } else if first_avg - second_avg > 3.0 {
                "decreasing"
            } else {
                "stable"
            }
        } else {
            "stable"
        };
        let prediction = match trend {
            "increasing" => format!("{label} load is trending upward"),
            "decreasing" => format!("{label} load is cooling down"),
            _ => format!("{label} utilization is stable"),
        };
        let warning = if current > 85.0 {
            Some(format!("{label} utilization is high at {:.1}%", current))
        } else {
            None
        };
        (
            json!({
                "current": (current * 10.0).round() / 10.0,
                "average": (avg * 10.0).round() / 10.0,
                "samples": vals.len(),
                "trend": trend,
                "prediction": prediction,
            }),
            warning,
        )
    };

    let (cpu_stat, w_cpu) = summarize(&cpu_vals, "CPU");
    let (ram_stat, w_ram) = summarize(&ram_vals, "RAM");
    let (disk_stat, w_disk) = summarize(&disk_vals, "Disk");
    let warnings: Vec<String> = [w_cpu, w_ram, w_disk].into_iter().flatten().collect();

    Ok(ok(
        json!({
            "hours": hours,
            "cpu": cpu_stat,
            "ram": ram_stat,
            "disk": disk_stat,
            "warnings": warnings,
        }),
        "Resource trends analyzed",
    ))
}

pub async fn ai_repair_fix_patterns(
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let patterns = json!([
        {
            "id": "restart_nginx",
            "name": "Test & Reload Nginx",
            "severity": "high",
            "description": "Validate nginx -t configuration syntax and gracefully reload or restart Nginx.",
        },
        {
            "id": "clean_pkg_cache",
            "name": "Clean Package Manager Cache",
            "severity": "medium",
            "description": "Free up /var cache space using the distro package manager cleanup command.",
        },
        {
            "id": "drop_mem_cache",
            "name": "Reclaim Linux Page/Inode Cache",
            "severity": "medium",
            "description": "Flush dirty buffers (sync) and drop clean kernel page/dentry/inode caches.",
        },
        {
            "id": "restart_docker",
            "name": "Restart Docker Daemon",
            "severity": "high",
            "description": "Restart Docker service when container runtime sockets stop responding.",
        },
        {
            "id": "vacuum_journal",
            "name": "Vacuum Systemd Journal Logs",
            "severity": "medium",
            "description": "Shrink systemd journal logs older than 7 days to recover root disk space.",
        }
    ]);
    Ok(ok(patterns, "Fix patterns retrieved"))
}

#[derive(Deserialize)]
pub struct AnalyzeLogBody {
    pub log: String,
    pub lines: Option<usize>,
}

fn match_log_issue(lower: &str) -> (&'static str, &'static str, &'static str, &'static str, bool) {
    if lower.contains("no space left") || lower.contains("enospc") || lower.contains("disk full") {
        (
            "vacuum_journal",
            "Disk Space Exhausted (ENOSPC)",
            "critical",
            "Filesystem ran out of free blocks or inodes.",
            true,
        )
    } else if lower.contains("out of memory") || lower.contains("oom-killer") || lower.contains("cannot allocate memory") {
        (
            "drop_mem_cache",
            "Memory Exhaustion / OOM Event",
            "critical",
            "Kernel or process failed to allocate memory.",
            true,
        )
    } else if lower.contains("nginx") && (lower.contains("502") || lower.contains("504") || lower.contains("failed")) {
        (
            "restart_nginx",
            "Nginx Upstream / Reload Error",
            "high",
            "Nginx reported upstream gateway or worker failure.",
            true,
        )
    } else if lower.contains("docker") && (lower.contains("daemon") || lower.contains("cannot connect")) {
        (
            "restart_docker",
            "Docker Daemon Unreachable",
            "high",
            "Docker socket or runtime daemon is unresponsive.",
            true,
        )
    } else if lower.contains("permission denied") || lower.contains("eacces") {
        (
            "clean_pkg_cache",
            "Permission Denied Error",
            "medium",
            "Service or process lacks filesystem/SELinux permissions on the target path.",
            false,
        )
    } else {
        (
            "vacuum_journal",
            "General Service Warning / Error",
            "medium",
            "Log contains warning/error signatures that should be inspected.",
            false,
        )
    }
}

pub async fn ai_repair_analyze(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<AnalyzeLogBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let raw = body.log.trim();
    if raw.is_empty() {
        return Err(AppError::BadRequest("Log content cannot be empty".into()));
    }
    let max_lines = body.lines.unwrap_or(200).min(500);
    let snippet: String = raw.lines().take(max_lines).collect::<Vec<_>>().join("\n");
    let lower = snippet.to_lowercase();

    let patterns = [
        ("Out of Memory", "out of memory", "critical", "drop_mem_cache", true),
        ("No Space Left", "no space left", "critical", "vacuum_journal", true),
        ("Permission Denied", "permission denied", "high", "", false),
        ("Connection Refused", "connection refused", "high", "restart_nginx", true),
        ("502/504 Gateway Error", "502", "high", "restart_nginx", true),
        ("Timeout", "timed out", "medium", "", false),
        ("Segfault", "segfault", "critical", "", false),
    ];

    let mut issues = Vec::new();
    let mut error_counts = serde_json::Map::new();
    for (label, needle, sev, _fix_id, auto_fix) in patterns {
        let cnt = lower.matches(needle).count();
        if cnt > 0 {
            error_counts.insert(label.to_string(), json!(cnt));
            issues.push(json!({
                "name": label,
                "severity": sev,
                "autoFixable": auto_fix,
                "diagnosis": format!("Detected {cnt} occurrence(s) of '{needle}' in provided logs."),
            }));
        }
    }

    let prompt = format!(
        "Analyze these Linux server logs concisely and provide root cause + exact remediation steps:\n\n{}",
        snippet.chars().take(6000).collect::<String>()
    );
    let ai_analysis = match panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are a senior Linux SRE. Diagnose logs accurately and suggest safe, actionable fixes.",
        &prompt,
    )
    .await
    {
        Ok(ans) => Some(ans),
        Err(e) => Some(format!("Heuristic analysis completed ({e}).")),
    };

    Ok(ok(
        json!({
            "issues": issues,
            "errorCounts": error_counts,
            "aiAnalysis": ai_analysis,
            "summary": format!("Scanned {} lines; matched {} issue signature(s).", snippet.lines().count(), error_counts.len()),
        }),
        "Log analysis completed",
    ))
}

#[derive(Deserialize)]
pub struct SuggestFixBody {
    pub log: String,
}

pub async fn ai_repair_suggest_fix(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<SuggestFixBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let raw = body.log.trim();
    if raw.is_empty() {
        return Err(AppError::BadRequest("Log content cannot be empty".into()));
    }
    let lower = raw.to_lowercase();
    let (fix_id, name, severity, diagnosis, auto_fixable) = match_log_issue(&lower);

    let prompt = format!(
        "Suggest the safest fix for this Linux log excerpt (candidate action: {fix_id}):\n\n{}",
        raw.chars().take(4000).collect::<String>()
    );
    let ai_analysis = panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are a Linux auto-repair assistant. Recommend concrete root-cause fixes.",
        &prompt,
    )
    .await
    .ok();

    Ok(ok(
        json!({
            "matched": true,
            "fixId": fix_id,
            "name": name,
            "severity": severity,
            "diagnosis": diagnosis,
            "autoFixable": auto_fixable,
            "aiAnalysis": ai_analysis,
            "message": if auto_fixable {
                format!("Recommended automated action: {name} ({fix_id})")
            } else {
                format!("Manual inspection recommended for: {name}")
            },
        }),
        "Fix suggestion generated",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyFixBody {
    pub fix_id: String,
}

pub async fn ai_repair_apply_fix(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<ApplyFixBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let fix_id = body.fix_id.trim();

    let (diagnosis, out) = match fix_id {
        "restart_nginx" => {
            let test = panelku_core::guard::run_safe_command("nginx", &["-t"], 5000).await;
            if !test.ok {
                return Err(AppError::BadRequest(format!("Nginx config test failed: {}", test.stderr)));
            }
            let res = panelku_core::distro::service_control("nginx", "restart").await;
            ("Validated nginx -t and restarted nginx service", res)
        }
        "clean_pkg_cache" => {
            let clean_cmd = panelku_core::distro::pkg_clean_cmd().await;
            let res = panelku_core::guard::run_safe_command("bash", &["-c", &clean_cmd], 15_000).await;
            ("Executed distro package manager cache cleanup", res)
        }
        "drop_mem_cache" => {
            let res = panelku_core::guard::run_safe_command(
                "bash",
                &["-c", "sync && echo 3 > /proc/sys/vm/drop_caches"],
                5000,
            )
            .await;
            ("Synchronized buffers and reclaimed kernel caches", res)
        }
        "restart_docker" => {
            let res = panelku_core::distro::service_control("docker", "restart").await;
            ("Restarted Docker daemon service", res)
        }
        "vacuum_journal" => {
            let res = panelku_core::guard::run_safe_command(
                "journalctl",
                &["--vacuum-time=7d"],
                15_000,
            )
            .await;
            ("Vacuumed systemd journal logs older than 7 days", res)
        }
        _ => return Err(AppError::BadRequest("Unknown or disallowed fixId".into())),
    };

    let inc_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO incident_reports (id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at, updated_at)
         VALUES (?1, ?2, 'ai_repair', 'medium', ?3, 'AI Auto-Repair Fix', ?4, ?5, ?6, ?6)",
    )
    .bind(&inc_id)
    .bind(format!("AI Auto-Repair: {fix_id}"))
    .bind(diagnosis)
    .bind(fix_id)
    .bind(if out.ok { "resolved" } else { "failed" })
    .bind(&now)
    .execute(&ctx.db)
    .await;

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Auto-fix '{fix_id}' failed: {}",
            if out.stderr.trim().is_empty() { &out.stdout } else { &out.stderr }
        )));
    }

    let result_text = if out.stdout.trim().is_empty() {
        format!("{diagnosis} (completed)")
    } else {
        out.stdout.trim().to_string()
    };

    Ok(ok(
        json!({
            "fixId": fix_id,
            "diagnosis": diagnosis,
            "result": result_text,
        }),
        "Auto-fix applied",
    ))
}

pub async fn api_docs_spec(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let _ = user;
    Ok(ok(
        json!({
            "openapi": "3.0.3",
            "info": {
                "title": "PanelKu Rust Engine API",
                "version": env!("CARGO_PKG_VERSION"),
            },
            "tags": ["auth", "users", "ops", "infra", "data", "security", "plugins"],
        }),
        "API specification retrieved",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiApprovalRequestBody {
    pub command: String,
    pub reason: String,
    pub risk_level: Option<String>,
}

async fn load_ai_approval_queue(db: &sqlx::SqlitePool) -> Result<Vec<Value>, AppError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'ai_approval_queue'")
            .fetch_optional(db)
            .await?;
    Ok(row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

async fn save_ai_approval_queue(db: &sqlx::SqlitePool, items: &[Value]) -> Result<(), AppError> {
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'ai_approval_queue', ?2, 'json', 'ai', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(serde_json::to_string(items).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn list_ai_approvals(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let items = load_ai_approval_queue(&ctx.db).await?;
    Ok(ok(
        json!({ "approvals": items, "count": items.len() }),
        "Daftar antrean approval AI Copilot diambil",
    ))
}

pub async fn request_ai_approval(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<AiApprovalRequestBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let cmd = body.command.trim();
    let reason = body.reason.trim();
    if cmd.is_empty() || reason.is_empty() {
        return Err(AppError::BadRequest("Command dan reason wajib diisi".into()));
    }
    if cmd.chars().any(|c| matches!(c, '\n' | '\r' | ';' | '|' | '&' | '$' | '`' | '<' | '>')) {
        return Err(AppError::BadRequest(
            "Command tidak boleh mengandung operator shell chaining (;, |, &, $, `, <, >)".into(),
        ));
    }

    let risk = body
        .risk_level
        .as_deref()
        .unwrap_or("high")
        .trim()
        .to_lowercase();
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let item = json!({
        "id": id,
        "command": cmd,
        "reason": reason,
        "riskLevel": risk,
        "status": "pending",
        "requestedBy": user.username,
        "requestedAt": now,
    });

    let mut queue = load_ai_approval_queue(&ctx.db).await?;
    queue.insert(0, item.clone());
    queue.truncate(100);
    save_ai_approval_queue(&ctx.db, &queue).await?;

    Ok(ok(item, "Permintaan eksekusi AI Copilot menunggu persetujuan admin"))
}

pub async fn approve_ai_request(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let mut queue = load_ai_approval_queue(&ctx.db).await?;
    let idx = queue
        .iter()
        .position(|item| item.get("id").and_then(|v| v.as_str()) == Some(id.as_str()))
        .ok_or_else(|| AppError::NotFound("Permintaan approval tidak ditemukan".into()))?;

    if queue[idx].get("status").and_then(|v| v.as_str()) != Some("pending") {
        return Err(AppError::BadRequest("Permintaan sudah diproses sebelumnya".into()));
    }

    let cmd = queue[idx]["command"].as_str().unwrap_or("").trim().to_string();
    let mut parts = cmd.split_whitespace();
    let prog = parts
        .next()
        .ok_or_else(|| AppError::BadRequest("Command kosong".into()))?;
    let args: Vec<&str> = parts.collect();

    let out = panelku_core::guard::run_safe_command(prog, &args, 30_000).await;
    let now = chrono::Utc::now().to_rfc3339();

    if let Some(obj) = queue[idx].as_object_mut() {
        obj.insert("status".into(), Value::String(if out.ok { "executed".into() } else { "failed".into() }));
        obj.insert("approvedBy".into(), Value::String(user.username.clone()));
        obj.insert("executedAt".into(), Value::String(now));
        obj.insert("exitCode".into(), json!(out.exit_code));
        obj.insert("stdout".into(), Value::String(out.stdout.clone()));
        obj.insert("stderr".into(), Value::String(out.stderr.clone()));
    }
    let updated = queue[idx].clone();
    save_ai_approval_queue(&ctx.db, &queue).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "ai.approval.approve",
        "ai",
        Some(id),
        Some(json!({ "command": cmd, "ok": out.ok }).to_string()),
    );

    Ok(ok(updated, "Permintaan AI disetujui dan dieksekusi"))
}

pub async fn reject_ai_request(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let mut queue = load_ai_approval_queue(&ctx.db).await?;
    let idx = queue
        .iter()
        .position(|item| item.get("id").and_then(|v| v.as_str()) == Some(id.as_str()))
        .ok_or_else(|| AppError::NotFound("Permintaan approval tidak ditemukan".into()))?;

    let now = chrono::Utc::now().to_rfc3339();
    if let Some(obj) = queue[idx].as_object_mut() {
        obj.insert("status".into(), Value::String("rejected".into()));
        obj.insert("rejectedBy".into(), Value::String(user.username.clone()));
        obj.insert("rejectedAt".into(), Value::String(now));
    }
    let updated = queue[idx].clone();
    save_ai_approval_queue(&ctx.db, &queue).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "ai.approval.reject",
        "ai",
        Some(id),
        None,
    );

    Ok(ok(updated, "Permintaan AI ditolak"))
}
