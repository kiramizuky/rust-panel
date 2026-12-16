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
    pub prompt: String,
}

pub async fn analytics_overview(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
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

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT timestamp, metrics FROM monitor_history ORDER BY timestamp DESC LIMIT 120",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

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
            std::thread::sleep(std::time::Duration::from_millis(200));
            sys.refresh_cpu_all();
            sys.refresh_memory();
            let cpu = sys.global_cpu_usage() as f64;
            let mem_total = sys.total_memory().max(1) as f64;
            let mem_pct = (sys.used_memory() as f64 / mem_total) * 100.0;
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
                "networkRx": 0.0,
                "networkTx": 0.0,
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

pub async fn analytics_services(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let mut services = Vec::new();
    let mut running = 0usize;
    let mut failed = 0usize;
    for svc in ["nginx", "caddy", "apache2", "mariadb", "mysql", "postgresql", "redis-server", "docker", "ssh"] {
        let out = panelku_core::guard::run_safe_command("systemctl", &["is-active", svc], 2000).await;
        let status = out.stdout.trim().to_string();
        let state = if out.ok && status == "active" {
            running += 1;
            "active"
        } else if status == "failed" {
            failed += 1;
            "failed"
        } else {
            "inactive"
        };
        services.push(json!({
            "name": svc,
            "active": state,
            "sub": if state == "active" { "running" } else { status.as_str() },
            "status": status,
            "cpu": 0,
            "mem": 0,
            "uptimeSla": if state == "active" { "99.9%" } else { "—" },
        }));
    }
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
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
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

pub async fn analytics_network(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let (ifaces, traffic) = tokio::task::spawn_blocking(|| {
        let nets = sysinfo::Networks::new_with_refreshed_list();
        let mut ifaces = Vec::new();
        let mut rx_sec = 0u64;
        let mut tx_sec = 0u64;
        let mut rx_total = 0u64;
        let mut tx_total = 0u64;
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
            rx_sec += net.received();
            tx_sec += net.transmitted();
            rx_total += net.total_received();
            tx_total += net.total_transmitted();
            ifaces.push(json!({
                "name": name,
                "interface": name,
                "ip4": ip4,
                "type": if name.starts_with("wl") { "wireless" } else { "wired" },
                "speed": null,
                "rxBytes": net.total_received(),
                "txBytes": net.total_transmitted(),
            }));
        }
        let traffic = vec![json!({
            "rxSec": rx_sec,
            "txSec": tx_sec,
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
}

pub async fn analytics_logs_system(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<SystemLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let kind = q.log_type.as_deref().unwrap_or("syslog");
    let log_file = match kind {
        "auth" => "/var/log/auth.log",
        "kern" | "kernel" => "/var/log/kern.log",
        _ => "/var/log/syslog",
    };
    let out = panelku_core::guard::run_safe_command(
        "journalctl",
        &["-n", "150", "--no-pager"],
        5000,
    )
    .await;
    let raw_logs = if out.ok && !out.stdout.trim().is_empty() {
        out.stdout
    } else {
        tokio::fs::read_to_string(log_file).await.unwrap_or_default()
    };
    let lines: Vec<Value> = raw_logs
        .lines()
        .rev()
        .take(150)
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
    pub log_type: Option<String>,
}

pub async fn analytics_logs_web(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<WebLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let svc = q.service.as_deref().unwrap_or("nginx");
    let kind = q.log_type.as_deref().unwrap_or("access");
    let path = match (svc, kind) {
        ("apache" | "apache2", "error") => "/var/log/apache2/error.log",
        ("apache" | "apache2", _) => "/var/log/apache2/access.log",
        (_, "error") => "/var/log/nginx/error.log",
        _ => "/var/log/nginx/access.log",
    };
    let raw_logs = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let lines: Vec<Value> = raw_logs
        .lines()
        .rev()
        .take(150)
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
}

pub async fn analytics_metrics_export(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    axum::extract::Query(q): axum::extract::Query<ExportMetricsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT timestamp, metrics FROM monitor_history ORDER BY timestamp DESC LIMIT 500",
    )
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

// --- Plugin-moved modules (Mail, CDN, GPU, Power, IoT, WhatsApp) ---
pub async fn mail_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let postfix = panelku_core::guard::run_safe_command("systemctl", &["is-active", "postfix"], 2000).await;
    let dovecot = panelku_core::guard::run_safe_command("systemctl", &["is-active", "dovecot"], 2000).await;
    Ok(ok(
        json!({
            "postfix": postfix.ok && postfix.stdout.trim() == "active",
            "dovecot": dovecot.ok && dovecot.stdout.trim() == "active",
            "domains": [], "accounts": [], "queue": []
        }),
        "Mail server status retrieved",
    ))
}

pub async fn cdn_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let varnish = panelku_core::guard::run_safe_command("systemctl", &["is-active", "varnish"], 2000).await;
    Ok(ok(
        json!({ "varnishActive": varnish.ok && varnish.stdout.trim() == "active", "zones": [] }),
        "CDN & Cache status retrieved",
    ))
}

pub async fn gpu_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let smi = panelku_core::guard::run_safe_command(
        "nvidia-smi",
        &["--query-gpu=name,memory.total,memory.used,utilization.gpu,temperature.gpu", "--format=csv,noheader"],
        3000,
    )
    .await;
    Ok(ok(
        json!({ "nvidiaAvailable": smi.ok, "raw": smi.stdout, "gpus": [] }),
        "GPU status retrieved",
    ))
}

pub async fn power_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let gov = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .await
        .unwrap_or_else(|_| "unknown".into());
    Ok(ok(
        json!({ "governor": gov.trim(), "profiles": ["performance", "powersave", "ondemand"] }),
        "Power manager status retrieved",
    ))
}

pub async fn iot_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let mosq = panelku_core::guard::run_safe_command("systemctl", &["is-active", "mosquitto"], 2000).await;
    Ok(ok(
        json!({ "mqttActive": mosq.ok && mosq.stdout.trim() == "active", "devices": [], "users": [] }),
        "IoT manager status retrieved",
    ))
}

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

pub async fn list_tasks(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let _ = &ctx.processes;
    Ok(ok(
        json!({ "tasks": [], "engine": "ProcessRunner" }),
        "Tasks list retrieved",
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
    if body.prompt.trim().is_empty() {
        return Err(AppError::BadRequest("Prompt cannot be empty".into()));
    }
    let reply = panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are PanelKu AI, a helpful Linux server administration and security assistant.",
        body.prompt.trim(),
    )
    .await?;
    Ok(ok(
        json!({
            "user": user.username,
            "reply": reply,
        }),
        "AI response",
    ))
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
