use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use sysinfo::System;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use uuid::Uuid;

use panelku_core::distro;
use panelku_core::guard::run_safe_command;
use panelku_core::ProcessRunner;

async fn post_json_curl(url: &str, payload: &Value) -> Result<(), String> {
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "-f",
            "--max-time",
            "10",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl spawn error: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload.to_string().as_bytes())
            .await
            .map_err(|e| format!("curl stdin error: {e}"))?;
    }

    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("curl wait error: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

async fn dispatch_alerts(db: &SqlitePool, message: &str) {
    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT telegram, discord, slack, webhook FROM alert_configs WHERE singleton = 'global'",
    )
    .fetch_optional(db)
    .await
    .unwrap_or(None);

    let Some((tg_raw, dc_raw, sl_raw, wh_raw)) = row else {
        return;
    };

    let tg: Value = serde_json::from_str(&tg_raw).unwrap_or_else(|_| json!({}));
    let dc: Value = serde_json::from_str(&dc_raw).unwrap_or_else(|_| json!({}));
    let sl: Value = serde_json::from_str(&sl_raw).unwrap_or_else(|_| json!({}));
    let wh: Value = serde_json::from_str(&wh_raw).unwrap_or_else(|_| json!({}));

    if tg["enabled"].as_bool() == Some(true) {
        let token = tg["botToken"].as_str().unwrap_or("").trim();
        let chat_id = tg["chatId"]
            .as_str()
            .map(str::to_string)
            .or_else(|| tg["chatId"].as_i64().map(|n| n.to_string()))
            .unwrap_or_default();
        if !token.is_empty() && !chat_id.is_empty() {
            let url = format!("https://api.telegram.org/bot{token}/sendMessage");
            let _ = post_json_curl(&url, &json!({ "chat_id": chat_id, "text": message })).await;
        }
    }

    if dc["enabled"].as_bool() == Some(true) {
        let url = dc["webhookUrl"].as_str().unwrap_or("").trim();
        if !url.is_empty() {
            let _ = post_json_curl(url, &json!({ "content": message })).await;
        }
    }

    if sl["enabled"].as_bool() == Some(true) {
        let url = sl["webhookUrl"].as_str().unwrap_or("").trim();
        if !url.is_empty() {
            let _ = post_json_curl(url, &json!({ "text": message })).await;
        }
    }

    if wh["enabled"].as_bool() == Some(true) {
        let url = wh["url"].as_str().unwrap_or("").trim();
        if !url.is_empty() {
            let _ = post_json_curl(
                url,
                &json!({
                    "event": "panel.alert",
                    "message": message,
                    "timestamp": Utc::now().to_rfc3339(),
                }),
            )
            .await;
        }
    }
}

fn should_alert(cooldowns: &mut HashMap<String, Instant>, key: &str) -> bool {
    let now = Instant::now();
    if let Some(prev) = cooldowns.get(key) {
        if now.duration_since(*prev) < Duration::from_secs(15 * 60) {
            return false;
        }
    }
    cooldowns.insert(key.to_string(), now);
    true
}

fn schedule_due(schedule: &str, last_run_at: Option<&str>) -> bool {
    let s = schedule.trim().to_lowercase();
    if s.is_empty() || s == "manual" {
        return false;
    }
    let min_interval = if s == "hourly" || s == "0 * * * *" {
        ChronoDuration::hours(1)
    } else if s == "weekly" || s == "0 0 * * 0" || s == "0 2 * * 0" {
        ChronoDuration::days(7)
    } else {
        ChronoDuration::days(1)
    };

    match last_run_at.and_then(|ts| DateTime::parse_from_rfc3339(ts).ok()) {
        Some(prev) => Utc::now().signed_duration_since(prev.with_timezone(&Utc)) >= min_interval,
        None => true,
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn start_background_jobs(
    db: SqlitePool,
    storage_dir: PathBuf,
    processes: ProcessRunner,
) {
    // 1. Monitor History Job (every 60s)
    let db_mon = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let metrics = tokio::task::spawn_blocking(|| {
                let mut sys = System::new_all();
                std::thread::sleep(std::time::Duration::from_millis(200));
                sys.refresh_cpu_all();
                sys.refresh_memory();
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
                let nets = sysinfo::Networks::new_with_refreshed_list();
                let (rx, tx) = nets
                    .list()
                    .iter()
                    .filter(|(n, _)| n.as_str() != "lo")
                    .fold((0u64, 0u64), |(ar, at), (_, net)| {
                        (ar + net.received(), at + net.transmitted())
                    });
                json!({
                    "cpuPercent": (sys.global_cpu_usage() as f64 * 10.0).round() / 10.0,
                    "memUsed": sys.used_memory(),
                    "memTotal": sys.total_memory(),
                    "diskPercent": disk_pct,
                    "networkRx": rx,
                    "networkTx": tx,
                    "uptime": System::uptime(),
                })
            })
            .await;

            if let Ok(m) = metrics {
                let id = Uuid::new_v4().to_string();
                let ts = Utc::now().to_rfc3339();
                let _ = sqlx::query(
                    "INSERT INTO monitor_history (id, timestamp, metrics) VALUES (?1, ?2, ?3)",
                )
                .bind(&id)
                .bind(&ts)
                .bind(m.to_string())
                .execute(&db_mon)
                .await;
            }
        }
    });

    // 2. Retention Job (every 6 hours): prune monitor_history > 7 days & expired sessions
    let db_ret = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
        loop {
            interval.tick().await;
            let cutoff = (Utc::now() - ChronoDuration::days(7)).to_rfc3339();
            let _ = sqlx::query("DELETE FROM monitor_history WHERE timestamp < ?1")
                .bind(&cutoff)
                .execute(&db_ret)
                .await;

            let now = Utc::now().to_rfc3339();
            let _ = sqlx::query("DELETE FROM sessions WHERE expires_at < ?1")
                .bind(&now)
                .execute(&db_ret)
                .await;
        }
    });

    // 3. Health, Auto-Heal & Threshold Alerting Job (every 60s)
    let db_heal = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut cooldowns: HashMap<String, Instant> = HashMap::new();
        // Delay first active cycle so server finishes booting cleanly
        interval.tick().await;
        loop {
            interval.tick().await;

            // Load autoheal_config
            let ah_row: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT value FROM settings WHERE key = 'autoheal_config'",
            )
            .fetch_optional(&db_heal)
            .await
            .unwrap_or(None);

            let ah_cfg: Value = ah_row
                .and_then(|(v,)| v)
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| {
                    json!({
                        "enabled": true,
                        "services": ["nginx", "mariadb", "redis", "docker"],
                    })
                });

            let autoheal_enabled = ah_cfg["enabled"].as_bool().unwrap_or(true);
            let services: Vec<String> = ah_cfg["services"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(|| {
                    vec![
                        "nginx".into(),
                        "mariadb".into(),
                        "redis".into(),
                        "docker".into(),
                    ]
                });

            for svc in &services {
                let unit = distro::resolve_service_name(svc).await;
                let has_unit = run_safe_command("systemctl", &["cat", &unit], 1500)
                    .await
                    .ok
                    || std::path::Path::new(&format!("/etc/init.d/{unit}")).exists();
                if !has_unit {
                    continue;
                }

                let (_, active, state) = distro::service_is_active(svc).await;
                if !active {
                    let mut status_str = "open";
                    let mut action_str = "alert_only";
                    let mut summary = format!("Service {unit} detected inactive (state: {state})");

                    if autoheal_enabled {
                        let restart = distro::service_control(svc, "restart").await;
                        action_str = "auto_restart";
                        if restart.ok {
                            status_str = "resolved";
                            summary = format!("Service {unit} was {state}; auto-heal restarted it successfully");
                        } else {
                            summary = format!("Service {unit} was {state}; auto-heal restart failed: {}", restart.stderr.trim());
                        }
                    }

                    let id = Uuid::new_v4().to_string();
                    let now = Utc::now().to_rfc3339();
                    let _ = sqlx::query(
                        "INSERT INTO incident_reports (id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at, updated_at)
                         VALUES (?1, ?2, 'service_down', 'critical', ?3, 'Service inactive during health monitor', ?4, ?5, ?6, ?6)",
                    )
                    .bind(&id)
                    .bind(format!("Service {unit} {status_str}"))
                    .bind(&summary)
                    .bind(action_str)
                    .bind(status_str)
                    .bind(&now)
                    .execute(&db_heal)
                    .await;

                    if should_alert(&mut cooldowns, &format!("svc:{unit}")) {
                        dispatch_alerts(&db_heal, &format!("[PanelKu Auto-Heal] {summary}")).await;
                    }
                }
            }

            // Evaluate alert thresholds on live CPU/RAM/Disk
            let th_row: Option<(String,)> = sqlx::query_as(
                "SELECT thresholds FROM alert_configs WHERE singleton = 'global'",
            )
            .fetch_optional(&db_heal)
            .await
            .unwrap_or(None);

            let th: Value = th_row
                .and_then(|(s,)| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| json!({ "cpuPercent": 90, "ramPercent": 90, "diskPercent": 90 }));

            let cpu_th = th["cpuPercent"].as_f64().unwrap_or(90.0);
            let ram_th = th["ramPercent"].as_f64().unwrap_or(90.0);
            let disk_th = th["diskPercent"].as_f64().unwrap_or(90.0);

            let (cpu, ram, disk) = tokio::task::spawn_blocking(|| {
                let mut sys = System::new_all();
                std::thread::sleep(std::time::Duration::from_millis(120));
                sys.refresh_cpu_all();
                sys.refresh_memory();
                let cpu = sys.global_cpu_usage() as f64;
                let ram = (sys.used_memory() as f64 / sys.total_memory().max(1) as f64) * 100.0;
                let disks = sysinfo::Disks::new_with_refreshed_list();
                let disk = disks
                    .list()
                    .first()
                    .map(|d| {
                        let tot = d.total_space().max(1) as f64;
                        let used = d.total_space().saturating_sub(d.available_space()) as f64;
                        (used / tot) * 100.0
                    })
                    .unwrap_or(0.0);
                (cpu, ram, disk)
            })
            .await
            .unwrap_or((0.0, 0.0, 0.0));

            if cpu >= cpu_th && should_alert(&mut cooldowns, "metric:cpu") {
                dispatch_alerts(
                    &db_heal,
                    &format!("[PanelKu Alert] High CPU usage: {cpu:.1}% (threshold {cpu_th:.0}%)"),
                )
                .await;
            }
            if ram >= ram_th && should_alert(&mut cooldowns, "metric:ram") {
                dispatch_alerts(
                    &db_heal,
                    &format!("[PanelKu Alert] High RAM usage: {ram:.1}% (threshold {ram_th:.0}%)"),
                )
                .await;
            }
            if disk >= disk_th && should_alert(&mut cooldowns, "metric:disk") {
                dispatch_alerts(
                    &db_heal,
                    &format!("[PanelKu Alert] High Disk usage: {disk:.1}% (threshold {disk_th:.0}%)"),
                )
                .await;
            }
        }
    });

    // 4. Backup Scheduler Loop (every 60s)
    let db_bak = db;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            let row: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT value FROM settings WHERE key = 'backup_jobs'",
            )
            .fetch_optional(&db_bak)
            .await
            .unwrap_or(None);

            let Some((Some(raw),)) = row else {
                continue;
            };
            let Ok(mut jobs) = serde_json::from_str::<Vec<Value>>(&raw) else {
                continue;
            };

            let backups_dir = storage_dir.join("backups");
            let _ = tokio::fs::create_dir_all(&backups_dir).await;
            let mut changed = false;

            for job in &mut jobs {
                if job["enabled"].as_bool() == Some(false) {
                    continue;
                }
                let sched = job["schedule"]
                    .as_str()
                    .or_else(|| job["cron"].as_str())
                    .unwrap_or("");
                let last_run = job["lastRunAt"].as_str();
                if !schedule_due(sched, last_run) {
                    continue;
                }

                let name = job["name"].as_str().unwrap_or("scheduled-backup");
                let safe_name: String = name
                    .chars()
                    .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
                    .collect();
                let source = job["source"]
                    .as_str()
                    .or_else(|| job["target"].as_str())
                    .unwrap_or("/var/www")
                    .trim();
                let ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
                let dest = backups_dir.join(format!("sched-{safe_name}-{ts}.tar.gz"));
                let dest_str = dest.to_string_lossy().into_owned();

                let mut cmd_str = format!("tar -czf {} {}", shell_quote(&dest_str), shell_quote(source));
                if let Some(remote) = job["remote"].as_str().map(str::trim).filter(|r| !r.is_empty()) {
                    let remote_dest = job["destPath"].as_str().unwrap_or("").trim().trim_start_matches('/');
                    let full_remote = if remote_dest.is_empty() {
                        format!("{}:", remote.trim_end_matches(':'))
                    } else {
                        format!("{}:{remote_dest}", remote.trim_end_matches(':'))
                    };
                    cmd_str.push_str(&format!(
                        " && if command -v rclone >/dev/null 2>&1; then rclone copy {} {}; fi",
                        shell_quote(&dest_str),
                        shell_quote(&full_remote)
                    ));
                }

                let proc_id = processes
                    .spawn_command(
                        format!("Scheduled Backup: {name}"),
                        "bash",
                        vec!["-c".into(), cmd_str],
                        None,
                    )
                    .await;

                if let Some(obj) = job.as_object_mut() {
                    obj.insert("lastRunAt".into(), json!(Utc::now().to_rfc3339()));
                    obj.insert("lastStatus".into(), json!("running"));
                    obj.insert("lastProcessId".into(), json!(proc_id));
                }
                changed = true;
            }

            if changed {
                let now = Utc::now().to_rfc3339();
                let _ = sqlx::query(
                    "UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = 'backup_jobs'",
                )
                .bind(serde_json::to_string(&jobs).unwrap_or_else(|_| "[]".into()))
                .bind(&now)
                .execute(&db_bak)
                .await;
            }
        }
    });
}
