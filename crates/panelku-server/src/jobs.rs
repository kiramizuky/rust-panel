use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use sysinfo::System;
use uuid::Uuid;

use panelku_core::distro;
use panelku_core::guard::run_safe_command;
use panelku_core::ProcessRunner;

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
            let _ = panelku_core::http::post_json(
                &url,
                &json!({ "chat_id": chat_id, "text": message }),
                10,
            )
            .await;
        }
    }

    if dc["enabled"].as_bool() == Some(true) {
        let url = dc["webhookUrl"].as_str().unwrap_or("").trim();
        if !url.is_empty() {
            let _ = panelku_core::http::post_json(url, &json!({ "content": message }), 10).await;
        }
    }

    if sl["enabled"].as_bool() == Some(true) {
        let url = sl["webhookUrl"].as_str().unwrap_or("").trim();
        if !url.is_empty() {
            let _ = panelku_core::http::post_json(url, &json!({ "text": message }), 10).await;
        }
    }

    if wh["enabled"].as_bool() == Some(true) {
        let url = wh["url"].as_str().unwrap_or("").trim();
        if !url.is_empty() {
            let _ = panelku_core::http::post_json(
                url,
                &json!({
                    "event": "panel.alert",
                    "message": message,
                    "timestamp": Utc::now().to_rfc3339(),
                }),
                10,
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
                let mut nets = sysinfo::Networks::new_with_refreshed_list();
                std::thread::sleep(std::time::Duration::from_millis(250));
                sys.refresh_cpu_all();
                sys.refresh_memory();
                nets.refresh(true);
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
    let db_ssl = db.clone();
    let db_dr = db.clone();
    let storage_dr = storage_dir.clone();
    let db_bak = db.clone();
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

    // 5. SSL Expiry (H-14) Alert & Auto-Renew Loop (every 6 hours)
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            let rows: Vec<(String, String)> = sqlx::query_as("SELECT domain, ssl FROM websites")
                .fetch_all(&db_ssl)
                .await
                .unwrap_or_default();

            let mut expiring = Vec::new();
            for (domain, ssl_raw) in rows {
                let ssl_json: Value = serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
                if ssl_json.get("enabled").and_then(|v| v.as_bool()) != Some(true) {
                    continue;
                }
                let le = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
                let self_c = format!("/etc/nginx/ssl/{domain}/fullchain.pem");
                let cert_path = if tokio::fs::try_exists(&le).await.unwrap_or(false) {
                    Some(le)
                } else if tokio::fs::try_exists(&self_c).await.unwrap_or(false) {
                    Some(self_c)
                } else {
                    None
                };
                if let Some(p) = cert_path {
                    let out = run_safe_command("openssl", &["x509", "-in", &p, "-noout", "-enddate"], 4000).await;
                    if out.ok {
                        for line in out.stdout.lines() {
                            if let Some(raw) = line.trim().strip_prefix("notAfter=") {
                                let norm = raw
                                    .trim()
                                    .trim_end_matches("GMT")
                                    .trim()
                                    .split_whitespace()
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(&norm, "%b %e %H:%M:%S %Y") {
                                    let dt = DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc);
                                    let days = (dt - Utc::now()).num_days();
                                    if days <= 14 {
                                        expiring.push(format!("{domain} ({days}d)"));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if !expiring.is_empty() {
                dispatch_alerts(
                    &db_ssl,
                    &format!(
                        "[PanelKu SSL] {} certificate(s) expiring within 14 days: {} — running certbot renew",
                        expiring.len(),
                        expiring.join(", ")
                    ),
                )
                .await;
                let renew = run_safe_command("certbot", &["renew", "--non-interactive"], 60_000).await;
                if renew.ok {
                    let _ = distro::service_control("nginx", "reload").await;
                }
            }
        }
    });

    // 6. Periodic DR Restore Drill Verification Loop (every 24 hours)
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(24 * 3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            let backups_dir = storage_dr.join("backups");
            let mut newest: Option<(std::time::SystemTime, PathBuf)> = None;
            if let Ok(mut rd) = tokio::fs::read_dir(&backups_dir).await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let p = entry.path();
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if !(fname.ends_with(".tar.gz") || fname.ends_with(".tgz") || fname.ends_with(".gz")) {
                        continue;
                    }
                    if let Ok(meta) = entry.metadata().await {
                        if let Ok(mtime) = meta.modified() {
                            if newest.as_ref().is_none_or(|(t, _)| mtime > *t) {
                                newest = Some((mtime, p));
                            }
                        }
                    }
                }
            }

            let Some((_, target)) = newest else {
                continue;
            };
            let t0 = Instant::now();
            let path_clone = target.clone();
            let sha256 = tokio::task::spawn_blocking(move || panelku_core::audit::sha256_file_hex(&path_clone))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_default();
            let target_str = target.to_string_lossy().into_owned();
            let low = target_str.to_ascii_lowercase();
            let (passed, file_count, err_opt) = if low.ends_with(".tar.gz") || low.ends_with(".tgz") {
                let out = run_safe_command("tar", &["-tzf", &target_str], 30_000).await;
                (
                    out.ok,
                    if out.ok { out.stdout.lines().count() } else { 0 },
                    if out.ok { None } else { Some(out.stderr.trim().to_string()) },
                )
            } else {
                let out = run_safe_command("gzip", &["-t", &target_str], 20_000).await;
                (
                    out.ok,
                    usize::from(out.ok),
                    if out.ok { None } else { Some(out.stderr.trim().to_string()) },
                )
            };

            let archive_name = target
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| target_str.clone());
            let now = Utc::now().to_rfc3339();
            let entry = json!({
                "passed": passed,
                "archive": archive_name,
                "archivePath": target_str,
                "sha256": sha256,
                "fileCount": file_count,
                "durationMs": t0.elapsed().as_millis() as u64,
                "testedAt": now,
                "scheduled": true,
                "error": err_opt,
            });

            if !passed {
                dispatch_alerts(
                    &db_dr,
                    &format!("[PanelKu DR Drill FAILED] Archive {archive_name} failed integrity check"),
                )
                .await;
            }

            let hist_row: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT value FROM settings WHERE key = 'backup_dr_drill_history'",
            )
            .fetch_optional(&db_dr)
            .await
            .ok()
            .flatten();
            let mut history: Vec<Value> = hist_row
                .and_then(|(v,)| v)
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            history.insert(0, entry);
            history.truncate(30);
            let _ = sqlx::query(
                "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
                 VALUES (?1, 'backup_dr_drill_history', ?2, 'json', 'backup', ?3, ?3)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(serde_json::to_string(&history).unwrap_or_else(|_| "[]".into()))
            .bind(&now)
            .execute(&db_dr)
            .await;
        }
    });

    // 7. V1 Unified XDR Host Log Collector & Stateful Correlator (every 60s)
    let db_xdr = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut xdr_cooldowns: HashMap<String, Instant> = HashMap::new();
        loop {
            interval.tick().await;
            let (_ingested, alerts) = panelku_security::xdr::run_scheduled_xdr_sweep(&db_xdr).await;
            for alert in alerts {
                let sev = alert["severity"].as_str().unwrap_or("");
                if sev == "critical" || sev == "high" {
                    let rule_id = alert["ruleId"].as_str().unwrap_or("XDR");
                    let src_ip = alert["srcIp"].as_str().unwrap_or("host");
                    let key = format!("xdr:{rule_id}:{src_ip}");
                    if should_alert(&mut xdr_cooldowns, &key) {
                        let title = alert["title"].as_str().unwrap_or("Security Alert");
                        let tech = alert["mitreTechnique"].as_str().unwrap_or("-");
                        dispatch_alerts(
                            &db_xdr,
                            &format!(
                                "[PanelKu XDR {sev}] {rule_id} ({tech}): {title} | source={src_ip}"
                            ),
                        )
                        .await;
                    }
                }
            }
        }
    });
}
