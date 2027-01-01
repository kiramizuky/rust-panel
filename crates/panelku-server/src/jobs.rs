use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use sysinfo::System;
use uuid::Uuid;

use panelku_core::distro;
use panelku_core::guard::run_safe_command;
use panelku_core::{ProcessRunner, SecretVault};

fn decrypt_cfg_secret(vault: &SecretVault, val: Option<&str>) -> String {
    let raw = val.unwrap_or("").trim();
    if raw.is_empty() {
        return String::new();
    }
    vault.decrypt(raw).unwrap_or_else(|_| raw.to_string())
}

async fn load_telegram_credentials(db: &SqlitePool, vault: &SecretVault) -> Option<(String, String)> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT telegram FROM alert_configs WHERE singleton = 'global'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    let tg: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    if tg["enabled"].as_bool() != Some(true) {
        return None;
    }
    let token = decrypt_cfg_secret(vault, tg["botToken"].as_str());
    let chat_id = tg["chatId"]
        .as_str()
        .map(str::trim)
        .map(str::to_string)
        .or_else(|| tg["chatId"].as_i64().map(|n| n.to_string()))
        .unwrap_or_default();
    if token.is_empty() || chat_id.is_empty() {
        return None;
    }
    Some((token, chat_id))
}

async fn dispatch_alerts(db: &SqlitePool, vault: &SecretVault, message: &str) {
    dispatch_alerts_inner(db, vault, message, false).await;
}

async fn dispatch_alerts_inner(
    db: &SqlitePool,
    vault: &SecretVault,
    message: &str,
    skip_telegram: bool,
) {
    let row: Option<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT telegram, discord, slack, webhook, whatsapp FROM alert_configs WHERE singleton = 'global'",
    )
    .fetch_optional(db)
    .await
    .unwrap_or(None);

    let Some((tg_raw, dc_raw, sl_raw, wh_raw, wa_raw)) = row else {
        return;
    };

    let tg: Value = serde_json::from_str(&tg_raw).unwrap_or_else(|_| json!({}));
    let dc: Value = serde_json::from_str(&dc_raw).unwrap_or_else(|_| json!({}));
    let sl: Value = serde_json::from_str(&sl_raw).unwrap_or_else(|_| json!({}));
    let wh: Value = serde_json::from_str(&wh_raw).unwrap_or_else(|_| json!({}));
    let wa: Value = serde_json::from_str(&wa_raw).unwrap_or_else(|_| json!({}));

    if !skip_telegram && tg["enabled"].as_bool() == Some(true) {
        let token = decrypt_cfg_secret(vault, tg["botToken"].as_str());
        let chat_id = tg["chatId"]
            .as_str()
            .map(str::trim)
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
        let url = decrypt_cfg_secret(vault, dc["webhookUrl"].as_str());
        if !url.is_empty() && panelku_core::http::validate_public_url(&url).await.is_ok() {
            let _ = panelku_core::http::post_json(&url, &json!({ "content": message }), 10).await;
        }
    }

    if sl["enabled"].as_bool() == Some(true) {
        let url = decrypt_cfg_secret(vault, sl["webhookUrl"].as_str());
        if !url.is_empty() && panelku_core::http::validate_public_url(&url).await.is_ok() {
            let _ = panelku_core::http::post_json(&url, &json!({ "text": message }), 10).await;
        }
    }

    if wh["enabled"].as_bool() == Some(true) {
        let url = decrypt_cfg_secret(vault, wh["url"].as_str());
        if !url.is_empty() && panelku_core::http::validate_public_url(&url).await.is_ok() {
            let _ = panelku_core::http::post_json(
                &url,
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

    if wa["enabled"].as_bool() == Some(true) {
        let to = wa["to"]
            .as_str()
            .or_else(|| wa["phone"].as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if !to.is_empty() {
            let gw_url: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT value FROM settings WHERE key = 'whatsapp_gateway_url' LIMIT 1",
            )
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            let sess: Option<(String, String, Option<String>)> = sqlx::query_as(
                "SELECT id, session_name, webhook_url FROM whatsapp_sessions WHERE status IN ('connected', 'ready', 'active') ORDER BY updated_at DESC LIMIT 1",
            )
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            let target_url = gw_url
                .and_then(|(v,)| v)
                .filter(|s| !s.trim().is_empty())
                .or_else(|| sess.as_ref().and_then(|s| s.2.clone()));
            if let Some(url) = target_url {
                if panelku_core::http::validate_public_url(&url).await.is_ok() {
                    let (sid, sname) = sess
                        .map(|s| (s.0, s.1))
                        .unwrap_or_else(|| ("default".into(), "default".into()));
                    let _ = panelku_core::http::post_json(
                        &url,
                        &json!({
                            "sessionId": sid,
                            "sessionName": sname,
                            "to": to,
                            "message": message,
                        }),
                        10,
                    )
                    .await;
                }
            }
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
    vault: Arc<SecretVault>,
) {
    // 1. Monitor History Job (every 60s)
    let db_mon = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let metrics = tokio::task::spawn_blocking(|| {
                let mut sys = System::new_with_specifics(
                    sysinfo::RefreshKind::nothing()
                        .with_cpu(sysinfo::CpuRefreshKind::everything())
                        .with_memory(sysinfo::MemoryRefreshKind::everything()),
                );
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
    let vault_heal = vault.clone();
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
                        dispatch_alerts(&db_heal, &vault_heal, &format!("[PanelKu Auto-Heal] {summary}")).await;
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
                let mut sys = System::new_with_specifics(
                    sysinfo::RefreshKind::nothing()
                        .with_cpu(sysinfo::CpuRefreshKind::everything())
                        .with_memory(sysinfo::MemoryRefreshKind::everything()),
                );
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
                    &vault_heal,
                    &format!("[PanelKu Alert] High CPU usage: {cpu:.1}% (threshold {cpu_th:.0}%)"),
                )
                .await;
            }
            if ram >= ram_th && should_alert(&mut cooldowns, "metric:ram") {
                dispatch_alerts(
                    &db_heal,
                    &vault_heal,
                    &format!("[PanelKu Alert] High RAM usage: {ram:.1}% (threshold {ram_th:.0}%)"),
                )
                .await;
            }
            if disk >= disk_th && should_alert(&mut cooldowns, "metric:disk") {
                dispatch_alerts(
                    &db_heal,
                    &vault_heal,
                    &format!("[PanelKu Alert] High Disk usage: {disk:.1}% (threshold {disk_th:.0}%)"),
                )
                .await;
            }
        }
    });

    // 4. Backup Scheduler Loop (every 60s)
    let db_ssl = db.clone();
    let vault_ssl = vault.clone();
    let db_dr = db.clone();
    let vault_dr = vault.clone();
    let storage_dr = storage_dir.clone();
    let db_bak = db.clone();
    let storage_bak = storage_dir.clone();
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

            let backups_dir = storage_bak.join("backups");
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
                    &vault_ssl,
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
                    &vault_dr,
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

    // 7. V1 Unified XDR Host Log Collector, AI Auto-Containment & Telegram Approval (every 60s)
    let db_xdr = db.clone();
    let vault_xdr = vault.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        let mut xdr_cooldowns: HashMap<String, Instant> = HashMap::new();
        loop {
            interval.tick().await;
            let (_ingested, alerts) = panelku_security::xdr::run_scheduled_xdr_sweep(&db_xdr).await;
            for alert in alerts {
                let sev = alert["severity"].as_str().unwrap_or("");
                if sev != "critical" && sev != "high" {
                    continue;
                }
                let alert_id = alert["id"].as_str().unwrap_or("").to_string();
                let rule_id = alert["ruleId"].as_str().unwrap_or("XDR");
                let src_ip = alert["srcIp"].as_str().unwrap_or("host");
                let title = alert["title"].as_str().unwrap_or("Security Alert");
                let tech = alert["mitreTechnique"].as_str().unwrap_or("-");
                let key = format!("xdr:{rule_id}:{src_ip}");
                if !should_alert(&mut xdr_cooldowns, &key) {
                    continue;
                }

                let ai_uid = find_system_ai_user_id(&db_xdr, &vault_xdr).await;

                // Load evidence lines (actual reverse shell / encoded payload / log context)
                let mut evidence_lines: Vec<String> = alert["evidence"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if evidence_lines.is_empty() && !alert_id.is_empty() {
                    let ev_row: Option<(String,)> =
                        sqlx::query_as("SELECT evidence_json FROM xdr_alerts WHERE id = ?1")
                            .bind(&alert_id)
                            .fetch_optional(&db_xdr)
                            .await
                            .ok()
                            .flatten();
                    if let Some((raw_ev,)) = ev_row {
                        if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&raw_ev) {
                            evidence_lines = arr
                                .into_iter()
                                .map(|v| {
                                    v.as_str()
                                        .map(str::to_string)
                                        .unwrap_or_else(|| v.to_string())
                                })
                                .collect();
                        }
                    }
                }
                let evidence_snippet: Vec<String> = evidence_lines
                    .iter()
                    .take(3)
                    .map(|line| line.chars().take(200).collect::<String>())
                    .collect();
                let evidence_block = if evidence_snippet.is_empty() {
                    String::new()
                } else {
                    format!(
                        "\n\nDetail / Evidence:\n{}",
                        evidence_snippet
                            .iter()
                            .map(|l| format!("• {l}"))
                            .collect::<Vec<_>>()
                            .join("\n")
                    )
                };

                let (_, rem_steps) =
                    panelku_security::xdr::remediation_for_alert(rule_id, Some(src_ip));
                let rem_block = format!(
                    "\n\nCara Penanganan:\n{}",
                    rem_steps
                        .iter()
                        .enumerate()
                        .map(|(i, s)| format!("{}. {s}", i + 1))
                        .collect::<Vec<_>>()
                        .join("\n")
                );

                // Extract single or multiple public IPs/CIDRs from src_ip (and fallback to evidence)
                let mut public_ips = panelku_security::autoheal::extract_public_ips(src_ip);
                if public_ips.is_empty() && !evidence_lines.is_empty() {
                    public_ips =
                        panelku_security::autoheal::extract_public_ips(&evidence_lines.join(" "));
                }

                let is_safe_autonomous =
                    matches!(rule_id, "XDR-1001" | "XDR-1003") && !public_ips.is_empty();

                if is_safe_autonomous {
                    for ip_target in &public_ips {
                        let _ = block_ip_gateway(
                            &db_xdr,
                            ip_target,
                            &format!("AI Auto-Containment: {rule_id}"),
                        )
                        .await;
                        let _ = panelku_security::gateway::report_ip_to_abuseipdb(
                            &db_xdr,
                            &vault_xdr,
                            ip_target,
                            rule_id,
                            &format!("PanelKu XDR {rule_id} ({tech}): {title}"),
                        )
                        .await;
                    }
                    let _ = panelku_security::gateway::sync_nftables_blocklist(&db_xdr).await;
                    if !alert_id.is_empty() {
                        let _ = sqlx::query(
                            "UPDATE xdr_alerts SET status = 'contained', active_response = 'ai_auto_blocked', updated_at = ?1 WHERE id = ?2",
                        )
                        .bind(Utc::now().to_rfc3339())
                        .bind(&alert_id)
                        .execute(&db_xdr)
                        .await;
                    }
                    let blocked_list = public_ips.join(", ");
                    let mut ai_note = String::new();
                    if let Some(ref uid) = ai_uid {
                        if let Ok(resp) = panelku_core::ai::ask_user_ai(
                            &db_xdr,
                            &vault_xdr,
                            uid,
                            "You are a concise Linux SOC AI. Reply in max 2 short sentences in Indonesian.",
                            &format!("Insiden otomatis ditangani (IP {blocked_list} diblokir): {rule_id} ({tech}) - {title}. Bukti: {}. Berikan ringkasan singkat.", evidence_snippet.join(" | ")),
                        ).await {
                            ai_note = format!("\n\nAI Summary: {}", resp.trim());
                        }
                    }
                    let mut msg = format!(
                        "[PanelKu AI Auto-Handled] {rule_id} ({tech}): {title}\nSource: {blocked_list} (otomatis diblokir & disinkronkan ke firewall — tidak perlu persetujuan){evidence_block}{ai_note}"
                    );
                    if msg.chars().count() > 3900 {
                        msg = msg.chars().take(3897).collect::<String>() + "...";
                    }
                    dispatch_alerts(&db_xdr, &vault_xdr, &msg).await;
                } else {
                    let mut ai_advice = String::new();
                    if let Some(ref uid) = ai_uid {
                        if let Ok(resp) = panelku_core::ai::ask_user_ai(
                            &db_xdr,
                            &vault_xdr,
                            uid,
                            "You are a concise Linux SOC AI. Reply in max 3 short bullet points in Indonesian.",
                            &format!("Insiden berisiko tinggi memerlukan verifikasi admin: {rule_id} ({tech}) - {title}, source={src_ip}. Bukti/payload: {}. Jelaskan apa serangannya, risiko, dan tindakan spesifik.", evidence_snippet.join(" | ")),
                        ).await {
                            ai_advice = resp.trim().to_string();
                        }
                    }

                    let approval_id = Uuid::new_v4().simple().to_string()[..12].to_string();
                    let now = Utc::now().to_rfc3339();
                    let approval_val = json!({
                        "id": approval_id,
                        "alertId": alert_id,
                        "ruleId": rule_id,
                        "srcIp": src_ip,
                        "title": title,
                        "severity": sev,
                        "mitreTechnique": tech,
                        "evidence": evidence_snippet,
                        "status": "pending",
                        "aiAdvice": ai_advice,
                        "createdAt": now,
                    });
                    let _ = sqlx::query(
                        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
                         VALUES (?1, ?2, ?3, 'json', 'security_approval', ?4, ?4)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    )
                    .bind(Uuid::new_v4().to_string())
                    .bind(format!("ai_approval:{approval_id}"))
                    .bind(approval_val.to_string())
                    .bind(&now)
                    .execute(&db_xdr)
                    .await;

                    let ai_section = if ai_advice.is_empty() {
                        String::new()
                    } else {
                        format!("\n\nAnalisis AI:\n{ai_advice}")
                    };
                    let mut msg = format!(
                        "[PanelKu XDR {}] {rule_id} ({tech}): {title}\nSource: {src_ip}{evidence_block}{rem_block}{ai_section}",
                        sev.to_uppercase()
                    );
                    if msg.chars().count() > 3900 {
                        msg = msg.chars().take(3897).collect::<String>() + "...";
                    }

                    let mut sent_tg_interactive = false;
                    if let Some((tg_token, tg_chat)) = load_telegram_credentials(&db_xdr, &vault_xdr).await {
                        let url = format!("https://api.telegram.org/bot{tg_token}/sendMessage");
                        let _ = panelku_core::http::post_json(
                            &url,
                            &json!({
                                "chat_id": tg_chat,
                                "text": msg,
                                "reply_markup": {
                                    "inline_keyboard": [[
                                        { "text": "✅ Approve & Execute", "callback_data": format!("apr:{approval_id}:yes") },
                                        { "text": "⏳ Pending", "callback_data": format!("apr:{approval_id}:pending") },
                                        { "text": "❌ Dismiss", "callback_data": format!("apr:{approval_id}:no") }
                                    ]]
                                }
                            }),
                            10,
                        )
                        .await;
                        sent_tg_interactive = true;
                    }
                    dispatch_alerts_inner(&db_xdr, &vault_xdr, &msg, sent_tg_interactive).await;
                }
            }
        }
    });

    // 8. Telegram Interactive Approval Callback Poller (every 5s)
    let db_tg = db.clone();
    let vault_tg = vault.clone();
    tokio::spawn(async move {
        let mut last_update_id: i64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let Some((tg_token, tg_chat)) = load_telegram_credentials(&db_tg, &vault_tg).await else {
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            };
            let poll_url = format!(
                "https://api.telegram.org/bot{tg_token}/getUpdates?offset={}&timeout=2&allowed_updates=%5B%22callback_query%22%5D",
                last_update_id + 1
            );
            let Ok((status, body)) = panelku_core::http::request_json("GET", &poll_url, &[], None, 6).await else {
                continue;
            };
            if !(200..300).contains(&status) {
                continue;
            }
            let Ok(parsed) = serde_json::from_str::<Value>(&body) else {
                continue;
            };
            let Some(updates) = parsed["result"].as_array() else {
                continue;
            };
            for upd in updates {
                if let Some(uid) = upd["update_id"].as_i64() {
                    if uid > last_update_id {
                        last_update_id = uid;
                    }
                }
                let cq = &upd["callback_query"];
                if cq.is_null() {
                    continue;
                }
                let cq_id = cq["id"].as_str().unwrap_or("");
                let msg_chat_id = cq["message"]["chat"]["id"]
                    .as_i64()
                    .map(|n| n.to_string())
                    .or_else(|| cq["message"]["chat"]["id"].as_str().map(str::to_string))
                    .unwrap_or_default();
                if msg_chat_id != tg_chat {
                    continue;
                }
                let data_str = cq["data"].as_str().unwrap_or("");
                let parts: Vec<&str> = data_str.split(':').collect();
                if parts.len() == 3 && parts[0] == "apr" {
                    let reply_txt = handle_telegram_approval(&db_tg, parts[1], parts[2]).await;
                    let ack_url = format!("https://api.telegram.org/bot{tg_token}/answerCallbackQuery");
                    let _ = panelku_core::http::post_json(
                        &ack_url,
                        &json!({ "callback_query_id": cq_id, "text": reply_txt }),
                        8,
                    )
                    .await;
                    let msg_url = format!("https://api.telegram.org/bot{tg_token}/sendMessage");
                    let _ = panelku_core::http::post_json(
                        &msg_url,
                        &json!({ "chat_id": tg_chat, "text": format!("[PanelKu] {reply_txt}") }),
                        8,
                    )
                    .await;
                }
            }
        }
    });

    // 9. Smart AIOps Integrity & Autonomous Self-Healing Loop (every 5 minutes)
    let db_aiops = db.clone();
    let vault_aiops = vault.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        let mut aiops_cooldowns: HashMap<String, Instant> = HashMap::new();
        // Wait for initial boot cycle
        interval.tick().await;
        loop {
            interval.tick().await;
            let cfg_row: Option<(Option<String>,)> =
                sqlx::query_as("SELECT value FROM settings WHERE key = 'autoheal_config'")
                    .fetch_optional(&db_aiops)
                    .await
                    .ok()
                    .flatten();
            let cfg: Value = cfg_row
                .and_then(|(v,)| v)
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| json!({ "enabled": true, "aiAutonomyMode": "approval" }));
            if cfg["enabled"].as_bool() == Some(false) {
                continue;
            }
            let mode = cfg["aiAutonomyMode"].as_str().unwrap_or("approval");
            if mode == "observe" {
                continue;
            }
            let snapshot = panelku_security::autoheal::collect_integrity_snapshot(&db_aiops).await;
            if snapshot["hasIssues"].as_bool() != Some(true) {
                continue;
            }
            if !should_alert(&mut aiops_cooldowns, "aiops:sweep") {
                continue;
            }
            // Always execute safe actions automatically when AI is active (not observe mode)
            // so safe remediations only send a notification without requiring manual approval.
            let execute_safe = true;
            if let Ok(result) = panelku_security::autoheal::run_ai_decision_cycle(
                &db_aiops,
                &vault_aiops,
                None,
                execute_safe,
            )
            .await
            {
                let executed = result["executedActions"].as_array().cloned().unwrap_or_default();
                if !executed.is_empty() {
                    let lines: Vec<String> = executed
                        .iter()
                        .map(|a| {
                            format!(
                                "• {}: {}",
                                a["action"].as_str().unwrap_or("action"),
                                a["summary"].as_str().unwrap_or("")
                            )
                        })
                        .collect();
                    let grade = result["healthGrade"].as_str().unwrap_or("?");
                    dispatch_alerts(
                        &db_aiops,
                        &vault_aiops,
                        &format!(
                            "[PanelKu AI Auto-Handled | Grade {grade}] Sudah ditangani otomatis (tidak perlu persetujuan):\n{}",
                            lines.join("\n")
                        ),
                    )
                    .await;
                }

                let pending = result["pendingApprovals"].as_array().cloned().unwrap_or_default();
                if !pending.is_empty() {
                    if let Some((tg_token, tg_chat)) =
                        load_telegram_credentials(&db_aiops, &vault_aiops).await
                    {
                        let url = format!("https://api.telegram.org/bot{tg_token}/sendMessage");
                        for item in pending.iter().take(5) {
                            let aid = item["id"].as_str().unwrap_or("");
                            let title = item["title"].as_str().unwrap_or("Issue");
                            let act = item["action"].as_str().unwrap_or("manual_review");
                            let tgt = item["target"].as_str().unwrap_or("");
                            let reason = item["reasoning"].as_str().unwrap_or("");
                            let text = format!(
                                "[PanelKu AIOps Approval]\nIssue: {title}\nProposed: {act} {tgt}\nAlasan: {reason}"
                            );
                            let _ = panelku_core::http::post_json(
                                &url,
                                &json!({
                                    "chat_id": tg_chat,
                                    "text": text,
                                    "reply_markup": {
                                        "inline_keyboard": [[
                                            { "text": "✅ Approve & Execute", "callback_data": format!("apr:{aid}:yes") },
                                            { "text": "⏳ Pending", "callback_data": format!("apr:{aid}:pending") },
                                            { "text": "❌ Dismiss", "callback_data": format!("apr:{aid}:no") }
                                        ]]
                                    }
                                }),
                                10,
                            )
                            .await;
                        }
                    }
                }
            }
        }
    });

    // 10. Scheduled Executive & Compliance Report Dispatcher (checked every 6 hours)
    let db_rep = db.clone();
    let vault_rep = vault.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 3600));
        interval.tick().await;
        loop {
            interval.tick().await;
            let raw: Option<(Option<String>,)> =
                sqlx::query_as("SELECT value FROM settings WHERE key = 'soc_report_schedule'")
                    .fetch_optional(&db_rep)
                    .await
                    .ok()
                    .flatten();
            let Some(mut cfg) = raw
                .and_then(|(v,)| v)
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            else {
                continue;
            };
            if cfg["enabled"].as_bool() != Some(true) {
                continue;
            }
            let min_hours = match cfg["frequency"].as_str().unwrap_or("weekly") {
                "daily" => 24i64,
                "monthly" => 24 * 30,
                _ => 24 * 7,
            };
            let due = cfg["lastSentAt"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| (Utc::now() - dt.with_timezone(&Utc)).num_hours() >= min_hours)
                .unwrap_or(true);
            if !due {
                continue;
            }
            let lang = cfg["language"].as_str().unwrap_or("en");
            let format = cfg["format"].as_str().unwrap_or("markdown");
            let report = panelku_security::soc_live::build_executive_compliance_report(
                &db_rep, lang, format,
            )
            .await;
            dispatch_alerts(&db_rep, &vault_rep, &report).await;
            let now = Utc::now().to_rfc3339();
            cfg["lastSentAt"] = json!(now);
            let _ = sqlx::query(
                "UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = 'soc_report_schedule'",
            )
            .bind(cfg.to_string())
            .bind(&now)
            .execute(&db_rep)
            .await;
        }
    });

    // 11. CISA KEV Feed Sync & Host Future-CVE Correlation (every 12 hours)
    let db_kev = db.clone();
    let storage_kev = storage_dir.clone();
    let vault_kev = vault.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(12 * 3600));
        loop {
            interval.tick().await;
            if let Some(alert_msg) =
                panelku_security::kev::scheduled_kev_sync_and_scan(&db_kev, &storage_kev).await
            {
                dispatch_alerts(&db_kev, &vault_kev, &alert_msg).await;
            }
        }
    });
}

async fn find_system_ai_user_id(db: &SqlitePool, vault: &SecretVault) -> Option<String> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, ai_settings FROM users WHERE is_active = 1 ORDER BY is_super_admin DESC, created_at ASC",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (uid, _) in rows {
        if let Ok(Some(_)) = panelku_core::ai::load_user_ai_config(db, vault, &uid).await {
            return Some(uid);
        }
    }
    None
}

async fn block_ip_gateway(db: &SqlitePool, target: &str, reason: &str) -> Result<(), sqlx::Error> {
    let now = Utc::now();
    let exp = (now + ChronoDuration::hours(24)).to_rfc3339();
    let now_s = now.to_rfc3339();
    let (ip_col, cidr_col) = if target.contains('/') {
        ("", target)
    } else {
        (target, "")
    };
    sqlx::query(
        "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
         VALUES (?1, ?2, ?3, 'ai:auto', ?4, ?5, 0, ?6)
         ON CONFLICT(ip, cidr) DO UPDATE SET expires_at = excluded.expires_at, reason = excluded.reason, synced_nft = 0",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(ip_col)
    .bind(cidr_col)
    .bind(reason)
    .bind(&exp)
    .bind(&now_s)
    .execute(db)
    .await?;
    Ok(())
}

async fn handle_telegram_approval(db: &SqlitePool, approval_id: &str, decision: &str) -> String {
    let key = format!("ai_approval:{approval_id}");
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    let Some(mut val) = row.and_then(|(v,)| v).and_then(|s| serde_json::from_str::<Value>(&s).ok()) else {
        return format!("Approval {approval_id} tidak ditemukan.");
    };
    let alert_id = val["alertId"].as_str().unwrap_or("").to_string();
    let rule_id = val["ruleId"].as_str().unwrap_or("").to_string();
    let src_ip = val["srcIp"].as_str().unwrap_or("host").to_string();
    let title = val["title"].as_str().unwrap_or("Security Incident").to_string();
    let now = Utc::now().to_rfc3339();

    let (new_status, alert_status, summary) = match decision {
        "yes" => {
            if val["source"].as_str() == Some("aiops") {
                let act = val["action"].as_str().unwrap_or("manual_review");
                let tgt = val["target"].as_str().unwrap_or("");
                let msg = match panelku_security::autoheal::execute_allowlisted_action(
                    db,
                    act,
                    tgt,
                    "telegram-admin",
                )
                .await
                {
                    Ok(res) => format!(
                        "AIOps disetujui ({act} {tgt}): {}",
                        res["summary"].as_str().unwrap_or("ok")
                    ),
                    Err(e) => format!("AIOps gagal ({act} {tgt}): {e}"),
                };
                ("approved", "contained", msg)
            } else {
                let mut actions = Vec::new();
                let mut targets = panelku_security::autoheal::extract_public_ips(&src_ip);
                if targets.is_empty() {
                    if let Some(ev_arr) = val["evidence"].as_array() {
                        let ev_joined = ev_arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(" ");
                        targets = panelku_security::autoheal::extract_public_ips(&ev_joined);
                    }
                }
                if !targets.is_empty() {
                    let mut blocked = Vec::new();
                    for target in &targets {
                        if block_ip_gateway(
                            db,
                            target,
                            &format!("Admin approved via Telegram ({rule_id})"),
                        )
                        .await
                        .is_ok()
                        {
                            blocked.push(target.clone());
                        }
                    }
                    let _ = panelku_security::gateway::sync_nftables_blocklist(db).await;
                    if !blocked.is_empty() {
                        actions.push(format!("IP {} diblokir (nftables synced)", blocked.join(", ")));
                    }
                }
                let case_id = Uuid::new_v4().to_string();
                let notes_json = json!([{ "text": "Approved via Telegram Bot", "at": now }]).to_string();
                let _ = sqlx::query(
                    "INSERT INTO soar_cases (id, title, severity, status, src_ip, linked_alert_id, notes_json, created_at, updated_at)
                     VALUES (?1, ?2, ?3, 'investigating', ?4, ?5, ?6, ?7, ?7)",
                )
                .bind(&case_id)
                .bind(&title)
                .bind(val["severity"].as_str().unwrap_or("high"))
                .bind(&src_ip)
                .bind(&alert_id)
                .bind(&notes_json)
                .bind(&now)
                .execute(db)
                .await;
                actions.push("SOAR case dibuat".into());
                ("approved", "contained", format!("Disetujui ({rule_id}): {}", actions.join(", ")))
            }
        }
        "pending" => ("pending", "investigating", format!("Ditandai Pending/Investigating ({rule_id})")),
        _ => ("dismissed", "false_positive", format!("Diabaikan ({rule_id})")),
    };

    if !alert_id.is_empty() {
        let _ = sqlx::query(
            "UPDATE xdr_alerts SET status = ?1, active_response = ?2, updated_at = ?3 WHERE id = ?4",
        )
        .bind(alert_status)
        .bind(format!("telegram:{new_status}"))
        .bind(&now)
        .bind(&alert_id)
        .execute(db)
        .await;
    }

    if let Some(obj) = val.as_object_mut() {
        obj.insert("status".into(), Value::String(new_status.into()));
        obj.insert("decidedAt".into(), Value::String(now.clone()));
    }
    let _ = sqlx::query("UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = ?3")
        .bind(val.to_string())
        .bind(&now)
        .bind(&key)
        .execute(db)
        .await;

    panelku_core::record_audit(
        db,
        "system",
        "telegram-admin",
        format!("security.approval.{new_status}"),
        "security",
        Some(approval_id.to_string()),
        Some(summary.clone()),
    );
    summary
}
