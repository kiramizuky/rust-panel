use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;
use sqlx::SqlitePool;
use sysinfo::System;
use uuid::Uuid;

use panelku_core::guard::run_safe_command;

pub fn start_background_jobs(db: SqlitePool) {
    // 1. Monitor History Job (every 60s)
    let db_mon = db.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            let metrics = tokio::task::spawn_blocking(|| {
                let mut sys = System::new_all();
                sys.refresh_cpu_all();
                sys.refresh_memory();
                json!({
                    "cpuPercent": sys.global_cpu_usage(),
                    "memUsed": sys.used_memory(),
                    "memTotal": sys.total_memory(),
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

    // 3. Health & Auto-Heal Job (every 120s)
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(120));
        loop {
            interval.tick().await;
            for svc in ["nginx", "mariadb", "redis-server", "docker"] {
                let state = run_safe_command("systemctl", &["is-active", svc], 2500).await;
                if !state.ok && state.stdout.trim() == "failed" {
                    let id = Uuid::new_v4().to_string();
                    let now = Utc::now().to_rfc3339();
                    let _ = sqlx::query(
                        "INSERT INTO incident_reports (id, title, incident_type, severity, summary, root_cause, status, created_at)
                         VALUES (?1, ?2, 'service_down', 'critical', ?3, 'systemd unit failed', 'open', ?4)",
                    )
                    .bind(&id)
                    .bind(format!("Service {svc} failed"))
                    .bind(format!("Systemd unit {svc} entered failed state"))
                    .bind(&now)
                    .execute(&db)
                    .await;
                }
            }
        }
    });
}
