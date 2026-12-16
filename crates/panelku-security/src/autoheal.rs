use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use sysinfo::System;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

const MONITORED_SERVICES: &[&str] = &[
    "nginx",
    "caddy",
    "apache",
    "apache2",
    "httpd",
    "mariadb",
    "mysql",
    "mysqld",
    "postgresql",
    "redis",
    "redis-server",
    "docker",
    "fail2ban",
];

const DEFAULT_LOGICAL_SERVICES: &[&str] = &[
    "nginx",
    "caddy",
    "apache",
    "mariadb",
    "postgresql",
    "redis",
    "docker",
    "fail2ban",
];

async fn record_incident(
    db: &sqlx::SqlitePool,
    title: &str,
    incident_type: &str,
    severity: &str,
    summary: &str,
    root_cause: &str,
    remediation_action: &str,
    status: &str,
) {
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO incident_reports (id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)",
    )
    .bind(&id)
    .bind(title)
    .bind(incident_type)
    .bind(severity)
    .bind(summary)
    .bind(root_cause)
    .bind(remediation_action)
    .bind(status)
    .bind(&now)
    .execute(db)
    .await;
}

pub async fn list_incidents(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;

    let rows: Vec<(String, String, String, String, String, String, Option<String>, String, String)> =
        sqlx::query_as(
            "SELECT id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at
             FROM incident_reports ORDER BY created_at DESC LIMIT 50",
        )
        .fetch_all(&ctx.db)
        .await?;

    let incidents: Vec<Value> = rows
        .into_iter()
        .map(
            |(id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at)| {
                json!({
                    "id": id,
                    "title": title,
                    "incidentType": incident_type,
                    "severity": severity,
                    "summary": summary,
                    "rootCause": root_cause,
                    "remediationAction": remediation_action,
                    "status": status,
                    "createdAt": created_at,
                })
            },
        )
        .collect();

    Ok(ok(
        json!({ "incidents": incidents }),
        "Daftar laporan insiden auto-heal berhasil diambil",
    ))
}

pub async fn get_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'autoheal_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| {
            json!({
                "enabled": true,
                "intervalSeconds": 60,
                "cpuThreshold": 90,
                "ramThreshold": 90,
                "diskThreshold": 90,
                "services": ["nginx", "mariadb", "redis", "docker"],
            })
        });
    Ok(ok(json!({ "config": cfg }), "Auto-heal config retrieved"))
}

pub async fn save_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'autoheal_config', ?2, 'json', 'autoheal', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(body.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "saved": true, "config": body }), "Auto-heal config saved"))
}

pub async fn run_health_check(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;

    let mut statuses = Vec::new();
    for svc in DEFAULT_LOGICAL_SERVICES {
        let unit = panelku_core::distro::resolve_service_name(svc).await;
        let installed = run_safe_command("systemctl", &["cat", &unit], 2000).await.ok
            || std::path::Path::new(&format!("/etc/init.d/{unit}")).exists();
        if !installed {
            continue;
        }
        let (_, active, state) = panelku_core::distro::service_is_active(svc).await;
        statuses.push(json!({
            "name": unit,
            "service": unit,
            "active": active,
            "state": state,
        }));
    }

    let (cpu, mem_pct, disk_pct) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(150));
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let cpu = (sys.global_cpu_usage() as f64 * 10.0).round() / 10.0;
        let mem = ((sys.used_memory() as f64 / sys.total_memory().max(1) as f64) * 100.0 * 10.0).round() / 10.0;
        let disks = sysinfo::Disks::new_with_refreshed_list();
        let disk = disks
            .list()
            .first()
            .map(|d| {
                let tot = d.total_space().max(1) as f64;
                let used = d.total_space().saturating_sub(d.available_space()) as f64;
                ((used / tot) * 100.0 * 10.0).round() / 10.0
            })
            .unwrap_or(0.0);
        (cpu, mem, disk)
    })
    .await
    .unwrap_or((0.0, 0.0, 0.0));

    let all_up = statuses.iter().all(|s| s["active"].as_bool().unwrap_or(false));
    Ok(ok(
        json!({
            "healthy": all_up && cpu < 90.0 && mem_pct < 90.0 && disk_pct < 90.0,
            "services": statuses,
            "metrics": { "cpu": cpu, "ram": mem_pct, "disk": disk_pct },
        }),
        "Pemeriksaan kesehatan layanan selesai",
    ))
}

#[derive(Deserialize)]
pub struct HealServiceBody {
    pub name: String,
}

pub async fn heal_service(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<HealServiceBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let svc = body.name.trim();
    if !MONITORED_SERVICES.contains(&svc) {
        return Err(AppError::BadRequest("Service is not in monitored allowlist".into()));
    }
    let out = panelku_core::distro::service_control(svc, "restart").await;
    let status = if out.ok { "resolved" } else { "failed" };
    record_incident(
        &ctx.db,
        &format!("Auto-Heal Restart: {svc}"),
        "service_restart",
        if out.ok { "medium" } else { "high" },
        &format!("Restarted service {svc}"),
        "Manual or automated health remediation",
        &format!("systemctl restart {svc}"),
        status,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "service": svc, "healed": true }), format!("Service {svc} restarted")))
}

pub async fn heal_all(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let mut healed = Vec::new();
    for svc in DEFAULT_LOGICAL_SERVICES {
        let unit = panelku_core::distro::resolve_service_name(svc).await;
        let installed = run_safe_command("systemctl", &["cat", &unit], 2000).await.ok
            || std::path::Path::new(&format!("/etc/init.d/{unit}")).exists();
        if !installed {
            continue;
        }
        let (_, active, _) = panelku_core::distro::service_is_active(svc).await;
        if !active {
            let restart = panelku_core::distro::service_control(svc, "restart").await;
            healed.push(json!({ "service": unit, "ok": restart.ok }));
            record_incident(
                &ctx.db,
                &format!("Auto-Heal All: {unit}"),
                "service_recovery",
                "high",
                &format!("Service {unit} was inactive; attempted restart"),
                "Inactive service unit",
                &format!("service_control restart {unit}"),
                if restart.ok { "resolved" } else { "failed" },
            )
            .await;
        }
    }
    Ok(ok(json!({ "healed": healed }), "Auto-heal all services completed"))
}

#[derive(Deserialize)]
pub struct HealModuleBody {
    pub module: String,
    pub target: Option<String>,
}

pub async fn heal_module(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<HealModuleBody>,
) -> Result<axum::response::Response, AppError> {
    user.require_permission("autoheal", "manage")?;
    match body.module.as_str() {
        "disk" => {
            let clean_cmd = panelku_core::distro::pkg_clean_cmd().await;
            let _ = run_safe_command("bash", &["-c", &clean_cmd], 15_000).await;
            let _ = run_safe_command("journalctl", &["--vacuum-time=7d"], 10_000).await;
            record_incident(
                &ctx.db,
                "Disk Auto-Heal",
                "disk_cleanup",
                "medium",
                "Cleaned package manager cache and rotated journals",
                "High disk usage",
                &format!("{clean_cmd} && journalctl --vacuum-time=7d"),
                "resolved",
            )
            .await;
            Ok(ok(json!({ "module": "disk", "healed": true }), "Disk cleanup completed").into_response())
        }
        "memory" => {
            let _ = run_safe_command("bash", &["-c", "sync && echo 3 > /proc/sys/vm/drop_caches"], 5000).await;
            record_incident(&ctx.db, "Memory Cache Drop", "memory_reclaim", "medium", "Dropped page/dentry/inode caches", "High memory pressure", "drop_caches=3", "resolved").await;
            Ok(ok(json!({ "module": "memory", "healed": true }), "Memory caches reclaimed").into_response())
        }
        _ => {
            if let Some(svc) = body.target {
                heal_service(user, State(ctx), Json(HealServiceBody { name: svc }))
                    .await
                    .map(IntoResponse::into_response)
            } else {
                heal_all(user, State(ctx))
                    .await
                    .map(IntoResponse::into_response)
            }
        }
    }
}

pub async fn emergency_clean(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let clean_cmd = panelku_core::distro::pkg_clean_cmd().await;
    let _ = run_safe_command("bash", &["-c", &clean_cmd], 15_000).await;
    let _ = run_safe_command("journalctl", &["--vacuum-time=3d"], 10_000).await;
    let _ = run_safe_command("bash", &["-c", "rm -rf /tmp/panelku_* /tmp/*.tmp 2>/dev/null || true"], 5000).await;
    record_incident(
        &ctx.db,
        "Emergency Disk Clean",
        "emergency_clean",
        "high",
        "Performed emergency cleanup of package cache, logs, and temp files",
        "Emergency disk threshold",
        &format!("{clean_cmd} && journalctl --vacuum-time=3d"),
        "resolved",
    )
    .await;
    Ok(ok(json!({ "cleaned": true }), "Emergency cleanup completed"))
}
