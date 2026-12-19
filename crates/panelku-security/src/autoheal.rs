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

#[derive(Deserialize)]
pub struct IncidentsQuery {
    pub limit: Option<i64>,
}

pub async fn list_incidents(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Query(q): axum::extract::Query<IncidentsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);

    let rows: Vec<(String, String, String, String, String, String, Option<String>, String, String)> =
        sqlx::query_as(
            "SELECT id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at
             FROM incident_reports ORDER BY created_at DESC LIMIT ?1",
        )
        .bind(limit)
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
                    "type": incident_type,
                    "severity": severity,
                    "summary": summary,
                    "message": summary,
                    "rootCause": root_cause,
                    "remediationAction": remediation_action,
                    "status": status,
                    "createdAt": created_at,
                    "created": created_at,
                })
            },
        )
        .collect();

    Ok(ok(
        json!({ "incidents": incidents }),
        "Daftar laporan insiden auto-heal berhasil diambil",
    ))
}

fn default_autoheal_services() -> Value {
    json!([
        { "name": "nginx", "displayName": "Nginx Web Server", "type": "systemd", "enabled": true, "critical": true },
        { "name": "mariadb", "displayName": "MariaDB / MySQL", "type": "systemd", "enabled": true, "critical": true },
        { "name": "redis", "displayName": "Redis Cache", "type": "systemd", "enabled": true, "critical": false },
        { "name": "docker", "displayName": "Docker Engine", "type": "systemd", "enabled": true, "critical": true },
    ])
}

fn default_autoheal_config() -> Value {
    json!({
        "enabled": true,
        "intervalSeconds": 180,
        "checkInterval": 180,
        "maxRetries": 3,
        "cooldownMinutes": 15,
        "notifyOnHeal": true,
        "notifyOnRecovery": true,
        "cpuThreshold": 90,
        "ramThreshold": 90,
        "memoryThreshold": 90,
        "diskThreshold": 90,
        "modules": {
            "web": true,
            "database": true,
            "container": true,
            "storage": true,
            "security": true,
            "runtime": true,
        },
        "services": default_autoheal_services(),
    })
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
    let mut cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(default_autoheal_config);

    if let Some(obj) = cfg.as_object_mut() {
        let interval = obj
            .get("checkInterval")
            .or_else(|| obj.get("intervalSeconds"))
            .and_then(|v| v.as_u64())
            .unwrap_or(180);
        obj.entry("checkInterval").or_insert_with(|| json!(interval));
        obj.entry("intervalSeconds").or_insert_with(|| json!(interval));
        let mem_th = obj
            .get("memoryThreshold")
            .or_else(|| obj.get("ramThreshold"))
            .and_then(|v| v.as_u64())
            .unwrap_or(90);
        obj.entry("memoryThreshold").or_insert_with(|| json!(mem_th));
        obj.entry("ramThreshold").or_insert_with(|| json!(mem_th));
        obj.entry("cpuThreshold").or_insert_with(|| json!(90));
        obj.entry("diskThreshold").or_insert_with(|| json!(90));
        obj.entry("modules").or_insert_with(|| {
            json!({
                "web": true,
                "database": true,
                "container": true,
                "storage": true,
                "security": true,
                "runtime": true,
            })
        });
        let svcs_norm = match obj.get("services") {
            Some(Value::Array(arr)) if !arr.is_empty() => Value::Array(
                arr.iter()
                    .map(|item| {
                        if let Some(s) = item.as_str() {
                            json!({
                                "name": s,
                                "displayName": s,
                                "type": "systemd",
                                "enabled": true,
                                "critical": matches!(s, "nginx" | "mariadb" | "mysql" | "postgresql" | "docker"),
                            })
                        } else {
                            item.clone()
                        }
                    })
                    .collect(),
            ),
            _ => default_autoheal_services(),
        };
        obj.insert("services".into(), svcs_norm);
    }

    Ok(ok(json!({ "config": cfg }), "Auto-heal config retrieved"))
}

pub async fn save_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let existing_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'autoheal_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let mut merged: Value = existing_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(default_autoheal_config);
    if let (Some(dst), Some(src)) = (merged.as_object_mut(), body.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
        if let Some(interval) = dst
            .get("checkInterval")
            .or_else(|| dst.get("intervalSeconds"))
            .and_then(|v| v.as_u64())
        {
            dst.insert("checkInterval".into(), json!(interval));
            dst.insert("intervalSeconds".into(), json!(interval));
        }
        if let Some(mem_th) = dst
            .get("memoryThreshold")
            .or_else(|| dst.get("ramThreshold"))
            .and_then(|v| v.as_u64())
        {
            dst.insert("memoryThreshold".into(), json!(mem_th));
            dst.insert("ramThreshold".into(), json!(mem_th));
        }
    } else {
        merged = body;
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'autoheal_config', ?2, 'json', 'autoheal', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(merged.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "saved": true, "config": merged }), "Auto-heal config saved"))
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
        let norm_status = if active { "healthy" } else { "critical" };
        statuses.push(json!({
            "name": svc,
            "serviceName": unit,
            "unit": unit,
            "service": unit,
            "eligible": true,
            "active": active,
            "state": state,
            "status": norm_status,
            "message": format!("service state: {state}"),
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

pub async fn diagnose_all(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let cfg_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'autoheal_config'")
            .fetch_optional(&ctx.db)
            .await
            .unwrap_or(None);
    let cfg: Value = cfg_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(default_autoheal_config);
    let mods = cfg.get("modules").cloned().unwrap_or_else(|| json!({}));
    let mod_enabled = |k: &str| mods.get(k).and_then(|v| v.as_bool()).unwrap_or(true);

    let check_group = |svcs: &[&'static str]| {
        let list: Vec<&'static str> = svcs.to_vec();
        async move {
            let mut items = Vec::new();
            for s in list {
                let unit = panelku_core::distro::resolve_service_name(s).await;
                let installed = run_safe_command("systemctl", &["cat", &unit], 1500).await.ok
                    || std::path::Path::new(&format!("/etc/init.d/{unit}")).exists();
                if !installed {
                    continue;
                }
                let (_, active, state) = panelku_core::distro::service_is_active(s).await;
                items.push(json!({
                    "name": unit,
                    "status": if active { "healthy" } else { "critical" },
                    "message": format!("service state: {state}"),
                }));
            }
            items
        }
    };

    let web_items = check_group(&["nginx", "apache", "caddy"]).await;
    let db_items = check_group(&["mariadb", "mysql", "postgresql", "redis", "mongod"]).await;
    let container_items = check_group(&["docker"]).await;
    let security_items = check_group(&["fail2ban", "ufw"]).await;
    let runtime_items = check_group(&["php-fpm", "supervisor"]).await;

    let (mem_pct, disk_pct) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        sys.refresh_memory();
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
        (mem, disk)
    })
    .await
    .unwrap_or((0.0, 0.0));

    let storage_items = vec![
        json!({
            "name": "Disk Usage",
            "status": if disk_pct < 85.0 { "healthy" } else if disk_pct < 95.0 { "warning" } else { "critical" },
            "message": format!("{disk_pct:.1}% used"),
        }),
        json!({
            "name": "Memory Usage",
            "status": if mem_pct < 85.0 { "healthy" } else if mem_pct < 95.0 { "warning" } else { "critical" },
            "message": format!("{mem_pct:.1}% used"),
        }),
    ];

    Ok(ok(
        json!({
            "diagnosis": {
                "web": { "name": "Web Servers", "enabled": mod_enabled("web"), "items": web_items },
                "database": { "name": "Databases", "enabled": mod_enabled("database"), "items": db_items },
                "container": { "name": "Containers", "enabled": mod_enabled("container"), "items": container_items },
                "storage": { "name": "Storage & Memory", "enabled": mod_enabled("storage"), "items": storage_items },
                "security": { "name": "Security Services", "enabled": mod_enabled("security"), "items": security_items },
                "runtime": { "name": "App Runtimes", "enabled": mod_enabled("runtime"), "items": runtime_items },
            }
        }),
        "Module diagnostics completed",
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
    let target_svc = body
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"));
    match body.module.as_str() {
        "disk" | "storage" => {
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
            Ok(ok(json!({ "module": "storage", "healed": true }), "Storage cleanup completed").into_response())
        }
        "memory" => {
            let _ = run_safe_command("bash", &["-c", "sync && echo 3 > /proc/sys/vm/drop_caches"], 5000).await;
            record_incident(&ctx.db, "Memory Cache Drop", "memory_reclaim", "medium", "Dropped page/dentry/inode caches", "High memory pressure", "drop_caches=3", "resolved").await;
            Ok(ok(json!({ "module": "memory", "healed": true }), "Memory caches reclaimed").into_response())
        }
        "web" | "database" | "container" | "security" | "runtime" => {
            if let Some(svc) = target_svc {
                return heal_service(user, State(ctx), Json(HealServiceBody { name: svc.to_string() }))
                    .await
                    .map(IntoResponse::into_response);
            }
            let group: &[&str] = match body.module.as_str() {
                "web" => &["nginx", "apache", "caddy"],
                "database" => &["mariadb", "mysql", "postgresql", "redis"],
                "container" => &["docker"],
                "security" => &["fail2ban", "ufw"],
                "runtime" => &["php-fpm", "supervisor"],
                _ => &[],
            };
            let mut healed = Vec::new();
            for svc in group {
                let unit = panelku_core::distro::resolve_service_name(svc).await;
                let installed = run_safe_command("systemctl", &["cat", &unit], 1500).await.ok
                    || std::path::Path::new(&format!("/etc/init.d/{unit}")).exists();
                if !installed {
                    continue;
                }
                let (_, active, _) = panelku_core::distro::service_is_active(svc).await;
                if !active {
                    let res = panelku_core::distro::service_control(svc, "restart").await;
                    healed.push(json!({ "service": unit, "ok": res.ok }));
                }
            }
            Ok(ok(
                json!({ "module": body.module, "healed": healed }),
                format!("Module '{}' auto-heal completed", body.module),
            )
            .into_response())
        }
        _ => {
            if let Some(svc) = target_svc {
                heal_service(user, State(ctx), Json(HealServiceBody { name: svc.to_string() }))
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
