use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sysinfo::System;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError, SecretVault};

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
        "aiAutonomyMode": "approval",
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

// ─────────────────────────────────────────────────────────────────────────────
// Smart AIOps: Deep Integrity Diagnostics, Allowlisted Executor & AI Decisions
// ─────────────────────────────────────────────────────────────────────────────

pub async fn collect_integrity_snapshot(db: &sqlx::SqlitePool) -> Value {
    // 1. SQLite Panel DB Integrity
    let sqlite_check = sqlx::query_scalar::<_, String>("PRAGMA quick_check")
        .fetch_one(db)
        .await
        .unwrap_or_else(|e| format!("error: {e}"));
    let sqlite_ok = sqlite_check.trim().eq_ignore_ascii_case("ok");

    // 2. Web Server Config Syntax (nginx / apache)
    let nginx_installed = run_safe_command("which", &["nginx"], 2000).await.ok;
    let nginx_syntax = if nginx_installed {
        let out = run_safe_command("nginx", &["-t"], 5000).await;
        json!({
            "installed": true,
            "ok": out.ok,
            "detail": if out.ok { "syntax ok".to_string() } else { out.stderr.chars().take(300).collect() },
        })
    } else {
        json!({ "installed": false, "ok": true, "detail": "not installed" })
    };

    let apache_installed = run_safe_command("which", &["apachectl"], 2000).await.ok;
    let apache_syntax = if apache_installed {
        let out = run_safe_command("apachectl", &["-t"], 5000).await;
        json!({
            "installed": true,
            "ok": out.ok,
            "detail": if out.ok { "syntax ok".to_string() } else { out.stderr.chars().take(300).collect() },
        })
    } else {
        json!({ "installed": false, "ok": true, "detail": "not installed" })
    };

    // 3. Package Manager Corruption (dpkg --audit)
    let dpkg_installed = run_safe_command("which", &["dpkg"], 2000).await.ok;
    let dpkg_audit = if dpkg_installed {
        let out = run_safe_command("dpkg", &["--audit"], 5000).await;
        let dirty = !out.stdout.trim().is_empty();
        json!({
            "installed": true,
            "ok": !dirty && out.ok,
            "detail": if dirty { out.stdout.trim().chars().take(400).collect() } else { "clean".to_string() },
        })
    } else {
        json!({ "installed": false, "ok": true, "detail": "not installed" })
    };

    // 4. Failed Systemd Units + recent journal error lines
    let failed_out = run_safe_command("systemctl", &["--failed", "--no-legend", "--plain"], 5000).await;
    let mut failed_units: Vec<String> = Vec::new();
    if failed_out.ok {
        for line in failed_out.stdout.lines() {
            if let Some(unit) = line.split_whitespace().next() {
                if !unit.is_empty() && unit.ends_with(".service") && failed_units.len() < 10 {
                    failed_units.push(unit.to_string());
                }
            }
        }
    }
    let mut failed_unit_logs: Vec<Value> = Vec::new();
    for unit in failed_units.iter().take(3) {
        let j = run_safe_command("journalctl", &["-u", unit, "-n", "10", "--no-pager"], 4000).await;
        let tail: String = j.stdout.trim().chars().take(600).collect();
        failed_unit_logs.push(json!({ "unit": unit, "logs": tail }));
    }

    // 5. Inode & Disk / CPU / RAM pressure
    let df_inode = run_safe_command("df", &["-iP", "/"], 3000).await;
    let inode_pct: u64 = df_inode
        .stdout
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().nth(4))
        .and_then(|s| s.trim_end_matches('%').parse::<u64>().ok())
        .unwrap_or(0);

    let (cpu_pct, ram_pct, disk_pct) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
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

    // 6. Open XDR Alerts
    let alert_rows: Vec<(String, String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, rule_id, title, severity, src_ip FROM xdr_alerts
         WHERE status IN ('open', 'investigating') ORDER BY updated_at DESC LIMIT 10",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    let open_alerts: Vec<Value> = alert_rows
        .into_iter()
        .map(|(id, rule_id, title, severity, src_ip)| {
            json!({
                "id": id,
                "ruleId": rule_id,
                "title": title,
                "severity": severity,
                "srcIp": src_ip.unwrap_or_else(|| "host".into()),
            })
        })
        .collect();

    let has_issues = !sqlite_ok
        || !nginx_syntax["ok"].as_bool().unwrap_or(true)
        || !apache_syntax["ok"].as_bool().unwrap_or(true)
        || !dpkg_audit["ok"].as_bool().unwrap_or(true)
        || !failed_units.is_empty()
        || disk_pct >= 90.0
        || inode_pct >= 90;

    json!({
        "hasIssues": has_issues,
        "sqlite": { "ok": sqlite_ok, "detail": sqlite_check },
        "nginxSyntax": nginx_syntax,
        "apacheSyntax": apache_syntax,
        "dpkgAudit": dpkg_audit,
        "failedUnits": failed_units,
        "failedUnitLogs": failed_unit_logs,
        "metrics": {
            "cpuPercent": (cpu_pct * 10.0).round() / 10.0,
            "ramPercent": (ram_pct * 10.0).round() / 10.0,
            "diskPercent": (disk_pct * 10.0).round() / 10.0,
            "inodePercent": inode_pct,
        },
        "openAlerts": open_alerts,
        "checkedAt": chrono::Utc::now().to_rfc3339(),
    })
}

/// Parse single or multiple public IPv4/IPv6 addresses and CIDRs from arbitrary text.
/// Filters out loopback, RFC1918 private, and link-local addresses; deduplicates preserving order.
pub fn extract_public_ips(raw: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in raw.split(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | '|' | '[' | ']' | '"' | '\'')
    }) {
        let candidate = tok.trim().trim_matches(|c: char| matches!(c, '(' | ')' | '{' | '}'));
        if candidate.is_empty() {
            continue;
        }
        let valid = if let Some((ip_str, prefix_str)) = candidate.split_once('/') {
            if let (Ok(addr), Ok(prefix)) = (ip_str.parse::<std::net::IpAddr>(), prefix_str.parse::<u8>()) {
                let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
                prefix <= max_prefix && !crate::xdr::is_private_or_loopback_ip(ip_str)
            } else {
                false
            }
        } else {
            candidate.parse::<std::net::IpAddr>().is_ok()
                && !crate::xdr::is_private_or_loopback_ip(candidate)
        };
        if valid && !out.iter().any(|existing| existing == candidate) {
            out.push(candidate.to_string());
        }
    }
    out
}

pub async fn execute_allowlisted_action(
    db: &sqlx::SqlitePool,
    action: &str,
    target: &str,
    actor: &str,
) -> Result<Value, AppError> {
    let act = action.trim().to_lowercase();
    let tgt = target.trim();

    let (executed, ok_flag, summary) = match act.as_str() {
        "restart_service" => {
            if tgt.is_empty()
                || tgt.starts_with('-')
                || !tgt
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                return Err(AppError::BadRequest("Invalid service target".into()));
            }
            let res = panelku_core::distro::service_control(tgt, "restart").await;
            (
                true,
                res.ok,
                if res.ok {
                    format!("Service '{tgt}' restarted successfully")
                } else {
                    format!("Failed restarting service '{tgt}': {}", res.stderr.trim())
                },
            )
        }
        "repair_dpkg" => {
            let out = run_safe_command("dpkg", &["--configure", "-a"], 30_000).await;
            (
                true,
                out.ok,
                if out.ok {
                    "dpkg --configure -a completed".to_string()
                } else {
                    format!("dpkg repair failed: {}", out.stderr.trim())
                },
            )
        }
        "clean_disk" => {
            let clean_cmd = panelku_core::distro::pkg_clean_cmd().await;
            let out1 = run_safe_command("bash", &["-c", &clean_cmd], 15_000).await;
            let out2 = run_safe_command("journalctl", &["--vacuum-time=7d"], 10_000).await;
            (
                true,
                out1.ok || out2.ok,
                "Cleaned package cache and vacuumed systemd journals (>7d)".to_string(),
            )
        }
        "reclaim_memory" => {
            let out = run_safe_command("sh", &["-c", "sync && echo 3 > /proc/sys/vm/drop_caches"], 5000).await;
            (
                true,
                out.ok,
                if out.ok {
                    "Memory caches reclaimed (drop_caches=3)".to_string()
                } else {
                    format!("Memory reclaim failed: {}", out.stderr.trim())
                },
            )
        }
        "checkpoint_sqlite" => {
            let res = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(db).await;
            (
                true,
                res.is_ok(),
                match res {
                    Ok(_) => "SQLite WAL checkpoint truncated successfully".to_string(),
                    Err(e) => format!("SQLite checkpoint failed: {e}"),
                },
            )
        }
        "block_ip" | "block_ips" | "block_multi_ip" => {
            let targets = extract_public_ips(tgt);
            if targets.is_empty() {
                return Err(AppError::BadRequest(
                    "No valid public IP/CIDR found to block".into(),
                ));
            }
            let now = chrono::Utc::now();
            let exp = (now + chrono::Duration::hours(24)).to_rfc3339();
            let now_s = now.to_rfc3339();
            let mut blocked: Vec<String> = Vec::new();
            for entry in &targets {
                let (ip_col, cidr_col) = if entry.contains('/') {
                    ("", entry.as_str())
                } else {
                    (entry.as_str(), "")
                };
                let res = sqlx::query(
                    "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
                     VALUES (?1, ?2, ?3, 'ai:decision', 'Blocked by AIOps decision', ?4, 0, ?5)
                     ON CONFLICT(ip, cidr) DO UPDATE SET expires_at = excluded.expires_at, reason = excluded.reason, synced_nft = 0",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(ip_col)
                .bind(cidr_col)
                .bind(&exp)
                .bind(&now_s)
                .execute(db)
                .await;
                if res.is_ok() {
                    blocked.push(entry.clone());
                }
            }
            let _ = crate::gateway::sync_nftables_blocklist(db).await;
            let ok_any = !blocked.is_empty();
            (
                true,
                ok_any,
                if ok_any {
                    format!(
                        "Blocked {} IP/CIDR(s): {} (nftables synced)",
                        blocked.len(),
                        blocked.join(", ")
                    )
                } else {
                    format!("Failed blocking IP/CIDR(s): {}", targets.join(", "))
                },
            )
        }
        _ => (
            false,
            true,
            "Requires manual administrator review".to_string(),
        ),
    };

    if executed {
        record_incident(
            db,
            &format!("AIOps Action: {act}"),
            "aiops_remediation",
            if ok_flag { "medium" } else { "high" },
            &summary,
            &format!("Triggered by {actor}"),
            &format!("{act} {tgt}"),
            if ok_flag { "resolved" } else { "failed" },
        )
        .await;
        panelku_core::record_audit(
            db,
            "system",
            actor,
            format!("aiops.{act}"),
            "autoheal",
            Some(tgt.to_string()),
            Some(summary.clone()),
        );
    }

    Ok(json!({
        "action": act,
        "target": tgt,
        "executed": executed,
        "ok": ok_flag,
        "summary": summary,
    }))
}

fn build_heuristic_decisions(snapshot: &Value) -> Value {
    let mut decisions: Vec<Value> = Vec::new();
    let mut grade = "A";

    if snapshot["sqlite"]["ok"].as_bool() == Some(false) {
        grade = "D";
        decisions.push(json!({
            "issue": "SQLite panel database integrity check reported anomalies",
            "severity": "critical",
            "risk": "safe_auto",
            "action": "checkpoint_sqlite",
            "target": "panelku.db",
            "reasoning": "Perform WAL checkpoint first; escalate to backup restore if corruption persists.",
        }));
    }
    if snapshot["dpkgAudit"]["ok"].as_bool() == Some(false) {
        if grade == "A" || grade == "B" {
            grade = "C";
        }
        decisions.push(json!({
            "issue": "Interrupted or unconfigured dpkg packages detected",
            "severity": "high",
            "risk": "safe_auto",
            "action": "repair_dpkg",
            "target": "dpkg",
            "reasoning": "Running dpkg --configure -a safely finishes interrupted package configuration.",
        }));
    }
    if snapshot["nginxSyntax"]["ok"].as_bool() == Some(false) {
        grade = "D";
        decisions.push(json!({
            "issue": "Nginx configuration syntax check failed",
            "severity": "high",
            "risk": "needs_approval",
            "action": "manual_review",
            "target": "nginx",
            "reasoning": "Broken config prevents reload; review nginx -t error details before restarting.",
        }));
    }
    if snapshot["apacheSyntax"]["ok"].as_bool() == Some(false) {
        grade = "D";
        decisions.push(json!({
            "issue": "Apache configuration syntax check failed",
            "severity": "high",
            "risk": "needs_approval",
            "action": "manual_review",
            "target": "apache",
            "reasoning": "Review apachectl -t error details before reloading.",
        }));
    }
    if let Some(units) = snapshot["failedUnits"].as_array() {
        for u in units.iter().take(5) {
            if let Some(name) = u.as_str() {
                if grade == "A" {
                    grade = "B";
                }
                let is_monitored = MONITORED_SERVICES
                    .iter()
                    .any(|m| name.starts_with(m));
                decisions.push(json!({
                    "issue": format!("Systemd unit '{name}' is in failed state"),
                    "severity": "high",
                    "risk": if is_monitored { "safe_auto" } else { "needs_approval" },
                    "action": "restart_service",
                    "target": name,
                    "reasoning": if is_monitored {
                        "Monitored core service is safe to auto-restart."
                    } else {
                        "Non-core unit failure; confirm before restarting."
                    },
                }));
            }
        }
    }
    let disk_pct = snapshot["metrics"]["diskPercent"].as_f64().unwrap_or(0.0);
    let inode_pct = snapshot["metrics"]["inodePercent"].as_u64().unwrap_or(0);
    if disk_pct >= 90.0 || inode_pct >= 90 {
        if grade == "A" || grade == "B" {
            grade = "C";
        }
        decisions.push(json!({
            "issue": format!("High disk ({disk_pct:.1}%) or inode ({inode_pct}%) pressure"),
            "severity": "high",
            "risk": "safe_auto",
            "action": "clean_disk",
            "target": "/",
            "reasoning": "Cleaning package caches and vacuuming old journals safely frees space.",
        }));
    }
    let ram_pct = snapshot["metrics"]["ramPercent"].as_f64().unwrap_or(0.0);
    if ram_pct >= 92.0 {
        decisions.push(json!({
            "issue": format!("High memory usage ({ram_pct:.1}%)"),
            "severity": "medium",
            "risk": "safe_auto",
            "action": "reclaim_memory",
            "target": "kernel",
            "reasoning": "Dropping kernel page/dentry/inode caches relieves memory pressure safely.",
        }));
    }

    let summary = if decisions.is_empty() {
        "System integrity and core services look healthy.".to_string()
    } else {
        format!(
            "Detected {} actionable issue(s) via heuristic diagnostics.",
            decisions.len()
        )
    };

    json!({
        "healthGrade": grade,
        "summary": summary,
        "decisions": decisions,
    })
}

fn parse_ai_json_response(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    let cleaned = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(|s| s.trim_end_matches("```").trim())
        .unwrap_or(trimmed);
    serde_json::from_str::<Value>(cleaned).ok()
}

async fn find_active_ai_user(
    db: &sqlx::SqlitePool,
    vault: &SecretVault,
    preferred: Option<&str>,
) -> Option<String> {
    if let Some(uid) = preferred {
        if let Ok(Some(_)) = panelku_core::ai::load_user_ai_config(db, vault, uid).await {
            return Some(uid.to_string());
        }
    }
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT id FROM users WHERE is_active = 1 ORDER BY is_super_admin DESC, created_at ASC",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    for (uid,) in rows {
        if let Ok(Some(_)) = panelku_core::ai::load_user_ai_config(db, vault, &uid).await {
            return Some(uid);
        }
    }
    None
}

pub async fn run_ai_decision_cycle(
    db: &sqlx::SqlitePool,
    vault: &SecretVault,
    user_id_opt: Option<&str>,
    execute_safe: bool,
) -> Result<Value, AppError> {
    let snapshot = collect_integrity_snapshot(db).await;
    let ai_uid = find_active_ai_user(db, vault, user_id_opt).await;

    let mut ai_powered = false;
    let plan: Value = if let Some(ref uid) = ai_uid {
        let sys_prompt = "You are PanelKu's autonomous Linux AIOps decision engine. \
Reply ONLY with valid JSON (no markdown fences) matching this exact schema: \
{\"healthGrade\":\"A|B|C|D|F\",\"summary\":\"short Indonesian summary\",\"decisions\":[{\"issue\":\"...\",\"severity\":\"critical|high|medium|low\",\"risk\":\"safe_auto|needs_approval\",\"action\":\"restart_service|repair_dpkg|clean_disk|reclaim_memory|checkpoint_sqlite|block_ip|manual_review\",\"target\":\"...\",\"reasoning\":\"short Indonesian reasoning\"}]}. \
Use only those allowlisted actions. Mark risky or ambiguous actions as needs_approval.";
        let user_prompt = format!("Analyze this live Linux integrity & alert snapshot and produce structured decisions:\n{snapshot}");
        match panelku_core::ai::ask_user_ai(db, vault, uid, sys_prompt, &user_prompt).await {
            Ok(text) => {
                if let Some(parsed) = parse_ai_json_response(&text) {
                    ai_powered = true;
                    parsed
                } else {
                    build_heuristic_decisions(&snapshot)
                }
            }
            Err(_) => build_heuristic_decisions(&snapshot),
        }
    } else {
        build_heuristic_decisions(&snapshot)
    };

    let health_grade = plan["healthGrade"].as_str().unwrap_or("B").to_string();
    let summary = plan["summary"]
        .as_str()
        .unwrap_or("System diagnostics completed.")
        .to_string();
    let decisions = plan["decisions"].as_array().cloned().unwrap_or_default();

    let mut executed_actions: Vec<Value> = Vec::new();
    let mut pending_approvals: Vec<Value> = Vec::new();
    let now = chrono::Utc::now().to_rfc3339();

    for d in &decisions {
        let issue = d["issue"].as_str().unwrap_or("Detected issue");
        let severity = d["severity"].as_str().unwrap_or("medium");
        let risk = d["risk"].as_str().unwrap_or("needs_approval");
        let action = d["action"].as_str().unwrap_or("manual_review");
        let target = d["target"].as_str().unwrap_or("");
        let reasoning = d["reasoning"].as_str().unwrap_or("");

        if risk == "safe_auto" && execute_safe && action != "manual_review" {
            match execute_allowlisted_action(db, action, target, "ai-autonomous").await {
                Ok(res) => executed_actions.push(res),
                Err(e) => executed_actions.push(json!({
                    "action": action,
                    "target": target,
                    "executed": false,
                    "ok": false,
                    "summary": e.to_string(),
                })),
            }
        } else {
            let approval_id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
            let rec = json!({
                "id": approval_id,
                "source": "aiops",
                "ruleId": action,
                "action": action,
                "target": target,
                "title": issue,
                "severity": severity,
                "reasoning": reasoning,
                "aiAdvice": reasoning,
                "status": "pending",
                "createdAt": now,
            });
            let _ = sqlx::query(
                "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'json', 'security_approval', ?4, ?4)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            )
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(format!("ai_approval:{approval_id}"))
            .bind(rec.to_string())
            .bind(&now)
            .execute(db)
            .await;
            pending_approvals.push(rec);
        }
    }

    let result = json!({
        "healthGrade": health_grade,
        "summary": summary,
        "aiPowered": ai_powered,
        "snapshot": snapshot,
        "decisions": decisions,
        "executedActions": executed_actions,
        "pendingApprovals": pending_approvals,
        "decidedAt": now,
    });

    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'aiops_last_decision', ?2, 'json', 'autoheal', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(result.to_string())
    .bind(&now)
    .execute(db)
    .await;

    Ok(result)
}

pub async fn integrity_check(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    let auto_repair = body
        .as_ref()
        .and_then(|b| b.get("autoRepair"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if auto_repair {
        user.require_permission("autoheal", "manage")?;
    } else {
        user.require_permission("autoheal", "read")?;
    }

    let snapshot = collect_integrity_snapshot(&ctx.db).await;
    let mut repaired: Vec<Value> = Vec::new();
    if auto_repair {
        if snapshot["dpkgAudit"]["ok"].as_bool() == Some(false) {
            if let Ok(r) = execute_allowlisted_action(&ctx.db, "repair_dpkg", "dpkg", &user.username).await {
                repaired.push(r);
            }
        }
        if snapshot["sqlite"]["ok"].as_bool() == Some(false) {
            if let Ok(r) = execute_allowlisted_action(&ctx.db, "checkpoint_sqlite", "panelku.db", &user.username).await {
                repaired.push(r);
            }
        }
        let disk_pct = snapshot["metrics"]["diskPercent"].as_f64().unwrap_or(0.0);
        let inode_pct = snapshot["metrics"]["inodePercent"].as_u64().unwrap_or(0);
        if disk_pct >= 90.0 || inode_pct >= 90 {
            if let Ok(r) = execute_allowlisted_action(&ctx.db, "clean_disk", "/", &user.username).await {
                repaired.push(r);
            }
        }
    }

    Ok(ok(
        json!({ "snapshot": snapshot, "repaired": repaired }),
        "System integrity check completed",
    ))
}

pub async fn ai_decide(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let cfg_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'autoheal_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = cfg_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(default_autoheal_config);
    let default_exec = cfg["aiAutonomyMode"].as_str() == Some("autonomous");
    let execute_safe = body
        .as_ref()
        .and_then(|b| b.get("executeSafe"))
        .and_then(|v| v.as_bool())
        .unwrap_or(default_exec);

    let res = run_ai_decision_cycle(&ctx.db, &ctx.vault, Some(&user.id), execute_safe).await?;
    Ok(ok(res, "AI decision cycle completed"))
}

pub async fn list_ai_decisions(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;
    let last_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'aiops_last_decision'")
            .fetch_optional(&ctx.db)
            .await?;
    let last_decision: Option<Value> = last_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok());

    let rows: Vec<(Option<String>,)> = sqlx::query_as(
        "SELECT value FROM settings WHERE key LIKE 'ai_approval:%' ORDER BY updated_at DESC LIMIT 50",
    )
    .fetch_all(&ctx.db)
    .await?;
    let approvals: Vec<Value> = rows
        .into_iter()
        .filter_map(|(v,)| v.and_then(|s| serde_json::from_str::<Value>(&s).ok()))
        .collect();

    Ok(ok(
        json!({ "lastDecision": last_decision, "approvals": approvals }),
        "AI decisions retrieved",
    ))
}

#[derive(Deserialize)]
pub struct ResolveDecisionBody {
    pub decision: String,
}

pub async fn resolve_ai_decision(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
    Json(body): Json<ResolveDecisionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "manage")?;
    let key = format!("ai_approval:{id}");
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(&ctx.db)
            .await?;
    let mut val = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .ok_or_else(|| AppError::NotFound("Approval request not found".into()))?;

    let now = chrono::Utc::now().to_rfc3339();
    let dec = body.decision.trim().to_lowercase();
    let (new_status, exec_result) = match dec.as_str() {
        "yes" | "approve" | "approved" => {
            let source = val["source"].as_str().unwrap_or("");
            let res = if source == "aiops" {
                let act = val["action"].as_str().unwrap_or("manual_review");
                let tgt = val["target"].as_str().unwrap_or("");
                execute_allowlisted_action(&ctx.db, act, tgt, &user.username).await?
            } else {
                let src_ip = val["srcIp"].as_str().unwrap_or("host");
                let alert_id = val["alertId"].as_str().unwrap_or("");
                let mut candidates = extract_public_ips(src_ip);
                if candidates.is_empty() {
                    if let Some(ev_arr) = val["evidence"].as_array() {
                        let ev_joined = ev_arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(" ");
                        candidates = extract_public_ips(&ev_joined);
                    }
                }
                let out = if !candidates.is_empty() {
                    execute_allowlisted_action(&ctx.db, "block_multi_ip", &candidates.join(","), &user.username).await?
                } else {
                    json!({ "executed": false, "ok": true, "summary": "Marked approved for manual review" })
                };
                if !alert_id.is_empty() {
                    let _ = sqlx::query(
                        "UPDATE xdr_alerts SET status = 'contained', active_response = 'ui:approved', updated_at = ?1 WHERE id = ?2",
                    )
                    .bind(&now)
                    .bind(alert_id)
                    .execute(&ctx.db)
                    .await;
                }
                out
            };
            ("approved", Some(res))
        }
        "pending" => ("pending", None),
        _ => {
            if let Some(alert_id) = val["alertId"].as_str().filter(|s| !s.is_empty()) {
                let _ = sqlx::query(
                    "UPDATE xdr_alerts SET status = 'false_positive', active_response = 'ui:dismissed', updated_at = ?1 WHERE id = ?2",
                )
                .bind(&now)
                .bind(alert_id)
                .execute(&ctx.db)
                .await;
            }
            ("dismissed", None)
        }
    };

    if let Some(obj) = val.as_object_mut() {
        obj.insert("status".into(), Value::String(new_status.into()));
        obj.insert("decidedBy".into(), Value::String(user.username.clone()));
        obj.insert("decidedAt".into(), Value::String(now.clone()));
        if let Some(ref er) = exec_result {
            obj.insert("executionResult".into(), er.clone());
        }
    }
    sqlx::query("UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = ?3")
        .bind(val.to_string())
        .bind(&now)
        .bind(&key)
        .execute(&ctx.db)
        .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        format!("aiops.approval.{new_status}"),
        "autoheal",
        Some(id),
        val["title"].as_str().map(str::to_string),
    );

    Ok(ok(
        json!({ "approval": val, "executionResult": exec_result }),
        format!("Decision recorded: {new_status}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_public_ips_handles_multi_ip_and_filters_private() {
        let raw = "203.0.113.10, 198.51.100.25/24; 127.0.0.1 10.0.0.5 192.168.1.1 203.0.113.10 [2001:db8::1]";
        let ips = extract_public_ips(raw);
        assert_eq!(ips, vec!["203.0.113.10", "198.51.100.25/24", "2001:db8::1"]);
    }
}
