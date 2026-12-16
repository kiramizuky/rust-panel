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

    Ok(ok(
        json!({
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
    for svc in ["nginx", "caddy", "apache2", "mariadb", "mysql", "postgresql", "redis-server", "docker", "ssh"] {
        let out = panelku_core::guard::run_safe_command("systemctl", &["is-active", svc], 2000).await;
        services.push(json!({
            "name": svc,
            "active": out.ok && out.stdout.trim() == "active",
            "status": out.stdout.trim(),
        }));
    }
    Ok(ok(json!({ "services": services }), "Analytics services retrieved"))
}

pub async fn analytics_processes(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let procs = tokio::task::spawn_blocking(|| {
        let mut sys = sysinfo::System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut list: Vec<Value> = sys
            .processes()
            .values()
            .map(|p| {
                json!({
                    "pid": p.pid().as_u32(),
                    "name": p.name().to_string_lossy(),
                    "cpuPercent": p.cpu_usage(),
                    "memoryBytes": p.memory(),
                })
            })
            .collect();
        list.sort_by(|a, b| {
            b["cpuPercent"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["cpuPercent"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        list.truncate(30);
        list
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(json!({ "processes": procs }), "Analytics processes retrieved"))
}

pub async fn analytics_network(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let ifaces = tokio::task::spawn_blocking(|| {
        let nets = sysinfo::Networks::new_with_refreshed_list();
        nets.list()
            .iter()
            .map(|(name, net)| {
                json!({
                    "interface": name,
                    "rxBytes": net.total_received(),
                    "txBytes": net.total_transmitted(),
                })
            })
            .collect::<Vec<Value>>()
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(json!({ "interfaces": ifaces }), "Analytics network retrieved"))
}

pub async fn analytics_logs_system(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("analytics", "read")?;
    let out = panelku_core::guard::run_safe_command(
        "journalctl",
        &["-n", "150", "--no-pager"],
        5000,
    )
    .await;
    let logs = if out.ok {
        out.stdout
    } else {
        tokio::fs::read_to_string("/var/log/syslog")
            .await
            .unwrap_or_default()
    };
    Ok(ok(json!({ "logs": logs }), "System logs retrieved"))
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
    let logs = tokio::fs::read_to_string(path).await.unwrap_or_default();
    Ok(ok(json!({ "service": svc, "logType": kind, "logs": logs }), "Web logs retrieved"))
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
    Json(body): Json<AiChatBody>,
) -> Result<impl IntoResponse, AppError> {
    if body.prompt.trim().is_empty() {
        return Err(AppError::BadRequest("Prompt cannot be empty".into()));
    }
    Ok(ok(
        json!({
            "user": user.username,
            "reply": "AI assistant provider dispatch ready; configure your provider API key in Profile -> AI Settings.",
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
