use axum::{extract::State, response::IntoResponse};
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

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

pub async fn run_health_check(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("autoheal", "read")?;

    let services = ["nginx", "mariadb", "mysql", "redis-server", "docker"];
    let mut statuses = Vec::new();
    for svc in services {
        let out = run_safe_command("systemctl", &["is-active", svc], 2500).await;
        statuses.push(json!({
            "service": svc,
            "active": out.ok && out.stdout.trim() == "active",
            "state": out.stdout.trim(),
        }));
    }

    Ok(ok(
        json!({ "services": statuses }),
        "Pemeriksaan kesehatan layanan selesai",
    ))
}
