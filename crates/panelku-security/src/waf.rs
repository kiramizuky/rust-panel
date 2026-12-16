use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct AddWafRuleBody {
    pub r#type: String,
    pub value: String,
    pub action: String,
    pub description: Option<String>,
}

pub async fn list_rules(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, type, value, action, description, created_at FROM waf_rules ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let rules: Vec<Value> = rows
        .into_iter()
        .map(|(id, r#type, value, action, description, created_at)| {
            json!({
                "id": id,
                "type": r#type,
                "value": value,
                "action": action,
                "description": description,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "rules": rules }),
        "Daftar aturan WAF berhasil diambil",
    ))
}

pub async fn add_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddWafRuleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    if !matches!(body.r#type.as_str(), "ip" | "cidr" | "ua" | "path") {
        return Err(AppError::BadRequest("Tipe aturan WAF tidak valid".into()));
    }
    if !matches!(body.action.as_str(), "block" | "allow" | "log") {
        return Err(AppError::BadRequest("Aksi WAF tidak valid".into()));
    }
    if body.value.trim().is_empty() {
        return Err(AppError::BadRequest("Nilai aturan WAF wajib diisi".into()));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    )
    .bind(&id)
    .bind(&body.r#type)
    .bind(body.value.trim())
    .bind(&body.action)
    .bind(&body.description)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "id": id, "type": body.r#type, "value": body.value.trim(), "action": body.action }),
        "Aturan WAF berhasil ditambahkan",
    ))
}

pub async fn delete_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    sqlx::query("DELETE FROM waf_rules WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "deleted": true }),
        "Aturan WAF berhasil dihapus",
    ))
}

pub async fn list_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, user_agent, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await?;

    let hits: Vec<Value> = rows
        .into_iter()
        .map(|(id, ip, path, user_agent, action, created_at)| {
            json!({
                "id": id,
                "ip": ip,
                "path": path,
                "userAgent": user_agent,
                "action": action,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "hits": hits }),
        "Log honeypot berhasil diambil",
    ))
}

pub async fn clear_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    sqlx::query("DELETE FROM honeypot_hits")
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "cleared": true }), "Log honeypot berhasil dibersihkan"))
}

pub async fn fail2ban_logs(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["fail2ban-client"], 2000).await.ok;
    let svc = panelku_core::guard::run_safe_command("systemctl", &["is-active", "fail2ban"], 2500).await;
    let status = if installed {
        panelku_core::guard::run_safe_command("fail2ban-client", &["status"], 3000).await
    } else {
        panelku_core::guard::CommandOutput { ok: false, stdout: String::new(), stderr: String::new(), exit_code: 1 }
    };
    let raw_log = tokio::fs::read_to_string("/var/log/fail2ban.log").await.unwrap_or_default();
    let logs: Vec<String> = raw_log
        .lines()
        .rev()
        .take(100)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| s.to_string())
        .collect();
    Ok(ok(
        json!({
            "installed": installed,
            "active": svc.ok && svc.stdout.trim() == "active",
            "status": status.stdout,
            "logs": logs,
        }),
        "Fail2Ban logs retrieved",
    ))
}

pub async fn crowdsec_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    let svc = panelku_core::guard::run_safe_command("systemctl", &["is-active", "crowdsec"], 2500).await;
    Ok(ok(
        json!({
            "installed": installed,
            "active": svc.ok && svc.stdout.trim() == "active",
        }),
        "CrowdSec status retrieved",
    ))
}

pub async fn crowdsec_decisions(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let out = panelku_core::guard::run_safe_command("cscli", &["decisions", "list", "-o", "json"], 5000).await;
    let decisions: Value = if out.ok {
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };
    Ok(ok(json!({ "decisions": decisions }), "CrowdSec decisions retrieved"))
}

#[derive(Deserialize)]
pub struct CrowdsecDecisionBody {
    pub ip: String,
    pub duration: Option<String>,
    pub reason: Option<String>,
}

pub async fn crowdsec_add_decision(
    user: AuthUser,
    Json(body): Json<CrowdsecDecisionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let ip = body.ip.trim();
    if ip.is_empty() || ip.contains(char::is_whitespace) {
        return Err(AppError::BadRequest("Invalid IP address".into()));
    }
    let dur = body.duration.as_deref().unwrap_or("24h");
    let reason = body.reason.as_deref().unwrap_or("PanelKu WAF manual ban");
    let out = panelku_core::guard::run_safe_command(
        "cscli",
        &["decisions", "add", "--ip", ip, "--duration", dur, "--reason", reason],
        5000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "ip": ip, "banned": true }), "CrowdSec decision added"))
}

pub async fn crowdsec_delete_decision(
    user: AuthUser,
    axum::extract::Path(ip): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let clean = ip.trim();
    let out = panelku_core::guard::run_safe_command("cscli", &["decisions", "delete", "--ip", clean], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "ip": clean, "deleted": true }), "CrowdSec decision removed"))
}

pub async fn crowdsec_sync(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let out = panelku_core::guard::run_safe_command("cscli", &["hub", "update"], 15_000).await;
    Ok(ok(json!({ "synced": out.ok, "output": out.stdout }), "CrowdSec hub synced"))
}
