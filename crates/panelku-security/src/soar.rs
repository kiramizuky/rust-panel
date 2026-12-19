use axum::{
    extract::{Path as AxumPath, State},
    response::IntoResponse,
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::gateway::{load_gateway_config, save_gateway_config, sync_nftables_blocklist};
use crate::interop::propagate_mesh_ban;
use crate::router::SecurityCtx;
use crate::xdr::is_private_or_loopback_ip;

// ─────────────────────────────────────────────────────────────────────────────
// Default Playbook Seeding & Execution Engine
// ─────────────────────────────────────────────────────────────────────────────

async fn seed_default_playbooks_if_empty(db: &SqlitePool) {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM soar_playbooks")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    if count > 0 {
        return;
    }
    let now = Utc::now().to_rfc3339();
    let defaults = [
        (
            "Ransomware Kill-Switch",
            "Automatically enables Under-Attack Mode, opens a Critical incident case, and notifies operators when ransomware behavior is detected.",
            "edr_canary",
            json!({ "severity": "critical" }),
            json!(["enable_under_attack", "create_case", "notify_all"]),
        ),
        (
            "SSH Brute-Force Fleet Mesh Ban",
            "Blocks offending attacker IP locally in nftables and propagates the ban across all connected cluster nodes.",
            "xdr_alert",
            json!({ "ruleId": "XDR-1001" }),
            json!(["block_ip_nftables", "fleet_mesh_ban", "notify_all"]),
        ),
        (
            "Honeypot Auto-Contain",
            "Blocks attacker IP, opens an investigation case, and emits a security notification on honeypot hits.",
            "honeypot_hit",
            json!({ "action": "auto_ban" }),
            json!(["block_ip_nftables", "create_case", "notify_all"]),
        ),
    ];
    for (name, desc, trigger, cond, acts) in defaults {
        let _ = sqlx::query(
            "INSERT INTO soar_playbooks
             (id, name, description, trigger_type, condition_json, actions_json, enabled, run_count, last_run_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 0, NULL, ?7)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(name)
        .bind(desc)
        .bind(trigger)
        .bind(cond.to_string())
        .bind(acts.to_string())
        .bind(&now)
        .execute(db)
        .await;
    }
}

async fn execute_playbook_actions(
    db: &SqlitePool,
    actions: &[String],
    src_ip: Option<&str>,
    reason: &str,
    actor: &str,
) -> Vec<Value> {
    let mut results: Vec<Value> = Vec::new();
    let now = Utc::now().to_rfc3339();

    for action in actions {
        match action.as_str() {
            "block_ip_nftables" => {
                if let Some(ip) = src_ip.map(str::trim).filter(|s| !s.is_empty()) {
                    if !is_private_or_loopback_ip(ip) {
                        let exp = (Utc::now() + ChronoDuration::hours(24)).to_rfc3339();
                        let _ = sqlx::query(
                            "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
                             VALUES (?1, ?2, '', 'soar', ?3, ?4, 0, ?5)
                             ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at, synced_nft = 0",
                        )
                        .bind(Uuid::new_v4().to_string())
                        .bind(ip)
                        .bind(reason)
                        .bind(&exp)
                        .bind(&now)
                        .execute(db)
                        .await;
                        let nft = sync_nftables_blocklist(db).await;
                        results.push(json!({ "action": action, "ok": true, "ip": ip, "nft": nft }));
                    } else {
                        results.push(json!({ "action": action, "ok": false, "skipped": "private_or_loopback_ip" }));
                    }
                } else {
                    results.push(json!({ "action": action, "ok": false, "skipped": "no_src_ip" }));
                }
            }
            "fleet_mesh_ban" => {
                if let Some(ip) = src_ip.map(str::trim).filter(|s| !s.is_empty()) {
                    match propagate_mesh_ban(db, ip, reason, "soar").await {
                        Ok(rep) => results.push(json!({ "action": action, "ok": true, "report": rep })),
                        Err(e) => results.push(json!({ "action": action, "ok": false, "error": e.to_string() })),
                    }
                } else {
                    results.push(json!({ "action": action, "ok": false, "skipped": "no_src_ip" }));
                }
            }
            "enable_under_attack" => {
                let mut cfg = load_gateway_config(db).await;
                cfg.under_attack_mode = true;
                let ok_flag = save_gateway_config(db, &cfg).await.is_ok();
                results.push(json!({ "action": action, "ok": ok_flag }));
            }
            "revoke_sessions" => {
                let rev = sqlx::query("UPDATE sessions SET is_active = 0 WHERE is_active = 1")
                    .execute(db)
                    .await
                    .map(|r| r.rows_affected())
                    .unwrap_or(0);
                results.push(json!({ "action": action, "ok": true, "revokedSessions": rev }));
            }
            "create_case" => {
                let cid = Uuid::new_v4().to_string();
                let notes = json!([{ "author": actor, "text": reason, "at": now }]);
                let _ = sqlx::query(
                    "INSERT INTO soar_cases
                     (id, title, severity, status, assignee, linked_alert_id, mitre_technique, src_ip, notes_json, created_at, updated_at)
                     VALUES (?1, ?2, 'high', 'new', ?3, NULL, NULL, ?4, ?5, ?6, ?6)",
                )
                .bind(&cid)
                .bind(format!("SOAR Case: {reason}"))
                .bind(actor)
                .bind(src_ip)
                .bind(notes.to_string())
                .bind(&now)
                .execute(db)
                .await;
                results.push(json!({ "action": action, "ok": true, "caseId": cid }));
            }
            "notify_all" => {
                let _ = sqlx::query(
                    "INSERT INTO notifications (id, user_id, title, message, type, is_read, is_global, created_at, updated_at)
                     VALUES (?1, NULL, 'SOAR Playbook Executed', ?2, 'warning', 0, 1, ?3, ?3)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(reason)
                .bind(&now)
                .execute(db)
                .await;
                results.push(json!({ "action": action, "ok": true }));
            }
            other => {
                results.push(json!({ "action": other, "ok": false, "error": "Unknown playbook action" }));
            }
        }
    }

    results
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers (`/api/soar/*`)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn soar_overview(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    seed_default_playbooks_if_empty(&ctx.db).await;
    let playbooks_active: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM soar_playbooks WHERE enabled = 1")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let open_cases: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM soar_cases WHERE status IN ('new', 'triaged', 'investigating', 'contained')",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let panic_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'panic_lockdown_active'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let panic_active = panic_row
        .and_then(|(v,)| v)
        .map(|s| s == "true" || s == "1")
        .unwrap_or(false);
    Ok(ok(
        json!({
            "playbooksActive": playbooks_active,
            "openCases": open_cases,
            "panicLockdownActive": panic_active,
        }),
        "SOAR overview retrieved",
    ))
}

pub async fn list_playbooks(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    seed_default_playbooks_if_empty(&ctx.db).await;
    let rows: Vec<(
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        i64,
        i64,
        Option<String>,
        String,
    )> = sqlx::query_as(
        "SELECT id, name, description, trigger_type, condition_json, actions_json, enabled, run_count, last_run_at, created_at
         FROM soar_playbooks ORDER BY created_at ASC",
    )
    .fetch_all(&ctx.db)
    .await?;
    let playbooks: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, desc, trig, cond_s, acts_s, en, rc, lr, ca)| {
            json!({
                "id": id,
                "name": name,
                "description": desc,
                "triggerType": trig,
                "condition": serde_json::from_str::<Value>(&cond_s).unwrap_or_else(|_| json!({})),
                "actions": serde_json::from_str::<Value>(&acts_s).unwrap_or_else(|_| json!([])),
                "enabled": en != 0,
                "runCount": rc,
                "lastRunAt": lr,
                "createdAt": ca,
            })
        })
        .collect();
    Ok(ok(json!({ "playbooks": playbooks }), "SOAR playbooks retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePlaybookBody {
    pub name: String,
    pub description: Option<String>,
    pub trigger_type: String,
    pub condition: Option<Value>,
    pub actions: Vec<String>,
}

pub async fn create_playbook(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<CreatePlaybookBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::BadRequest("Invalid playbook name".into()));
    }
    if body.actions.is_empty() {
        return Err(AppError::BadRequest("Playbook requires at least one action".into()));
    }
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let cond = body.condition.unwrap_or_else(|| json!({})).to_string();
    let acts = serde_json::to_string(&body.actions).unwrap_or_else(|_| "[]".into());
    sqlx::query(
        "INSERT INTO soar_playbooks
         (id, name, description, trigger_type, condition_json, actions_json, enabled, run_count, last_run_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, 0, NULL, ?7)",
    )
    .bind(&id)
    .bind(name)
    .bind(body.description.as_deref())
    .bind(body.trigger_type.trim())
    .bind(&cond)
    .bind(&acts)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "id": id, "name": name }), "SOAR playbook created"))
}

pub async fn delete_playbook(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("DELETE FROM soar_playbooks WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Playbook not found".into()));
    }
    Ok(ok(json!({ "deleted": true, "id": id }), "Playbook deleted"))
}

#[derive(Deserialize, Default)]
pub struct TogglePlaybookBody {
    pub enabled: Option<bool>,
}

pub async fn toggle_playbook(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<TogglePlaybookBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let row: Option<(i64,)> = sqlx::query_as("SELECT enabled FROM soar_playbooks WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let Some((cur,)) = row else {
        return Err(AppError::NotFound("Playbook not found".into()));
    };
    let next = body
        .and_then(|Json(b)| b.enabled)
        .map(|b| if b { 1i64 } else { 0i64 })
        .unwrap_or(if cur == 0 { 1 } else { 0 });
    sqlx::query("UPDATE soar_playbooks SET enabled = ?1 WHERE id = ?2")
        .bind(next)
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "id": id, "enabled": next != 0 }), "Playbook toggled"))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RunPlaybookBody {
    pub src_ip: Option<String>,
    pub reason: Option<String>,
}

pub async fn run_playbook(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<RunPlaybookBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT name, actions_json FROM soar_playbooks WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let Some((name, acts_s)) = row else {
        return Err(AppError::NotFound("Playbook not found".into()));
    };
    let actions: Vec<String> = serde_json::from_str(&acts_s).unwrap_or_default();
    let payload = body.map(|Json(b)| b).unwrap_or_default();
    let reason = payload
        .reason
        .unwrap_or_else(|| format!("Manual execution of playbook '{name}'"));

    let results = execute_playbook_actions(
        &ctx.db,
        &actions,
        payload.src_ip.as_deref(),
        &reason,
        &user.username,
    )
    .await;

    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "UPDATE soar_playbooks SET run_count = run_count + 1, last_run_at = ?1 WHERE id = ?2",
    )
    .bind(&now)
    .bind(&id)
    .execute(&ctx.db)
    .await;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "soar.playbook_run",
        "soar",
        Some(id.clone()),
        Some(name.clone()),
    );

    Ok(ok(
        json!({ "id": id, "name": name, "results": results }),
        "Playbook executed",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Incident Case Management & STIX 2.1 Export
// ─────────────────────────────────────────────────────────────────────────────

pub async fn list_cases(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT id, title, severity, status, assignee, linked_alert_id, mitre_technique, src_ip, notes_json, created_at, updated_at
         FROM soar_cases ORDER BY updated_at DESC LIMIT 200",
    )
    .fetch_all(&ctx.db)
    .await?;
    let cases: Vec<Value> = rows
        .into_iter()
        .map(|(id, title, sev, st, asg, la, mt, ip, notes_s, ca, ua)| {
            json!({
                "id": id,
                "title": title,
                "severity": sev,
                "status": st,
                "assignee": asg,
                "linkedAlertId": la,
                "mitreTechnique": mt,
                "srcIp": ip,
                "notes": serde_json::from_str::<Value>(&notes_s).unwrap_or_else(|_| json!([])),
                "createdAt": ca,
                "updatedAt": ua,
            })
        })
        .collect();
    Ok(ok(json!({ "cases": cases }), "Incident cases retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCaseBody {
    pub title: String,
    pub severity: Option<String>,
    pub mitre_technique: Option<String>,
    pub src_ip: Option<String>,
    pub note: Option<String>,
}

pub async fn create_case(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<CreateCaseBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let title = body.title.trim();
    if title.is_empty() || title.len() > 200 {
        return Err(AppError::BadRequest("Invalid case title".into()));
    }
    let sev = body
        .severity
        .as_deref()
        .filter(|s| matches!(*s, "low" | "medium" | "high" | "critical"))
        .unwrap_or("medium");
    let now = Utc::now().to_rfc3339();
    let notes = if let Some(n) = body.note.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        json!([{ "author": user.username, "text": n, "at": now }])
    } else {
        json!([])
    };
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO soar_cases
         (id, title, severity, status, assignee, linked_alert_id, mitre_technique, src_ip, notes_json, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'new', ?4, NULL, ?5, ?6, ?7, ?8, ?8)",
    )
    .bind(&id)
    .bind(title)
    .bind(sev)
    .bind(&user.username)
    .bind(body.mitre_technique.as_deref())
    .bind(body.src_ip.as_deref())
    .bind(notes.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "id": id, "title": title, "status": "new" }), "Incident case created"))
}

#[derive(Deserialize)]
pub struct UpdateCaseStatusBody {
    pub status: String,
}

pub async fn update_case_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<UpdateCaseStatusBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let next = body.status.trim().to_ascii_lowercase();
    if !matches!(
        next.as_str(),
        "new" | "triaged" | "investigating" | "contained" | "resolved"
    ) {
        return Err(AppError::BadRequest("Invalid case status".into()));
    }
    let now = Utc::now().to_rfc3339();
    let res = sqlx::query("UPDATE soar_cases SET status = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(&next)
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Incident case not found".into()));
    }
    Ok(ok(json!({ "id": id, "status": next }), "Case status updated"))
}

#[derive(Deserialize)]
pub struct AddCaseNoteBody {
    pub text: String,
}

pub async fn add_case_note(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<AddCaseNoteBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let text = body.text.trim();
    if text.is_empty() {
        return Err(AppError::BadRequest("Note text cannot be empty".into()));
    }
    let row: Option<(String,)> = sqlx::query_as("SELECT notes_json FROM soar_cases WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let Some((notes_s,)) = row else {
        return Err(AppError::NotFound("Incident case not found".into()));
    };
    let mut notes: Vec<Value> = serde_json::from_str(&notes_s).unwrap_or_default();
    let now = Utc::now().to_rfc3339();
    notes.push(json!({ "author": user.username, "text": text, "at": now }));
    sqlx::query("UPDATE soar_cases SET notes_json = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(serde_json::to_string(&notes).unwrap_or_else(|_| "[]".into()))
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "id": id, "notes": notes }), "Case note added"))
}

pub async fn export_case_stix(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let row: Option<(String, String, String, String, Option<String>, Option<String>, String, String)> =
        sqlx::query_as(
            "SELECT id, title, severity, status, mitre_technique, src_ip, created_at, updated_at
             FROM soar_cases WHERE id = ?1",
        )
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let Some((cid, title, sev, status, mitre, src_ip, created_at, updated_at)) = row else {
        return Err(AppError::NotFound("Incident case not found".into()));
    };
    let mut objects: Vec<Value> = vec![json!({
        "type": "incident",
        "spec_version": "2.1",
        "id": format!("incident--{cid}"),
        "created": created_at,
        "modified": updated_at,
        "name": title,
        "description": format!("PanelKu SOC Case (severity={sev}, status={status}, mitre={})", mitre.as_deref().unwrap_or("-")),
    })];
    if let Some(ip) = src_ip.filter(|s| !s.is_empty()) {
        objects.push(json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": format!("indicator--{}", Uuid::new_v4()),
            "created": created_at,
            "modified": updated_at,
            "name": format!("Malicious source IP {ip}"),
            "pattern": format!("[ipv4-addr:value = '{ip}']"),
            "pattern_type": "stix",
            "valid_from": created_at,
        }));
    }
    let bundle = json!({
        "type": "bundle",
        "id": format!("bundle--{}", Uuid::new_v4()),
        "objects": objects,
    });
    Ok(ok(bundle, "STIX 2.1 bundle generated"))
}

// ─────────────────────────────────────────────────────────────────────────────
// One-Click Panic Lockdown
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PanicLockdownBody {
    pub action: String, // "engage" | "release"
}

pub async fn panic_lockdown(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<PanicLockdownBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let engage = match body.action.trim().to_ascii_lowercase().as_str() {
        "engage" => true,
        "release" => false,
        _ => return Err(AppError::BadRequest("action must be 'engage' or 'release'".into())),
    };

    let now = Utc::now().to_rfc3339();
    let mut cfg = load_gateway_config(&ctx.db).await;
    cfg.under_attack_mode = engage;
    if engage {
        cfg.pow_difficulty = cfg.pow_difficulty.max(5);
    }
    save_gateway_config(&ctx.db, &cfg).await?;

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'panic_lockdown_active', ?2, 'boolean', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(if engage { "true" } else { "false" })
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let mut revoked_sessions = 0u64;
    if engage {
        revoked_sessions = sqlx::query("UPDATE sessions SET is_active = 0 WHERE is_active = 1")
            .execute(&ctx.db)
            .await
            .map(|r| r.rows_affected())
            .unwrap_or(0);
        let _ = sqlx::query(
            "INSERT INTO soar_cases
             (id, title, severity, status, assignee, linked_alert_id, mitre_technique, src_ip, notes_json, created_at, updated_at)
             VALUES (?1, 'PANIC LOCKDOWN ENGAGED', 'critical', 'contained', ?2, NULL, NULL, NULL, ?3, ?4, ?4)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&user.username)
        .bind(json!([{ "author": user.username, "text": "Emergency panic lockdown engaged from SOC Center", "at": now }]).to_string())
        .bind(&now)
        .execute(&ctx.db)
        .await;
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        if engage { "soar.panic_engage" } else { "soar.panic_release" },
        "soar",
        None,
        Some(format!("revoked_sessions={revoked_sessions}")),
    );

    Ok(ok(
        json!({
            "panicLockdownActive": engage,
            "underAttackMode": cfg.under_attack_mode,
            "revokedSessions": revoked_sessions,
        }),
        if engage {
            "Panic Lockdown engaged (Under-Attack Mode ON, active sessions revoked)"
        } else {
            "Panic Lockdown released"
        },
    ))
}
