//! Fase v11-1: SIEM & Log Forwarder, Ed25519 Signed Audit Export,
//! Docker Container Security Audit, and Just-In-Time (JIT) Approval Inbox.

use axum::{
    extract::{Path as AxumPath, State},
    response::IntoResponse,
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, http, response::ok, signing, AppError};

use crate::router::SecurityCtx;

const SIEM_SETTING_KEY: &str = "soc_siem_config";
const AUDIT_SIGNING_KEY_SETTING: &str = "soc_audit_signing_key";
const JIT_APPROVALS_SETTING: &str = "soc_jit_approvals";

async fn load_setting_json(db: &sqlx::SqlitePool, key: &str) -> Option<Value> {
    let raw: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    raw.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
}

async fn save_setting_json(db: &sqlx::SqlitePool, key: &str, val: &Value) -> Result<(), AppError> {
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(key)
    .bind(val.to_string())
    .bind(&now)
    .execute(db)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. SIEM & Log Forwarder (JSON / CEF / Syslog)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn get_siem_config(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "read")?;
    let cfg = load_setting_json(&ctx.db, SIEM_SETTING_KEY)
        .await
        .unwrap_or_else(|| {
            json!({
                "enabled": false,
                "format": "json",
                "endpointUrl": "",
                "hasAuthHeader": false,
                "includeXdr": true,
                "includeWaf": true,
                "includeAudit": true,
                "updatedAt": null
            })
        });
    let has_auth = cfg["authHeaderEnc"]
        .as_str()
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    Ok(ok(
        json!({
            "enabled": cfg["enabled"].as_bool().unwrap_or(false),
            "format": cfg["format"].as_str().unwrap_or("json"),
            "endpointUrl": cfg["endpointUrl"].as_str().unwrap_or(""),
            "hasAuthHeader": has_auth,
            "includeXdr": cfg["includeXdr"].as_bool().unwrap_or(true),
            "includeWaf": cfg["includeWaf"].as_bool().unwrap_or(true),
            "includeAudit": cfg["includeAudit"].as_bool().unwrap_or(true),
            "updatedAt": cfg["updatedAt"],
        }),
        "SIEM configuration loaded",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiemConfigBody {
    pub enabled: Option<bool>,
    pub format: Option<String>,
    pub endpoint_url: Option<String>,
    pub auth_header: Option<String>,
    pub include_xdr: Option<bool>,
    pub include_waf: Option<bool>,
    pub include_audit: Option<bool>,
}

pub async fn save_siem_config(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
    Json(body): Json<SiemConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "manage")?;
    let existing = load_setting_json(&ctx.db, SIEM_SETTING_KEY)
        .await
        .unwrap_or_else(|| json!({}));
    let format = match body.format.as_deref().unwrap_or("json").to_ascii_lowercase().as_str() {
        "cef" => "cef",
        "syslog" => "syslog",
        _ => "json",
    };
    let endpoint = body
        .endpoint_url
        .as_deref()
        .map(str::trim)
        .unwrap_or_else(|| existing["endpointUrl"].as_str().unwrap_or(""))
        .to_string();
    if !endpoint.is_empty() {
        http::validate_public_url(&endpoint)
            .await
            .map_err(AppError::BadRequest)?;
    }

    let auth_enc = if let Some(raw_auth) = body.auth_header {
        let trimmed = raw_auth.trim();
        if trimmed.is_empty() {
            String::new()
        } else {
            ctx.vault.encrypt(trimmed).map_err(|e| AppError::Internal(e.to_string()))?
        }
    } else {
        existing["authHeaderEnc"].as_str().unwrap_or("").to_string()
    };

    let now = Utc::now().to_rfc3339();
    let cfg = json!({
        "enabled": body.enabled.unwrap_or(false),
        "format": format,
        "endpointUrl": endpoint,
        "authHeaderEnc": auth_enc,
        "includeXdr": body.include_xdr.unwrap_or(true),
        "includeWaf": body.include_waf.unwrap_or(true),
        "includeAudit": body.include_audit.unwrap_or(true),
        "updatedAt": now,
    });
    save_setting_json(&ctx.db, SIEM_SETTING_KEY, &cfg).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "soc.siem.update",
        "security",
        None,
        Some(json!({ "enabled": cfg["enabled"], "format": format }).to_string()),
    );

    Ok(ok(
        json!({
            "enabled": cfg["enabled"],
            "format": format,
            "endpointUrl": cfg["endpointUrl"],
            "hasAuthHeader": !auth_enc.is_empty(),
            "includeXdr": cfg["includeXdr"],
            "includeWaf": cfg["includeWaf"],
            "includeAudit": cfg["includeAudit"],
            "updatedAt": now,
        }),
        "SIEM configuration saved",
    ))
}

pub fn format_siem_event(format: &str, event_type: &str, severity: &str, message: &str) -> String {
    let ts = Utc::now().to_rfc3339();
    match format {
        "cef" => format!(
            "CEF:0|PanelKu|RustPanel|6.0|{event_type}|{event_type}|5|rt={ts} sev={severity} msg={}",
            message.replace('|', " ").replace('\n', " ")
        ),
        "syslog" => format!(
            "<134>1 {ts} panelku-rust soc - - - [{event_type} severity=\"{severity}\"] {}",
            message.replace('\n', " ")
        ),
        _ => json!({
            "source": "panelku-rust",
            "timestamp": ts,
            "eventType": event_type,
            "severity": severity,
            "message": message,
        })
        .to_string(),
    }
}

pub async fn test_siem_forwarder(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "manage")?;
    let cfg = load_setting_json(&ctx.db, SIEM_SETTING_KEY)
        .await
        .ok_or_else(|| AppError::BadRequest("SIEM configuration is not set".into()))?;
    let endpoint = cfg["endpointUrl"].as_str().unwrap_or("").trim().to_string();
    if endpoint.is_empty() {
        return Err(AppError::BadRequest("SIEM endpoint URL is empty".into()));
    }
    http::validate_public_url(&endpoint)
        .await
        .map_err(AppError::BadRequest)?;
    let fmt = cfg["format"].as_str().unwrap_or("json");
    let body = format_siem_event(fmt, "siem.test", "info", "PanelKu SIEM forwarder connectivity test");
    let content_type = if fmt == "json" {
        "application/json"
    } else {
        "text/plain; charset=utf-8"
    };
    let (status, _resp) = http::post_text(&endpoint, content_type, body, 8)
        .await
        .map_err(AppError::Internal)?;
    Ok(ok(
        json!({ "status": status, "format": fmt, "delivered": (200..300).contains(&status) }),
        "SIEM test event dispatched",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Tamper-Evident Audit Export (Ed25519 Signed)
// ─────────────────────────────────────────────────────────────────────────────

async fn get_or_create_audit_keypair(ctx: &SecurityCtx) -> Result<(String, String), AppError> {
    if let Some(cfg) = load_setting_json(&ctx.db, AUDIT_SIGNING_KEY_SETTING).await {
        if let (Some(pk), Some(sk_enc)) = (cfg["publicKey"].as_str(), cfg["secretKeyEnc"].as_str()) {
            if let Ok(sk) = ctx.vault.decrypt(sk_enc) {
                return Ok((pk.to_string(), sk));
            }
        }
    }
    let (pk, sk) = signing::generate_keypair();
    let sk_enc = ctx.vault.encrypt(&sk).map_err(|e| AppError::Internal(e.to_string()))?;
    let val = json!({
        "algorithm": "Ed25519",
        "publicKey": pk,
        "secretKeyEnc": sk_enc,
        "createdAt": Utc::now().to_rfc3339(),
    });
    save_setting_json(&ctx.db, AUDIT_SIGNING_KEY_SETTING, &val).await?;
    Ok((pk, sk))
}

pub async fn signed_audit_export(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("audit", "read")?;
    let rows: Vec<(String, Option<String>, Option<String>, String, Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as(
            "SELECT id, user_id, username, action, resource, resource_id, created_at
             FROM audit_logs ORDER BY created_at DESC LIMIT 200",
        )
        .fetch_all(&ctx.db)
        .await
        .unwrap_or_default();

    let events: Vec<Value> = rows
        .into_iter()
        .map(|(id, uid, uname, action, res, rid, ts)| {
            json!({
                "id": id,
                "userId": uid,
                "username": uname,
                "action": action,
                "resource": res,
                "resourceId": rid,
                "createdAt": ts,
            })
        })
        .collect();

    let canonical = serde_json::to_string(&events).unwrap_or_else(|_| "[]".into());
    let sha256 = signing::sha256_hex(canonical.as_bytes());
    let (public_key, secret_key) = get_or_create_audit_keypair(&ctx).await?;
    let signature = signing::sign_bytes(&secret_key, sha256.as_bytes())?;
    let doc_id = format!("PK-AUD-{}", &Uuid::new_v4().simple().to_string()[..8].to_uppercase());

    Ok(ok(
        json!({
            "docId": doc_id,
            "algorithm": "Ed25519",
            "generatedAt": Utc::now().to_rfc3339(),
            "count": events.len(),
            "sha256": sha256,
            "publicKey": public_key,
            "signature": signature,
            "events": events,
        }),
        "Signed audit trail exported",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Docker Container Security Audit (Privileged / HostNet / Socket / Latest)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn audit_containers(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "read")?;
    let ps = run_safe_command("docker", &["ps", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}"], 6000).await;
    if !ps.ok {
        return Ok(ok(
            json!({ "dockerAvailable": false, "findings": [], "scanned": 0 }),
            "Docker not available on this host",
        ));
    }

    let mut findings = Vec::new();
    let mut scanned = 0usize;
    for line in ps.stdout.lines() {
        let mut parts = line.split('\t');
        let Some(id) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        let name = parts.next().unwrap_or(id).trim();
        let image = parts.next().unwrap_or("").trim();
        scanned += 1;

        if !image.contains(':') || image.ends_with(":latest") {
            findings.push(json!({
                "container": name,
                "image": image,
                "severity": "low",
                "issue": "Unpinned image tag (:latest)",
                "remediation": "Pin an explicit immutable version tag or SHA-256 digest."
            }));
        }

        let insp = run_safe_command(
            "docker",
            &[
                "inspect",
                "--format",
                "{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.Config.User}}|{{range .Mounts}}{{.Source}};{{end}}",
                id,
            ],
            5000,
        )
        .await;
        if !insp.ok {
            continue;
        }
        let fields: Vec<&str> = insp.stdout.trim().split('|').collect();
        let privileged = fields.first().copied().unwrap_or("false") == "true";
        let net_mode = fields.get(1).copied().unwrap_or("");
        let user_cfg = fields.get(2).copied().unwrap_or("");
        let mounts = fields.get(3).copied().unwrap_or("");

        if privileged {
            findings.push(json!({
                "container": name,
                "image": image,
                "severity": "critical",
                "issue": "Container runs in privileged mode",
                "remediation": "Disable privileged mode and grant only required Linux capabilities."
            }));
        }
        if net_mode == "host" {
            findings.push(json!({
                "container": name,
                "image": image,
                "severity": "high",
                "issue": "Container shares host network namespace",
                "remediation": "Use an isolated bridge network with explicit port mappings."
            }));
        }
        if mounts.contains("/var/run/docker.sock") {
            findings.push(json!({
                "container": name,
                "image": image,
                "severity": "critical",
                "issue": "Docker socket mounted inside container",
                "remediation": "Remove /var/run/docker.sock mount or place behind a restricted socket proxy."
            }));
        }
        if user_cfg.is_empty() || user_cfg == "0" || user_cfg.eq_ignore_ascii_case("root") {
            findings.push(json!({
                "container": name,
                "image": image,
                "severity": "medium",
                "issue": "Container runs as root user",
                "remediation": "Specify a non-root USER in the image or compose configuration."
            }));
        }
    }

    Ok(ok(
        json!({
            "dockerAvailable": true,
            "scanned": scanned,
            "findingsCount": findings.len(),
            "findings": findings,
        }),
        "Container security audit completed",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Just-In-Time (JIT) & High-Risk Approval Inbox
// ─────────────────────────────────────────────────────────────────────────────

async fn load_approvals(db: &sqlx::SqlitePool) -> Vec<Value> {
    let mut list = load_setting_json(db, JIT_APPROVALS_SETTING)
        .await
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let now = Utc::now().to_rfc3339();
    for item in &mut list {
        if item["status"].as_str() == Some("pending") {
            if let Some(exp) = item["expiresAt"].as_str() {
                if exp < now.as_str() {
                    item["status"] = json!("expired");
                }
            }
        }
    }
    list
}

pub async fn list_approvals(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "read")?;
    let approvals = load_approvals(&ctx.db).await;
    Ok(ok(
        json!({ "approvals": approvals }),
        "Approval requests retrieved",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateApprovalBody {
    pub title: String,
    pub action: String,
    pub reason: Option<String>,
    pub risk_level: Option<String>,
    pub ttl_minutes: Option<i64>,
}

pub async fn create_approval(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
    Json(body): Json<CreateApprovalBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "manage")?;
    let title = body.title.trim();
    let action = body.action.trim();
    if title.is_empty() || action.is_empty() {
        return Err(AppError::BadRequest("title and action are required".into()));
    }
    let ttl = body.ttl_minutes.unwrap_or(30).clamp(5, 120);
    let now = Utc::now();
    let id = Uuid::new_v4().to_string();
    let risk = match body.risk_level.as_deref().unwrap_or("high").to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "medium" => "medium",
        "low" => "low",
        _ => "high",
    };

    let item = json!({
        "id": id,
        "title": title,
        "action": action,
        "reason": body.reason.unwrap_or_default(),
        "riskLevel": risk,
        "requestedBy": user.username,
        "status": "pending",
        "decidedBy": null,
        "decidedAt": null,
        "createdAt": now.to_rfc3339(),
        "expiresAt": (now + ChronoDuration::minutes(ttl)).to_rfc3339(),
    });

    let mut list = load_approvals(&ctx.db).await;
    list.insert(0, item.clone());
    list.truncate(100);
    save_setting_json(&ctx.db, JIT_APPROVALS_SETTING, &Value::Array(list)).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "soc.approval.request",
        "security",
        Some(id),
        Some(json!({ "action": action, "riskLevel": risk, "ttlMinutes": ttl }).to_string()),
    );

    Ok(ok(item, "Approval request created"))
}

#[derive(Deserialize)]
pub struct ApprovalDecisionBody {
    pub decision: String,
}

pub async fn decide_approval(
    State(ctx): State<SecurityCtx>,
    user: AuthUser,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<ApprovalDecisionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("security", "manage")?;
    let decision = match body.decision.trim().to_ascii_lowercase().as_str() {
        "approved" | "approve" => "approved",
        "rejected" | "reject" | "deny" => "rejected",
        _ => return Err(AppError::BadRequest("decision must be approved or rejected".into())),
    };

    let mut list = load_approvals(&ctx.db).await;
    let now = Utc::now().to_rfc3339();
    let Some(item) = list.iter_mut().find(|v| v["id"].as_str() == Some(id.as_str())) else {
        return Err(AppError::NotFound("Approval request not found".into()));
    };
    if item["status"].as_str() != Some("pending") {
        return Err(AppError::Conflict("Approval request is no longer pending".into()));
    }
    item["status"] = json!(decision);
    item["decidedBy"] = json!(user.username);
    item["decidedAt"] = json!(now);
    let updated = item.clone();
    save_setting_json(&ctx.db, JIT_APPROVALS_SETTING, &Value::Array(list)).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "soc.approval.decide",
        "security",
        Some(id),
        Some(json!({ "decision": decision }).to_string()),
    );

    Ok(ok(updated, "Approval decision recorded"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siem_formatter_supports_json_cef_and_syslog() {
        let j = format_siem_event("json", "xdr.alert", "high", "SSH brute force");
        assert!(j.contains("\"eventType\":\"xdr.alert\""));
        let c = format_siem_event("cef", "xdr.alert", "high", "SSH|brute");
        assert!(c.starts_with("CEF:0|PanelKu|RustPanel|6.0|xdr.alert|"));
        let s = format_siem_event("syslog", "waf.block", "medium", "Blocked IP");
        assert!(s.starts_with("<134>1 "));
    }
}
