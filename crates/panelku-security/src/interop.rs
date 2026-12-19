use std::net::Ipv4Addr;

use axum::{
    extract::{Path as AxumPath, Query, State},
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

use crate::gateway::sync_nftables_blocklist;
use crate::router::SecurityCtx;
use crate::xdr::{ingest_raw_logs, is_private_or_loopback_ip};

// ─────────────────────────────────────────────────────────────────────────────
// PII / Secret Redaction for AI Blue-Team Co-Pilot
// ─────────────────────────────────────────────────────────────────────────────

pub fn redact_sensitive_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem = false;
    for line in input.lines() {
        let low = line.to_ascii_lowercase();
        if low.contains("-----begin ") && low.contains("private key-----") {
            in_pem = true;
            out.push_str("[REDACTED_PEM_PRIVATE_KEY]\n");
            continue;
        }
        if in_pem {
            if low.contains("-----end ") {
                in_pem = false;
            }
            continue;
        }
        let mut cleaned = line.to_string();
        for marker in ["bearer ", "apikey=", "api_key=", "password=", "token=", "secret="] {
            let cur_low = cleaned.to_ascii_lowercase();
            if let Some(pos) = cur_low.find(marker) {
                let start = pos + marker.len();
                let end = cleaned[start..]
                    .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\''))
                    .map(|off| start + off)
                    .unwrap_or(cleaned.len());
                if end > start {
                    cleaned.replace_range(start..end, "[REDACTED]");
                }
            }
        }
        out.push_str(&cleaned);
        out.push('\n');
    }
    out.trim_end().to_string()
}

// ─────────────────────────────────────────────────────────────────────────────
// Fleet Mesh Ban Propagation
// ─────────────────────────────────────────────────────────────────────────────

pub async fn propagate_mesh_ban(
    db: &SqlitePool,
    target: &str,
    reason: &str,
    origin_node: &str,
) -> Result<Value, AppError> {
    let trimmed = target.trim();
    let (ip, cidr) = if let Some((ip_s, mask_s)) = trimmed.split_once('/') {
        let parsed: Ipv4Addr = ip_s
            .parse()
            .map_err(|_| AppError::BadRequest("Invalid IPv4 CIDR".into()))?;
        let prefix: u8 = mask_s
            .parse()
            .map_err(|_| AppError::BadRequest("Invalid CIDR prefix".into()))?;
        if prefix == 0 || prefix > 32 || is_private_or_loopback_ip(&parsed.to_string()) {
            return Err(AppError::BadRequest("Private, loopback, or invalid CIDR rejected".into()));
        }
        (String::new(), format!("{parsed}/{prefix}"))
    } else {
        let parsed: Ipv4Addr = trimmed
            .parse()
            .map_err(|_| AppError::BadRequest("Invalid IPv4 address".into()))?;
        if is_private_or_loopback_ip(&parsed.to_string()) {
            return Err(AppError::BadRequest("Private or loopback IP cannot be mesh-banned".into()));
        }
        (parsed.to_string(), String::new())
    };

    let now = Utc::now();
    let now_s = now.to_rfc3339();
    let exp = (now + ChronoDuration::hours(24)).to_rfc3339();

    let _ = sqlx::query(
        "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
         VALUES (?1, ?2, ?3, 'fleet:mesh_ban', ?4, ?5, 0, ?6)
         ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at, synced_nft = 0",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&ip)
    .bind(&cidr)
    .bind(reason)
    .bind(&exp)
    .bind(&now_s)
    .execute(db)
    .await?;
    let _ = sync_nftables_blocklist(db).await;

    let nodes: Vec<(String, String, i64, String)> =
        sqlx::query_as("SELECT name, ip_address, port, api_key FROM cluster_nodes")
            .fetch_all(db)
            .await
            .unwrap_or_default();

    let mut propagated = 0i64;
    let mut node_results: Vec<Value> = Vec::new();
    let ban_target = if !cidr.is_empty() { cidr.clone() } else { ip.clone() };
    let payload = json!({ "target": ban_target, "reason": reason, "hours": 24 });

    for (name, addr, port, api_key) in nodes {
        let url = format!("http://{addr}:{port}/api/gateway/blocklist");
        match panelku_core::http::request_json(
            "POST",
            &url,
            &[("X-API-Key", api_key.as_str())],
            Some(&payload),
            4,
        )
        .await
        {
            Ok((status, _)) if (200..300).contains(&status) => {
                propagated += 1;
                node_results.push(json!({ "node": name, "ok": true }));
            }
            Ok((status, _)) => {
                node_results.push(json!({ "node": name, "ok": false, "status": status }));
            }
            Err(e) => {
                node_results.push(json!({ "node": name, "ok": false, "error": e }));
            }
        }
    }

    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO fleet_mesh_bans (id, ip, cidr, reason, origin_node, propagated_count, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason, propagated_count = excluded.propagated_count, created_at = excluded.created_at",
    )
    .bind(&id)
    .bind(&ip)
    .bind(&cidr)
    .bind(reason)
    .bind(origin_node)
    .bind(propagated)
    .bind(&now_s)
    .execute(db)
    .await?;

    Ok(json!({
        "id": id,
        "target": ban_target,
        "propagatedNodes": propagated,
        "nodeResults": node_results,
    }))
}

pub async fn list_mesh_bans(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(String, String, String, Option<String>, String, i64, String)> = sqlx::query_as(
        "SELECT id, ip, cidr, reason, origin_node, propagated_count, created_at
         FROM fleet_mesh_bans ORDER BY created_at DESC LIMIT 200",
    )
    .fetch_all(&ctx.db)
    .await?;
    let bans: Vec<Value> = rows
        .into_iter()
        .map(|(id, ip, cidr, reason, origin, prop, ca)| {
            json!({
                "id": id,
                "target": if !cidr.is_empty() { cidr } else { ip },
                "reason": reason,
                "originNode": origin,
                "propagatedCount": prop,
                "createdAt": ca,
            })
        })
        .collect();
    Ok(ok(json!({ "bans": bans }), "Fleet mesh bans retrieved"))
}

#[derive(Deserialize)]
pub struct CreateMeshBanBody {
    pub target: String,
    pub reason: Option<String>,
}

pub async fn create_mesh_ban(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<CreateMeshBanBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Fleet-wide SOC mesh ban");
    let report = propagate_mesh_ban(&ctx.db, &body.target, reason, &user.username).await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "fleet.mesh_ban",
        "fleet",
        Some(body.target.clone()),
        Some(reason.to_string()),
    );
    Ok(ok(report, "Fleet mesh ban propagated"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentTelemetryBody {
    pub node_id: Option<String>,
    pub source: Option<String>,
    pub lines: Vec<String>,
}

pub async fn agent_telemetry_sync(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AgentTelemetryBody>,
) -> Result<impl IntoResponse, AppError> {
    // Allows X-API-Key cluster agent or authorized admin
    if !user.is_super_admin && !user.permissions.contains("*") {
        let _ = user.require_permission("cluster", "manage")
            .or_else(|_| user.require_permission("vulnerabilities", "manage"))?;
    }
    if body.lines.len() > 500 {
        return Err(AppError::BadRequest("Max 500 telemetry lines per push".into()));
    }
    let source = format!(
        "agent:{}:{}",
        body.node_id.as_deref().unwrap_or("unknown"),
        body.source.as_deref().unwrap_or("auth")
    );
    let (ingested, alerts) = ingest_raw_logs(&ctx.db, &source, &body.lines).await?;

    let bans: Vec<(String, String)> = sqlx::query_as(
        "SELECT ip, cidr FROM fleet_mesh_bans ORDER BY created_at DESC LIMIT 500",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    let active_bans: Vec<String> = bans
        .into_iter()
        .map(|(ip, cidr)| if !cidr.is_empty() { cidr } else { ip })
        .filter(|s| !s.is_empty())
        .collect();

    Ok(ok(
        json!({
            "ingested": ingested,
            "newAlerts": alerts,
            "activeMeshBans": active_bans,
        }),
        "Agent telemetry ingested",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Enterprise Interoperability Export (CEF / ECS / STIX 2.1) & Sinks
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct InteropExportQuery {
    pub format: Option<String>,
    pub limit: Option<i64>,
}

pub async fn export_siem_format(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Query(q): Query<InteropExportQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let fmt = q
        .format
        .as_deref()
        .unwrap_or("ecs")
        .trim()
        .to_ascii_lowercase();
    let limit = q.limit.unwrap_or(50).clamp(1, 500);

    let alerts: Vec<(String, String, String, String, i64, Option<String>, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, rule_id, title, severity, level, mitre_technique, src_ip, created_at
             FROM xdr_alerts ORDER BY updated_at DESC LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(&ctx.db)
        .await?;

    match fmt.as_str() {
        "cef" => {
            let lines: Vec<String> = alerts
                .into_iter()
                .map(|(_id, rid, title, sev, lvl, mitre, ip, ts)| {
                    format!(
                        "CEF:0|Phersa|PanelKu|5.0|{rid}|{}|{lvl}|src={} cs1={} cs1Label=MITRE rt={ts} msg={sev}",
                        title.replace('|', " "),
                        ip.as_deref().unwrap_or("host"),
                        mitre.as_deref().unwrap_or("-"),
                    )
                })
                .collect();
            Ok(ok(json!({ "format": "cef", "count": lines.len(), "payload": lines.join("\n") }), "CEF export generated"))
        }
        "stix" => {
            let mut objects: Vec<Value> = Vec::new();
            for (id, rid, title, sev, _lvl, mitre, ip, ts) in alerts {
                objects.push(json!({
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": format!("indicator--{id}"),
                    "created": ts,
                    "modified": ts,
                    "name": format!("{rid}: {title}"),
                    "description": format!("severity={sev}, mitre={}", mitre.as_deref().unwrap_or("-")),
                    "pattern": format!("[ipv4-addr:value = '{}']", ip.as_deref().unwrap_or("0.0.0.0")),
                    "pattern_type": "stix",
                    "valid_from": ts,
                }));
            }
            let bundle = json!({
                "type": "bundle",
                "id": format!("bundle--{}", Uuid::new_v4()),
                "objects": objects,
            });
            Ok(ok(json!({ "format": "stix", "payload": bundle }), "STIX 2.1 bundle exported"))
        }
        _ => {
            let docs: Vec<Value> = alerts
                .into_iter()
                .map(|(id, rid, title, sev, lvl, mitre, ip, ts)| {
                    json!({
                        "@timestamp": ts,
                        "ecs": { "version": "8.11.0" },
                        "event": { "id": id, "severity": lvl, "kind": "alert", "category": ["intrusion_detection"] },
                        "rule": { "id": rid, "name": title },
                        "source": { "ip": ip },
                        "threat": { "technique": { "id": mitre } },
                        "labels": { "severity": sev, "engine": "panelku-v5-xdr" },
                    })
                })
                .collect();
            Ok(ok(json!({ "format": "ecs", "count": docs.len(), "payload": docs }), "ECS JSON exported"))
        }
    }
}

pub async fn list_sinks(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(String, String, String, String, String, i64, Option<String>, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, name, sink_type, endpoint, format, enabled, last_sent_at, last_status, created_at
             FROM interop_sinks ORDER BY created_at DESC",
        )
        .fetch_all(&ctx.db)
        .await?;
    let sinks: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, st, ep, fmt, en, ls, lst, ca)| {
            json!({
                "id": id,
                "name": name,
                "sinkType": st,
                "endpoint": ep,
                "format": fmt,
                "enabled": en != 0,
                "lastSentAt": ls,
                "lastStatus": lst,
                "createdAt": ca,
            })
        })
        .collect();
    Ok(ok(json!({ "sinks": sinks }), "Interop sinks retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddSinkBody {
    pub name: String,
    pub sink_type: String,
    pub endpoint: String,
    pub format: Option<String>,
}

pub async fn add_sink(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddSinkBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let name = body.name.trim();
    let st = body.sink_type.trim().to_ascii_lowercase();
    let ep = body.endpoint.trim();
    if name.is_empty() || ep.is_empty() {
        return Err(AppError::BadRequest("Sink name and endpoint are required".into()));
    }
    if !matches!(st.as_str(), "webhook_ecs" | "clickhouse" | "opensearch" | "syslog_udp") {
        return Err(AppError::BadRequest(
            "sinkType must be webhook_ecs, clickhouse, opensearch, or syslog_udp".into(),
        ));
    }
    if st != "syslog_udp" {
        if !ep.starts_with("https://") && !ep.starts_with("http://") {
            return Err(AppError::BadRequest("HTTP sink endpoint must start with https:// or http://".into()));
        }
        panelku_core::http::validate_public_url(ep)
            .await
            .map_err(AppError::BadRequest)?;
    }
    let fmt = body
        .format
        .as_deref()
        .filter(|f| matches!(*f, "ecs" | "cef" | "stix"))
        .unwrap_or("ecs");
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO interop_sinks (id, name, sink_type, endpoint, format, enabled, last_sent_at, last_status, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, NULL, NULL, ?6)",
    )
    .bind(&id)
    .bind(name)
    .bind(&st)
    .bind(ep)
    .bind(fmt)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "id": id, "name": name }), "Interop sink added"))
}

pub async fn delete_sink(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("DELETE FROM interop_sinks WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Sink not found".into()));
    }
    Ok(ok(json!({ "deleted": true, "id": id }), "Sink deleted"))
}

pub async fn test_sink(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT sink_type, endpoint, format FROM interop_sinks WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let Some((sink_type, endpoint, format)) = row else {
        return Err(AppError::NotFound("Sink not found".into()));
    };

    let now = Utc::now().to_rfc3339();
    let (ok_flag, detail) = if sink_type == "syslog_udp" {
        let msg = format!("<134>1 {now} panelku-v5 xdr - - - PanelKu test syslog event");
        match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
            Ok(sock) => match sock.send_to(msg.as_bytes(), &endpoint).await {
                Ok(_) => (true, "udp_sent".to_string()),
                Err(e) => (false, e.to_string()),
            },
            Err(e) => (false, e.to_string()),
        }
    } else {
        let payload = json!({
            "@timestamp": now,
            "event": { "kind": "event", "dataset": "panelku.xdr.test" },
            "format": format,
            "message": "PanelKu v5 interop sink connectivity test",
        });
        match panelku_core::http::validate_public_url(&endpoint).await {
            Ok(_) => match panelku_core::http::request_json("POST", &endpoint, &[], Some(&payload), 6).await {
                Ok((status, _)) if (200..300).contains(&status) => (true, format!("http_{status}")),
                Ok((status, _)) => (false, format!("http_{status}")),
                Err(e) => (false, e),
            },
            Err(e) => (false, e),
        }
    };

    let _ = sqlx::query(
        "UPDATE interop_sinks SET last_sent_at = ?1, last_status = ?2 WHERE id = ?3",
    )
    .bind(&now)
    .bind(&detail)
    .bind(&id)
    .execute(&ctx.db)
    .await;

    Ok(ok(json!({ "ok": ok_flag, "status": detail }), "Sink test completed"))
}

// ─────────────────────────────────────────────────────────────────────────────
// AI Blue-Team Co-Pilot (with PII/Secret Redaction)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct AiCopilotBody {
    pub prompt: String,
}

pub async fn ai_copilot(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AiCopilotBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let user_q = body.prompt.trim();
    if user_q.is_empty() || user_q.len() > 2000 {
        return Err(AppError::BadRequest("Prompt must be 1..2000 characters".into()));
    }

    let recent_alerts: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT rule_id, title, severity, src_ip FROM xdr_alerts ORDER BY updated_at DESC LIMIT 8",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let alert_ctx: String = if recent_alerts.is_empty() {
        "No open XDR alerts.".into()
    } else {
        recent_alerts
            .into_iter()
            .map(|(rid, title, sev, ip)| {
                format!("- [{sev}] {rid}: {title} (ip={})", ip.as_deref().unwrap_or("host"))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };

    let redacted_prompt = redact_sensitive_text(user_q);
    let system_prompt = "You are PanelKu v5 Blue-Team SOC Co-Pilot. Analyze security incidents, \
                         propose concrete nftables/WAF/Sigma/hardening mitigations, and keep answers concise and actionable.";
    let combined_prompt = format!(
        "Recent XDR alerts context:\n{alert_ctx}\n\nAnalyst request (secrets redacted):\n{redacted_prompt}"
    );

    let answer = panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        system_prompt,
        &combined_prompt,
    )
    .await?;

    Ok(ok(
        json!({
            "answer": answer,
            "redactedPrompt": redacted_prompt,
        }),
        "AI Blue-Team Co-Pilot response generated",
    ))
}
