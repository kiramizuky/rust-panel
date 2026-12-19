use std::collections::{BTreeSet, HashMap};
use std::net::Ipv4Addr;

use axum::{
    extract::{Path as AxumPath, State},
    response::IntoResponse,
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::gateway::sync_nftables_blocklist;
use crate::router::SecurityCtx;
use crate::xdr::is_private_or_loopback_ip;

const RISKY_EGRESS_PROCS: &[&str] = &[
    "bash", "sh", "dash", "nc", "ncat", "socat", "python", "python3", "perl", "php", "php-fpm",
    "nginx", "node",
];

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn validate_domain(raw: &str) -> Result<String, AppError> {
    let d = raw.trim().to_ascii_lowercase();
    if d.is_empty()
        || d.len() > 253
        || !d.contains('.')
        || !d
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Invalid domain name".into()));
    }
    Ok(d)
}

fn validate_principal(raw: &str) -> Result<String, AppError> {
    let p = raw.trim();
    if p.is_empty()
        || p.len() > 64
        || !p
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::BadRequest("Invalid SSH principal name".into()));
    }
    Ok(p.to_string())
}

fn ssh_ca_paths(ctx: &SecurityCtx) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    let ca_dir = ctx.storage_dir.join("ssh_ca");
    let ca_key = ca_dir.join("user_ca");
    let ca_pub = ca_dir.join("user_ca.pub");
    (ca_dir, ca_key, ca_pub)
}

fn extract_proc_from_ss(line: &str) -> (Option<i64>, Option<String>) {
    let Some(idx) = line.find("users:(") else {
        return (None, None);
    };
    let slice = &line[idx..];
    let name = slice
        .split('"')
        .nth(1)
        .map(|s| s.to_string());
    let pid = slice
        .find("pid=")
        .and_then(|p| {
            let rest = &slice[p + 4..];
            let num: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            num.parse::<i64>().ok()
        });
    (pid, name)
}

// ─────────────────────────────────────────────────────────────────────────────
// Session Anti-Hijacking Policy
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionHijackPolicy {
    #[serde(default = "def_true")]
    pub bind_ip_subnet: bool,
    #[serde(default = "def_true")]
    pub bind_user_agent: bool,
    #[serde(default = "def_true")]
    pub step_up_destructive_actions: bool,
    #[serde(default = "def_max_sessions")]
    pub max_concurrent_sessions: u32,
    #[serde(default = "def_true")]
    pub impossible_travel_alert: bool,
}

fn def_true() -> bool {
    true
}
fn def_max_sessions() -> u32 {
    5
}

impl Default for SessionHijackPolicy {
    fn default() -> Self {
        Self {
            bind_ip_subnet: true,
            bind_user_agent: true,
            step_up_destructive_actions: true,
            max_concurrent_sessions: 5,
            impossible_travel_alert: true,
        }
    }
}

async fn load_session_policy(db: &sqlx::SqlitePool) -> SessionHijackPolicy {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'session_hijack_policy'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers (`/api/hijack/*`)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn hijack_overview(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let (_ca_dir, _ca_key, ca_pub) = ssh_ca_paths(&ctx);
    let ca_initialized = ca_pub.exists();
    let active_certs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM ssh_ca_certs WHERE revoked = 0",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let active_sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE is_active = 1")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let monitors_total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM hijack_monitors")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or(0);
    let monitors_alert: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM hijack_monitors WHERE status = 'drift'")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    Ok(ok(
        json!({
            "sshCaInitialized": ca_initialized,
            "activeSshCerts": active_certs,
            "activeSessions": active_sessions,
            "monitorsTotal": monitors_total,
            "monitorsDrift": monitors_alert,
        }),
        "Anti-Hijacking overview retrieved",
    ))
}

pub async fn ssh_ca_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let (_ca_dir, _ca_key, ca_pub) = ssh_ca_paths(&ctx);
    let initialized = ca_pub.exists();
    let public_key = if initialized {
        tokio::fs::read_to_string(&ca_pub).await.ok().map(|s| s.trim().to_string())
    } else {
        None
    };

    let rows: Vec<(String, String, String, String, String, String, String, i64, String)> =
        sqlx::query_as(
            "SELECT id, principal, key_id, public_key_fp, valid_from, valid_until, issued_by, revoked, created_at
             FROM ssh_ca_certs ORDER BY created_at DESC LIMIT 100",
        )
        .fetch_all(&ctx.db)
        .await?;
    let certs: Vec<Value> = rows
        .into_iter()
        .map(|(id, p, kid, fp, vf, vu, by, rev, ca)| {
            json!({
                "id": id,
                "principal": p,
                "keyId": kid,
                "publicKeyFp": fp,
                "validFrom": vf,
                "validUntil": vu,
                "issuedBy": by,
                "revoked": rev != 0,
                "createdAt": ca,
            })
        })
        .collect();

    Ok(ok(
        json!({
            "initialized": initialized,
            "publicKey": public_key,
            "certs": certs,
        }),
        "SSH CA status retrieved",
    ))
}

pub async fn init_ssh_ca(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let (ca_dir, ca_key, ca_pub) = ssh_ca_paths(&ctx);
    tokio::fs::create_dir_all(&ca_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Failed creating SSH CA dir: {e}")))?;

    if !ca_key.exists() {
        let key_str = ca_key.to_string_lossy().to_string();
        let out = run_safe_command(
            "ssh-keygen",
            &["-t", "ed25519", "-N", "", "-C", "panelku-ssh-ca", "-f", &key_str],
            10000,
        )
        .await;
        if !out.ok {
            return Err(AppError::Internal(format!(
                "ssh-keygen failed: {}",
                out.stderr.trim()
            )));
        }
        let _ = run_safe_command("chmod", &["600", &key_str], 2000).await;
    }

    let pub_key = tokio::fs::read_to_string(&ca_pub)
        .await
        .unwrap_or_default()
        .trim()
        .to_string();
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "hijack.ssh_ca_init",
        "ssh_ca",
        None,
        None,
    );
    Ok(ok(
        json!({ "initialized": true, "publicKey": pub_key }),
        "Ephemeral SSH CA initialized",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignSshCertBody {
    pub principal: String,
    pub public_key: String,
    pub ttl_hours: Option<i64>,
}

pub async fn sign_ssh_cert(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<SignSshCertBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let principal = validate_principal(&body.principal)?;
    let pub_key = body.public_key.trim();
    if !(pub_key.starts_with("ssh-ed25519 ")
        || pub_key.starts_with("ssh-rsa ")
        || pub_key.starts_with("ecdsa-sha2-"))
        || pub_key.contains('\n')
        || pub_key.len() > 4096
    {
        return Err(AppError::BadRequest(
            "Invalid SSH public key (expected ssh-ed25519, ssh-rsa, or ecdsa-sha2-*)".into(),
        ));
    }
    let ttl = body.ttl_hours.unwrap_or(2).clamp(1, 24);
    let (ca_dir, ca_key, _ca_pub) = ssh_ca_paths(&ctx);
    if !ca_key.exists() {
        return Err(AppError::BadRequest(
            "SSH CA is not initialized yet. Initialize it first.".into(),
        ));
    }

    let work_dir = ca_dir.join("work");
    tokio::fs::create_dir_all(&work_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let cert_id = Uuid::new_v4().to_string();
    let pub_file = work_dir.join(format!("{cert_id}.pub"));
    let cert_file = work_dir.join(format!("{cert_id}-cert.pub"));
    tokio::fs::write(&pub_file, format!("{pub_key}\n"))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let key_id = format!("pk-{}-{}", principal, &cert_id[..8]);
    let validity = format!("+{ttl}h");
    let ca_key_s = ca_key.to_string_lossy().to_string();
    let pub_file_s = pub_file.to_string_lossy().to_string();

    let fp_out = run_safe_command("ssh-keygen", &["-lf", &pub_file_s], 3000).await;
    let fp = fp_out
        .stdout
        .split_whitespace()
        .nth(1)
        .unwrap_or("unknown")
        .to_string();

    let sign_out = run_safe_command(
        "ssh-keygen",
        &["-s", &ca_key_s, "-I", &key_id, "-n", &principal, "-V", &validity, &pub_file_s],
        8000,
    )
    .await;

    let cert_content = tokio::fs::read_to_string(&cert_file).await.ok();
    let _ = tokio::fs::remove_file(&pub_file).await;
    let _ = tokio::fs::remove_file(&cert_file).await;

    if !sign_out.ok {
        return Err(AppError::Internal(format!(
            "Certificate signing failed: {}",
            sign_out.stderr.trim()
        )));
    }
    let signed_cert = cert_content
        .unwrap_or_default()
        .trim()
        .to_string();

    let now = Utc::now();
    let valid_from = now.to_rfc3339();
    let valid_until = (now + ChronoDuration::hours(ttl)).to_rfc3339();
    sqlx::query(
        "INSERT INTO ssh_ca_certs (id, principal, key_id, public_key_fp, valid_from, valid_until, issued_by, revoked, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?5)",
    )
    .bind(&cert_id)
    .bind(&principal)
    .bind(&key_id)
    .bind(&fp)
    .bind(&valid_from)
    .bind(&valid_until)
    .bind(&user.username)
    .execute(&ctx.db)
    .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "hijack.ssh_cert_sign",
        "ssh_ca",
        Some(cert_id.clone()),
        Some(format!("principal={principal},ttl={ttl}h")),
    );

    Ok(ok(
        json!({
            "id": cert_id,
            "keyId": key_id,
            "principal": principal,
            "fingerprint": fp,
            "validFrom": valid_from,
            "validUntil": valid_until,
            "certificate": signed_cert,
        }),
        "Ephemeral SSH certificate issued",
    ))
}

pub async fn revoke_ssh_cert(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("UPDATE ssh_ca_certs SET revoked = 1 WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("SSH certificate not found".into()));
    }
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "hijack.ssh_cert_revoke",
        "ssh_ca",
        Some(id.clone()),
        None,
    );
    Ok(ok(json!({ "id": id, "revoked": true }), "SSH certificate marked revoked"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Reverse-Shell & C2 Egress Monitor
// ─────────────────────────────────────────────────────────────────────────────

pub async fn egress_scan(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let out = run_safe_command("ss", &["-tunap"], 4000).await;
    let mut connections: Vec<Value> = Vec::new();
    let mut suspicious_count = 0usize;

    for line in out.stdout.lines().skip(1) {
        if !line.contains("ESTAB") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let proto = parts[0];
        let local = parts[4];
        let remote = parts[5];
        let remote_ip = remote
            .rsplit_once(':')
            .map(|(ip, _)| ip.trim_matches(['[', ']']))
            .unwrap_or(remote);
        if remote_ip.parse::<Ipv4Addr>().is_err() || is_private_or_loopback_ip(remote_ip) {
            continue;
        }
        let (pid, proc_name) = extract_proc_from_ss(line);
        let risky = proc_name
            .as_deref()
            .map(|n| RISKY_EGRESS_PROCS.contains(&n.to_ascii_lowercase().as_str()))
            .unwrap_or(false);
        if risky {
            suspicious_count += 1;
        }
        connections.push(json!({
            "proto": proto,
            "local": local,
            "remote": remote,
            "remoteIp": remote_ip,
            "pid": pid,
            "process": proc_name,
            "suspicious": risky,
        }));
    }

    connections.sort_by(|a, b| {
        b["suspicious"]
            .as_bool()
            .unwrap_or(false)
            .cmp(&a["suspicious"].as_bool().unwrap_or(false))
    });

    Ok(ok(
        json!({
            "totalPublic": connections.len(),
            "suspiciousCount": suspicious_count,
            "connections": connections,
        }),
        "Egress connections scanned",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainEgressBody {
    pub pid: Option<i64>,
    pub remote_ip: Option<String>,
}

pub async fn contain_egress(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<ContainEgressBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let mut actions: Vec<String> = Vec::new();
    let self_pid = std::process::id() as i64;

    if let Some(pid) = body.pid {
        if pid <= 1 || pid == self_pid {
            return Err(AppError::BadRequest("Refusing to terminate protected PID".into()));
        }
        let pid_s = pid.to_string();
        let out = run_safe_command("kill", &["-9", &pid_s], 3000).await;
        if out.ok {
            actions.push(format!("killed_pid:{pid}"));
        }
    }

    if let Some(ref ip_raw) = body.remote_ip {
        let ip = ip_raw.trim();
        if ip.parse::<Ipv4Addr>().is_err() || is_private_or_loopback_ip(ip) {
            return Err(AppError::BadRequest("Invalid or private remote IP".into()));
        }
        let now = Utc::now();
        let exp = (now + ChronoDuration::hours(24)).to_rfc3339();
        let now_s = now.to_rfc3339();
        let _ = sqlx::query(
            "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
             VALUES (?1, ?2, '', 'hijack:egress', 'Blocked C2/reverse-shell egress IP', ?3, 0, ?4)
             ON CONFLICT(ip, cidr) DO UPDATE SET expires_at = excluded.expires_at, synced_nft = 0",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(ip)
        .bind(&exp)
        .bind(&now_s)
        .execute(&ctx.db)
        .await;
        let _ = sync_nftables_blocklist(&ctx.db).await;
        actions.push(format!("blocked_ip:{ip}"));
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "hijack.egress_contain",
        "hijack",
        body.remote_ip.clone(),
        Some(actions.join(",")),
    );

    Ok(ok(json!({ "actions": actions }), "Egress containment executed"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Host Persistence & Privilege Hijack Audit
// ─────────────────────────────────────────────────────────────────────────────

pub async fn persistence_audit(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let ld_preload = tokio::fs::read_to_string("/etc/ld.so.preload")
        .await
        .ok()
        .map(|s| s.lines().filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#')).map(|l| l.to_string()).collect::<Vec<_>>())
        .unwrap_or_default();

    let uid0_non_root: Vec<String> = tokio::fs::read_to_string("/etc/passwd")
        .await
        .ok()
        .map(|s| {
            s.lines()
                .filter_map(|line| {
                    let cols: Vec<&str> = line.split(':').collect();
                    if cols.len() >= 3 && cols[2] == "0" && cols[0] != "root" {
                        Some(cols[0].to_string())
                    } else {
                        None
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    let ptrace_scope = tokio::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .await
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into());

    let root_auth_keys = tokio::fs::read_to_string("/root/.ssh/authorized_keys")
        .await
        .ok()
        .map(|s| s.lines().filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#')).count())
        .unwrap_or(0);

    let list_dir = |path: &'static str| async move {
        let mut names = Vec::new();
        if let Ok(mut rd) = tokio::fs::read_dir(path).await {
            while let Ok(Some(e)) = rd.next_entry().await {
                names.push(e.file_name().to_string_lossy().to_string());
            }
        }
        names.sort();
        names
    };

    let cron_d = list_dir("/etc/cron.d").await;
    let sudoers_d = list_dir("/etc/sudoers.d").await;

    let risk_flags = (!ld_preload.is_empty() as i32)
        + (!uid0_non_root.is_empty() as i32)
        + ((ptrace_scope == "0") as i32);

    Ok(ok(
        json!({
            "riskFlags": risk_flags,
            "ldSoPreload": ld_preload,
            "uid0NonRoot": uid0_non_root,
            "ptraceScope": ptrace_scope,
            "rootAuthorizedKeysCount": root_auth_keys,
            "cronD": cron_d,
            "sudoersD": sudoers_d,
        }),
        "Host persistence & privilege hijack audit completed",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// DNS, Certificate Transparency & LAN ARP Anti-Hijacking Monitors
// ─────────────────────────────────────────────────────────────────────────────

async fn fetch_monitor_state(kind: &str, target: &str) -> Result<Value, String> {
    match kind {
        "dns_domain" => {
            let url = format!("https://cloudflare-dns.com/dns-query?name={target}&type=A");
            let (status, body) = panelku_core::http::request_json(
                "GET",
                &url,
                &[("Accept", "application/dns-json")],
                None,
                8,
            )
            .await?;
            if !(200..300).contains(&status) {
                return Err(format!("DoH query HTTP {status}"));
            }
            let parsed: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
            let mut ips: BTreeSet<String> = BTreeSet::new();
            if let Some(ans) = parsed["Answer"].as_array() {
                for a in ans {
                    if a["type"].as_i64() == Some(1) {
                        if let Some(data) = a["data"].as_str() {
                            ips.insert(data.to_string());
                        }
                    }
                }
            }
            Ok(json!({ "aRecords": ips.into_iter().collect::<Vec<_>>() }))
        }
        "ct_domain" => {
            let url = format!("https://crt.sh/?q={target}&output=json");
            let (status, body) = panelku_core::http::request_json("GET", &url, &[], None, 12).await?;
            if !(200..300).contains(&status) {
                return Err(format!("crt.sh query HTTP {status}"));
            }
            let parsed: Value = serde_json::from_str(&body).map_err(|e| e.to_string())?;
            let mut issuers: BTreeSet<String> = BTreeSet::new();
            if let Some(arr) = parsed.as_array() {
                for item in arr.iter().take(100) {
                    if let Some(issuer) = item["issuer_name"].as_str() {
                        issuers.insert(issuer.to_string());
                    }
                }
            }
            Ok(json!({ "issuers": issuers.into_iter().collect::<Vec<_>>() }))
        }
        "arp_gateway" => {
            let route = run_safe_command("ip", &["route", "show", "default"], 3000).await;
            let gw_ip = route
                .stdout
                .split_whitespace()
                .skip_while(|t| *t != "via")
                .nth(1)
                .unwrap_or("")
                .to_string();
            let neigh = run_safe_command("ip", &["neigh", "show"], 3000).await;
            let mut gw_mac = String::new();
            let mut mac_to_ips: HashMap<String, Vec<String>> = HashMap::new();
            for line in neigh.stdout.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 5 {
                    let ip = parts[0].to_string();
                    if let Some(mac) = parts.iter().skip_while(|t| **t != "lladdr").nth(1) {
                        if ip == gw_ip {
                            gw_mac = (*mac).to_string();
                        }
                        mac_to_ips.entry((*mac).to_string()).or_default().push(ip);
                    }
                }
            }
            let duplicates: Vec<Value> = mac_to_ips
                .into_iter()
                .filter(|(_, ips)| ips.len() > 1)
                .map(|(mac, ips)| json!({ "mac": mac, "ips": ips }))
                .collect();
            Ok(json!({
                "gatewayIp": gw_ip,
                "gatewayMac": gw_mac,
                "duplicateMacs": duplicates,
            }))
        }
        _ => Err("Unsupported monitor kind".into()),
    }
}

pub async fn list_monitors(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(String, String, String, String, String, String, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, kind, target, baseline_json, last_state_json, status, last_checked_at, created_at
             FROM hijack_monitors ORDER BY created_at DESC",
        )
        .fetch_all(&ctx.db)
        .await?;
    let monitors: Vec<Value> = rows
        .into_iter()
        .map(|(id, kind, target, base_s, last_s, st, lc, ca)| {
            json!({
                "id": id,
                "kind": kind,
                "target": target,
                "baseline": serde_json::from_str::<Value>(&base_s).unwrap_or_else(|_| json!({})),
                "lastState": serde_json::from_str::<Value>(&last_s).unwrap_or_else(|_| json!({})),
                "status": st,
                "lastCheckedAt": lc,
                "createdAt": ca,
            })
        })
        .collect();
    Ok(ok(json!({ "monitors": monitors }), "Hijack monitors retrieved"))
}

#[derive(Deserialize)]
pub struct AddMonitorBody {
    pub kind: String,
    pub target: String,
}

pub async fn add_monitor(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddMonitorBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let kind = body.kind.trim().to_ascii_lowercase();
    let target = match kind.as_str() {
        "dns_domain" | "ct_domain" => validate_domain(&body.target)?,
        "arp_gateway" => "default-gateway".to_string(),
        _ => {
            return Err(AppError::BadRequest(
                "kind must be dns_domain, ct_domain, or arp_gateway".into(),
            ));
        }
    };
    let baseline = fetch_monitor_state(&kind, &target)
        .await
        .unwrap_or_else(|e| json!({ "error": e }));
    let base_s = baseline.to_string();
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO hijack_monitors (id, kind, target, baseline_json, last_state_json, status, last_checked_at, created_at)
         VALUES (?1, ?2, ?3, ?4, ?4, 'ok', ?5, ?5)
         ON CONFLICT(kind, target) DO UPDATE SET baseline_json = excluded.baseline_json, last_state_json = excluded.last_state_json, status = 'ok', last_checked_at = excluded.last_checked_at",
    )
    .bind(&id)
    .bind(&kind)
    .bind(&target)
    .bind(&base_s)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(
        json!({ "id": id, "kind": kind, "target": target, "baseline": baseline }),
        "Anti-hijacking monitor added",
    ))
}

pub async fn delete_monitor(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("DELETE FROM hijack_monitors WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Monitor not found".into()));
    }
    Ok(ok(json!({ "deleted": true, "id": id }), "Monitor removed"))
}

pub async fn check_monitors_now(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT id, kind, target, baseline_json FROM hijack_monitors",
    )
    .fetch_all(&ctx.db)
    .await?;

    let now = Utc::now().to_rfc3339();
    let mut results: Vec<Value> = Vec::new();
    let mut drifts = 0usize;

    for (id, kind, target, base_s) in rows {
        let base_val: Value = serde_json::from_str(&base_s).unwrap_or_else(|_| json!({}));
        match fetch_monitor_state(&kind, &target).await {
            Ok(current) => {
                let is_drift = if kind == "arp_gateway" {
                    current["gatewayMac"] != base_val["gatewayMac"]
                        || current["duplicateMacs"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
                } else {
                    current != base_val
                };
                let status = if is_drift { "drift" } else { "ok" };
                if is_drift {
                    drifts += 1;
                }
                let _ = sqlx::query(
                    "UPDATE hijack_monitors SET last_state_json = ?1, status = ?2, last_checked_at = ?3 WHERE id = ?4",
                )
                .bind(current.to_string())
                .bind(status)
                .bind(&now)
                .bind(&id)
                .execute(&ctx.db)
                .await;
                results.push(json!({
                    "id": id,
                    "kind": kind,
                    "target": target,
                    "status": status,
                    "current": current,
                }));
            }
            Err(e) => {
                results.push(json!({ "id": id, "kind": kind, "target": target, "status": "error", "error": e }));
            }
        }
    }

    Ok(ok(
        json!({ "checked": results.len(), "drifts": drifts, "results": results }),
        "Anti-hijacking monitor check completed",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Session Anti-Hijacking Policy & Force Revocation
// ─────────────────────────────────────────────────────────────────────────────

pub async fn get_session_policy(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let policy = load_session_policy(&ctx.db).await;
    Ok(ok(policy, "Session anti-hijacking policy retrieved"))
}

pub async fn save_session_policy(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(mut body): Json<SessionHijackPolicy>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    body.max_concurrent_sessions = body.max_concurrent_sessions.clamp(1, 50);
    let val = serde_json::to_string(&body).map_err(|e| AppError::Internal(e.to_string()))?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'session_hijack_policy', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&val)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "hijack.session_policy",
        "security",
        Some("session_hijack_policy".into()),
        None,
    );
    Ok(ok(body, "Session anti-hijacking policy saved"))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RevokeSessionsBody {
    pub user_id: Option<String>,
}

pub async fn revoke_all_sessions(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    body: Option<Json<RevokeSessionsBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let target_uid = body.and_then(|Json(b)| b.user_id).filter(|s| !s.trim().is_empty());
    let affected = if let Some(ref uid) = target_uid {
        sqlx::query("UPDATE sessions SET is_active = 0 WHERE user_id = ?1 AND is_active = 1")
            .bind(uid)
            .execute(&ctx.db)
            .await?
            .rows_affected()
    } else {
        sqlx::query("UPDATE sessions SET is_active = 0 WHERE is_active = 1")
            .execute(&ctx.db)
            .await?
            .rows_affected()
    };
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "hijack.sessions_revoke",
        "sessions",
        target_uid,
        Some(format!("revoked={affected}")),
    );
    Ok(ok(
        json!({ "revoked": affected }),
        "Active sessions revoked",
    ))
}
