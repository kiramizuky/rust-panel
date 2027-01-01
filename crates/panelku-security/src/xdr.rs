use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

use axum::{
    extract::{Path as AxumPath, Query, State},
    response::IntoResponse,
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

// ─────────────────────────────────────────────────────────────────────────────
// Correlation Ruleset (Wazuh-inspired stateful rules + MITRE ATT&CK mapping)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
pub struct CorrelationRule {
    pub id: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub event_type: &'static str,
    pub min_count: i64,
    pub window_secs: i64,
    pub level: i64,
    pub severity: &'static str,
    pub mitre_tactic: &'static str,
    pub mitre_technique: &'static str,
    pub auto_ban: bool,
    pub requires_prior_type: Option<&'static str>,
    pub requires_prior_min: i64,
}

pub const CORRELATION_RULES: &[CorrelationRule] = &[
    CorrelationRule {
        id: "XDR-1001",
        title: "SSH Brute-Force Attack Detected",
        description: "Multiple failed SSH authentication attempts from the same IP within 120 seconds.",
        event_type: "ssh_failed",
        min_count: 5,
        window_secs: 120,
        level: 10,
        severity: "high",
        mitre_tactic: "Credential Access",
        mitre_technique: "T1110.001",
        auto_ban: true,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
    CorrelationRule {
        id: "XDR-1002",
        title: "Possible SSH Credential Compromise After Brute Force",
        description: "Successful SSH login immediately following repeated failed attempts from the same source IP.",
        event_type: "ssh_accepted",
        min_count: 1,
        window_secs: 300,
        level: 14,
        severity: "critical",
        mitre_tactic: "Initial Access",
        mitre_technique: "T1078",
        auto_ban: false,
        requires_prior_type: Some("ssh_failed"),
        requires_prior_min: 3,
    },
    CorrelationRule {
        id: "XDR-1003",
        title: "Web Application Attack Burst",
        description: "Repeated SQLi, XSS, LFI/path traversal, or exploit probes from a single client IP in 60 seconds.",
        event_type: "web_attack",
        min_count: 8,
        window_secs: 60,
        level: 10,
        severity: "high",
        mitre_tactic: "Initial Access",
        mitre_technique: "T1190",
        auto_ban: true,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
    CorrelationRule {
        id: "XDR-1004",
        title: "Reverse Shell or Encoded Payload Execution",
        description: "Kernel/audit telemetry matched indicators of interactive reverse shell or piped downloader execution.",
        event_type: "reverse_shell",
        min_count: 1,
        window_secs: 300,
        level: 15,
        severity: "critical",
        mitre_tactic: "Execution",
        mitre_technique: "T1059.004",
        auto_ban: false,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
    CorrelationRule {
        id: "XDR-1005",
        title: "Identity or Privilege File Tampering",
        description: "Sensitive identity or privilege boundary file (/etc/shadow, /etc/sudoers, authorized_keys) accessed or modified.",
        event_type: "identity_tamper",
        min_count: 1,
        window_secs: 300,
        level: 13,
        severity: "critical",
        mitre_tactic: "Privilege Escalation",
        mitre_technique: "T1548",
        auto_ban: false,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
    CorrelationRule {
        id: "XDR-1006",
        title: "Persistence Mechanism Change Detected",
        description: "Cron job, systemd unit, or startup script modification detected in host logs.",
        event_type: "persistence_change",
        min_count: 1,
        window_secs: 600,
        level: 11,
        severity: "high",
        mitre_tactic: "Persistence",
        mitre_technique: "T1053.003",
        auto_ban: false,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
    CorrelationRule {
        id: "XDR-1007",
        title: "Repeated Sudo Authentication Failures",
        description: "Three or more failed sudo privilege escalation attempts within 180 seconds.",
        event_type: "sudo_failed",
        min_count: 3,
        window_secs: 180,
        level: 10,
        severity: "high",
        mitre_tactic: "Privilege Escalation",
        mitre_technique: "T1548.003",
        auto_ban: false,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
    CorrelationRule {
        id: "XDR-1008",
        title: "File Integrity Drift Detected (FIM)",
        description: "Critical system or configuration file deviated from its approved SHA-256 baseline.",
        event_type: "fim_drift",
        min_count: 1,
        window_secs: 600,
        level: 12,
        severity: "high",
        mitre_tactic: "Defense Evasion",
        mitre_technique: "T1565.001",
        auto_ban: false,
        requires_prior_type: None,
        requires_prior_min: 0,
    },
];

// ─────────────────────────────────────────────────────────────────────────────
// Multi-Stage Decoders
// ─────────────────────────────────────────────────────────────────────────────

pub struct DecodedEvent {
    pub decoder: &'static str,
    pub event_type: &'static str,
    pub rule_id: Option<&'static str>,
    pub rule_level: i64,
    pub mitre_tactic: Option<&'static str>,
    pub mitre_technique: Option<&'static str>,
    pub src_ip: Option<String>,
    pub username: Option<String>,
    pub summary: String,
    pub fields: Value,
}

fn sha256_hex_str(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn is_private_or_loopback_ip(raw: &str) -> bool {
    let Ok(ip) = raw.trim().parse::<IpAddr>() else {
        return true;
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

fn extract_ipv4(line: &str) -> Option<String> {
    for tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, '=' | ',' | ';' | ':' | '(' | ')' | '[' | ']' | '"' | '\'')
    }) {
        if tok.len() >= 7 && tok.len() <= 15 && tok.chars().filter(|c| *c == '.').count() == 3 {
            if let Ok(ip) = tok.parse::<Ipv4Addr>() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

fn extract_after_keyword(line: &str, keyword: &str) -> Option<String> {
    let idx = line.find(keyword)?;
    let rest = line[idx + keyword.len()..].trim_start();
    let val = rest
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | ')' | ']' | '"' | '\''))
        .next()?
        .trim();
    if val.is_empty() {
        None
    } else {
        Some(val.chars().take(64).collect())
    }
}

pub fn decode_log_line(source: &str, line: &str) -> DecodedEvent {
    let src_low = source.to_ascii_lowercase();
    let low = line.to_ascii_lowercase();

    // 1. Auditd / kernel / shell execution indicators
    if low.contains("/dev/tcp/")
        || low.contains("nc -e ")
        || low.contains("ncat -e ")
        || low.contains("bash -i")
        || low.contains("sh -i ")
        || low.contains("curl ") && low.contains("| sh")
        || low.contains("curl ") && low.contains("| bash")
        || low.contains("wget ") && low.contains("| sh")
        || low.contains("python -c") && low.contains("socket")
        || low.contains("base64 -d") && (low.contains("| sh") || low.contains("| bash"))
    {
        return DecodedEvent {
            decoder: "auditd-exec",
            event_type: "reverse_shell",
            rule_id: Some("XDR-1004"),
            rule_level: 15,
            mitre_tactic: Some("Execution"),
            mitre_technique: Some("T1059.004"),
            src_ip: extract_ipv4(line),
            username: extract_after_keyword(line, "user="),
            summary: "Reverse shell or encoded payload indicator detected".into(),
            fields: json!({ "eventType": "reverse_shell", "source": source }),
        };
    }

    // 2. Identity & privilege file access/tampering
    if (low.contains("/etc/shadow")
        || low.contains("/etc/sudoers")
        || low.contains("authorized_keys")
        || (low.contains("/etc/passwd") && (low.contains("open") || low.contains("write") || low.contains("modif"))))
        && !low.contains("read_only_check")
    {
        return DecodedEvent {
            decoder: "auditd-identity",
            event_type: "identity_tamper",
            rule_id: Some("XDR-1005"),
            rule_level: 13,
            mitre_tactic: Some("Privilege Escalation"),
            mitre_technique: Some("T1548"),
            src_ip: extract_ipv4(line),
            username: extract_after_keyword(line, "user=")
                .or_else(|| extract_after_keyword(line, "auid=")),
            summary: "Sensitive identity or privilege file event".into(),
            fields: json!({ "eventType": "identity_tamper", "source": source }),
        };
    }

    // 3. Persistence mechanisms (cron / systemd)
    if (low.contains("crontab") && (low.contains("replace") || low.contains("edit") || low.contains("begin edit")))
        || low.contains("/etc/cron.")
        || (low.contains("/etc/systemd/system/") && (low.contains("write") || low.contains("create") || low.contains("enable")))
    {
        return DecodedEvent {
            decoder: "host-persistence",
            event_type: "persistence_change",
            rule_id: Some("XDR-1006"),
            rule_level: 11,
            mitre_tactic: Some("Persistence"),
            mitre_technique: Some("T1053.003"),
            src_ip: extract_ipv4(line),
            username: extract_after_keyword(line, "user="),
            summary: "Persistence mechanism modification (cron/systemd)".into(),
            fields: json!({ "eventType": "persistence_change", "source": source }),
        };
    }

    // 4. SSHD authentication decoder
    if low.contains("sshd") || src_low.contains("auth") || src_low.contains("secure") {
        if low.contains("failed password")
            || low.contains("invalid user")
            || low.contains("authentication failure")
            || low.contains("connection closed by authenticating user")
        {
            let ip = extract_after_keyword(line, "from ").or_else(|| extract_ipv4(line));
            let user = extract_after_keyword(line, "invalid user ")
                .or_else(|| extract_after_keyword(line, "for "))
                .filter(|u| u != "invalid");
            return DecodedEvent {
                decoder: "sshd",
                event_type: "ssh_failed",
                rule_id: Some("XDR-1001"),
                rule_level: 5,
                mitre_tactic: Some("Credential Access"),
                mitre_technique: Some("T1110.001"),
                src_ip: ip,
                username: user,
                summary: "SSH authentication failure".into(),
                fields: json!({ "eventType": "ssh_failed", "service": "sshd" }),
            };
        }
        if low.contains("accepted password") || low.contains("accepted publickey") {
            let ip = extract_after_keyword(line, "from ").or_else(|| extract_ipv4(line));
            let user = extract_after_keyword(line, "for ");
            return DecodedEvent {
                decoder: "sshd",
                event_type: "ssh_accepted",
                rule_id: Some("XDR-1002"),
                rule_level: 3,
                mitre_tactic: Some("Initial Access"),
                mitre_technique: Some("T1078"),
                src_ip: ip,
                username: user,
                summary: "SSH authentication succeeded".into(),
                fields: json!({ "eventType": "ssh_accepted", "service": "sshd" }),
            };
        }
    }

    // 5. Sudo decoder
    if (low.contains("sudo:") || low.contains("sudo "))
        && (low.contains("incorrect password")
            || low.contains("authentication failure")
            || low.contains("not in sudoers"))
    {
        return DecodedEvent {
            decoder: "sudo",
            event_type: "sudo_failed",
            rule_id: Some("XDR-1007"),
            rule_level: 6,
            mitre_tactic: Some("Privilege Escalation"),
            mitre_technique: Some("T1548.003"),
            src_ip: extract_ipv4(line),
            username: extract_after_keyword(line, "user="),
            summary: "Sudo authentication failure".into(),
            fields: json!({ "eventType": "sudo_failed", "service": "sudo" }),
        };
    }

    // 6. FIM decoder
    if src_low == "fim" || low.contains("[fim_drift]") {
        return DecodedEvent {
            decoder: "fim",
            event_type: "fim_drift",
            rule_id: Some("XDR-1008"),
            rule_level: 12,
            mitre_tactic: Some("Defense Evasion"),
            mitre_technique: Some("T1565.001"),
            src_ip: None,
            username: None,
            summary: "File integrity baseline drift detected".into(),
            fields: json!({ "eventType": "fim_drift", "source": "fim" }),
        };
    }

    // 7. Web / Nginx / WAF attack signatures
    let is_web_attack = low.contains("union select")
        || low.contains("union%20select")
        || low.contains("or 1=1")
        || low.contains("<script")
        || low.contains("%3cscript")
        || low.contains("../..")
        || low.contains("%2e%2e%2f")
        || low.contains("/.env")
        || low.contains("/.git/config")
        || low.contains("/wp-login.php")
        || low.contains("/xmlrpc.php")
        || low.contains("/phpmyadmin")
        || low.contains("${jndi:");
    if is_web_attack || src_low == "honeypot" {
        return DecodedEvent {
            decoder: "web-access",
            event_type: "web_attack",
            rule_id: Some("XDR-1003"),
            rule_level: 7,
            mitre_tactic: Some("Initial Access"),
            mitre_technique: Some("T1190"),
            src_ip: extract_ipv4(line),
            username: None,
            summary: "Web exploit or reconnaissance probe detected".into(),
            fields: json!({ "eventType": "web_attack", "source": source }),
        };
    }

    DecodedEvent {
        decoder: "generic",
        event_type: "generic",
        rule_id: None,
        rule_level: 1,
        mitre_tactic: None,
        mitre_technique: None,
        src_ip: extract_ipv4(line),
        username: None,
        summary: line.chars().take(120).collect(),
        fields: json!({ "eventType": "generic", "source": source }),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Stateful Ingestion, Correlation & Active Response
// ─────────────────────────────────────────────────────────────────────────────

async fn execute_auto_ban(db: &SqlitePool, ip: &str, rule: &CorrelationRule) -> Option<String> {
    if is_private_or_loopback_ip(ip) {
        return None;
    }
    let now = Utc::now();
    let expires = (now + ChronoDuration::hours(24)).to_rfc3339();
    let now_s = now.to_rfc3339();
    let reason = format!("XDR {}: {}", rule.id, rule.title);
    let _ = sqlx::query(
        "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
         VALUES (?1, ?2, '', ?3, ?4, ?5, 0, ?6)
         ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at, synced_nft = 0",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(ip)
    .bind(format!("xdr:{}", rule.id))
    .bind(&reason)
    .bind(&expires)
    .bind(&now_s)
    .execute(db)
    .await;

    let exists: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM waf_rules WHERE type = 'ip' AND value = ?1 AND action = 'block'",
    )
    .bind(ip)
    .fetch_one(db)
    .await
    .unwrap_or(0);
    if exists == 0 {
        let _ = sqlx::query(
            "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
             VALUES (?1, 'ip', ?2, 'block', ?3, ?4, ?4)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(ip)
        .bind(&reason)
        .bind(&now_s)
        .execute(db)
        .await;
    }
    Some(format!("auto_ban_24h:{ip}"))
}

pub async fn ingest_raw_logs(
    db: &SqlitePool,
    source: &str,
    lines: &[String],
) -> Result<(usize, Vec<Value>), AppError> {
    let mut inserted = 0usize;
    let mut touched: Vec<(String, Option<String>, String)> = Vec::new();
    let now = Utc::now().to_rfc3339();

    for raw in lines {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 4096 {
            continue;
        }
        let decoded = decode_log_line(source, trimmed);
        if decoded.event_type == "generic" {
            continue;
        }
        let fp = sha256_hex_str(&format!("{source}|{trimmed}"));
        let res = sqlx::query(
            "INSERT OR IGNORE INTO xdr_events
             (id, fingerprint, source, decoder, rule_id, rule_level, mitre_tactic, mitre_technique, src_ip, username, summary, raw_log, fields_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&fp)
        .bind(source)
        .bind(decoded.decoder)
        .bind(decoded.rule_id)
        .bind(decoded.rule_level)
        .bind(decoded.mitre_tactic)
        .bind(decoded.mitre_technique)
        .bind(decoded.src_ip.as_deref())
        .bind(decoded.username.as_deref())
        .bind(&decoded.summary)
        .bind(trimmed)
        .bind(decoded.fields.to_string())
        .bind(&now)
        .execute(db)
        .await?;

        if res.rows_affected() > 0 {
            inserted += 1;
            touched.push((
                decoded.event_type.to_string(),
                decoded.src_ip,
                trimmed.chars().take(240).collect(),
            ));
        }
    }

    let mut new_alerts: Vec<Value> = Vec::new();
    if inserted == 0 {
        return Ok((0, new_alerts));
    }

    for rule in CORRELATION_RULES {
        let matching: Vec<&(String, Option<String>, String)> = touched
            .iter()
            .filter(|(et, _, _)| et == rule.event_type)
            .collect();
        if matching.is_empty() {
            continue;
        }

        // Group candidate source IPs (or "" for host-local events)
        let mut by_ip: HashMap<String, Vec<String>> = HashMap::new();
        for (_, ip_opt, sample) in matching {
            let key = ip_opt.clone().unwrap_or_default();
            by_ip.entry(key).or_default().push(sample.clone());
        }

        let cutoff = (Utc::now() - ChronoDuration::seconds(rule.window_secs)).to_rfc3339();
        for (ip_key, samples) in by_ip {
            let count: i64 = if ip_key.is_empty() {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM xdr_events WHERE rule_id = ?1 AND created_at >= ?2",
                )
                .bind(rule.id)
                .bind(&cutoff)
                .fetch_one(db)
                .await
                .unwrap_or(0)
            } else {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM xdr_events WHERE rule_id = ?1 AND src_ip = ?2 AND created_at >= ?3",
                )
                .bind(rule.id)
                .bind(&ip_key)
                .bind(&cutoff)
                .fetch_one(db)
                .await
                .unwrap_or(0)
            };
            if count < rule.min_count {
                continue;
            }

            // Optional multi-stage prior condition (e.g. ssh_accepted after ssh_failed)
            if let Some(prior_type) = rule.requires_prior_type {
                let prior_count: i64 = if ip_key.is_empty() {
                    sqlx::query_scalar(
                        "SELECT COUNT(*) FROM xdr_events WHERE json_extract(fields_json, '$.eventType') = ?1 AND created_at >= ?2",
                    )
                    .bind(prior_type)
                    .bind(&cutoff)
                    .fetch_one(db)
                    .await
                    .unwrap_or(0)
                } else {
                    sqlx::query_scalar(
                        "SELECT COUNT(*) FROM xdr_events WHERE json_extract(fields_json, '$.eventType') = ?1 AND src_ip = ?2 AND created_at >= ?3",
                    )
                    .bind(prior_type)
                    .bind(&ip_key)
                    .bind(&cutoff)
                    .fetch_one(db)
                    .await
                    .unwrap_or(0)
                };
                if prior_count < rule.requires_prior_min {
                    continue;
                }
            }

            let src_ip_opt = if ip_key.is_empty() { None } else { Some(ip_key.as_str()) };
            let existing: Option<(String, i64)> = if let Some(ip) = src_ip_opt {
                sqlx::query_as(
                    "SELECT id, event_count FROM xdr_alerts
                     WHERE rule_id = ?1 AND src_ip = ?2 AND status IN ('open', 'investigating')
                     ORDER BY updated_at DESC LIMIT 1",
                )
                .bind(rule.id)
                .bind(ip)
                .fetch_optional(db)
                .await
                .ok()
                .flatten()
            } else {
                sqlx::query_as(
                    "SELECT id, event_count FROM xdr_alerts
                     WHERE rule_id = ?1 AND src_ip IS NULL AND status IN ('open', 'investigating')
                     ORDER BY updated_at DESC LIMIT 1",
                )
                .bind(rule.id)
                .fetch_optional(db)
                .await
                .ok()
                .flatten()
            };

            let evidence_samples: Vec<String> = samples.into_iter().take(5).collect();
            let now_s = Utc::now().to_rfc3339();
            if let Some((alert_id, prev_count)) = existing {
                let updated_count = prev_count.max(count);
                let _ = sqlx::query(
                    "UPDATE xdr_alerts SET event_count = ?1, updated_at = ?2 WHERE id = ?3",
                )
                .bind(updated_count)
                .bind(&now_s)
                .bind(&alert_id)
                .execute(db)
                .await;
            } else {
                let active_resp = if rule.auto_ban {
                    if let Some(ip) = src_ip_opt {
                        execute_auto_ban(db, ip, rule).await
                    } else {
                        None
                    }
                } else {
                    None
                };
                let alert_id = Uuid::new_v4().to_string();
                let evidence_json = serde_json::to_string(&evidence_samples).unwrap_or_else(|_| "[]".into());
                let _ = sqlx::query(
                    "INSERT INTO xdr_alerts
                     (id, rule_id, title, severity, level, mitre_tactic, mitre_technique, src_ip, event_count, status, evidence_json, active_response, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'open', ?10, ?11, ?12, ?12)",
                )
                .bind(&alert_id)
                .bind(rule.id)
                .bind(rule.title)
                .bind(rule.severity)
                .bind(rule.level)
                .bind(rule.mitre_tactic)
                .bind(rule.mitre_technique)
                .bind(src_ip_opt)
                .bind(count)
                .bind(&evidence_json)
                .bind(active_resp.as_deref())
                .bind(&now_s)
                .execute(db)
                .await;

                new_alerts.push(json!({
                    "id": alert_id,
                    "ruleId": rule.id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "level": rule.level,
                    "mitreTactic": rule.mitre_tactic,
                    "mitreTechnique": rule.mitre_technique,
                    "srcIp": src_ip_opt,
                    "eventCount": count,
                    "activeResponse": active_resp,
                }));
            }
        }
    }

    Ok((inserted, new_alerts))
}

async fn tail_lines(path: &str, max_lines: usize) -> Vec<String> {
    let Ok(content) = tokio::fs::read_to_string(path).await else {
        return Vec::new();
    };
    let mut lines: Vec<String> = content
        .lines()
        .rev()
        .take(max_lines)
        .map(|s| s.to_string())
        .collect();
    lines.reverse();
    lines
}

pub async fn run_scheduled_xdr_sweep(db: &SqlitePool) -> (usize, Vec<Value>) {
    let mut total_ingested = 0usize;
    let mut alerts = Vec::new();

    for (source, path, max_lines) in [
        ("auth.log", "/var/log/auth.log", 150usize),
        ("secure", "/var/log/secure", 150usize),
        ("nginx", "/var/log/nginx/access.log", 200usize),
        ("auditd", "/var/log/audit/audit.log", 150usize),
    ] {
        let lines = tail_lines(path, max_lines).await;
        if lines.is_empty() {
            continue;
        }
        if let Ok((n, mut a)) = ingest_raw_logs(db, source, &lines).await {
            total_ingested += n;
            alerts.append(&mut a);
        }
    }

    // Bridge recent honeypot_hits into XDR
    let hp_rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT ip, path, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 30",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if !hp_rows.is_empty() {
        let hp_lines: Vec<String> = hp_rows
            .into_iter()
            .map(|(ip, p, ts)| format!("{ts} honeypot src={ip} GET {p}"))
            .collect();
        if let Ok((n, mut a)) = ingest_raw_logs(db, "honeypot", &hp_lines).await {
            total_ingested += n;
            alerts.append(&mut a);
        }
    }

    // Bridge recent FIM Integrity Alert notifications into XDR
    let fim_rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT message, created_at FROM notifications WHERE title = 'FIM Integrity Alert' ORDER BY created_at DESC LIMIT 30",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();
    if !fim_rows.is_empty() {
        let fim_lines: Vec<String> = fim_rows
            .into_iter()
            .map(|(msg, ts)| format!("{ts} [fim_drift] {msg}"))
            .collect();
        if let Ok((n, mut a)) = ingest_raw_logs(db, "fim", &fim_lines).await {
            total_ingested += n;
            alerts.append(&mut a);
        }
    }

    (total_ingested, alerts)
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers (`/api/xdr/*`)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn xdr_overview(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let total_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM xdr_events")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or(0);
    let open_alerts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM xdr_alerts WHERE status IN ('open', 'investigating')",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let critical_alerts: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM xdr_alerts WHERE severity = 'critical' AND status IN ('open', 'investigating')",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let auto_bans: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM xdr_alerts WHERE active_response IS NOT NULL AND active_response != ''",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let blocked_ips: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gateway_blocked_ips")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or(0);

    let top_ips_rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT src_ip, COUNT(*) as cnt FROM xdr_events
         WHERE src_ip IS NOT NULL AND src_ip != ''
         GROUP BY src_ip ORDER BY cnt DESC LIMIT 8",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    let top_ips: Vec<Value> = top_ips_rows
        .into_iter()
        .map(|(ip, count)| json!({ "ip": ip, "count": count }))
        .collect();

    let threat_level = if critical_alerts > 0 {
        "CRITICAL"
    } else if open_alerts >= 5 {
        "HIGH"
    } else if open_alerts > 0 {
        "ELEVATED"
    } else {
        "NORMAL"
    };

    Ok(ok(
        json!({
            "threatLevel": threat_level,
            "totalEvents": total_events,
            "openAlerts": open_alerts,
            "criticalAlerts": critical_alerts,
            "autoBans": auto_bans,
            "blockedIps": blocked_ips,
            "rulesLoaded": CORRELATION_RULES.len(),
            "topIps": top_ips,
        }),
        "XDR overview retrieved",
    ))
}

#[derive(Deserialize)]
pub struct XdrEventsQuery {
    pub q: Option<String>,
    pub source: Option<String>,
    pub mitre: Option<String>,
    pub min_level: Option<i64>,
    pub limit: Option<i64>,
}

pub async fn list_events(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Query(q): Query<XdrEventsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let min_level = q.min_level.unwrap_or(0);
    let like_q = q
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{s}%"));
    let src = q.source.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let mitre = q.mitre.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let rows: Vec<(
        String,
        String,
        String,
        Option<String>,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT id, source, decoder, rule_id, rule_level, mitre_tactic, mitre_technique, src_ip, username, summary, raw_log, created_at
         FROM xdr_events
         WHERE rule_level >= ?1
           AND (?2 IS NULL OR source = ?2)
           AND (?3 IS NULL OR mitre_technique = ?3)
           AND (?4 IS NULL OR raw_log LIKE ?4 OR summary LIKE ?4 OR src_ip LIKE ?4)
         ORDER BY created_at DESC LIMIT ?5",
    )
    .bind(min_level)
    .bind(src)
    .bind(mitre)
    .bind(like_q.as_deref())
    .bind(limit)
    .fetch_all(&ctx.db)
    .await?;

    let events: Vec<Value> = rows
        .into_iter()
        .map(
            |(id, source, decoder, rule_id, rule_level, tactic, tech, src_ip, username, summary, raw_log, created_at)| {
                json!({
                    "id": id,
                    "source": source,
                    "decoder": decoder,
                    "ruleId": rule_id,
                    "ruleLevel": rule_level,
                    "mitreTactic": tactic,
                    "mitreTechnique": tech,
                    "srcIp": src_ip,
                    "username": username,
                    "summary": summary,
                    "rawLog": raw_log,
                    "createdAt": created_at,
                })
            },
        )
        .collect();

    Ok(ok(json!({ "events": events }), "XDR events retrieved"))
}

#[derive(Deserialize)]
pub struct XdrIngestBody {
    pub source: Option<String>,
    pub lines: Vec<String>,
}

pub async fn ingest_events(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<XdrIngestBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    if body.lines.len() > 500 {
        return Err(AppError::BadRequest("Maximum 500 log lines per batch".into()));
    }
    let source = body
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or("manual");
    let (ingested, alerts) = ingest_raw_logs(&ctx.db, source, &body.lines).await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "xdr.ingest",
        "xdr",
        Some(source.to_string()),
        Some(format!("ingested={ingested},alerts={}", alerts.len())),
    );
    Ok(ok(
        json!({ "ingested": ingested, "newAlerts": alerts }),
        "XDR log batch processed",
    ))
}

pub async fn collect_host_logs(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let (ingested, alerts) = run_scheduled_xdr_sweep(&ctx.db).await;
    Ok(ok(
        json!({ "ingested": ingested, "newAlerts": alerts }),
        "Host security logs collected and correlated",
    ))
}

#[derive(Deserialize)]
pub struct XdrAlertsQuery {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub limit: Option<i64>,
    pub lang: Option<String>,
}

pub async fn list_alerts(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Query(q): Query<XdrAlertsQuery>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let status = q.status.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let severity = q.severity.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let accept_lang = headers
        .get(axum::http::header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let lang_hint = q
        .lang
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(accept_lang)
        .to_ascii_lowercase();
    let is_en = lang_hint.starts_with("en");

    let rows: Vec<(
        String,
        String,
        String,
        String,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        String,
        String,
        Option<String>,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT id, rule_id, title, severity, level, mitre_tactic, mitre_technique, src_ip, event_count, status, evidence_json, active_response, created_at, updated_at
         FROM xdr_alerts
         WHERE (?1 IS NULL OR status = ?1)
           AND (?2 IS NULL OR severity = ?2)
         ORDER BY updated_at DESC LIMIT ?3",
    )
    .bind(status)
    .bind(severity)
    .bind(limit)
    .fetch_all(&ctx.db)
    .await?;

    let alerts: Vec<Value> = rows
        .into_iter()
        .map(
            |(id, rule_id, title, severity, level, tactic, tech, src_ip, count, st, ev_json, ar, created_at, updated_at)| {
                let evidence: Value = serde_json::from_str(&ev_json).unwrap_or_else(|_| json!([]));
                let (description, remediation) =
                    remediation_for_alert_lang(&rule_id, src_ip.as_deref(), is_en);
                json!({
                    "id": id,
                    "ruleId": rule_id,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "level": level,
                    "mitreTactic": tactic,
                    "mitreTechnique": tech,
                    "srcIp": src_ip,
                    "eventCount": count,
                    "status": st,
                    "evidence": evidence,
                    "remediation": remediation,
                    "activeResponse": ar,
                    "createdAt": created_at,
                    "updatedAt": updated_at,
                })
            },
        )
        .collect();

    Ok(ok(json!({ "alerts": alerts }), "XDR alerts retrieved"))
}

pub fn remediation_for_alert(rule_id: &str, src_ip: Option<&str>) -> (&'static str, Vec<String>) {
    remediation_for_alert_lang(rule_id, src_ip, false)
}

pub fn remediation_for_alert_lang(
    rule_id: &str,
    src_ip: Option<&str>,
    is_en: bool,
) -> (&'static str, Vec<String>) {
    if is_en {
        let ip_label = src_ip
            .filter(|s| !s.is_empty() && *s != "host")
            .unwrap_or("source IP");
        let (desc, steps) = match rule_id {
            "XDR-1001" => (
                "Repeated failed SSH login attempts detected from a single source.",
                vec![
                    format!("Ensure {ip_label} is blocked at Edge Gateway / Firewall (UFW/nftables)."),
                    "Disable password-based SSH login (PasswordAuthentication no) and require SSH keys.".into(),
                    "Consider changing the default SSH port or restricting SSH to Tailscale/VPN only.".into(),
                ],
            ),
            "XDR-1002" => (
                "Successful SSH login observed after brute-force attempts.",
                vec![
                    format!("IMMEDIATELY isolate active sessions from {ip_label} and check `who` / `last -a`."),
                    "Rotate/reset passwords and revoke SSH authorized_keys for affected accounts.".into(),
                    "Enable 2FA / MFA and audit files or cron jobs created after the login timestamp.".into(),
                ],
            ),
            "XDR-1003" => (
                "Repeated web attack probes (SQLi/XSS/LFI/Traversal) detected.",
                vec![
                    format!("Block {ip_label} in WAF / Edge Gateway or temporarily enable Under-Attack Shield."),
                    "Check web server access logs to ensure attack probes did not return HTTP 200.".into(),
                    "Verify WAF Core Rule Set (CRS) and CrowdSec protection are active for the domain.".into(),
                ],
            ),
            "XDR-1004" => (
                "Suspicious reverse shell or encoded payload execution detected.",
                vec![
                    "Identify and terminate active reverse shell processes: run `ps auxf`, `ss -tunap`, then `kill -9 <PID>`.".into(),
                    "Decode/inspect any base64 or encrypted payload in evidence (e.g. `echo '<b64>' | base64 -d`) to locate C2 IPs.".into(),
                    "Audit persistence & dropper directories in `/tmp`, `/dev/shm`, webroot, `crontab -l`, and `~/.ssh/authorized_keys`.".into(),
                    "Block C2 IPs at Edge Gateway / Firewall (UFW/nftables) and enable Panic Lockdown if outbound connections persist.".into(),
                ],
            ),
            "XDR-1005" => (
                "Critical identity or SSH configuration file modification detected.",
                vec![
                    "Review recent modifications to `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, and `~/.ssh/authorized_keys`.".into(),
                    "Verify no unauthorized users or unknown SSH keys were added.".into(),
                    "Restore identity files from a clean backup if tampering is confirmed.".into(),
                ],
            ),
            "XDR-1006" => (
                "Suspicious persistence mechanism (cron or systemd) detected.",
                vec![
                    "Audit crontab entries (`crontab -l`, `/etc/cron*`) and systemd units (`systemctl list-unit-files`).".into(),
                    "Remove or disable any suspicious jobs/units not created by an administrator.".into(),
                    "Run a full vulnerability scan to locate the attacker's initial entry point.".into(),
                ],
            ),
            "XDR-1007" => (
                "Repeated sudo privilege escalation failures detected.",
                vec![
                    "Identify the local user repeatedly failing `sudo` authentication in evidence logs.".into(),
                    "Revoke sudo privileges or temporarily lock the account if access is unauthorized.".into(),
                    "Inspect active terminal sessions for signs of account misuse.".into(),
                ],
            ),
            "XDR-1008" => (
                "File Integrity Monitoring (FIM) detected unexpected changes.",
                vec![
                    "Compare changed file checksums in the File Integrity (FIM) tab against the official baseline.".into(),
                    "If the change is not part of an authorized update/deploy, restore from backup snapshot.".into(),
                    "If legitimate (e.g. after package updates), refresh the FIM baseline after verification.".into(),
                ],
            ),
            _ => (
                "Security anomaly correlation detected by the XDR engine.",
                vec![
                    format!("Inspect the evidence linked to {ip_label} and correlate with system audit logs."),
                    "Block the threat source at Edge Gateway if malicious and update status to Investigating/Resolved.".into(),
                ],
            ),
        };
        return (desc, steps);
    }

    let desc = CORRELATION_RULES
        .iter()
        .find(|r| r.id == rule_id)
        .map(|r| r.description)
        .unwrap_or("Korelasi anomali keamanan terdeteksi oleh mesin XDR.");
    let ip_label = src_ip.filter(|s| !s.is_empty() && *s != "host").unwrap_or("IP sumber");

    let steps = match rule_id {
        "XDR-1001" => vec![
            format!("Pastikan {ip_label} sudah terblokir di Edge Gateway / Firewall (UFW/nftables)."),
            "Nonaktifkan login SSH berbasis password (PasswordAuthentication no) dan wajibkan SSH Key.".into(),
            "Pertimbangkan mengganti port SSH default atau membatasi akses SSH hanya via Tailscale/VPN.".into(),
        ],
        "XDR-1002" => vec![
            format!("SEGERA isolasi sesi aktif dari {ip_label} dan periksa perintah `who` / `last -a`."),
            "Putar/reset password dan cabut SSH authorized_keys untuk akun yang berhasil login.".into(),
            "Aktifkan 2FA / MFA dan periksa apakah ada file atau cron baru yang dibuat setelah waktu login.".into(),
        ],
        "XDR-1003" => vec![
            format!("Blokir {ip_label} pada WAF / Edge Gateway atau aktifkan Under-Attack Shield sementara."),
            "Periksa log akses web server untuk memastikan probe SQLi/XSS/LFI tidak menghasilkan HTTP 200.".into(),
            "Pastikan aturan WAF Core Rule Set (CRS) dan CrowdSec aktif untuk domain terkait.".into(),
        ],
        "XDR-1004" => vec![
            "Identifikasi & hentikan proses reverse shell aktif: jalankan `ps auxf`, `ss -tunap`, lalu `kill -9 <PID>`.".into(),
            "Analisis / dekode payload terenkripsi/base64 pada evidence (mis. `echo '<b64>' | base64 -d`) untuk menemukan IP C2 & skrip yang diunduh.".into(),
            "Audit direktori persisten & dropper di `/tmp`, `/dev/shm`, webroot, `crontab -l`, dan `~/.ssh/authorized_keys`.".into(),
            "Blokir IP C2 di Edge Gateway / Firewall (UFW/nftables) dan aktifkan Panic Lockdown sementara bila koneksi keluar masih berlangsung.".into(),
        ],
        "XDR-1005" => vec![
            "Periksa perubahan terbaru pada `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, dan `~/.ssh/authorized_keys`.".into(),
            "Verifikasi tidak ada user baru atau SSH key tidak dikenal yang ditambahkan oleh penyerang.".into(),
            "Pulihkan file identitas dari backup bersih jika ditemukan modifikasi tidak sah.".into(),
        ],
        "XDR-1006" => vec![
            "Periksa daftar crontab (`crontab -l`, `/etc/cron*`) dan systemd unit (`systemctl list-unit-files`).".into(),
            "Hapus atau nonaktifkan job/unit mencurigakan yang tidak dibuat oleh administrator.".into(),
            "Jalankan pemindaian kerentanan penuh untuk menemukan celah masuk awal penyerang.".into(),
        ],
        "XDR-1007" => vec![
            "Identifikasi user lokal yang gagal melakukan eskalasi `sudo` berulang kali pada evidence log.".into(),
            "Jika akun tersebut tidak seharusnya memiliki akses sudo, cabut hak istimewa atau kunci akun sementara.".into(),
            "Periksa integritas sesi terminal aktif untuk memastikan tidak ada penyalahgunaan akun.".into(),
        ],
        "XDR-1008" => vec![
            "Bandingkan checksum file yang berubah pada tab File Integrity (FIM) terhadap baseline resmi.".into(),
            "Jika perubahan bukan bagian dari update/deploy resmi, pulihkan file dari snapshot backup.".into(),
            "Jika perubahan sah (misal setelah update paket), perbarui baseline FIM setelah verifikasi.".into(),
        ],
        _ => vec![
            format!("Periksa bukti (evidence) terkait {ip_label} dan korelasikan dengan log audit sistem."),
            "Blokir sumber ancaman di Edge Gateway jika terbukti berbahaya dan ubah status alert ke Investigating/Resolved.".into(),
        ],
    };

    (desc, steps)
}

#[derive(Deserialize)]
pub struct UpdateAlertStatusBody {
    pub status: String,
}

pub async fn update_alert_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
    Json(body): Json<UpdateAlertStatusBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let next = body.status.trim().to_ascii_lowercase();
    if !matches!(
        next.as_str(),
        "open" | "investigating" | "contained" | "resolved" | "false_positive"
    ) {
        return Err(AppError::BadRequest("Invalid alert status".into()));
    }
    let now = Utc::now().to_rfc3339();
    let res = sqlx::query("UPDATE xdr_alerts SET status = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(&next)
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("XDR alert not found".into()));
    }
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "xdr.alert_status",
        "xdr",
        Some(id.clone()),
        Some(next.clone()),
    );
    Ok(ok(
        json!({ "id": id, "status": next }),
        "Alert status updated",
    ))
}

pub async fn list_rules(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rules: Vec<Value> = CORRELATION_RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "title": r.title,
                "description": r.description,
                "eventType": r.event_type,
                "minCount": r.min_count,
                "windowSecs": r.window_secs,
                "level": r.level,
                "severity": r.severity,
                "mitreTactic": r.mitre_tactic,
                "mitreTechnique": r.mitre_technique,
                "autoBan": r.auto_ban,
                "requiresPriorType": r.requires_prior_type,
                "requiresPriorMin": r.requires_prior_min,
            })
        })
        .collect();
    Ok(ok(json!({ "rules": rules }), "XDR correlation rules retrieved"))
}

pub async fn mitre_matrix(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let event_counts: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT COALESCE(mitre_tactic, 'Unknown'), COALESCE(mitre_technique, 'Unknown'), COUNT(*)
         FROM xdr_events
         WHERE mitre_technique IS NOT NULL AND mitre_technique != ''
         GROUP BY mitre_tactic, mitre_technique
         ORDER BY COUNT(*) DESC",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let alert_counts: Vec<(String, i64)> = sqlx::query_as(
        "SELECT COALESCE(mitre_technique, 'Unknown'), COUNT(*)
         FROM xdr_alerts
         WHERE mitre_technique IS NOT NULL AND mitre_technique != ''
         GROUP BY mitre_technique",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    let alert_map: HashMap<String, i64> = alert_counts.into_iter().collect();

    let mut tech_map: HashMap<String, (String, i64, i64)> = HashMap::new();
    for r in CORRELATION_RULES {
        tech_map.insert(
            r.mitre_technique.to_string(),
            (r.mitre_tactic.to_string(), 0, *alert_map.get(r.mitre_technique).unwrap_or(&0)),
        );
    }
    for (tactic, tech, cnt) in event_counts {
        let entry = tech_map
            .entry(tech.clone())
            .or_insert((tactic, 0, *alert_map.get(&tech).unwrap_or(&0)));
        entry.1 = cnt;
    }

    let mut techniques: Vec<Value> = tech_map
        .into_iter()
        .map(|(technique, (tactic, events, alerts))| {
            json!({
                "tactic": tactic,
                "technique": technique,
                "events": events,
                "alerts": alerts,
            })
        })
        .collect();
    techniques.sort_by(|a, b| {
        b["alerts"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["alerts"].as_i64().unwrap_or(0))
            .then_with(|| b["events"].as_i64().unwrap_or(0).cmp(&a["events"].as_i64().unwrap_or(0)))
    });

    Ok(ok(
        json!({ "techniques": techniques }),
        "MITRE ATT&CK matrix retrieved",
    ))
}
