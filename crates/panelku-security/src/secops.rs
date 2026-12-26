use std::collections::HashMap;
use std::path::{Path, PathBuf};

use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sysinfo::System;
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{distro, guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

async fn tail_file_lines(path: &str, max_lines: usize) -> Vec<String> {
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

fn validate_safe_fs_path(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || trimmed.chars().any(|c| {
            matches!(
                c,
                '\n' | '\r' | ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '<' | '>'
            )
        })
    {
        return Err(AppError::BadRequest(
            "Path target tidak valid atau mengandung karakter terlarang".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_container_name(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('-')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(AppError::BadRequest("Nama/ID container tidak valid".into()));
    }
    Ok(trimmed.to_string())
}

async fn write_secops_audit(
    ctx: &SecurityCtx,
    user: &AuthUser,
    action: &str,
    status: &str,
    details: Value,
) {
    panelku_core::audit::record_audit_with_status(
        &ctx.db,
        Some(user.id.clone()),
        Some(user.username.clone()),
        action,
        "secops",
        None,
        status,
        Some(details.to_string()),
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Pilar C.1 — Real-Time Host Telemetry (auditd + Falco/eBPF)
// ─────────────────────────────────────────────────────────────────────────────

fn classify_auditd_line(line: &str) -> Option<(&'static str, &'static str)> {
    let low = line.to_ascii_lowercase();
    if low.contains("/dev/tcp")
        || low.contains("nc -e")
        || low.contains("ncat")
        || low.contains("bash -i")
        || low.contains("sh -i")
        || low.contains("curl|sh")
        || low.contains("base64 -d")
    {
        return Some(("critical", "Potential reverse shell / encoded payload execution"));
    }
    if low.contains("/etc/shadow")
        || low.contains("/etc/sudoers")
        || low.contains("/etc/passwd")
        || low.contains("authorized_keys")
    {
        return Some(("high", "Sensitive identity or privilege file access/modification"));
    }
    if low.contains("euid=0") && (low.contains("execve") || low.contains("sudo")) {
        return Some(("medium", "Root execution / privilege escalation event"));
    }
    if low.contains("user_auth") && low.contains("res=failed") {
        return Some(("medium", "Failed authentication recorded by auditd"));
    }
    None
}

pub async fn auditd_events(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let (_unit, auditd_active, _) = distro::service_is_active("auditd").await;
    let mut lines = tail_file_lines("/var/log/audit/audit.log", 300).await;
    let mut source = "audit.log";

    if lines.is_empty() {
        let out = run_safe_command("ausearch", &["-ts", "recent", "-i"], 4000).await;
        if out.ok && !out.stdout.trim().is_empty() {
            source = "ausearch";
            lines = out
                .stdout
                .lines()
                .rev()
                .take(300)
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
        }
    }

    let mut suspicious_count = 0usize;
    let mut events = Vec::new();
    for line in &lines {
        if line.trim().is_empty() || line.starts_with("----") {
            continue;
        }
        let classification = classify_auditd_line(line);
        if let Some((severity, reason)) = classification {
            suspicious_count += 1;
            events.push(json!({
                "severity": severity,
                "reason": reason,
                "raw": line,
            }));
        } else if events.len() < 80 {
            events.push(json!({
                "severity": "info",
                "reason": "Audit record",
                "raw": line,
            }));
        }
    }

    Ok(ok(
        json!({
            "auditdActive": auditd_active,
            "source": source,
            "totalParsed": lines.len(),
            "suspiciousCount": suspicious_count,
            "events": events,
        }),
        "Telemetri auditd berhasil diambil",
    ))
}

pub async fn falco_events(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let (_unit, falco_active, _) = distro::service_is_active("falco").await;
    let ingested_path = ctx.storage_dir.join("secops").join("falco-events.jsonl");
    let ingested_str = ingested_path.to_string_lossy().into_owned();

    let (log_path, lines) = if tokio::fs::try_exists("/var/log/falco/events.json")
        .await
        .unwrap_or(false)
    {
        (
            "/var/log/falco/events.json".to_string(),
            tail_file_lines("/var/log/falco/events.json", 100).await,
        )
    } else if tokio::fs::try_exists("/var/log/falco_events.json")
        .await
        .unwrap_or(false)
    {
        (
            "/var/log/falco_events.json".to_string(),
            tail_file_lines("/var/log/falco_events.json", 100).await,
        )
    } else {
        (
            ingested_str.clone(),
            tail_file_lines(&ingested_str, 100).await,
        )
    };

    let events: Vec<Value> = lines
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(&l).unwrap_or_else(|_| json!({ "raw": l })))
        .collect();

    Ok(ok(
        json!({
            "falcoActive": falco_active,
            "logPath": log_path,
            "count": events.len(),
            "events": events,
        }),
        "Telemetri Falco / eBPF berhasil diambil",
    ))
}

pub async fn ingest_falco_event(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let secops_dir = ctx.storage_dir.join("secops");
    tokio::fs::create_dir_all(&secops_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let path = secops_dir.join("falco-events.jsonl");

    let mut payload = if body.is_object() {
        body
    } else {
        json!({ "event": body })
    };
    if payload.get("receivedAt").is_none() {
        payload["receivedAt"] = Value::String(Utc::now().to_rfc3339());
    }

    use tokio::io::AsyncWriteExt;
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let line = format!("{}\n", payload);
    file.write_all(line.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(ok(json!({ "ingested": true }), "Event Falco/eBPF disimpan"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Pilar C.2 — SIEM Mini & Sigma Rule Engine (with SQLite FTS5 Index)
// ─────────────────────────────────────────────────────────────────────────────

async fn ensure_siem_fts_tables(db: &sqlx::SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS siem_events (
           id         INTEGER PRIMARY KEY AUTOINCREMENT,
           source     TEXT NOT NULL,
           severity   TEXT NOT NULL,
           message    TEXT NOT NULL,
           created_at TEXT NOT NULL
         )",
    )
    .execute(db)
    .await?;
    sqlx::query(
        "CREATE VIRTUAL TABLE IF NOT EXISTS siem_events_fts
         USING fts5(source, severity, message)",
    )
    .execute(db)
    .await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct SiemIngestBody {
    pub source: Option<String>,
    pub severity: Option<String>,
    pub message: String,
}

pub async fn siem_ingest(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<SiemIngestBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let msg = body.message.trim();
    if msg.is_empty() {
        return Err(AppError::BadRequest("Pesan log SIEM wajib diisi".into()));
    }
    let source = body.source.as_deref().unwrap_or("custom").trim().to_string();
    let severity = body.severity.as_deref().unwrap_or("info").trim().to_string();
    let now = Utc::now().to_rfc3339();

    ensure_siem_fts_tables(&ctx.db).await?;
    let res = sqlx::query(
        "INSERT INTO siem_events (source, severity, message, created_at) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(&source)
    .bind(&severity)
    .bind(msg)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let row_id = res.last_insert_rowid();
    let _ = sqlx::query(
        "INSERT INTO siem_events_fts (rowid, source, severity, message) VALUES (?1, ?2, ?3, ?4)",
    )
    .bind(row_id)
    .bind(&source)
    .bind(&severity)
    .bind(msg)
    .execute(&ctx.db)
    .await;

    Ok(ok(json!({ "id": row_id, "indexed": true }), "Event log diindeks ke FTS5 SIEM"))
}

#[derive(Deserialize)]
pub struct SiemSearchQuery {
    pub q: Option<String>,
    pub source: Option<String>,
    pub limit: Option<usize>,
}

pub async fn siem_search(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Query(query): Query<SiemSearchQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let q_str = query.q.unwrap_or_default().trim().to_string();
    let q_low = q_str.to_ascii_lowercase();
    let source = query
        .source
        .as_deref()
        .unwrap_or("all")
        .trim()
        .to_lowercase();
    let limit = query.limit.unwrap_or(100).clamp(1, 500);

    let mut hits: Vec<Value> = Vec::new();

    let file_sources: Vec<(&str, &str)> = vec![
        ("auth", distro::syslog_path("auth")),
        ("syslog", distro::syslog_path("syslog")),
        ("nginx_access", "/var/log/nginx/access.log"),
        ("nginx_error", "/var/log/nginx/error.log"),
        ("auditd", "/var/log/audit/audit.log"),
    ];

    for (src_name, path) in file_sources {
        if source != "all" && source != src_name {
            continue;
        }
        let lines = tail_file_lines(path, 300).await;
        for line in lines.into_iter().rev() {
            if line.trim().is_empty() {
                continue;
            }
            if !q_low.is_empty() && !line.to_ascii_lowercase().contains(&q_low) {
                continue;
            }
            hits.push(json!({
                "source": src_name,
                "path": path,
                "message": line,
            }));
            if hits.len() >= limit {
                break;
            }
        }
        if hits.len() >= limit {
            break;
        }
    }

    if hits.len() < limit && (source == "all" || source == "panel_audit") {
        let rows: Vec<(String, Option<String>, String, Option<String>, String, String)> =
            sqlx::query_as(
                "SELECT id, username, action, details, status, created_at
                 FROM audit_logs ORDER BY created_at DESC LIMIT 100",
            )
            .fetch_all(&ctx.db)
            .await
            .unwrap_or_default();

        for (id, uname, action, details, status, ts) in rows {
            let summary = format!(
                "{} {} [{}] {}",
                uname.as_deref().unwrap_or("system"),
                action,
                status,
                details.as_deref().unwrap_or("")
            );
            if !q_low.is_empty() && !summary.to_ascii_lowercase().contains(&q_low) {
                continue;
            }
            hits.push(json!({
                "source": "panel_audit",
                "id": id,
                "timestamp": ts,
                "message": summary,
            }));
            if hits.len() >= limit {
                break;
            }
        }
    }

    if hits.len() < limit && (source == "all" || source == "honeypot") {
        let rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
            "SELECT id, ip, path, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 100",
        )
        .fetch_all(&ctx.db)
        .await
        .unwrap_or_default();

        for (id, ip, path, action, ts) in rows {
            let summary = format!("Honeypot hit from {ip} -> {path} ({action})");
            if !q_low.is_empty() && !summary.to_ascii_lowercase().contains(&q_low) {
                continue;
            }
            hits.push(json!({
                "source": "honeypot",
                "id": id,
                "timestamp": ts,
                "message": summary,
            }));
            if hits.len() >= limit {
                break;
            }
        }
    }

    if hits.len() < limit && (source == "all" || source == "indexed") {
        let _ = ensure_siem_fts_tables(&ctx.db).await;
        if q_str.is_empty() {
            let rows: Vec<(String, String, String, String)> = sqlx::query_as(
                "SELECT source, severity, message, created_at
                 FROM siem_events ORDER BY id DESC LIMIT 100",
            )
            .fetch_all(&ctx.db)
            .await
            .unwrap_or_default();
            for (src, sev, msg, ts) in rows {
                hits.push(json!({
                    "source": format!("indexed:{src}"),
                    "severity": sev,
                    "timestamp": ts,
                    "message": msg,
                }));
                if hits.len() >= limit {
                    break;
                }
            }
        } else {
            let safe_fts = format!("\"{}\"", q_str.replace('"', "\"\""));
            let rows: Vec<(String, String, String)> = sqlx::query_as(
                "SELECT source, severity, message FROM siem_events_fts WHERE siem_events_fts MATCH ?1 LIMIT 100",
            )
            .bind(&safe_fts)
            .fetch_all(&ctx.db)
            .await
            .unwrap_or_default();
            for (src, sev, msg) in rows {
                hits.push(json!({
                    "source": format!("indexed:{src}"),
                    "severity": sev,
                    "message": msg,
                }));
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(ok(
        json!({
            "query": q_str,
            "source": source,
            "count": hits.len(),
            "hits": hits,
        }),
        "Pencarian SIEM selesai",
    ))
}

fn sigma_catalog() -> Vec<Value> {
    vec![
        json!({
            "id": "SIGMA-001",
            "title": "SSH Credential Stuffing / Brute-Force",
            "mitreTactic": "Credential Access",
            "mitreTechnique": "T1110.001",
            "level": "high",
            "logsource": "linux/auth",
            "description": "Mendeteksi >= 5 percobaan login SSH gagal dalam jendela log terkini",
        }),
        json!({
            "id": "SIGMA-002",
            "title": "Reverse Shell Execution Heuristic",
            "mitreTactic": "Execution",
            "mitreTechnique": "T1059.004",
            "level": "critical",
            "logsource": "linux/auditd",
            "description": "Mendeteksi pola eksekusi /dev/tcp, nc -e, bash -i, atau socat exec",
        }),
        json!({
            "id": "SIGMA-003",
            "title": "Webshell Upload or Invocation Pattern",
            "mitreTactic": "Persistence",
            "mitreTechnique": "T1505.003",
            "level": "critical",
            "logsource": "webserver/access",
            "description": "Mendeteksi akses URI webshell umum (.php?cmd=, c99, r57, eval) pada log Nginx",
        }),
        json!({
            "id": "SIGMA-004",
            "title": "Identity File Tampering & Privilege Escalation",
            "mitreTactic": "Privilege Escalation",
            "mitreTechnique": "T1548.003",
            "level": "high",
            "logsource": "linux/auditd+fim",
            "description": "Mendeteksi modifikasi /etc/passwd, /etc/shadow, /etc/sudoers, atau authorized_keys",
        }),
        json!({
            "id": "SIGMA-005",
            "title": "Cryptominer Process / Stratum Signature",
            "mitreTactic": "Impact",
            "mitreTechnique": "T1496",
            "level": "high",
            "logsource": "linux/process",
            "description": "Mendeteksi proses miner dikenal (xmrig, kinsing, kdevtmpfsi, cpuminer) pada host",
        }),
        json!({
            "id": "SIGMA-006",
            "title": "Anomalous Outbound C2 / Stratum Connection",
            "mitreTactic": "Command and Control",
            "mitreTechnique": "T1071",
            "level": "high",
            "logsource": "linux/network",
            "description": "Mendeteksi koneksi keluar aktif ke port mining/C2 non-standar (3333, 4444, 5555, 14444)",
        }),
    ]
}

pub async fn list_sigma_rules(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rules = sigma_catalog();
    Ok(ok(
        json!({ "rules": rules, "count": rules.len() }),
        "Daftar aturan korelasi Sigma berhasil diambil",
    ))
}

pub async fn evaluate_sigma(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let mut alerts: Vec<Value> = Vec::new();

    // SIGMA-001: Auth brute-force
    let auth_lines = tail_file_lines(distro::syslog_path("auth"), 500).await;
    let auth_fail_samples: Vec<String> = auth_lines
        .iter()
        .filter(|l| {
            l.contains("Failed password")
                || l.contains("Invalid user")
                || l.contains("authentication failure")
        })
        .take(5)
        .cloned()
        .collect();
    let total_auth_fails = auth_lines
        .iter()
        .filter(|l| {
            l.contains("Failed password")
                || l.contains("Invalid user")
                || l.contains("authentication failure")
        })
        .count();
    if total_auth_fails >= 5 {
        alerts.push(json!({
            "ruleId": "SIGMA-001",
            "title": "SSH Credential Stuffing / Brute-Force",
            "level": "high",
            "matchCount": total_auth_fails,
            "samples": auth_fail_samples,
        }));
    }

    // SIGMA-002 & SIGMA-004: Auditd reverse shell + identity tampering
    let audit_lines = tail_file_lines("/var/log/audit/audit.log", 400).await;
    let revshell_hits: Vec<String> = audit_lines
        .iter()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("/dev/tcp")
                || low.contains("nc -e")
                || low.contains("bash -i")
                || low.contains("socat exec")
        })
        .take(5)
        .cloned()
        .collect();
    if !revshell_hits.is_empty() {
        alerts.push(json!({
            "ruleId": "SIGMA-002",
            "title": "Reverse Shell Execution Heuristic",
            "level": "critical",
            "matchCount": revshell_hits.len(),
            "samples": revshell_hits,
        }));
    }

    let id_tamper_hits: Vec<String> = audit_lines
        .iter()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains("/etc/shadow")
                || low.contains("/etc/sudoers")
                || low.contains("authorized_keys")
                || low.contains("visudo")
        })
        .take(5)
        .cloned()
        .collect();
    if !id_tamper_hits.is_empty() {
        alerts.push(json!({
            "ruleId": "SIGMA-004",
            "title": "Identity File Tampering & Privilege Escalation",
            "level": "high",
            "matchCount": id_tamper_hits.len(),
            "samples": id_tamper_hits,
        }));
    }

    // SIGMA-003: Webshell patterns in nginx access logs
    let nginx_lines = tail_file_lines("/var/log/nginx/access.log", 500).await;
    let webshell_hits: Vec<String> = nginx_lines
        .iter()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            low.contains(".php?cmd=")
                || low.contains("c99.php")
                || low.contains("r57.php")
                || low.contains("webshell")
                || low.contains("base64_decode(")
        })
        .take(5)
        .cloned()
        .collect();
    if !webshell_hits.is_empty() {
        alerts.push(json!({
            "ruleId": "SIGMA-003",
            "title": "Webshell Upload or Invocation Pattern",
            "level": "critical",
            "matchCount": webshell_hits.len(),
            "samples": webshell_hits,
        }));
    }

    // SIGMA-005: Cryptominer process check
    let miner_hits = tokio::task::spawn_blocking(|| {
        let sys = System::new_with_specifics(
            sysinfo::RefreshKind::nothing()
                .with_processes(sysinfo::ProcessRefreshKind::everything()),
        );
        let sigs = [
            "xmrig",
            "minerd",
            "cpuminer",
            "kdevtmpfsi",
            "kinsing",
            "nanominer",
            "stratum+tcp",
        ];
        let mut found = Vec::new();
        for (pid, proc_info) in sys.processes() {
            let name = proc_info.name().to_string_lossy().to_ascii_lowercase();
            let cmd = proc_info
                .cmd()
                .iter()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            if sigs.iter().any(|s| name.contains(s) || cmd.contains(s)) {
                found.push(format!("pid={} name={} cmd={}", pid.as_u32(), name, cmd));
            }
        }
        found
    })
    .await
    .unwrap_or_default();
    if !miner_hits.is_empty() {
        alerts.push(json!({
            "ruleId": "SIGMA-005",
            "title": "Cryptominer Process / Stratum Signature",
            "level": "high",
            "matchCount": miner_hits.len(),
            "samples": miner_hits,
        }));
    }

    // SIGMA-006: Anomalous outbound connections
    let ss_out = run_safe_command("ss", &["-tunap"], 4000).await;
    let c2_ports = [":3333", ":4444", ":5555", ":6667", ":14444", ":31337"];
    let net_hits: Vec<String> = ss_out
        .stdout
        .lines()
        .filter(|l| l.contains("ESTAB") && c2_ports.iter().any(|p| l.contains(p)))
        .take(10)
        .map(|s| s.to_string())
        .collect();
    if !net_hits.is_empty() {
        alerts.push(json!({
            "ruleId": "SIGMA-006",
            "title": "Anomalous Outbound C2 / Stratum Connection",
            "level": "high",
            "matchCount": net_hits.len(),
            "samples": net_hits,
        }));
    }

    let now = Utc::now().to_rfc3339();
    let result_json = json!({
        "evaluatedAt": now,
        "rulesChecked": 6,
        "alertCount": alerts.len(),
        "alerts": alerts,
    });

    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'secops_sigma_last_eval', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(result_json.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await;

    Ok(ok(result_json, "Evaluasi aturan Sigma selesai"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Pilar C.3 — Malware, Rootkit, & SBOM Vulnerability Scanner
// ─────────────────────────────────────────────────────────────────────────────

pub async fn scanners_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let bins = [
        ("clamscan", "ClamAV CLI Scanner"),
        ("clamdscan", "ClamAV Daemon Scanner"),
        ("yara", "YARA Pattern Engine"),
        ("rkhunter", "Rootkit Hunter"),
        ("chkrootkit", "Chkrootkit Scanner"),
        ("trivy", "Trivy SBOM & Container Scanner"),
        ("osv-scanner", "Google OSV-Scanner"),
        ("ausearch", "Linux auditd Search"),
        ("falco", "Falco eBPF Runtime Security"),
    ];

    let mut tools = Vec::with_capacity(bins.len());
    for (bin, label) in bins {
        let installed = run_safe_command("which", &[bin], 1500).await.ok;
        tools.push(json!({
            "binary": bin,
            "label": label,
            "installed": installed,
        }));
    }

    Ok(ok(json!({ "tools": tools }), "Status scanner SecOps diambil"))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct MalwareScanBody {
    pub path: Option<String>,
    pub use_clamav: Option<bool>,
    pub use_yara: Option<bool>,
}

fn scan_webshell_heuristics_sync(root: &Path) -> Vec<Value> {
    let sigs = [
        "eval(base64_decode",
        "shell_exec($_",
        "system($_get",
        "system($_post",
        "passthru($_",
        "assert($_",
        "c99shell",
        "r57shell",
        "wso_version",
        "child_process",
    ];
    let mut findings = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut scanned = 0usize;

    while let Some((dir, depth)) = stack.pop() {
        if depth > 5 || scanned >= 500 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if scanned >= 500 {
                break;
            }
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if matches!(name, "node_modules" | ".git" | "vendor" | "target") {
                        continue;
                    }
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !matches!(ext.as_str(), "php" | "phtml" | "js" | "py" | "sh") {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if meta.len() > 512 * 1024 {
                    continue;
                }
            }
            scanned += 1;
            if let Ok(content) = std::fs::read_to_string(&path) {
                let low = content.to_ascii_lowercase();
                let matched: Vec<&str> = sigs.iter().copied().filter(|s| low.contains(s)).collect();
                if !matched.is_empty() {
                    findings.push(json!({
                        "file": path.to_string_lossy(),
                        "signatures": matched,
                        "severity": "critical",
                    }));
                }
            }
        }
    }
    findings
}

pub async fn scan_malware(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<MalwareScanBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let target = validate_safe_fs_path(body.path.as_deref().unwrap_or("/var/www"))?;
    let target_path = PathBuf::from(&target);
    let heuristics = tokio::task::spawn_blocking(move || scan_webshell_heuristics_sync(&target_path))
        .await
        .unwrap_or_default();

    let mut clamav_result = json!({ "ran": false });
    if body.use_clamav.unwrap_or(true) {
        let clam_bin = if run_safe_command("which", &["clamdscan"], 1500).await.ok {
            Some("clamdscan")
        } else if run_safe_command("which", &["clamscan"], 1500).await.ok {
            Some("clamscan")
        } else {
            None
        };
        if let Some(bin) = clam_bin {
            let out = run_safe_command(bin, &["--no-summary", "--infected", "-r", &target], 30_000)
                .await;
            let infected: Vec<String> = out
                .stdout
                .lines()
                .filter(|l| l.contains("FOUND"))
                .map(|s| s.to_string())
                .collect();
            clamav_result = json!({
                "ran": true,
                "binary": bin,
                "exitCode": out.exit_code,
                "infectedCount": infected.len(),
                "infected": infected,
            });
        }
    }

    let mut yara_result = json!({ "ran": false });
    if body.use_yara.unwrap_or(true)
        && run_safe_command("which", &["yara"], 1500).await.ok
    {
        let storage_yara = ctx.storage_dir.join("yara");
        let rules_dir = if tokio::fs::try_exists("/etc/yara/rules").await.unwrap_or(false) {
            Some("/etc/yara/rules".to_string())
        } else if tokio::fs::try_exists(&storage_yara).await.unwrap_or(false) {
            Some(storage_yara.to_string_lossy().into_owned())
        } else {
            None
        };
        if let Some(rdir) = rules_dir {
            let out = run_safe_command("yara", &["-r", &rdir, &target], 20_000).await;
            let matches: Vec<String> = out
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|s| s.to_string())
                .collect();
            yara_result = json!({
                "ran": true,
                "rulesDir": rdir,
                "matchCount": matches.len(),
                "matches": matches,
            });
        }
    }

    Ok(ok(
        json!({
            "target": target,
            "webshellFindings": heuristics,
            "webshellCount": heuristics.len(),
            "clamav": clamav_result,
            "yara": yara_result,
        }),
        "Pemindaian malware & webshell selesai",
    ))
}

pub async fn scan_rootkit(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let suid_out = run_safe_command(
        "find",
        &["/tmp", "/dev/shm", "/var/tmp", "-maxdepth", "3", "-perm", "-4000"],
        5000,
    )
    .await;
    let suspicious_suid: Vec<String> = suid_out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|s| s.to_string())
        .collect();

    let (tool, ran, summary, warnings) =
        if run_safe_command("which", &["rkhunter"], 1500).await.ok {
            let out = run_safe_command("rkhunter", &["--check", "--sk", "--nocolors"], 45_000).await;
            let warns: Vec<String> = out
                .stdout
                .lines()
                .filter(|l| l.contains("Warning:") || l.contains("[ Warning ]"))
                .take(30)
                .map(|s| s.trim().to_string())
                .collect();
            ("rkhunter", true, format!("{} lines", out.stdout.lines().count()), warns)
        } else if run_safe_command("which", &["chkrootkit"], 1500).await.ok {
            let out = run_safe_command("chkrootkit", &["-q"], 45_000).await;
            let warns: Vec<String> = out
                .stdout
                .lines()
                .filter(|l| l.contains("INFECTED") || l.contains("Vulnerable"))
                .take(30)
                .map(|s| s.trim().to_string())
                .collect();
            ("chkrootkit", true, format!("exit={}", out.exit_code), warns)
        } else {
            ("none", false, "rkhunter/chkrootkit not installed".into(), Vec::new())
        };

    Ok(ok(
        json!({
            "rootkitTool": tool,
            "toolRan": ran,
            "summary": summary,
            "warnings": warnings,
            "suspiciousTempSuid": suspicious_suid,
        }),
        "Pemindaian rootkit selesai",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbomScanBody {
    pub target: String,
    pub target_type: Option<String>,
}

pub async fn scan_sbom(
    user: AuthUser,
    Json(body): Json<SbomScanBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let target_type = body
        .target_type
        .as_deref()
        .unwrap_or("fs")
        .trim()
        .to_lowercase();
    if !matches!(target_type.as_str(), "fs" | "image") {
        return Err(AppError::BadRequest(
            "targetType harus 'fs' atau 'image'".into(),
        ));
    }

    let target = body.target.trim().to_string();
    if target.is_empty()
        || target.len() > 256
        || target.contains("..")
        || target.chars().any(|c| {
            c.is_whitespace() || matches!(c, ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '<' | '>')
        })
    {
        return Err(AppError::BadRequest("Target SBOM tidak valid".into()));
    }
    if target_type == "fs" {
        validate_safe_fs_path(&target)?;
    }

    if run_safe_command("which", &["trivy"], 1500).await.ok {
        let out = run_safe_command(
            "trivy",
            &[&target_type, "--format", "json", "--quiet", &target],
            60_000,
        )
        .await;
        if let Ok(parsed) = serde_json::from_str::<Value>(&out.stdout) {
            let mut counts: HashMap<String, usize> = HashMap::new();
            let mut top_vulns = Vec::new();
            if let Some(results) = parsed.get("Results").and_then(|v| v.as_array()) {
                for r in results {
                    if let Some(vulns) = r.get("Vulnerabilities").and_then(|v| v.as_array()) {
                        for v in vulns {
                            let sev = v
                                .get("Severity")
                                .and_then(|s| s.as_str())
                                .unwrap_or("UNKNOWN")
                                .to_string();
                            *counts.entry(sev.clone()).or_insert(0) += 1;
                            if top_vulns.len() < 40 {
                                top_vulns.push(json!({
                                    "id": v.get("VulnerabilityID"),
                                    "pkgName": v.get("PkgName"),
                                    "installedVersion": v.get("InstalledVersion"),
                                    "fixedVersion": v.get("FixedVersion"),
                                    "severity": sev,
                                    "title": v.get("Title"),
                                }));
                            }
                        }
                    }
                }
            }
            return Ok(ok(
                json!({
                    "scanner": "trivy",
                    "target": target,
                    "targetType": target_type,
                    "severityCounts": counts,
                    "vulnerabilities": top_vulns,
                }),
                "Pemindaian SBOM & kerentanan (Trivy) selesai",
            ));
        }
        return Ok(ok(
            json!({
                "scanner": "trivy",
                "target": target,
                "targetType": target_type,
                "exitCode": out.exit_code,
                "stderr": out.stderr,
            }),
            "Eksekusi Trivy selesai tanpa JSON output",
        ));
    }

    if target_type == "fs" && run_safe_command("which", &["osv-scanner"], 1500).await.ok {
        let out = run_safe_command("osv-scanner", &["--format", "json", &target], 60_000).await;
        let parsed: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(
            json!({
                "scanner": "osv-scanner",
                "target": target,
                "results": parsed,
            }),
            "Pemindaian SBOM (OSV-Scanner) selesai",
        ));
    }

    Ok(ok(
        json!({
            "scanner": "none",
            "installed": false,
            "target": target,
            "message": "Trivy atau OSV-Scanner belum terpasang di host",
        }),
        "Tidak ada SBOM scanner yang terpasang",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Pilar C.4 — Active Containment & Blue Team Forensics Playbook
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainmentBody {
    pub action: String,
    pub target: String,
    pub force: Option<bool>,
    pub reason: Option<String>,
}

pub async fn execute_containment(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<ContainmentBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let action = body.action.trim().to_lowercase();
    let target = body.target.trim().to_string();
    let force = body.force.unwrap_or(false);

    let outcome = match action.as_str() {
        "block_ip" => {
            let backend = crate::firewall::block_ip_in_firewall(&target)
                .await
                .map_err(AppError::BadRequest)?;
            json!({ "action": "block_ip", "target": target, "backend": backend })
        }
        "pause_container" => {
            let clean = validate_container_name(&target)?;
            let out = run_safe_command("docker", &["pause", &clean], 10_000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            json!({ "action": "pause_container", "target": clean, "paused": true })
        }
        "quarantine_container" => {
            let clean = validate_container_name(&target)?;
            let disc = run_safe_command(
                "docker",
                &["network", "disconnect", "bridge", &clean],
                10_000,
            )
            .await;
            let pause = run_safe_command("docker", &["pause", &clean], 10_000).await;
            if !pause.ok {
                return Err(AppError::Internal(pause.stderr));
            }
            json!({
                "action": "quarantine_container",
                "target": clean,
                "networkDisconnected": disc.ok,
                "paused": true,
            })
        }
        "kill_pid" => {
            let pid: u32 = target
                .parse()
                .map_err(|_| AppError::BadRequest("PID harus berupa angka positif".into()))?;
            if pid <= 1 || pid == std::process::id() {
                return Err(AppError::BadRequest(
                    "Menolak menghentikan PID sistem/panel".into(),
                ));
            }
            let sig = if force { "-KILL" } else { "-TERM" };
            let pid_str = pid.to_string();
            let out = run_safe_command("kill", &[sig, &pid_str], 3000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            json!({ "action": "kill_pid", "pid": pid, "signal": sig })
        }
        "revoke_sessions" => {
            let res = if target.eq_ignore_ascii_case("all") {
                sqlx::query("UPDATE sessions SET is_active = 0 WHERE user_id != ?1")
                    .bind(&user.id)
                    .execute(&ctx.db)
                    .await?
            } else {
                sqlx::query("UPDATE sessions SET is_active = 0 WHERE user_id = ?1")
                    .bind(&target)
                    .execute(&ctx.db)
                    .await?
            };
            json!({
                "action": "revoke_sessions",
                "target": target,
                "revokedCount": res.rows_affected(),
            })
        }
        _ => {
            return Err(AppError::BadRequest(
                "Aksi containment tidak valid (gunakan: block_ip, pause_container, quarantine_container, kill_pid, revoke_sessions)".into(),
            ));
        }
    };

    write_secops_audit(
        &ctx,
        &user,
        &format!("secops.contain.{action}"),
        "success",
        json!({ "target": target, "reason": body.reason, "outcome": outcome }),
    )
    .await;

    Ok(ok(outcome, "Aksi Active Containment berhasil dieksekusi"))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ForensicBundleBody {
    pub incident_id: Option<String>,
    pub notes: Option<String>,
}

pub async fn create_forensic_bundle(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<ForensicBundleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let forensics_dir = ctx.storage_dir.join("forensics");
    tokio::fs::create_dir_all(&forensics_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let dir_name = format!("forensic-{ts}");
    let stage_dir = forensics_dir.join(&dir_name);
    tokio::fs::create_dir_all(&stage_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let ss_out = run_safe_command("ss", &["-tulnp"], 5000).await;
    let ps_out = run_safe_command("ps", &["auxww"], 5000).await;
    let last_out = run_safe_command("last", &["-n", "25"], 4000).await;
    let jctl_out = run_safe_command("journalctl", &["-n", "200", "--no-pager"], 5000).await;

    let _ = tokio::fs::write(stage_dir.join("sockets_ss.txt"), ss_out.stdout.as_bytes()).await;
    let _ = tokio::fs::write(stage_dir.join("processes_ps.txt"), ps_out.stdout.as_bytes()).await;
    let _ = tokio::fs::write(stage_dir.join("last_logins.txt"), last_out.stdout.as_bytes()).await;
    let _ = tokio::fs::write(stage_dir.join("journal_tail.txt"), jctl_out.stdout.as_bytes()).await;

    let honeypot_rows: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    let honeypot_json: Vec<Value> = honeypot_rows
        .into_iter()
        .map(|(id, ip, path, action, created_at)| {
            json!({ "id": id, "ip": ip, "path": path, "action": action, "createdAt": created_at })
        })
        .collect();
    let _ = tokio::fs::write(
        stage_dir.join("honeypot_hits.json"),
        serde_json::to_string_pretty(&honeypot_json)
            .unwrap_or_else(|_| "[]".into())
            .as_bytes(),
    )
    .await;

    // FIM critical hashes snapshot
    let mut fim_snapshot = HashMap::new();
    for path in [
        "/etc/passwd",
        "/etc/group",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
        "/etc/nginx/nginx.conf",
    ] {
        if let Ok(bytes) = tokio::fs::read(path).await {
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            fim_snapshot.insert(path.to_string(), hex::encode(hasher.finalize()));
        }
    }
    let _ = tokio::fs::write(
        stage_dir.join("fim_hashes.json"),
        serde_json::to_string_pretty(&fim_snapshot)
            .unwrap_or_else(|_| "{}".into())
            .as_bytes(),
    )
    .await;

    let incident_id = body
        .incident_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("incident--{}", Uuid::new_v4()));
    let manifest = json!({
        "type": "panelku-forensic-bundle",
        "specVersion": "1.0",
        "incidentId": incident_id,
        "generatedAt": Utc::now().to_rfc3339(),
        "generatedBy": user.username,
        "notes": body.notes,
        "artifacts": [
            "sockets_ss.txt",
            "processes_ps.txt",
            "last_logins.txt",
            "journal_tail.txt",
            "honeypot_hits.json",
            "fim_hashes.json"
        ]
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).unwrap_or_else(|_| b"{}".to_vec());
    let _ = tokio::fs::write(stage_dir.join("manifest.json"), &manifest_bytes).await;

    let manifest_file = forensics_dir.join(format!("{dir_name}.json"));
    tokio::fs::write(&manifest_file, &manifest_bytes)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let archive_path = forensics_dir.join(format!("{dir_name}.tar.gz"));
    let parent_str = forensics_dir.to_string_lossy().into_owned();
    let archive_str = archive_path.to_string_lossy().into_owned();
    let tar_out = run_safe_command(
        "tar",
        &["-czf", &archive_str, "-C", &parent_str, &dir_name],
        15_000,
    )
    .await;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&manifest_file, std::fs::Permissions::from_mode(0o600));
        if archive_path.exists() {
            let _ = std::fs::set_permissions(&archive_path, std::fs::Permissions::from_mode(0o600));
        }
    }

    let _ = tokio::fs::remove_dir_all(&stage_dir).await;

    write_secops_audit(
        &ctx,
        &user,
        "secops.forensics.bundle",
        "success",
        json!({ "incidentId": incident_id, "archive": archive_str }),
    )
    .await;

    Ok(ok(
        json!({
            "incidentId": incident_id,
            "archiveFile": format!("{dir_name}.tar.gz"),
            "archiveCreated": tar_out.ok,
            "manifestFile": format!("{dir_name}.json"),
            "manifest": manifest,
        }),
        "Bundle forensik Blue Team berhasil dibuat",
    ))
}

pub async fn list_forensic_bundles(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let forensics_dir = ctx.storage_dir.join("forensics");
    let mut bundles = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&forensics_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.ends_with(".tar.gz") && !fname.ends_with(".json") {
                continue;
            }
            if let Ok(meta) = entry.metadata().await {
                let modified = meta
                    .modified()
                    .ok()
                    .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339());
                bundles.push(json!({
                    "name": fname,
                    "sizeBytes": meta.len(),
                    "createdAt": modified,
                }));
            }
        }
    }

    Ok(ok(
        json!({ "bundles": bundles, "count": bundles.len() }),
        "Daftar bundle forensik berhasil diambil",
    ))
}

pub async fn download_forensic_bundle(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(name): AxumPath<String>,
) -> Result<Response, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let clean = name.trim();
    if clean.is_empty()
        || clean.contains("..")
        || clean.contains('/')
        || clean.contains('\\')
        || (!clean.ends_with(".tar.gz") && !clean.ends_with(".json"))
    {
        return Err(AppError::BadRequest("Nama bundle forensik tidak valid".into()));
    }

    let path = ctx.storage_dir.join("forensics").join(clean);
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|_| AppError::NotFound("Bundle forensik tidak ditemukan".into()))?;

    let ctype = if clean.ends_with(".json") {
        "application/json"
    } else {
        "application/gzip"
    };
    let mut res = (StatusCode::OK, bytes).into_response();
    if let Ok(v) = HeaderValue::from_str(ctype) {
        res.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{clean}\"")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
    }
    Ok(res)
}

#[derive(Deserialize)]
pub struct CisQuery {
    pub format: Option<String>,
}

fn cis_check_entry(
    id: &str,
    title: &str,
    section: &str,
    passed: bool,
    detail: impl Into<String>,
    remediation: &str,
) -> Value {
    json!({
        "id": id,
        "title": title,
        "section": section,
        "status": if passed { "PASS" } else { "FAIL" },
        "passed": passed,
        "detail": detail.into(),
        "remediation": remediation,
    })
}

pub async fn cis_benchmark_report(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Query(q): Query<CisQuery>,
) -> Result<Response, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let mut checks = Vec::new();

    // CIS-1.1 /etc/passwd permissions <= 0644
    #[cfg(unix)]
    let (passwd_ok, passwd_detail) = {
        use std::os::unix::fs::PermissionsExt;
        match tokio::fs::metadata("/etc/passwd").await {
            Ok(m) => {
                let mode = m.permissions().mode() & 0o777;
                ((mode & 0o133) == 0, format!("mode={mode:04o}"))
            }
            Err(_) => (false, "/etc/passwd not readable".into()),
        }
    };
    #[cfg(not(unix))]
    let (passwd_ok, passwd_detail) = (false, "Non-Unix host".to_string());
    checks.push(cis_check_entry(
        "CIS-1.1",
        "Ensure permissions on /etc/passwd are configured",
        "Initial Setup / File Permissions",
        passwd_ok,
        passwd_detail,
        "chmod 0644 /etc/passwd",
    ));

    // CIS-1.2 /etc/shadow permissions <= 0640
    #[cfg(unix)]
    let (shadow_ok, shadow_detail) = {
        use std::os::unix::fs::PermissionsExt;
        match tokio::fs::metadata("/etc/shadow").await {
            Ok(m) => {
                let mode = m.permissions().mode() & 0o777;
                ((mode & 0o137) == 0, format!("mode={mode:04o}"))
            }
            Err(_) => (false, "/etc/shadow not readable".into()),
        }
    };
    #[cfg(not(unix))]
    let (shadow_ok, shadow_detail) = (false, "Non-Unix host".to_string());
    checks.push(cis_check_entry(
        "CIS-1.2",
        "Ensure permissions on /etc/shadow are configured",
        "Initial Setup / File Permissions",
        shadow_ok,
        shadow_detail,
        "chmod 0640 /etc/shadow",
    ));

    let sshd_cfg = tokio::fs::read_to_string("/etc/ssh/sshd_config")
        .await
        .unwrap_or_default();
    let ssh_active_lines: Vec<String> = sshd_cfg
        .lines()
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    // CIS-2.1 SSH PermitRootLogin disabled
    let permit_root_disabled = ssh_active_lines
        .iter()
        .any(|l| l.starts_with("permitrootlogin") && (l.contains("no") || l.contains("prohibit-password")));
    checks.push(cis_check_entry(
        "CIS-2.1",
        "Ensure SSH root login is restricted",
        "Services / SSH Server",
        permit_root_disabled,
        if permit_root_disabled { "PermitRootLogin restricted" } else { "PermitRootLogin not restricted in sshd_config" },
        "Set PermitRootLogin no in /etc/ssh/sshd_config",
    ));

    // CIS-2.2 SSH PasswordAuthentication no
    let ssh_pass_no = ssh_active_lines
        .iter()
        .any(|l| l.starts_with("passwordauthentication") && l.contains("no"));
    checks.push(cis_check_entry(
        "CIS-2.2",
        "Ensure SSH PasswordAuthentication is disabled",
        "Services / SSH Server",
        ssh_pass_no,
        if ssh_pass_no { "PasswordAuthentication no" } else { "PasswordAuthentication still enabled or default" },
        "Set PasswordAuthentication no in /etc/ssh/sshd_config",
    ));

    // CIS-3.1 Host firewall active
    let fw_ufw = run_safe_command("ufw", &["status"], 2000).await;
    let fw_fwd = run_safe_command("firewall-cmd", &["--state"], 2000).await;
    let (_u, nft_up, _) = distro::service_is_active("nftables").await;
    let fw_active = (fw_ufw.ok && fw_ufw.stdout.contains("Status: active")) || fw_fwd.ok || nft_up;
    checks.push(cis_check_entry(
        "CIS-3.1",
        "Ensure a host-based firewall is active",
        "Network Configuration",
        fw_active,
        if fw_active { "Host firewall active" } else { "No active firewall (ufw/firewalld/nftables)" },
        "Aktifkan UFW, firewalld, atau nftables melalui modul Firewall",
    ));

    // CIS-3.2 Kernel ICMP accept_redirects = 0
    let redir_val = tokio::fs::read_to_string("/proc/sys/net/ipv4/conf/all/accept_redirects")
        .await
        .unwrap_or_default();
    let redir_ok = redir_val.trim() == "0";
    checks.push(cis_check_entry(
        "CIS-3.2",
        "Ensure ICMP redirects are not accepted",
        "Network Parameters",
        redir_ok,
        format!("net.ipv4.conf.all.accept_redirects={}", redir_val.trim()),
        "sysctl -w net.ipv4.conf.all.accept_redirects=0",
    ));

    // CIS-4.1 auditd service active
    let (_au, auditd_active, _) = distro::service_is_active("auditd").await;
    checks.push(cis_check_entry(
        "CIS-4.1",
        "Ensure auditd service is enabled and running",
        "Logging and Auditing",
        auditd_active,
        if auditd_active { "auditd active" } else { "auditd inactive/not installed" },
        "Install dan aktifkan auditd",
    ));

    // CIS-4.2 FIM baseline configured
    let fim_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'fim_baseline'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let fim_ok = fim_row.and_then(|(v,)| v).is_some_and(|s| s.len() > 2);
    checks.push(cis_check_entry(
        "CIS-4.2",
        "Ensure filesystem integrity baseline (FIM) is configured",
        "Logging and Auditing",
        fim_ok,
        if fim_ok { "SHA-256 FIM baseline active" } else { "FIM baseline not initialized" },
        "POST /api/fim/baseline",
    ));

    // CIS-5.1 Unattended security upgrades
    let auto_upg_ok = tokio::fs::try_exists("/etc/apt/apt.conf.d/20auto-upgrades")
        .await
        .unwrap_or(false)
        || tokio::fs::try_exists("/etc/dnf/automatic.conf")
            .await
            .unwrap_or(false);
    checks.push(cis_check_entry(
        "CIS-5.1",
        "Ensure automatic security updates are configured",
        "System Maintenance",
        auto_upg_ok,
        if auto_upg_ok { "Auto-upgrade configuration detected" } else { "No unattended-upgrades / dnf-automatic config" },
        "Konfigurasikan unattended-upgrades atau dnf-automatic",
    ));

    // CIS-5.2 Ensure password fields are not empty in /etc/shadow
    let shadow_content = tokio::fs::read_to_string("/etc/shadow")
        .await
        .unwrap_or_default();
    let empty_pw_accounts: Vec<&str> = shadow_content
        .lines()
        .filter_map(|line| {
            let mut cols = line.split(':');
            let acct = cols.next()?;
            let pw = cols.next()?;
            if pw.is_empty() { Some(acct) } else { None }
        })
        .collect();
    let no_empty_pw = !shadow_content.is_empty() && empty_pw_accounts.is_empty();
    checks.push(cis_check_entry(
        "CIS-5.2",
        "Ensure password fields in /etc/shadow are not empty",
        "Access Control",
        no_empty_pw,
        if shadow_content.is_empty() {
            "Unable to inspect /etc/shadow".into()
        } else if empty_pw_accounts.is_empty() {
            "0 accounts with empty password".into()
        } else {
            format!("Empty password accounts: {}", empty_pw_accounts.join(", "))
        },
        "passwd -l <username>",
    ));

    let total = checks.len();
    let passed = checks
        .iter()
        .filter(|c| c.get("passed").and_then(|v| v.as_bool()) == Some(true))
        .count();
    let failed = total.saturating_sub(passed);
    let score = if total > 0 {
        ((passed as f64 / total as f64) * 100.0).round() as u64
    } else {
        0
    };

    let fmt = q
        .format
        .as_deref()
        .unwrap_or("json")
        .trim()
        .to_lowercase();

    if fmt == "markdown" || fmt == "md" {
        let mut md = format!(
            "# PanelKu CIS Linux Benchmark Compliance Report\n\n\
             - **Generated**: {}\n\
             - **Compliance Score**: **{}%** ({}/{} Passed)\n\n\
             | Control | Status | Section | Title | Detail | Remediation |\n\
             | :--- | :---: | :--- | :--- | :--- | :--- |\n",
            Utc::now().to_rfc3339(),
            score,
            passed,
            total
        );
        for c in &checks {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | `{}` |\n",
                c["id"].as_str().unwrap_or(""),
                c["status"].as_str().unwrap_or(""),
                c["section"].as_str().unwrap_or(""),
                c["title"].as_str().unwrap_or(""),
                c["detail"].as_str().unwrap_or(""),
                c["remediation"].as_str().unwrap_or(""),
            ));
        }
        let mut res = (StatusCode::OK, md).into_response();
        res.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/markdown; charset=utf-8"),
        );
        return Ok(res);
    }

    if fmt == "sarif" {
        let rules: Vec<Value> = checks
            .iter()
            .map(|c| {
                json!({
                    "id": c["id"],
                    "name": c["title"],
                    "shortDescription": { "text": c["title"] },
                    "help": { "text": c["remediation"] },
                })
            })
            .collect();
        let results: Vec<Value> = checks
            .iter()
            .filter(|c| c["passed"].as_bool() == Some(false))
            .map(|c| {
                json!({
                    "ruleId": c["id"],
                    "level": "warning",
                    "message": { "text": format!("{}: {}", c["title"].as_str().unwrap_or(""), c["detail"].as_str().unwrap_or("")) },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "/etc/cis-benchmark" }
                        }
                    }]
                })
            })
            .collect();
        let sarif = json!({
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "PanelKu-CIS-Benchmark",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules,
                    }
                },
                "results": results,
            }]
        });
        return Ok((StatusCode::OK, Json(sarif)).into_response());
    }

    Ok(ok(
        json!({
            "generatedAt": Utc::now().to_rfc3339(),
            "score": score,
            "passed": passed,
            "failed": failed,
            "total": total,
            "checks": checks,
        }),
        "Laporan kepatuhan CIS Linux Benchmark dihasilkan",
    )
    .into_response())
}
