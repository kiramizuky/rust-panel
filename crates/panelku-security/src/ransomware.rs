use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use axum::{
    extract::{Path as AxumPath, State},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

const CANARY_FILENAME: &str = ".panelku_canary_vault.docx";

const RANSOMWARE_EXTENSIONS: &[&str] = &[
    ".locked",
    ".encrypted",
    ".enc",
    ".crypt",
    ".lockbit",
    ".akira",
    ".blackcat",
    ".ryuk",
];

const SKIP_ENTROPY_EXTENSIONS: &[&str] = &[
    ".gz", ".zip", ".xz", ".zst", ".bz2", ".tar", ".png", ".jpg", ".jpeg", ".webp", ".gif",
    ".mp4", ".mkv", ".mp3", ".woff", ".woff2", ".pdf", ".so", ".a", ".db", ".sqlite",
];

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

fn sha256_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn compute_shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

fn validate_safe_dir(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim().trim_end_matches('/');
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
        return Err(AppError::BadRequest("Invalid directory path".into()));
    }
    for forbidden in ["/proc", "/sys", "/dev"] {
        if trimmed == forbidden || trimmed.starts_with(&format!("{forbidden}/")) {
            return Err(AppError::BadRequest(format!(
                "Directory {forbidden} cannot be monitored for canaries"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn validate_worm_path(raw: &str) -> Result<String, AppError> {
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
        return Err(AppError::BadRequest("Invalid backup path".into()));
    }
    if !trimmed.starts_with("/var/backups/") && !trimmed.starts_with("/opt/panelku-rust/storage/") {
        return Err(AppError::BadRequest(
            "WORM lock is restricted to /var/backups/ or /opt/panelku-rust/storage/".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn canary_decoy_bytes(dir: &str) -> Vec<u8> {
    format!(
        "PK-CANARY-DECOY-DOCUMENT\nDO-NOT-MODIFY-OR-ENCRYPT\nVaultDirectory={dir}\n\
         Quarterly Financial Summary Archive - Internal Reference Copy\n\
         Note: This decoy file is monitored by PanelKu Anti-Ransomware EDR.\n\
         Unauthorized write, rename, encryption, or deletion triggers containment.\n"
    )
    .into_bytes()
}

async fn try_discover_and_kill(file_path: &str, auto_kill: bool) -> (Option<i64>, Option<String>, String) {
    let fuser = run_safe_command("fuser", &["-v", file_path], 3000).await;
    let combined = format!("{}\n{}", fuser.stdout, fuser.stderr);
    let self_pid = std::process::id() as i64;

    let mut found_pid: Option<i64> = None;
    for tok in combined.split_whitespace() {
        let clean = tok.trim_end_matches(|c: char| !c.is_ascii_digit());
        if let Ok(pid) = clean.parse::<i64>() {
            if pid > 1 && pid != self_pid {
                found_pid = Some(pid);
                break;
            }
        }
    }

    let Some(pid) = found_pid else {
        return (None, None, "alerted_only".into());
    };

    let comm_path = format!("/proc/{pid}/comm");
    let proc_name = tokio::fs::read_to_string(&comm_path)
        .await
        .ok()
        .map(|s| s.trim().to_string());

    if let Some(ref name) = proc_name {
        if matches!(name.as_str(), "sshd" | "systemd" | "init" | "panelku-server") {
            return (Some(pid), proc_name, "protected_process_skipped".into());
        }
    }

    if auto_kill {
        let pid_str = pid.to_string();
        let kill_out = run_safe_command("kill", &["-9", &pid_str], 3000).await;
        if kill_out.ok {
            return (Some(pid), proc_name, format!("killed_pid:{pid}"));
        }
    }
    (Some(pid), proc_name, format!("detected_pid:{pid}"))
}

async fn record_edr_xdr_alert(
    db: &SqlitePool,
    rule_id: &str,
    title: &str,
    severity: &str,
    level: i64,
    evidence: Value,
    active_response: Option<&str>,
) {
    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO xdr_alerts
         (id, rule_id, title, severity, level, mitre_tactic, mitre_technique, src_ip, event_count, status, evidence_json, active_response, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'Impact', 'T1486', NULL, 1, 'open', ?6, ?7, ?8, ?8)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(rule_id)
    .bind(title)
    .bind(severity)
    .bind(level)
    .bind(evidence.to_string())
    .bind(active_response)
    .bind(&now)
    .execute(db)
    .await;

    let _ = sqlx::query(
        "INSERT INTO notifications (id, user_id, title, message, type, is_read, is_global, created_at, updated_at)
         VALUES (?1, NULL, 'Anti-Ransomware EDR Alert', ?2, 'danger', 0, 1, ?3, ?3)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(format!("{rule_id}: {title}"))
    .bind(&now)
    .execute(db)
    .await;
}

// ─────────────────────────────────────────────────────────────────────────────
// Canary Check & Background Watcher
// ─────────────────────────────────────────────────────────────────────────────

pub async fn check_all_canaries(db: &SqlitePool) -> Value {
    let rows: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
        "SELECT id, directory, file_path, sha256, status, auto_kill FROM edr_canaries WHERE status = 'armed'",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let now = Utc::now().to_rfc3339();
    let mut checked = 0usize;
    let mut triggered: Vec<Value> = Vec::new();

    for (id, _dir, file_path, expected_sha, _status, auto_kill) in rows {
        checked += 1;
        let reason = match tokio::fs::read(&file_path).await {
            Ok(bytes) => {
                let actual = sha256_bytes(&bytes);
                if actual == expected_sha {
                    let _ = sqlx::query(
                        "UPDATE edr_canaries SET last_checked_at = ?1 WHERE id = ?2",
                    )
                    .bind(&now)
                    .bind(&id)
                    .execute(db)
                    .await;
                    continue;
                }
                let ent = compute_shannon_entropy(&bytes);
                format!("modified (entropy={ent}, sha256={actual})")
            }
            Err(_) => "deleted_or_renamed".to_string(),
        };

        let _ = sqlx::query(
            "UPDATE edr_canaries SET status = 'triggered', last_checked_at = ?1, triggered_at = ?1 WHERE id = ?2",
        )
        .bind(&now)
        .bind(&id)
        .execute(db)
        .await;

        let (pid, proc_name, action_taken) =
            try_discover_and_kill(&file_path, auto_kill != 0).await;

        let inc_id = Uuid::new_v4().to_string();
        let details = json!({ "canaryId": id, "reason": reason, "filePath": file_path });
        let _ = sqlx::query(
            "INSERT INTO edr_incidents
             (id, incident_type, severity, target_path, pid, process_name, entropy_score, action_taken, details_json, status, created_at)
             VALUES (?1, 'canary_trip', 'critical', ?2, ?3, ?4, NULL, ?5, ?6, 'open', ?7)",
        )
        .bind(&inc_id)
        .bind(&file_path)
        .bind(pid)
        .bind(proc_name.as_deref())
        .bind(&action_taken)
        .bind(details.to_string())
        .bind(&now)
        .execute(db)
        .await;

        record_edr_xdr_alert(
            db,
            "EDR-2001",
            &format!("Ransomware Canary Triggered: {file_path}"),
            "critical",
            15,
            details.clone(),
            Some(&action_taken),
        )
        .await;

        triggered.push(json!({
            "incidentId": inc_id,
            "canaryId": id,
            "filePath": file_path,
            "reason": reason,
            "pid": pid,
            "processName": proc_name,
            "actionTaken": action_taken,
        }));
    }

    json!({ "checked": checked, "triggered": triggered })
}

pub fn start_edr_watcher(db: SqlitePool) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            interval.tick().await;
            let armed: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM edr_canaries WHERE status = 'armed'",
            )
            .fetch_one(&db)
            .await
            .unwrap_or(0);
            if armed > 0 {
                let _ = check_all_canaries(&db).await;
            }
        }
    });
}

// ─────────────────────────────────────────────────────────────────────────────
// Entropy & Mass-Modification Scanner (bounded depth)
// ─────────────────────────────────────────────────────────────────────────────

fn walk_entropy_blocking(root: PathBuf, max_files: usize) -> (usize, usize, Vec<Value>) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
    let mut scanned = 0usize;
    let mut recent_modified = 0usize;
    let mut flagged: Vec<Value> = Vec::new();
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(60))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    while let Some((dir, depth)) = stack.pop() {
        if scanned >= max_files || depth > 4 {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if scanned >= max_files {
                break;
            }
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                stack.push((path, depth + 1));
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            scanned += 1;
            if let Ok(mtime) = meta.modified() {
                if mtime >= cutoff {
                    recent_modified += 1;
                }
            }

            let path_str = path.to_string_lossy().to_string();
            let low = path_str.to_ascii_lowercase();
            let suspicious_ext = RANSOMWARE_EXTENSIONS.iter().any(|ext| low.ends_with(ext));
            let skip_entropy = SKIP_ENTROPY_EXTENSIONS.iter().any(|ext| low.ends_with(ext));

            if suspicious_ext {
                flagged.push(json!({
                    "path": path_str,
                    "reason": "suspicious_extension",
                    "entropy": Value::Null,
                    "sizeBytes": meta.len(),
                }));
                continue;
            }

            if !skip_entropy && meta.len() >= 1024 && meta.len() <= 2 * 1024 * 1024 {
                if let Ok(mut f) = std::fs::File::open(&path) {
                    use std::io::Read;
                    let mut buf = vec![0u8; (meta.len().min(65536)) as usize];
                    if let Ok(n) = f.read(&mut buf) {
                        buf.truncate(n);
                        let ent = compute_shannon_entropy(&buf);
                        if ent >= 7.5 {
                            flagged.push(json!({
                                "path": path_str,
                                "reason": "high_entropy",
                                "entropy": ent,
                                "sizeBytes": meta.len(),
                            }));
                        }
                    }
                }
            }
        }
    }

    (scanned, recent_modified, flagged)
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers (`/api/edr/*`)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn edr_overview(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let armed_canaries: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM edr_canaries WHERE status = 'armed'")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let triggered_canaries: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM edr_canaries WHERE status = 'triggered'")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let open_incidents: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM edr_incidents WHERE status = 'open'")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    Ok(ok(
        json!({
            "armedCanaries": armed_canaries,
            "triggeredCanaries": triggered_canaries,
            "openIncidents": open_incidents,
            "watcherIntervalSecs": 10,
            "entropyThreshold": 7.5,
        }),
        "EDR overview retrieved",
    ))
}

pub async fn list_canaries(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(String, String, String, String, String, i64, Option<String>, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, directory, file_path, sha256, status, auto_kill, last_checked_at, triggered_at, created_at
             FROM edr_canaries ORDER BY created_at DESC",
        )
        .fetch_all(&ctx.db)
        .await?;
    let canaries: Vec<Value> = rows
        .into_iter()
        .map(|(id, dir, fp, sha, st, ak, lc, tr, ca)| {
            json!({
                "id": id,
                "directory": dir,
                "filePath": fp,
                "sha256": sha,
                "status": st,
                "autoKill": ak != 0,
                "lastCheckedAt": lc,
                "triggeredAt": tr,
                "createdAt": ca,
            })
        })
        .collect();
    Ok(ok(json!({ "canaries": canaries }), "Canary traps retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArmCanaryBody {
    pub directory: String,
    #[serde(default = "default_true")]
    pub auto_kill: bool,
}

fn default_true() -> bool {
    true
}

pub async fn arm_canary(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<ArmCanaryBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let dir = validate_safe_dir(&body.directory)?;
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| AppError::BadRequest(format!("Cannot access directory {dir}: {e}")))?;
    let file_path = format!("{dir}/{CANARY_FILENAME}");
    let decoy = canary_decoy_bytes(&dir);
    let sha = sha256_bytes(&decoy);
    tokio::fs::write(&file_path, &decoy)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to place canary file: {e}")))?;

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let auto_kill = if body.auto_kill { 1i64 } else { 0i64 };
    sqlx::query(
        "INSERT INTO edr_canaries (id, directory, file_path, sha256, status, auto_kill, last_checked_at, triggered_at, created_at)
         VALUES (?1, ?2, ?3, ?4, 'armed', ?5, ?6, NULL, ?6)
         ON CONFLICT(file_path) DO UPDATE SET sha256 = excluded.sha256, status = 'armed', auto_kill = excluded.auto_kill, last_checked_at = excluded.last_checked_at, triggered_at = NULL",
    )
    .bind(&id)
    .bind(&dir)
    .bind(&file_path)
    .bind(&sha)
    .bind(auto_kill)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "edr.canary_arm",
        "edr",
        Some(file_path.clone()),
        None,
    );
    Ok(ok(
        json!({ "id": id, "directory": dir, "filePath": file_path, "sha256": sha, "status": "armed" }),
        "Ransomware canary trap armed",
    ))
}

pub async fn disarm_canary(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT file_path FROM edr_canaries WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let Some((file_path,)) = row else {
        return Err(AppError::NotFound("Canary trap not found".into()));
    };
    let _ = tokio::fs::remove_file(&file_path).await;
    sqlx::query("DELETE FROM edr_canaries WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "edr.canary_disarm",
        "edr",
        Some(file_path),
        None,
    );
    Ok(ok(json!({ "deleted": true, "id": id }), "Canary trap disarmed"))
}

pub async fn check_canaries_now(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let report = check_all_canaries(&ctx.db).await;
    Ok(ok(report, "Canary integrity check completed"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntropyScanBody {
    pub directory: String,
    pub max_files: Option<usize>,
}

pub async fn run_entropy_scan(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<EntropyScanBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let dir = validate_safe_dir(&body.directory)?;
    if !Path::new(&dir).is_dir() {
        return Err(AppError::BadRequest(format!("Directory does not exist: {dir}")));
    }
    let max_files = body.max_files.unwrap_or(500).clamp(10, 3000);
    let dir_clone = PathBuf::from(&dir);
    let (scanned, recent_modified, flagged) =
        tokio::task::spawn_blocking(move || walk_entropy_blocking(dir_clone, max_files))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;

    let suspicious_count = flagged.len();
    if suspicious_count > 0 || recent_modified >= 50 {
        let now = Utc::now().to_rfc3339();
        let max_ent = flagged
            .iter()
            .filter_map(|v| v["entropy"].as_f64())
            .fold(0.0f64, f64::max);
        let inc_id = Uuid::new_v4().to_string();
        let details = json!({
            "directory": dir,
            "scanned": scanned,
            "recentModified60s": recent_modified,
            "flaggedCount": suspicious_count,
            "samples": flagged.iter().take(10).cloned().collect::<Vec<_>>(),
        });
        let _ = sqlx::query(
            "INSERT INTO edr_incidents
             (id, incident_type, severity, target_path, pid, process_name, entropy_score, action_taken, details_json, status, created_at)
             VALUES (?1, 'entropy_anomaly', 'high', ?2, NULL, NULL, ?3, 'alerted', ?4, 'open', ?5)",
        )
        .bind(&inc_id)
        .bind(&dir)
        .bind(if max_ent > 0.0 { Some(max_ent) } else { None })
        .bind(details.to_string())
        .bind(&now)
        .execute(&ctx.db)
        .await;

        record_edr_xdr_alert(
            &ctx.db,
            "EDR-2002",
            &format!("High-Entropy / Mass-Modify Anomaly in {dir}"),
            "high",
            12,
            details,
            Some("alerted"),
        )
        .await;
    }

    Ok(ok(
        json!({
            "directory": dir,
            "scannedFiles": scanned,
            "recentModified60s": recent_modified,
            "flaggedCount": suspicious_count,
            "flagged": flagged,
        }),
        "Entropy & velocity scan completed",
    ))
}

pub async fn list_incidents(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        Option<f64>,
        Option<String>,
        String,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT id, incident_type, severity, target_path, pid, process_name, entropy_score, action_taken, details_json, status, created_at
         FROM edr_incidents ORDER BY created_at DESC LIMIT 200",
    )
    .fetch_all(&ctx.db)
    .await?;

    let incidents: Vec<Value> = rows
        .into_iter()
        .map(|(id, itype, sev, tp, pid, pname, ent, act, det_s, st, ca)| {
            let details: Value = serde_json::from_str(&det_s).unwrap_or_else(|_| json!({}));
            json!({
                "id": id,
                "incidentType": itype,
                "severity": sev,
                "targetPath": tp,
                "pid": pid,
                "processName": pname,
                "entropyScore": ent,
                "actionTaken": act,
                "details": details,
                "status": st,
                "createdAt": ca,
            })
        })
        .collect();
    Ok(ok(json!({ "incidents": incidents }), "EDR incidents retrieved"))
}

pub async fn resolve_incident(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("UPDATE edr_incidents SET status = 'resolved' WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("EDR incident not found".into()));
    }
    Ok(ok(json!({ "id": id, "status": "resolved" }), "EDR incident resolved"))
}

#[derive(Deserialize)]
pub struct WormLockBody {
    pub path: String,
    pub lock: bool,
}

pub async fn worm_lock_endpoint(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<WormLockBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let target = validate_worm_path(&body.path)?;
    if !Path::new(&target).exists() {
        return Err(AppError::NotFound(format!("Backup file not found: {target}")));
    }
    let flag = if body.lock { "+i" } else { "-i" };
    let out = run_safe_command("chattr", &[flag, &target], 5000).await;
    let attr = run_safe_command("lsattr", &["-d", &target], 3000).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        if body.lock { "edr.worm_lock" } else { "edr.worm_unlock" },
        "edr",
        Some(target.clone()),
        None,
    );
    if out.ok {
        Ok(ok(
            json!({
                "path": target,
                "locked": body.lock,
                "attributes": attr.stdout.trim(),
            }),
            if body.lock {
                "Backup locked as immutable (chattr +i)"
            } else {
                "Backup immutable lock removed (chattr -i)"
            },
        ))
    } else {
        Err(AppError::Internal(if out.stderr.trim().is_empty() {
            "chattr failed (requires root / supported filesystem)".into()
        } else {
            out.stderr.trim().to_string()
        }))
    }
}
