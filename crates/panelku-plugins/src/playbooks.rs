//! Deterministic Sandboxed AI-Ops Playbooks (Fase v8-5).
//!
//! Separates AI recommendations from direct shell execution via structured
//! playbooks with explicit prechecks, dry-run preview, automatic config
//! snapshots, risk-based policy gating (`low` / `medium` / `high`), and
//! 1-click rollback.

use std::path::{Path, PathBuf};

use axum::{
    extract::{Path as AxumPath, State},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::PluginsCtx;

const POLICY_SETTINGS_KEY: &str = "aiops_playbook_policy";
const RUNS_SETTINGS_KEY: &str = "aiops_playbook_runs";
const MAX_RUN_HISTORY: usize = 50;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    AllowAuto,
    AllowManual,
    RequireApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookPolicy {
    pub autonomous_mode: bool,
    pub auto_execute_low_risk: bool,
    pub require_approval_medium: bool,
    pub require_approval_high: bool,
    pub auto_snapshot_before_exec: bool,
}

impl Default for PlaybookPolicy {
    fn default() -> Self {
        Self {
            autonomous_mode: false,
            auto_execute_low_risk: true,
            require_approval_medium: true,
            require_approval_high: true,
            auto_snapshot_before_exec: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AiOpsPlaybook {
    pub id: String,
    pub name: String,
    pub category: String,
    pub risk_level: RiskLevel,
    pub description: String,
    pub prechecks: Vec<String>,
    pub dry_run_summary: String,
    pub action_kind: String,
    pub snapshot_targets: Vec<String>,
    pub rollback_supported: bool,
    pub rollback_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotFileMeta {
    pub original_path: String,
    pub backup_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookRunRecord {
    pub run_id: String,
    pub playbook_id: String,
    pub playbook_name: String,
    pub risk_level: RiskLevel,
    pub policy_decision: PolicyDecision,
    pub status: String,
    pub snapshot_dir: Option<String>,
    pub snapshot_files: Vec<SnapshotFileMeta>,
    pub precheck_results: Vec<String>,
    pub output: String,
    pub rolled_back: bool,
    pub executed_by: String,
    pub timestamp: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ExecutePlaybookBody {
    pub admin_approved: Option<bool>,
    pub reason: Option<String>,
}

pub fn evaluate_policy(
    policy: &PlaybookPolicy,
    risk: RiskLevel,
    admin_approved: bool,
) -> PolicyDecision {
    match risk {
        RiskLevel::Low => {
            if policy.autonomous_mode && policy.auto_execute_low_risk {
                PolicyDecision::AllowAuto
            } else {
                PolicyDecision::AllowManual
            }
        }
        RiskLevel::Medium => {
            if !policy.require_approval_medium || admin_approved {
                PolicyDecision::AllowManual
            } else {
                PolicyDecision::RequireApproval
            }
        }
        RiskLevel::High => {
            if !policy.require_approval_high || admin_approved {
                PolicyDecision::AllowManual
            } else {
                PolicyDecision::RequireApproval
            }
        }
    }
}

pub fn builtin_playbooks() -> Vec<AiOpsPlaybook> {
    vec![
        AiOpsPlaybook {
            id: "pb-journal-vacuum".into(),
            name: "Vacuum Systemd Journal (7 Days)".into(),
            category: "maintenance".into(),
            risk_level: RiskLevel::Low,
            description: "Reclaim disk space by pruning systemd journal logs older than 7 days.".into(),
            prechecks: vec!["Verify journalctl binary is available".into()],
            dry_run_summary: "Inspect current journal disk usage via `journalctl --disk-usage` without deleting logs.".into(),
            action_kind: "journal_vacuum".into(),
            snapshot_targets: vec![],
            rollback_supported: false,
            rollback_summary: "Log pruning is irreversible (low risk).".into(),
        },
        AiOpsPlaybook {
            id: "pb-tmp-cleanup".into(),
            name: "Clean Stale PanelKu Temp Files".into(),
            category: "maintenance".into(),
            risk_level: RiskLevel::Low,
            description: "Remove stale `panelku_*` temporary directories and files older than 24 hours from /tmp.".into(),
            prechecks: vec!["Scan /tmp for panelku_* entries older than 24h".into()],
            dry_run_summary: "List stale panelku_* temporary artifacts in /tmp without removing them.".into(),
            action_kind: "tmp_cleanup".into(),
            snapshot_targets: vec![],
            rollback_supported: false,
            rollback_summary: "Temporary artifact cleanup is irreversible (low risk).".into(),
        },
        AiOpsPlaybook {
            id: "pb-nginx-reload-safe".into(),
            name: "Safe Nginx Config Test & Reload".into(),
            category: "webserver".into(),
            risk_level: RiskLevel::Medium,
            description: "Snapshot nginx.conf, verify syntax with `nginx -t`, then reload Nginx gracefully.".into(),
            prechecks: vec![
                "Snapshot /etc/nginx/nginx.conf".into(),
                "Validate configuration syntax via nginx -t".into(),
            ],
            dry_run_summary: "Run `nginx -t` and preview snapshot target `/etc/nginx/nginx.conf`.".into(),
            action_kind: "nginx_reload".into(),
            snapshot_targets: vec!["/etc/nginx/nginx.conf".into()],
            rollback_supported: true,
            rollback_summary: "Restore snapshotted /etc/nginx/nginx.conf and reload Nginx.".into(),
        },
        AiOpsPlaybook {
            id: "pb-caddy-reload-safe".into(),
            name: "Safe Caddy Validate & Reload".into(),
            category: "webserver".into(),
            risk_level: RiskLevel::Medium,
            description: "Snapshot Caddyfile, validate configuration with `caddy validate`, then reload Caddy.".into(),
            prechecks: vec![
                "Snapshot /etc/caddy/Caddyfile".into(),
                "Validate Caddyfile syntax".into(),
            ],
            dry_run_summary: "Run `caddy validate --config /etc/caddy/Caddyfile` without reloading.".into(),
            action_kind: "caddy_reload".into(),
            snapshot_targets: vec!["/etc/caddy/Caddyfile".into()],
            rollback_supported: true,
            rollback_summary: "Restore snapshotted /etc/caddy/Caddyfile and reload Caddy.".into(),
        },
        AiOpsPlaybook {
            id: "pb-db-restart-safe".into(),
            name: "Safe Database Service Restart".into(),
            category: "database".into(),
            risk_level: RiskLevel::High,
            description: "Check active database daemon status (PostgreSQL / MariaDB / MySQL) and perform a controlled restart.".into(),
            prechecks: vec!["Detect active database systemd service".into()],
            dry_run_summary: "Query database service status without restarting.".into(),
            action_kind: "db_restart".into(),
            snapshot_targets: vec![],
            rollback_supported: false,
            rollback_summary: "Service restart has no config mutation; inspect journal logs if needed.".into(),
        },
        AiOpsPlaybook {
            id: "pb-firewall-reload-safe".into(),
            name: "Safe Firewall Rules Reload".into(),
            category: "security".into(),
            risk_level: RiskLevel::High,
            description: "Snapshot /etc/nftables.conf and reload nftables firewall service safely.".into(),
            prechecks: vec![
                "Snapshot /etc/nftables.conf".into(),
                "Check nftables service status".into(),
            ],
            dry_run_summary: "Check `/etc/nftables.conf` syntax via `nft -c -f /etc/nftables.conf` without applying.".into(),
            action_kind: "firewall_reload".into(),
            snapshot_targets: vec!["/etc/nftables.conf".into()],
            rollback_supported: true,
            rollback_summary: "Restore snapshotted /etc/nftables.conf and reload nftables.".into(),
        },
    ]
}

fn find_playbook(id: &str) -> Option<AiOpsPlaybook> {
    builtin_playbooks().into_iter().find(|p| p.id == id)
}

fn snapshot_base_dir() -> PathBuf {
    let storage = std::env::var("STORAGE_DIR").unwrap_or_else(|_| "storage".into());
    PathBuf::from(storage).join("playbook_snapshots")
}

fn is_valid_run_id(run_id: &str) -> bool {
    !run_id.is_empty()
        && run_id.len() <= 80
        && run_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Snapshot existing config targets to `<base_dir>/<run_id>/`.
pub async fn create_config_snapshot(
    base_dir: &Path,
    run_id: &str,
    targets: &[String],
) -> (Option<String>, Vec<SnapshotFileMeta>) {
    if targets.is_empty() {
        return (None, Vec::new());
    }
    let dir = base_dir.join(run_id);
    let mut saved = Vec::new();
    for (idx, target_path) in targets.iter().enumerate() {
        let src = Path::new(target_path);
        if let Ok(bytes) = tokio::fs::read(src).await {
            if tokio::fs::create_dir_all(&dir).await.is_ok() {
                let backup_name = format!("{idx}.bak");
                let dest = dir.join(&backup_name);
                if tokio::fs::write(&dest, &bytes).await.is_ok() {
                    saved.push(SnapshotFileMeta {
                        original_path: target_path.clone(),
                        backup_file: backup_name,
                    });
                }
            }
        }
    }
    if saved.is_empty() {
        return (None, saved);
    }
    let manifest_path = dir.join("manifest.json");
    if let Ok(json_str) = serde_json::to_string_pretty(&saved) {
        let _ = tokio::fs::write(&manifest_path, json_str).await;
    }
    (Some(dir.to_string_lossy().into_owned()), saved)
}

/// Restore config files recorded in `<base_dir>/<run_id>/manifest.json`.
pub async fn restore_config_snapshot(
    base_dir: &Path,
    run_id: &str,
) -> Result<Vec<String>, AppError> {
    if !is_valid_run_id(run_id) {
        return Err(AppError::BadRequest("Invalid playbook run ID".into()));
    }
    let dir = base_dir.join(run_id);
    let manifest_path = dir.join("manifest.json");
    let raw = tokio::fs::read_to_string(&manifest_path)
        .await
        .map_err(|_| AppError::NotFound("Snapshot manifest not found for this run".into()))?;
    let files: Vec<SnapshotFileMeta> = serde_json::from_str(&raw)
        .map_err(|e| AppError::Internal(format!("Corrupt snapshot manifest: {e}")))?;

    let mut restored = Vec::new();
    for item in files {
        if item.backup_file.contains('/') || item.backup_file.contains("..") {
            continue;
        }
        let backup_path = dir.join(&item.backup_file);
        let bytes = tokio::fs::read(&backup_path)
            .await
            .map_err(|e| AppError::Internal(format!("Failed reading snapshot file: {e}")))?;
        let dest = Path::new(&item.original_path);
        let tmp_name = format!(
            ".{}.panelku.restore",
            dest.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("cfg")
        );
        let tmp_path = dest.with_file_name(tmp_name);
        tokio::fs::write(&tmp_path, &bytes)
            .await
            .map_err(|e| AppError::Internal(format!("Failed writing restore temp file: {e}")))?;
        tokio::fs::rename(&tmp_path, dest)
            .await
            .map_err(|e| AppError::Internal(format!("Failed finalizing restored file: {e}")))?;
        restored.push(item.original_path);
    }
    Ok(restored)
}

async fn load_policy(db: &sqlx::SqlitePool) -> PlaybookPolicy {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(POLICY_SETTINGS_KEY)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn save_policy_db(db: &sqlx::SqlitePool, policy: &PlaybookPolicy) -> Result<(), AppError> {
    let payload = serde_json::to_string(policy)
        .map_err(|e| AppError::Internal(format!("Failed to serialize playbook policy: {e}")))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'aiops', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(POLICY_SETTINGS_KEY)
    .bind(&payload)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

async fn load_runs(db: &sqlx::SqlitePool) -> Vec<PlaybookRunRecord> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(RUNS_SETTINGS_KEY)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn save_runs(db: &sqlx::SqlitePool, runs: &[PlaybookRunRecord]) -> Result<(), AppError> {
    let payload = serde_json::to_string(runs)
        .map_err(|e| AppError::Internal(format!("Failed to serialize playbook runs: {e}")))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'aiops', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(RUNS_SETTINGS_KEY)
    .bind(&payload)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

async fn run_precheck(pb: &AiOpsPlaybook) -> (bool, Vec<String>, String) {
    let mut checks = Vec::new();
    match pb.action_kind.as_str() {
        "journal_vacuum" => {
            let out = run_safe_command("journalctl", &["--disk-usage"], 4000).await;
            let detail = if out.ok {
                out.stdout.trim().to_string()
            } else {
                format!("journalctl unavailable: {}", out.stderr.trim())
            };
            checks.push(format!("journalctl --disk-usage: {detail}"));
            (out.ok, checks, detail)
        }
        "tmp_cleanup" => {
            let mut found = Vec::new();
            if let Ok(mut rd) = tokio::fs::read_dir("/tmp").await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with("panelku_") {
                        found.push(name);
                    }
                }
            }
            let detail = if found.is_empty() {
                "No panelku_* temp entries found in /tmp.".to_string()
            } else {
                format!("Found {} candidate entries: {}", found.len(), found.join(", "))
            };
            checks.push(detail.clone());
            (true, checks, detail)
        }
        "nginx_reload" => {
            let out = run_safe_command("nginx", &["-t"], 6000).await;
            let combined = format!("{}{}", out.stdout, out.stderr).trim().to_string();
            checks.push(format!(
                "nginx -t: {}",
                if out.ok { "syntax ok" } else { "failed" }
            ));
            (out.ok, checks, combined)
        }
        "caddy_reload" => {
            let out =
                run_safe_command("caddy", &["validate", "--config", "/etc/caddy/Caddyfile"], 6000)
                    .await;
            let combined = format!("{}{}", out.stdout, out.stderr).trim().to_string();
            checks.push(format!(
                "caddy validate: {}",
                if out.ok { "valid" } else { "failed" }
            ));
            (out.ok, checks, combined)
        }
        "db_restart" => {
            let mut detected = Vec::new();
            for svc in ["postgresql", "mariadb", "mysql"] {
                let (unit, active, st) = panelku_core::distro::service_is_active(svc).await;
                if active || st == "inactive" {
                    detected.push(format!("{unit}: {st}"));
                }
            }
            let detail = if detected.is_empty() {
                "No database services detected.".to_string()
            } else {
                detected.join(" | ")
            };
            checks.push(detail.clone());
            (!detected.is_empty(), checks, detail)
        }
        "firewall_reload" => {
            let out = run_safe_command("nft", &["-c", "-f", "/etc/nftables.conf"], 5000).await;
            let combined = format!("{}{}", out.stdout, out.stderr).trim().to_string();
            checks.push(format!(
                "nft -c -f /etc/nftables.conf: {}",
                if out.ok { "ok" } else { "failed/unavailable" }
            ));
            (out.ok, checks, combined)
        }
        _ => (false, vec!["Unknown playbook action".into()], "Unsupported".into()),
    }
}

pub async fn list_playbooks(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let policy = load_policy(&ctx.db).await;
    let runs = load_runs(&ctx.db).await;
    Ok(ok(
        json!({
            "playbooks": builtin_playbooks(),
            "policy": policy,
            "runs": runs,
        }),
        "AI-Ops playbooks retrieved",
    ))
}

pub async fn get_playbook_policy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let policy = load_policy(&ctx.db).await;
    Ok(ok(policy, "AI-Ops playbook policy retrieved"))
}

pub async fn save_playbook_policy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PlaybookPolicy>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    save_policy_db(&ctx.db, &body).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "aiops.policy.update",
        "aiops",
        None,
        Some(serde_json::to_string(&body).unwrap_or_default()),
    );
    Ok(ok(body, "AI-Ops playbook policy saved"))
}

pub async fn dry_run_playbook(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let pb = find_playbook(&id)
        .ok_or_else(|| AppError::NotFound(format!("Playbook '{id}' not found")))?;
    let policy = load_policy(&ctx.db).await;
    let decision = evaluate_policy(&policy, pb.risk_level, false);
    let (precheck_ok, precheck_results, detail) = run_precheck(&pb).await;
    Ok(ok(
        json!({
            "playbook": pb,
            "dryRun": true,
            "precheckPassed": precheck_ok,
            "precheckResults": precheck_results,
            "policyDecision": decision,
            "detail": detail,
        }),
        "Playbook dry-run completed",
    ))
}

pub async fn execute_playbook(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<ExecutePlaybookBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "execute")?;
    let pb = find_playbook(&id)
        .ok_or_else(|| AppError::NotFound(format!("Playbook '{id}' not found")))?;
    let payload = body.map(|Json(b)| b).unwrap_or_default();
    let admin_approved = payload.admin_approved.unwrap_or(false);
    let policy = load_policy(&ctx.db).await;
    let decision = evaluate_policy(&policy, pb.risk_level, admin_approved);

    if decision == PolicyDecision::RequireApproval {
        return Err(AppError::Forbidden(format!(
            "Playbook '{}' ({:?} risk) requires explicit admin approval under current policy.",
            pb.name, pb.risk_level
        )));
    }

    let run_id = format!("pb_{}", uuid::Uuid::new_v4().simple());
    let (precheck_ok, precheck_results, precheck_detail) = run_precheck(&pb).await;
    if !precheck_ok {
        return Err(AppError::BadRequest(format!(
            "Playbook precheck failed: {precheck_detail}"
        )));
    }

    let (snapshot_dir, snapshot_files) = if policy.auto_snapshot_before_exec {
        create_config_snapshot(&snapshot_base_dir(), &run_id, &pb.snapshot_targets).await
    } else {
        (None, Vec::new())
    };

    let (exec_ok, output) = match pb.action_kind.as_str() {
        "journal_vacuum" => {
            let out = run_safe_command("journalctl", &["--vacuum-time=7d"], 15_000).await;
            (out.ok, format!("{}{}", out.stdout, out.stderr).trim().to_string())
        }
        "tmp_cleanup" => {
            let mut removed = Vec::new();
            let cutoff = std::time::Duration::from_secs(24 * 3600);
            if let Ok(mut rd) = tokio::fs::read_dir("/tmp").await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.starts_with("panelku_") {
                        continue;
                    }
                    let old_enough = entry
                        .metadata()
                        .await
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.elapsed().ok())
                        .map(|age| age >= cutoff)
                        .unwrap_or(false);
                    if old_enough {
                        let p = entry.path();
                        let res = if p.is_dir() {
                            tokio::fs::remove_dir_all(&p).await
                        } else {
                            tokio::fs::remove_file(&p).await
                        };
                        if res.is_ok() {
                            removed.push(name);
                        }
                    }
                }
            }
            (true, format!("Removed {} stale entries: {}", removed.len(), removed.join(", ")))
        }
        "nginx_reload" => {
            let out = panelku_core::distro::service_control("nginx", "reload").await;
            (out.ok, format!("{}{}", out.stdout, out.stderr).trim().to_string())
        }
        "caddy_reload" => {
            let out = panelku_core::distro::service_control("caddy", "reload").await;
            (out.ok, format!("{}{}", out.stdout, out.stderr).trim().to_string())
        }
        "db_restart" => {
            let mut restarted = Vec::new();
            let mut all_ok = true;
            for svc in ["postgresql", "mariadb", "mysql"] {
                let (_unit, active, _) = panelku_core::distro::service_is_active(svc).await;
                if active {
                    let out = panelku_core::distro::service_control(svc, "restart").await;
                    all_ok = all_ok && out.ok;
                    restarted.push(format!("{svc}: {}", if out.ok { "restarted" } else { "failed" }));
                }
            }
            (all_ok, restarted.join(", "))
        }
        "firewall_reload" => {
            let out = panelku_core::distro::service_control("nftables", "reload").await;
            (out.ok, format!("{}{}", out.stdout, out.stderr).trim().to_string())
        }
        _ => (false, "Unsupported playbook action".into()),
    };

    let record = PlaybookRunRecord {
        run_id: run_id.clone(),
        playbook_id: pb.id.clone(),
        playbook_name: pb.name.clone(),
        risk_level: pb.risk_level,
        policy_decision: decision,
        status: if exec_ok { "success".into() } else { "failed".into() },
        snapshot_dir,
        snapshot_files,
        precheck_results,
        output: output.clone(),
        rolled_back: false,
        executed_by: user.username.clone(),
        timestamp: chrono::Utc::now().to_rfc3339(),
    };

    let mut runs = load_runs(&ctx.db).await;
    runs.insert(0, record.clone());
    runs.truncate(MAX_RUN_HISTORY);
    let _ = save_runs(&ctx.db, &runs).await;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "aiops.playbook.execute",
        "aiops",
        Some(run_id),
        Some(json!({ "playbook": pb.id, "ok": exec_ok, "reason": payload.reason }).to_string()),
    );

    if exec_ok {
        Ok(ok(record, "Playbook executed successfully"))
    } else {
        Err(AppError::Internal(format!("Playbook execution failed: {output}")))
    }
}

pub async fn rollback_playbook_run(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    AxumPath(run_id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "execute")?;
    let restored = restore_config_snapshot(&snapshot_base_dir(), &run_id).await?;

    let mut runs = load_runs(&ctx.db).await;
    let mut playbook_id = String::new();
    for r in &mut runs {
        if r.run_id == run_id {
            r.rolled_back = true;
            r.status = "rolled_back".into();
            playbook_id = r.playbook_id.clone();
            break;
        }
    }
    let _ = save_runs(&ctx.db, &runs).await;

    // Gracefully reload associated service after restoring config
    match playbook_id.as_str() {
        "pb-nginx-reload-safe" => {
            let _ = panelku_core::distro::service_control("nginx", "reload").await;
        }
        "pb-caddy-reload-safe" => {
            let _ = panelku_core::distro::service_control("caddy", "reload").await;
        }
        "pb-firewall-reload-safe" => {
            let _ = panelku_core::distro::service_control("nftables", "reload").await;
        }
        _ => {}
    }

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "aiops.playbook.rollback",
        "aiops",
        Some(run_id.clone()),
        Some(json!({ "restoredFiles": restored }).to_string()),
    );

    Ok(ok(
        json!({ "runId": run_id, "restoredFiles": restored, "rolledBack": true }),
        "Playbook snapshot restored",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_engine_enforces_risk_tiers() {
        let mut policy = PlaybookPolicy::default();
        assert_eq!(evaluate_policy(&policy, RiskLevel::Low, false), PolicyDecision::AllowManual);
        assert_eq!(evaluate_policy(&policy, RiskLevel::Medium, false), PolicyDecision::RequireApproval);
        assert_eq!(evaluate_policy(&policy, RiskLevel::High, true), PolicyDecision::AllowManual);

        policy.autonomous_mode = true;
        assert_eq!(evaluate_policy(&policy, RiskLevel::Low, false), PolicyDecision::AllowAuto);
        assert_eq!(evaluate_policy(&policy, RiskLevel::Medium, false), PolicyDecision::RequireApproval);
    }

    #[test]
    fn catalog_ids_are_unique_and_complete() {
        let catalog = builtin_playbooks();
        assert!(catalog.len() >= 6);
        let mut seen = std::collections::HashSet::new();
        for pb in catalog {
            assert!(seen.insert(pb.id.clone()));
            assert!(!pb.prechecks.is_empty());
            assert!(!pb.dry_run_summary.is_empty());
        }
    }

    #[tokio::test]
    async fn snapshot_and_rollback_roundtrip() {
        let root = std::env::temp_dir().join(format!("panelku_pb_test_{}", uuid::Uuid::new_v4().simple()));
        let cfg_dir = root.join("cfg");
        let snap_dir = root.join("snaps");
        tokio::fs::create_dir_all(&cfg_dir).await.expect("mkdir cfg");
        let target_file = cfg_dir.join("sample.conf");
        tokio::fs::write(&target_file, b"original-config").await.expect("write orig");

        let targets = vec![target_file.to_string_lossy().into_owned()];
        let (dir_opt, meta) = create_config_snapshot(&snap_dir, "run_test_1", &targets).await;
        assert!(dir_opt.is_some());
        assert_eq!(meta.len(), 1);

        tokio::fs::write(&target_file, b"modified-config").await.expect("modify");
        let restored = restore_config_snapshot(&snap_dir, "run_test_1").await.expect("restore");
        assert_eq!(restored.len(), 1);
        let after = tokio::fs::read(&target_file).await.expect("read after");
        assert_eq!(after, b"original-config");

        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}
