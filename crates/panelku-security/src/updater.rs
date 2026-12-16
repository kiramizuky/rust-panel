use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct RunUpdateBody {
    pub target: Option<String>,
    pub method: Option<String>,
    pub branch: Option<String>,
    pub channel: Option<String>,
}

const REPO_DIR: &str = "/opt/panelku-rust";
const BACKUP_DIR: &str = "/var/backups/panelku-rust";

async fn detect_git_ssh_command() -> Option<String> {
    let mut candidates = vec![
        "/root/.ssh/id_ed25519".to_string(),
        "/root/.ssh/id_rsa".to_string(),
        "/root/.ssh/id_ecdsa".to_string(),
    ];
    if let Ok(mut rd) = tokio::fs::read_dir("/home").await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let base = entry.path().join(".ssh");
            for name in ["id_ed25519", "id_rsa", "id_ecdsa"] {
                candidates.push(base.join(name).to_string_lossy().into_owned());
            }
        }
    }
    for key in candidates {
        if tokio::fs::metadata(&key).await.is_ok() {
            return Some(format!(
                "ssh -i '{key}' -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new"
            ));
        }
    }
    None
}

async fn run_git_with_ssh(args: &[&str], timeout_ms: u64) -> panelku_core::guard::CommandOutput {
    if let Some(ssh_cmd) = detect_git_ssh_command().await {
        let joined = args
            .iter()
            .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ");
        let script = format!("export GIT_SSH_COMMAND=\"{ssh_cmd}\"; git {joined}");
        return run_safe_command("bash", &["-c", &script], timeout_ms).await;
    }
    run_safe_command("git", args, timeout_ms).await
}

async fn append_updater_history(db: &sqlx::SqlitePool, action: &str, status: &str, detail: &str) {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'updater_history'")
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    let mut history: Vec<Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    history.insert(
        0,
        json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "action": action,
            "version": env!("CARGO_PKG_VERSION"),
            "status": status,
            "detail": detail,
        }),
    );
    history.truncate(50);
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'updater_history', ?2, 'json', 'updater', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(serde_json::to_string(&history).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(db)
    .await;
}

pub async fn get_version(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let branch = run_safe_command("git", &["-C", REPO_DIR, "rev-parse", "--abbrev-ref", "HEAD"], 3000).await;
    let commit = run_safe_command("git", &["-C", REPO_DIR, "rev-parse", "--short", "HEAD"], 3000).await;
    Ok(ok(
        json!({
            "current": env!("CARGO_PKG_VERSION"),
            "panelVersion": env!("CARGO_PKG_VERSION"),
            "branch": if branch.ok { branch.stdout.trim() } else { "main" },
            "commit": if commit.ok { commit.stdout.trim() } else { "" },
            "engine": "rust-axum",
        }),
        "Version retrieved",
    ))
}

pub async fn check_updates(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let _ = run_git_with_ssh(&["-C", REPO_DIR, "fetch", "origin", "--quiet"], 10_000).await;
    let behind = run_safe_command("git", &["-C", REPO_DIR, "rev-list", "--count", "HEAD..@{u}"], 4000).await;
    let commits_behind: usize = behind.stdout.trim().parse().unwrap_or(0);
    let remote_sha = run_safe_command("git", &["-C", REPO_DIR, "rev-parse", "--short", "@{u}"], 3000).await;

    Ok(ok(
        json!({
            "current": env!("CARGO_PKG_VERSION"),
            "latest": if commits_behind > 0 && remote_sha.ok {
                format!("{} (+{} commits)", env!("CARGO_PKG_VERSION"), commits_behind)
            } else {
                env!("CARGO_PKG_VERSION").to_string()
            },
            "hasUpdate": commits_behind > 0,
            "commitsBehind": commits_behind,
            "panelVersion": env!("CARGO_PKG_VERSION"),
            "engine": "rust-axum",
        }),
        "Update check completed",
    ))
}

pub async fn get_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'updater_last_job_id'")
            .fetch_optional(&ctx.db)
            .await
            .unwrap_or(None);

    if let Some((Some(job_id),)) = row {
        if let Some(proc) = ctx.processes.get(&job_id) {
            let log_text: String = proc
                .logs
                .iter()
                .map(|l| l.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            return Ok(ok(
                json!({
                    "id": proc.id,
                    "status": proc.status,
                    "running": proc.status == "running",
                    "log": log_text,
                    "progress": proc.progress,
                }),
                "Updater status retrieved",
            ));
        }
    }

    Ok(ok(
        json!({ "id": null, "status": "idle", "running": false, "log": "" }),
        "Updater idle",
    ))
}

pub async fn run_update(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<RunUpdateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;

    let guard = ctx
        .locks
        .try_acquire_owned("system_updater")
        .map_err(AppError::Conflict)?;

    let branch = body
        .branch
        .as_deref()
        .map(str::trim)
        .filter(|b| !b.is_empty() && b.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.')))
        .unwrap_or("main")
        .to_string();

    let ssh_export = detect_git_ssh_command()
        .await
        .map(|s| format!("export GIT_SSH_COMMAND=\"{s}\"; "))
        .unwrap_or_default();
    let path_export = "export PATH=\"/root/.cargo/bin:${HOME:-/root}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH\"; if [ -f /root/.cargo/env ]; then . /root/.cargo/env; fi; ";
    let cmd = if std::path::Path::new("/opt/panelku-rust/install.sh").exists() {
        format!(
            "{path_export}{ssh_export}bash /opt/panelku-rust/install.sh update --branch {branch}"
        )
    } else {
        format!(
            "{path_export}{ssh_export}cd {REPO_DIR} && git fetch origin {branch} && git reset --hard origin/{branch} && cargo build --release --workspace && cp -f target/release/panelku-server /opt/panelku-rust/bin/panelku-server.new && chmod +x /opt/panelku-rust/bin/panelku-server.new && mv -f /opt/panelku-rust/bin/panelku-server.new /opt/panelku-rust/bin/panelku-server && systemctl restart panelku-rust"
        )
    };

    let process_id = ctx
        .processes
        .spawn_command("PanelKu Rust Update", "bash", vec!["-c".into(), cmd], Some(guard))
        .await;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'updater_last_job_id', ?2, 'string', 'updater', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&process_id)
    .bind(&now)
    .execute(&ctx.db)
    .await;

    append_updater_history(&ctx.db, "update", "started", &format!("Branch: {branch}")).await;

    Ok(ok(
        json!({ "jobId": process_id, "processId": process_id }),
        "Update job started",
    ))
}

pub async fn dry_run_update(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let fetch = run_git_with_ssh(&["-C", REPO_DIR, "fetch", "origin"], 10_000).await;
    let log_out = run_safe_command("git", &["-C", REPO_DIR, "log", "HEAD..@{u}", "--oneline"], 5000).await;
    let status = run_safe_command("git", &["-C", REPO_DIR, "status", "-sb"], 5000).await;
    let log = format!(
        "=== Git Fetch ===\n{}{}\n=== Status ===\n{}\n=== Pending Commits ===\n{}",
        fetch.stdout,
        fetch.stderr,
        status.stdout,
        if log_out.stdout.trim().is_empty() { "Already up to date." } else { log_out.stdout.trim() }
    );
    Ok(ok(json!({ "log": log }), "Dry run completed"))
}

pub async fn get_diff(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let out = run_safe_command("git", &["-C", REPO_DIR, "diff", "HEAD..@{u}", "--stat"], 8000).await;
    let diff = if out.stdout.trim().is_empty() {
        "No pending file differences between HEAD and upstream.".to_string()
    } else {
        out.stdout
    };
    Ok(ok(json!({ "diff": diff }), "Diff retrieved"))
}

pub async fn get_changelog(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let out = run_safe_command(
        "git",
        &["-C", REPO_DIR, "log", "-n", "30", "--pretty=format:%h|%ad|%an|%s", "--date=short"],
        5000,
    )
    .await;
    let entries: Vec<Value> = out
        .stdout
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.splitn(4, '|').collect();
            if parts.len() == 4 {
                Some(json!({
                    "hash": parts[0],
                    "date": parts[1],
                    "author": parts[2],
                    "message": parts[3],
                }))
            } else {
                None
            }
        })
        .collect();
    Ok(ok(json!({ "entries": entries }), "Changelog retrieved"))
}

pub async fn get_health(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let db_ok = sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&ctx.db)
        .await
        .is_ok();
    let svc = run_safe_command("systemctl", &["is-active", "panelku-rust"], 3000).await;
    let mut cargo = run_safe_command("cargo", &["--version"], 3000).await;
    if !cargo.ok {
        cargo = run_safe_command("/root/.cargo/bin/cargo", &["--version"], 3000).await;
    }
    let checks = vec![
        json!({ "name": "SQLite Database", "status": if db_ok { "ok" } else { "error" }, "detail": if db_ok { "Connected" } else { "Error" } }),
        json!({ "name": "Systemd Service", "status": if svc.ok && svc.stdout.trim() == "active" { "ok" } else { "warn" }, "detail": svc.stdout.trim() }),
        json!({ "name": "Rust Toolchain", "status": if cargo.ok { "ok" } else { "warn" }, "detail": cargo.stdout.trim() }),
    ];
    Ok(ok(
        json!({ "healthy": db_ok, "checks": checks }),
        "Health check completed",
    ))
}

pub async fn rebuild_native(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;
    Ok(ok(
        json!({ "success": true, "log": "PanelKu Rust engine is statically compiled; no Node.js native C++ rebuild required." }),
        "Native check completed",
    ))
}

pub async fn get_history(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'updater_history'")
            .fetch_optional(&ctx.db)
            .await?;
    let history: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!([]));
    Ok(ok(history, "Update history retrieved"))
}

pub async fn clear_history(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;
    sqlx::query("DELETE FROM settings WHERE key = 'updater_history'")
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "cleared": true }), "Update history cleared"))
}

pub async fn list_backups(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let _ = tokio::fs::create_dir_all(BACKUP_DIR).await;
    let mut backups = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(BACKUP_DIR).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            if let Ok(meta) = entry.metadata().await {
                if meta.is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let created = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .and_then(|d| chrono::DateTime::<chrono::Utc>::from_timestamp(d.as_secs() as i64, 0))
                        .map(|dt| dt.to_rfc3339())
                        .unwrap_or_default();
                    backups.push(json!({ "name": name, "size": meta.len(), "created": created }));
                }
            }
        }
    }
    backups.sort_by(|a, b| b["created"].as_str().unwrap_or("").cmp(a["created"].as_str().unwrap_or("")));
    Ok(ok(backups, "Updater backups retrieved"))
}

pub async fn create_backup(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;
    tokio::fs::create_dir_all(BACKUP_DIR)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let fname = format!("panelku-backup-{ts}.tar.gz");
    let dest = format!("{BACKUP_DIR}/{fname}");
    let out = run_safe_command(
        "tar",
        &["-czf", &dest, "-C", REPO_DIR, "bin", "data"],
        30_000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(format!("Backup failed: {}", out.stderr)));
    }
    append_updater_history(&ctx.db, "backup", "success", &fname).await;
    Ok(ok(json!({ "name": fname }), "Backup created"))
}

#[derive(Deserialize)]
pub struct RollbackBody {
    pub backup: Option<String>,
    pub commit: Option<String>,
}

pub async fn rollback_update(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<RollbackBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;
    let log = if let Some(ref b) = body.backup {
        let safe = b.trim();
        if safe.is_empty() || safe.contains("..") || safe.contains('/') {
            return Err(AppError::BadRequest("Invalid backup filename".into()));
        }
        let path = format!("{BACKUP_DIR}/{safe}");
        let out = run_safe_command("tar", &["-xzf", &path, "-C", REPO_DIR], 30_000).await;
        if !out.ok {
            return Err(AppError::Internal(out.stderr));
        }
        format!("Restored from {safe}")
    } else if let Some(ref c) = body.commit {
        let safe = c.trim();
        if safe.is_empty() || !safe.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(AppError::BadRequest("Invalid commit hash".into()));
        }
        let out = run_safe_command("git", &["-C", REPO_DIR, "reset", "--hard", safe], 10_000).await;
        if !out.ok {
            return Err(AppError::Internal(out.stderr));
        }
        format!("Reset repository to commit {safe}")
    } else {
        return Err(AppError::BadRequest("Specify backup or commit to rollback".into()));
    };

    append_updater_history(&ctx.db, "rollback", "success", &log).await;
    tokio::spawn(async {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        let _ = run_safe_command("systemctl", &["restart", "panelku-rust"], 5000).await;
    });

    Ok(ok(json!({ "success": true, "log": log }), "Rollback completed"))
}

pub async fn get_schedule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'updater_schedule'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "enabled": false, "frequency": "daily", "time": "03:00", "channel": "stable" }));
    Ok(ok(cfg, "Updater schedule retrieved"))
}

pub async fn save_schedule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'updater_schedule', ?2, 'json', 'updater', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(body.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "saved": true }), "Updater schedule saved"))
}
