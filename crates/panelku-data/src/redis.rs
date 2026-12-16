use axum::{
    extract::{Query, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::DataCtx;

#[derive(Deserialize)]
pub struct RedisActionBody {
    pub action: String,
}

#[derive(Deserialize)]
pub struct RedisKeysQuery {
    pub pattern: Option<String>,
}

#[derive(Deserialize)]
pub struct RedisFlushBody {
    pub all: Option<bool>,
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;

    let installed = run_safe_command("which", &["redis-server"], 3000).await.ok;
    if !installed {
        return Ok(ok(
            json!({ "installed": false, "running": false }),
            "Redis tidak terpasang",
        ));
    }

    let svc = run_safe_command("systemctl", &["is-active", "redis-server"], 3000).await;
    let svc_alt = run_safe_command("systemctl", &["is-active", "redis"], 3000).await;
    let running = (svc.ok && svc.stdout.trim() == "active")
        || (svc_alt.ok && svc_alt.stdout.trim() == "active");
    let ping = run_safe_command("redis-cli", &["PING"], 3000).await;

    Ok(ok(
        json!({
            "installed": true,
            "running": running || ping.stdout.trim() == "PONG",
            "ping": ping.stdout.trim(),
        }),
        "Status Redis berhasil diambil",
    ))
}

pub async fn service_action(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<RedisActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;

    if !matches!(body.action.as_str(), "start" | "stop" | "restart") {
        return Err(AppError::BadRequest("Aksi Redis tidak valid".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire("redis_service")
        .map_err(AppError::Conflict)?;

    let mut out = run_safe_command("systemctl", &[&body.action, "redis-server"], 15_000).await;
    if !out.ok {
        out = run_safe_command("systemctl", &[&body.action, "redis"], 15_000).await;
    }

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal {} Redis: {}",
            body.action, out.stderr
        )));
    }

    Ok(ok(
        json!({ "action": body.action, "status": "ok" }),
        format!("Redis berhasil di-{}", body.action),
    ))
}

pub async fn get_info(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;

    let out = run_safe_command("redis-cli", &["INFO"], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal mengambil info Redis: {}",
            out.stderr
        )));
    }

    let mut parsed = serde_json::Map::new();
    for line in out.stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            parsed.insert(k.to_string(), Value::String(v.to_string()));
        }
    }

    Ok(ok(
        json!({ "info": parsed }),
        "Informasi Redis berhasil diambil",
    ))
}

pub async fn list_keys(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    Query(q): Query<RedisKeysQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;

    let pattern = q.pattern.as_deref().unwrap_or("*");
    if pattern.len() > 128 {
        return Err(AppError::BadRequest("Pola kunci terlalu panjang".into()));
    }

    let out = run_safe_command("redis-cli", &["--scan", "--pattern", pattern], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal memindai kunci Redis: {}",
            out.stderr
        )));
    }

    let keys: Vec<String> = out
        .stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .take(200)
        .collect();

    Ok(ok(
        json!({ "pattern": pattern, "count": keys.len(), "keys": keys }),
        "Daftar kunci Redis berhasil diambil",
    ))
}

pub async fn flush_db(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    Json(body): Json<RedisFlushBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;

    let cmd = if body.all.unwrap_or(false) {
        "FLUSHALL"
    } else {
        "FLUSHDB"
    };
    let out = run_safe_command("redis-cli", &[cmd], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal membersihkan Redis: {}",
            out.stderr
        )));
    }

    Ok(ok(
        json!({ "command": cmd, "result": out.stdout.trim() }),
        format!("Redis {cmd} berhasil dijalankan"),
    ))
}

pub async fn bgsave(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let out = run_safe_command("redis-cli", &["BGSAVE"], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "result": out.stdout.trim() }), "Redis BGSAVE triggered"))
}

pub async fn save_sync(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let out = run_safe_command("redis-cli", &["SAVE"], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "result": out.stdout.trim() }), "Redis SAVE completed"))
}

pub async fn get_clients(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let out = run_safe_command("redis-cli", &["CLIENT", "LIST"], 5000).await;
    Ok(ok(json!({ "clients": out.stdout }), "Redis clients retrieved"))
}

pub async fn get_slowlog(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let out = run_safe_command("redis-cli", &["SLOWLOG", "GET", "20"], 5000).await;
    Ok(ok(json!({ "slowlog": out.stdout }), "Redis slowlog retrieved"))
}
