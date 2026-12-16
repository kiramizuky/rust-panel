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

pub async fn install_redis(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let guard = ctx
        .locks
        .try_acquire_owned("redis:install")
        .map_err(AppError::Conflict)?;
    let install_cmd = panelku_core::distro::pkg_install_cmd("redis").await;
    let svc_name = panelku_core::distro::resolve_service_name("redis").await;
    let full_cmd = format!("{install_cmd} && (systemctl enable --now {svc_name} || rc-service {svc_name} start || true)");
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Redis Server",
            "bash",
            vec!["-c".into(), full_cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Redis installation started"))
}

pub async fn get_info(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;

    let installed = run_safe_command("which", &["redis-server"], 3000).await.ok;
    let out = run_safe_command("redis-cli", &["INFO"], 5000).await;
    if !out.ok {
        return Ok(ok(
            json!({
                "connected": false,
                "installed": installed,
            }),
            "Redis tidak terhubung",
        ));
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

    let get_s = |k: &str| parsed.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
    let hits: f64 = get_s("keyspace_hits").parse().unwrap_or(0.0);
    let misses: f64 = get_s("keyspace_misses").parse().unwrap_or(0.0);
    let hit_ratio = if hits + misses > 0.0 {
        format!("{:.1}", (hits / (hits + misses)) * 100.0)
    } else {
        "0".to_string()
    };

    Ok(ok(
        json!({
            "connected": true,
            "installed": installed,
            "version": get_s("redis_version"),
            "usedMemoryHuman": get_s("used_memory_human"),
            "connectedClients": get_s("connected_clients"),
            "instantaneousOpsPerSec": get_s("instantaneous_ops_per_sec"),
            "hitRatio": hit_ratio,
            "uptimeInSeconds": get_s("uptime_in_seconds").parse::<u64>().unwrap_or(0),
            "role": get_s("role"),
            "connectedSlaves": get_s("connected_slaves"),
            "serverInfo": {
                "mode": get_s("redis_mode"),
                "tcpPort": get_s("tcp_port"),
                "os": get_s("os"),
            },
            "info": parsed,
        }),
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

pub async fn get_key(
    user: AuthUser,
    axum::extract::Path(key): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let key_type = run_safe_command("redis-cli", &["TYPE", &key], 3000).await;
    let ttl = run_safe_command("redis-cli", &["TTL", &key], 3000).await;
    let val = run_safe_command("redis-cli", &["GET", &key], 3000).await;
    Ok(ok(
        json!({
            "key": key,
            "type": key_type.stdout.trim(),
            "ttl": ttl.stdout.trim().parse::<i64>().unwrap_or(-1),
            "value": val.stdout.trim(),
        }),
        "Redis key retrieved",
    ))
}

pub async fn delete_key(
    user: AuthUser,
    axum::extract::Path(key): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let out = run_safe_command("redis-cli", &["DEL", &key], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "key": key, "deleted": true }), "Redis key deleted"))
}

#[derive(Deserialize)]
pub struct SetTtlBody {
    pub ttl: i64,
}

pub async fn set_key_ttl(
    user: AuthUser,
    axum::extract::Path(key): axum::extract::Path<String>,
    Json(body): Json<SetTtlBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let ttl_str = body.ttl.to_string();
    let out = if body.ttl <= 0 {
        run_safe_command("redis-cli", &["PERSIST", &key], 3000).await
    } else {
        run_safe_command("redis-cli", &["EXPIRE", &key, &ttl_str], 3000).await
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "key": key, "ttl": body.ttl }), "Redis key TTL updated"))
}

pub async fn get_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let out = run_safe_command("redis-cli", &["CONFIG", "GET", "*"], 5000).await;
    Ok(ok(json!({ "raw": out.stdout }), "Redis config retrieved"))
}

#[derive(Deserialize)]
pub struct SaveRedisConfigBody {
    pub key: String,
    pub value: String,
}

pub async fn save_config(
    user: AuthUser,
    Json(body): Json<SaveRedisConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let k = body.key.trim();
    if k.is_empty() || k.contains(char::is_whitespace) {
        return Err(AppError::BadRequest("Invalid Redis config key".into()));
    }
    let out = run_safe_command("redis-cli", &["CONFIG", "SET", k, body.value.trim()], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = run_safe_command("redis-cli", &["CONFIG", "REWRITE"], 5000).await;
    Ok(ok(json!({ "key": k, "saved": true }), "Redis config updated"))
}

#[derive(Deserialize)]
pub struct KillClientBody {
    pub addr: String,
}

pub async fn kill_client(
    user: AuthUser,
    Json(body): Json<KillClientBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let out = run_safe_command("redis-cli", &["CLIENT", "KILL", body.addr.trim()], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "killed": true }), "Redis client disconnected"))
}
