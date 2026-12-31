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
    #[serde(alias = "match")]
    pub pattern: Option<String>,
    pub db: Option<u8>,
    pub count: Option<usize>,
}

#[derive(Deserialize)]
pub struct RedisFlushBody {
    pub all: Option<bool>,
    pub db: Option<u8>,
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;

    let installed = run_safe_command("which", &["redis-server"], 3000).await.ok
        || run_safe_command("which", &["redis-cli"], 3000).await.ok;
    if !installed {
        return Ok(ok(
            json!({ "installed": false, "running": false }),
            "Redis tidak terpasang",
        ));
    }

    let (_unit, running, _state) = panelku_core::distro::service_is_active("redis").await;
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

    let out = panelku_core::distro::service_control("redis", &body.action).await;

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

    let mut keyspace = Vec::new();
    let mut keys: Vec<&String> = parsed
        .keys()
        .filter(|k| k.starts_with("db") && k[2..].chars().all(|c| c.is_ascii_digit()) && k.len() > 2)
        .collect();
    keys.sort();
    for k in keys {
        let v = parsed.get(k).and_then(|x| x.as_str()).unwrap_or("");
        let mut ks_keys = 0u64;
        let mut ks_expires = 0u64;
        for part in v.split(',') {
            if let Some(val) = part.strip_prefix("keys=") {
                ks_keys = val.parse().unwrap_or(0);
            } else if let Some(val) = part.strip_prefix("expires=") {
                ks_expires = val.parse().unwrap_or(0);
            }
        }
        keyspace.push(json!({ "db": k, "keys": ks_keys, "expires": ks_expires }));
    }

    Ok(ok(
        json!({
            "connected": true,
            "installed": installed,
            "version": get_s("redis_version"),
            "usedMemoryHuman": get_s("used_memory_human"),
            "usedMemoryPeakHuman": get_s("used_memory_peak_human"),
            "memFragmentationRatio": get_s("mem_fragmentation_ratio"),
            "usedCpuSys": get_s("used_cpu_sys"),
            "usedCpuUser": get_s("used_cpu_user"),
            "connectedClients": get_s("connected_clients"),
            "instantaneousOpsPerSec": get_s("instantaneous_ops_per_sec"),
            "hitRatio": hit_ratio,
            "uptimeInSeconds": get_s("uptime_in_seconds").parse::<u64>().unwrap_or(0),
            "role": get_s("role"),
            "connectedSlaves": get_s("connected_slaves"),
            "persistence": {
                "rdbEnabled": !get_s("rdb_bgsave_in_progress").is_empty(),
                "loading": get_s("loading") == "1",
                "rdbLastSave": get_s("rdb_last_save_time").parse::<u64>().unwrap_or(0),
                "rdbLastBgsaveStatus": get_s("rdb_last_bgsave_status"),
                "aofEnabled": get_s("aof_enabled") == "1",
            },
            "keyspace": keyspace,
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
    let db_idx = q.db.unwrap_or(0);
    let db_str = db_idx.to_string();
    let max_keys = q.count.unwrap_or(100).clamp(1, 500);

    let out = run_safe_command(
        "redis-cli",
        &["-n", &db_str, "--scan", "--pattern", pattern],
        5000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal memindai kunci Redis: {}",
            out.stderr
        )));
    }

    let raw_keys: Vec<String> = out
        .stdout
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .take(max_keys)
        .collect();

    let mut keys = Vec::with_capacity(raw_keys.len());
    for k in raw_keys {
        let t_out = run_safe_command("redis-cli", &["-n", &db_str, "TYPE", &k], 2000).await;
        let ttl_out = run_safe_command("redis-cli", &["-n", &db_str, "TTL", &k], 2000).await;
        keys.push(json!({
            "key": k,
            "type": t_out.stdout.trim(),
            "ttl": ttl_out.stdout.trim().parse::<i64>().unwrap_or(-1),
        }));
    }

    Ok(ok(
        json!({ "db": db_idx, "pattern": pattern, "count": keys.len(), "keys": keys }),
        "Daftar kunci Redis berhasil diambil",
    ))
}

pub async fn flush_db(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;

    let b: Option<RedisFlushBody> = if raw_body.is_empty() {
        None
    } else {
        serde_json::from_slice(&raw_body).ok()
    };
    let is_all = b.as_ref().and_then(|x| x.all).unwrap_or(false);
    let cmd = if is_all { "FLUSHALL" } else { "FLUSHDB" };
    let db_str = b.and_then(|x| x.db).unwrap_or(0).to_string();
    let out = if is_all {
        run_safe_command("redis-cli", &[cmd], 5000).await
    } else {
        run_safe_command("redis-cli", &["-n", &db_str, cmd], 5000).await
    };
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

pub async fn flush_all(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let out = run_safe_command("redis-cli", &["FLUSHALL"], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal membersihkan Redis: {}",
            out.stderr
        )));
    }
    Ok(ok(
        json!({ "command": "FLUSHALL", "result": out.stdout.trim() }),
        "Redis FLUSHALL berhasil dijalankan",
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
    let clients: Vec<Value> = out
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let mut map = serde_json::Map::new();
            for kv in line.split_whitespace() {
                if let Some((k, v)) = kv.split_once('=') {
                    map.insert(k.to_string(), Value::String(v.to_string()));
                }
            }
            json!({
                "id": map.get("id").cloned().unwrap_or_else(|| json!("")),
                "addr": map.get("addr").cloned().unwrap_or_else(|| json!("")),
                "name": map.get("name").cloned().unwrap_or_else(|| json!("")),
                "age": map.get("age").cloned().unwrap_or_else(|| json!("0")),
                "idle": map.get("idle").cloned().unwrap_or_else(|| json!("0")),
                "flags": map.get("flags").cloned().unwrap_or_else(|| json!("")),
                "db": map.get("db").cloned().unwrap_or_else(|| json!("0")),
                "cmd": map.get("cmd").cloned().unwrap_or_else(|| json!("")),
            })
        })
        .collect();
    Ok(ok(
        json!({ "clients": clients, "raw": out.stdout }),
        "Redis clients retrieved",
    ))
}

pub async fn get_slowlog(
    user: AuthUser,
    Query(q): Query<RedisKeysQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let count = q.count.unwrap_or(20).clamp(1, 200).to_string();
    let out = run_safe_command("redis-cli", &["--raw", "SLOWLOG", "GET", &count], 5000).await;
    let mut entries: Vec<Value> = Vec::new();
    let lines: Vec<&str> = out.stdout.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let mut i = 0usize;
    while i + 3 < lines.len() {
        let id = lines[i].parse::<u64>();
        let ts = lines[i + 1].parse::<i64>();
        let dur = lines[i + 2].parse::<u64>();
        if let (Ok(id_v), Ok(ts_v), Ok(dur_v)) = (id, ts, dur) {
            let cmd = lines[i + 3].to_string();
            entries.push(json!({
                "id": id_v,
                "timestamp": ts_v,
                "durationUs": dur_v,
                "command": cmd,
                "clientAddr": "",
            }));
            i += 4;
        } else {
            i += 1;
        }
    }
    Ok(ok(
        json!({ "entries": entries, "slowlog": out.stdout }),
        "Redis slowlog retrieved",
    ))
}

pub async fn get_key(
    user: AuthUser,
    axum::extract::Path(key): axum::extract::Path<String>,
    Query(q): Query<RedisKeysQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let db_str = q.db.unwrap_or(0).to_string();
    let key_type = run_safe_command("redis-cli", &["-n", &db_str, "TYPE", &key], 3000).await;
    let ktype = key_type.stdout.trim();
    let ttl = run_safe_command("redis-cli", &["-n", &db_str, "TTL", &key], 3000).await;
    let val = match ktype {
        "hash" => run_safe_command("redis-cli", &["-n", &db_str, "HGETALL", &key], 3000).await,
        "list" => run_safe_command("redis-cli", &["-n", &db_str, "LRANGE", &key, "0", "-1"], 3000).await,
        "set" => run_safe_command("redis-cli", &["-n", &db_str, "SMEMBERS", &key], 3000).await,
        "zset" => run_safe_command("redis-cli", &["-n", &db_str, "ZRANGE", &key, "0", "-1", "WITHSCORES"], 3000).await,
        _ => run_safe_command("redis-cli", &["-n", &db_str, "GET", &key], 3000).await,
    };
    Ok(ok(
        json!({
            "key": key,
            "type": ktype,
            "ttl": ttl.stdout.trim().parse::<i64>().unwrap_or(-1),
            "value": val.stdout.trim(),
        }),
        "Redis key retrieved",
    ))
}

pub async fn delete_key(
    user: AuthUser,
    axum::extract::Path(key): axum::extract::Path<String>,
    Query(q): Query<RedisKeysQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let db_str = q.db.unwrap_or(0).to_string();
    let out = run_safe_command("redis-cli", &["-n", &db_str, "DEL", &key], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "key": key, "deleted": true }), "Redis key deleted"))
}

#[derive(Deserialize)]
pub struct SetTtlBody {
    #[serde(alias = "seconds")]
    pub ttl: i64,
    pub db: Option<u8>,
}

pub async fn set_key_ttl(
    user: AuthUser,
    axum::extract::Path(key): axum::extract::Path<String>,
    Json(body): Json<SetTtlBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "manage")?;
    let db_str = body.db.unwrap_or(0).to_string();
    let ttl_str = body.ttl.to_string();
    let out = if body.ttl <= 0 {
        run_safe_command("redis-cli", &["-n", &db_str, "PERSIST", &key], 3000).await
    } else {
        run_safe_command("redis-cli", &["-n", &db_str, "EXPIRE", &key, &ttl_str], 3000).await
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "key": key, "ttl": body.ttl }), "Redis key TTL updated"))
}

pub async fn get_config(
    user: AuthUser,
    Query(q): Query<RedisKeysQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("redis", "read")?;
    let pattern = q.pattern.as_deref().unwrap_or("*");
    let out = run_safe_command("redis-cli", &["--raw", "CONFIG", "GET", pattern], 5000).await;
    let lines: Vec<&str> = out.stdout.lines().collect();
    let mut configs = Vec::new();
    let mut i = 0usize;
    while i + 1 < lines.len() {
        configs.push(json!({ "key": lines[i].trim(), "value": lines[i + 1].trim() }));
        i += 2;
    }
    Ok(ok(
        json!({ "configs": configs, "raw": out.stdout }),
        "Redis config retrieved",
    ))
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
