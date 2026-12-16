use std::collections::HashMap;

use axum::{
    extract::{Path, State},
    http::HeaderMap,
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddClusterNodeBody {
    pub name: String,
    pub ip_address: String,
    pub port: Option<i64>,
    pub api_key: String,
}

async fn load_node_meta_map(db: &sqlx::SqlitePool) -> HashMap<String, Value> {
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT key, value FROM settings WHERE key LIKE 'cluster_node_meta_%'")
            .fetch_all(db)
            .await
            .unwrap_or_default();
    let mut map = HashMap::new();
    for (k, v_opt) in rows {
        let node_id = k.trim_start_matches("cluster_node_meta_").to_string();
        let meta = v_opt
            .as_deref()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .unwrap_or_else(|| json!({}));
        map.insert(node_id, meta);
    }
    map
}

async fn load_node_meta(db: &sqlx::SqlitePool, node_id: &str) -> Value {
    let key = format!("cluster_node_meta_{node_id}");
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}))
}

async fn save_node_meta(db: &sqlx::SqlitePool, node_id: &str, meta: &Value) -> Result<(), AppError> {
    let key = format!("cluster_node_meta_{node_id}");
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'cluster', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&key)
    .bind(meta.to_string())
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

fn const_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn list_nodes(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;

    let rows: Vec<(String, String, String, i64, String, String, String)> = sqlx::query_as(
        "SELECT id, name, ip_address, port, status, created_at, updated_at FROM cluster_nodes ORDER BY name ASC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let meta_map = load_node_meta_map(&ctx.db).await;

    let nodes: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, ip_address, port, status, created_at, updated_at)| {
            let meta = meta_map.get(&id).cloned().unwrap_or_else(|| json!({}));
            json!({
                "id": id,
                "name": name,
                "ipAddress": ip_address,
                "port": port,
                "status": status,
                "role": meta.get("role").and_then(|v| v.as_str()).unwrap_or("worker"),
                "tags": meta.get("tags").cloned().unwrap_or_else(|| json!([])),
                "lastHeartbeatAt": meta.get("lastHeartbeatAt").cloned().unwrap_or(Value::Null),
                "lastMetrics": meta.get("lastMetrics").cloned().unwrap_or(Value::Null),
                "certRotatedAt": meta.get("certRotatedAt").cloned().unwrap_or(Value::Null),
                "createdAt": created_at,
                "updatedAt": updated_at,
            })
        })
        .collect();

    Ok(ok(nodes, "Daftar node cluster berhasil diambil"))
}

pub async fn add_node(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddClusterNodeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    if body.name.trim().is_empty()
        || body.ip_address.trim().is_empty()
        || body.api_key.trim().is_empty()
    {
        return Err(AppError::BadRequest(
            "Nama node, IP address, dan API key wajib diisi".into(),
        ));
    }

    let encrypted_key = ctx.vault.encrypt(body.api_key.trim())?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let port = body.port.unwrap_or(23456);

    sqlx::query(
        "INSERT INTO cluster_nodes (id, name, ip_address, port, api_key, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?6)",
    )
    .bind(&id)
    .bind(body.name.trim())
    .bind(body.ip_address.trim())
    .bind(port)
    .bind(&encrypted_key)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({
            "id": id,
            "name": body.name.trim(),
            "ipAddress": body.ip_address.trim(),
            "port": port,
            "mtlsRequired": true,
        }),
        "Node cluster berhasil ditambahkan dengan API key terenkripsi",
    ))
}

pub async fn remove_node(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    sqlx::query("DELETE FROM cluster_nodes WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "removed": true }),
        "Node cluster berhasil dihapus",
    ))
}

pub async fn get_mtls_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;

    let ca_path = ctx.storage_dir.join("certs").join("ca.crt");
    let ca_exists = tokio::fs::try_exists(&ca_path).await.unwrap_or(false);

    Ok(ok(
        json!({
            "mtlsEnabled": ca_exists,
            "caPath": ca_path.to_string_lossy(),
            "rejectUnauthorized": true,
        }),
        "Status Zero-Trust mTLS cluster berhasil diambil",
    ))
}

pub async fn init_mtls_ca(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    let certs_dir = ctx.storage_dir.join("certs");
    tokio::fs::create_dir_all(&certs_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let ca_key = certs_dir.join("ca.key");
    let ca_crt = certs_dir.join("ca.crt");
    let key_s = ca_key.to_string_lossy().to_string();
    let crt_s = ca_crt.to_string_lossy().to_string();

    let out = panelku_core::guard::run_safe_command(
        "openssl",
        &[
            "req", "-x509", "-newkey", "rsa:4096", "-nodes",
            "-keyout", &key_s,
            "-out", &crt_s,
            "-days", "3650",
            "-subj", "/CN=PanelKu-Internal-CA/O=PanelKu",
        ],
        15_000,
    )
    .await;

    if !out.ok {
        return Err(AppError::Internal(format!("Gagal membuat CA mTLS: {}", out.stderr)));
    }

    Ok(ok(
        json!({ "initialized": true, "caPath": crt_s }),
        "Internal Zero-Trust mTLS CA berhasil dibuat",
    ))
}

pub async fn issue_node_cert(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    let row: Option<(String,)> = sqlx::query_as("SELECT name FROM cluster_nodes WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (node_name,) = row.ok_or_else(|| AppError::NotFound("Node cluster tidak ditemukan".into()))?;

    let certs_dir = ctx.storage_dir.join("certs");
    let ca_key = certs_dir.join("ca.key");
    let ca_crt = certs_dir.join("ca.crt");
    if !tokio::fs::try_exists(&ca_crt).await.unwrap_or(false) {
        return Err(AppError::BadRequest("Internal CA belum diinisialisasi".into()));
    }

    let node_key = certs_dir.join(format!("node-{id}.key"));
    let node_csr = certs_dir.join(format!("node-{id}.csr"));
    let node_crt = certs_dir.join(format!("node-{id}.crt"));

    let nk = node_key.to_string_lossy().to_string();
    let ncsr = node_csr.to_string_lossy().to_string();
    let ncrt = node_crt.to_string_lossy().to_string();
    let subj = format!("/CN={node_name}/O=PanelKu-Node");

    let req_out = panelku_core::guard::run_safe_command(
        "openssl",
        &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", &nk, "-out", &ncsr, "-subj", &subj],
        10_000,
    )
    .await;
    if !req_out.ok {
        return Err(AppError::Internal(format!("Gagal membuat CSR node: {}", req_out.stderr)));
    }

    let ck = ca_key.to_string_lossy().to_string();
    let cc = ca_crt.to_string_lossy().to_string();
    let sign_out = panelku_core::guard::run_safe_command(
        "openssl",
        &["x509", "-req", "-in", &ncsr, "-CA", &cc, "-CAkey", &ck, "-CAcreateserial", "-out", &ncrt, "-days", "365"],
        10_000,
    )
    .await;
    if !sign_out.ok {
        return Err(AppError::Internal(format!("Gagal menandatangani sertifikat node: {}", sign_out.stderr)));
    }

    Ok(ok(
        json!({ "nodeId": id, "certPath": ncrt, "keyPath": nk }),
        "Sertifikat mTLS node berhasil diterbitkan",
    ))
}

async fn call_remote_agent(
    ctx: &SecurityCtx,
    node_id: &str,
    ip: &str,
    port: i64,
    encrypted_key: &str,
    method: &str,
    path: &str,
    payload: Option<&Value>,
) -> Result<Value, String> {
    let api_key = ctx
        .vault
        .decrypt(encrypted_key)
        .unwrap_or_else(|_| encrypted_key.to_string());

    let certs_dir = ctx.storage_dir.join("certs");
    let ca_crt = certs_dir.join("ca.crt");
    let node_crt = certs_dir.join(format!("node-{node_id}.crt"));
    let node_key = certs_dir.join(format!("node-{node_id}.key"));

    let use_mtls = tokio::fs::try_exists(&ca_crt).await.unwrap_or(false)
        && tokio::fs::try_exists(&node_crt).await.unwrap_or(false)
        && tokio::fs::try_exists(&node_key).await.unwrap_or(false);

    let scheme = if use_mtls { "https" } else { "http" };
    let clean_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let url = format!("{scheme}://{ip}:{port}{clean_path}");
    let hdrs = [("X-API-Key", api_key.as_str())];

    let (status, body) = if use_mtls {
        panelku_core::http::request_json_mtls(
            method,
            &url,
            &hdrs,
            payload,
            &ca_crt,
            &node_crt,
            &node_key,
            6,
        )
        .await?
    } else {
        panelku_core::http::request_json(method, &url, &hdrs, payload, 6).await?
    };

    if !(200..300).contains(&status) {
        return Err(format!("Agent HTTP {status}: {body}"));
    }

    let parsed: Value = serde_json::from_str(&body)
        .map_err(|e| format!("Invalid JSON from agent: {e}"))?;
    if parsed.get("success").and_then(|v| v.as_bool()) == Some(false) {
        let msg = parsed["message"]
            .as_str()
            .unwrap_or("Remote agent returned error");
        return Err(msg.to_string());
    }
    Ok(parsed.get("data").cloned().unwrap_or(parsed))
}

pub async fn get_node_metrics(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;
    let row: Option<(String, i64, String, String)> = sqlx::query_as(
        "SELECT ip_address, port, api_key, status FROM cluster_nodes WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;
    let (ip, port, encrypted_key, prev_status) =
        row.ok_or_else(|| AppError::NotFound("Node not found".into()))?;

    let remote = call_remote_agent(
        &ctx,
        &id,
        &ip,
        port,
        &encrypted_key,
        "GET",
        "/api/agent/stats",
        None,
    )
    .await;

    let now = chrono::Utc::now().to_rfc3339();
    match remote {
        Ok(stats) => {
            let cpu = (stats["cpuPercent"].as_f64().unwrap_or(0.0) * 10.0).round() / 10.0;
            let mem_used = stats["memoryUsed"].as_u64().unwrap_or(0);
            let mem_total = stats["memoryTotal"].as_u64().unwrap_or(0);
            let ram_pct = if mem_total > 0 {
                ((mem_used as f64 / mem_total as f64) * 100.0 * 10.0).round() / 10.0
            } else {
                0.0
            };
            let uptime = stats["uptime"].as_u64().unwrap_or(0);
            let hostname = stats["hostname"].as_str().unwrap_or("").to_string();

            let _ = sqlx::query(
                "UPDATE cluster_nodes SET status = 'online', updated_at = ?1 WHERE id = ?2",
            )
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await;

            Ok(ok(
                json!({
                    "id": id,
                    "status": "online",
                    "online": true,
                    "cpu": { "usage": cpu },
                    "ram": ram_pct,
                    "memory": { "used": mem_used, "total": mem_total, "percent": ram_pct },
                    "disk": stats.get("disk").cloned().unwrap_or_else(|| json!([])),
                    "uptime": uptime,
                    "hostname": hostname,
                    "error": Value::Null,
                }),
                "Node metrics retrieved",
            ))
        }
        Err(err_msg) => {
            let new_status = if prev_status == "pending" {
                "pending"
            } else {
                "offline"
            };
            let _ = sqlx::query(
                "UPDATE cluster_nodes SET status = ?1, updated_at = ?2 WHERE id = ?3",
            )
            .bind(new_status)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await;

            Ok(ok(
                json!({
                    "id": id,
                    "status": new_status,
                    "online": false,
                    "cpu": { "usage": 0 },
                    "ram": 0,
                    "memory": { "used": 0, "total": 0, "percent": 0 },
                    "disk": [],
                    "uptime": 0,
                    "error": err_msg,
                }),
                "Node metrics retrieved (offline fallback)",
            ))
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecClusterBody {
    pub node_ids: Vec<String>,
    pub command: String,
}

pub async fn exec_cluster(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<ExecClusterBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    let mut parts = body.command.trim().split_whitespace();
    let program = parts
        .next()
        .ok_or_else(|| AppError::BadRequest("Command cannot be empty".into()))?
        .to_string();
    let args: Vec<String> = parts.map(str::to_string).collect();

    let rows: Vec<(String, String, String, i64, String)> = sqlx::query_as(
        "SELECT id, name, ip_address, port, api_key FROM cluster_nodes ORDER BY name ASC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let select_all = body.node_ids.iter().any(|id| id == "all");
    let targets: Vec<(String, String, String, i64, String)> = rows
        .into_iter()
        .filter(|(id, _, _, _, _)| select_all || body.node_ids.contains(id))
        .collect();

    if targets.is_empty() {
        return Err(AppError::BadRequest(
            "No matching cluster nodes found".into(),
        ));
    }

    let payload = json!({ "command": program, "args": args });
    let mut results = Vec::new();

    for (node_id, node_name, ip, port, encrypted_key) in targets {
        let t0 = std::time::Instant::now();
        let res = call_remote_agent(
            &ctx,
            &node_id,
            &ip,
            port,
            &encrypted_key,
            "POST",
            "/api/agent/exec",
            Some(&payload),
        )
        .await;
        let duration_ms = t0.elapsed().as_millis() as u64;

        match res {
            Ok(data) => {
                let exec_ok = data["ok"].as_bool().unwrap_or(false);
                let exit_code = data["exitCode"]
                    .as_i64()
                    .unwrap_or(if exec_ok { 0 } else { 1 });
                results.push(json!({
                    "nodeId": node_id,
                    "nodeName": node_name,
                    "status": if exec_ok && exit_code == 0 { "success" } else { "failed" },
                    "ok": exec_ok,
                    "exitCode": exit_code,
                    "stdout": data["stdout"].as_str().unwrap_or(""),
                    "stderr": data["stderr"].as_str().unwrap_or(""),
                    "durationMs": duration_ms,
                    "error": Value::Null,
                }));
            }
            Err(err_msg) => {
                results.push(json!({
                    "nodeId": node_id,
                    "nodeName": node_name,
                    "status": "failed",
                    "ok": false,
                    "exitCode": -1,
                    "stdout": "",
                    "stderr": err_msg.clone(),
                    "durationMs": duration_ms,
                    "error": err_msg,
                }));
            }
        }
    }

    Ok(ok(
        json!({ "results": results }),
        "Cluster command dispatched",
    ))
}

pub async fn ping_node(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;
    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT ip_address, port FROM cluster_nodes WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (ip, port) = row.ok_or_else(|| AppError::NotFound("Node not found".into()))?;
    let addr = format!("{ip}:{port}");
    let t0 = std::time::Instant::now();
    let online = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);
    let latency_ms = t0.elapsed().as_millis() as u64;
    let new_status = if online { "online" } else { "offline" };
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query("UPDATE cluster_nodes SET status = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(new_status)
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await;
    Ok(ok(
        json!({ "online": online, "status": new_status, "latencyMs": latency_ms }),
        if online { "Node reachable" } else { "Node unreachable" },
    ))
}

pub async fn fleet_summary(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;
    let rows: Vec<(String,)> = sqlx::query_as("SELECT status FROM cluster_nodes")
        .fetch_all(&ctx.db)
        .await?;
    let total = rows.len();
    let online = rows.iter().filter(|(s,)| s == "online").count();
    let pending = rows.iter().filter(|(s,)| s == "pending").count();
    let offline = total.saturating_sub(online + pending);
    Ok(ok(
        json!({
            "totalNodes": total,
            "onlineNodes": online,
            "pendingNodes": pending,
            "offlineNodes": offline,
        }),
        "Fleet summary retrieved",
    ))
}

pub async fn create_pairing_token(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;
    let token = uuid::Uuid::new_v4().to_string();
    Ok(ok(
        json!({
            "token": token,
            "command": format!("curl -sSL https://dl.panleku.fun/agent.sh | sudo bash -s -- --token {token}"),
        }),
        "Pairing token generated",
    ))
}

pub async fn k8s_summary(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["kubectl"], 2000).await.ok;
    Ok(ok(
        json!({ "installed": installed, "nodes": [], "pods": [] }),
        "Kubernetes summary retrieved",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateNodeTagsBody {
    pub role: Option<String>,
    pub tags: Option<Vec<String>>,
}

pub async fn update_node_tags(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
    Json(body): Json<UpdateNodeTagsBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM cluster_nodes WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    if exists.is_none() {
        return Err(AppError::NotFound("Node cluster tidak ditemukan".into()));
    }

    let mut meta = load_node_meta(&ctx.db, &id).await;
    if !meta.is_object() {
        meta = json!({});
    }

    if let Some(ref role_raw) = body.role {
        let role = role_raw.trim().to_lowercase();
        if !matches!(role.as_str(), "production" | "staging" | "edge" | "worker") {
            return Err(AppError::BadRequest(
                "Role harus salah satu dari: production, staging, edge, worker".into(),
            ));
        }
        meta["role"] = Value::String(role);
    }

    if let Some(ref tags_raw) = body.tags {
        let mut clean_tags = Vec::new();
        for t in tags_raw {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.len() > 32
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
            {
                return Err(AppError::BadRequest(format!(
                    "Tag '{trimmed}' mengandung karakter tidak valid"
                )));
            }
            clean_tags.push(trimmed.to_string());
        }
        meta["tags"] = json!(clean_tags);
    }

    save_node_meta(&ctx.db, &id, &meta).await?;
    Ok(ok(
        json!({
            "nodeId": id,
            "role": meta.get("role").and_then(|v| v.as_str()).unwrap_or("worker"),
            "tags": meta.get("tags").cloned().unwrap_or_else(|| json!([])),
        }),
        "Role dan tag node cluster berhasil diperbarui",
    ))
}

pub async fn node_heartbeat(
    headers: HeaderMap,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    let provided_key = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::Unauthorized("Header X-API-Key wajib diisi".into()))?;

    let row: Option<(String,)> =
        sqlx::query_as("SELECT api_key FROM cluster_nodes WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (encrypted_key,) = row.ok_or_else(|| AppError::NotFound("Node cluster tidak ditemukan".into()))?;
    let expected_key = ctx
        .vault
        .decrypt(&encrypted_key)
        .unwrap_or(encrypted_key);

    if !const_time_eq(provided_key, expected_key.trim()) {
        return Err(AppError::Unauthorized("API key node tidak valid".into()));
    }

    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("UPDATE cluster_nodes SET status = 'online', updated_at = ?1 WHERE id = ?2")
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    let mut meta = load_node_meta(&ctx.db, &id).await;
    if !meta.is_object() {
        meta = json!({});
    }
    meta["lastHeartbeatAt"] = Value::String(now.clone());
    meta["lastMetrics"] = body;
    save_node_meta(&ctx.db, &id, &meta).await?;

    Ok(ok(
        json!({ "nodeId": id, "status": "online", "receivedAt": now }),
        "Heartbeat node diterima",
    ))
}

pub async fn rotate_node_cert(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    let row: Option<(String,)> = sqlx::query_as("SELECT name FROM cluster_nodes WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (node_name,) = row.ok_or_else(|| AppError::NotFound("Node cluster tidak ditemukan".into()))?;

    let certs_dir = ctx.storage_dir.join("certs");
    let ca_key = certs_dir.join("ca.key");
    let ca_crt = certs_dir.join("ca.crt");
    if !tokio::fs::try_exists(&ca_crt).await.unwrap_or(false)
        || !tokio::fs::try_exists(&ca_key).await.unwrap_or(false)
    {
        return Err(AppError::BadRequest("Internal CA belum diinisialisasi".into()));
    }

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let node_key = certs_dir.join(format!("node-{id}.key"));
    let node_csr = certs_dir.join(format!("node-{id}.csr"));
    let node_crt = certs_dir.join(format!("node-{id}.crt"));

    if tokio::fs::try_exists(&node_crt).await.unwrap_or(false) {
        let _ = tokio::fs::rename(&node_crt, certs_dir.join(format!("node-{id}.crt.{ts}.bak"))).await;
    }
    if tokio::fs::try_exists(&node_key).await.unwrap_or(false) {
        let _ = tokio::fs::rename(&node_key, certs_dir.join(format!("node-{id}.key.{ts}.bak"))).await;
    }

    let nk = node_key.to_string_lossy().to_string();
    let ncsr = node_csr.to_string_lossy().to_string();
    let ncrt = node_crt.to_string_lossy().to_string();
    let subj = format!("/CN={node_name}/O=PanelKu-Node");

    let req_out = panelku_core::guard::run_safe_command(
        "openssl",
        &["req", "-newkey", "rsa:2048", "-nodes", "-keyout", &nk, "-out", &ncsr, "-subj", &subj],
        10_000,
    )
    .await;
    if !req_out.ok {
        return Err(AppError::Internal(format!("Gagal membuat CSR rotasi node: {}", req_out.stderr)));
    }

    let ck = ca_key.to_string_lossy().to_string();
    let cc = ca_crt.to_string_lossy().to_string();
    let sign_out = panelku_core::guard::run_safe_command(
        "openssl",
        &["x509", "-req", "-in", &ncsr, "-CA", &cc, "-CAkey", &ck, "-CAcreateserial", "-out", &ncrt, "-days", "365"],
        10_000,
    )
    .await;
    if !sign_out.ok {
        return Err(AppError::Internal(format!("Gagal menandatangani sertifikat rotasi node: {}", sign_out.stderr)));
    }

    let now = chrono::Utc::now().to_rfc3339();
    let mut meta = load_node_meta(&ctx.db, &id).await;
    if !meta.is_object() {
        meta = json!({});
    }
    meta["certRotatedAt"] = Value::String(now.clone());
    save_node_meta(&ctx.db, &id, &meta).await?;

    Ok(ok(
        json!({
            "nodeId": id,
            "rotated": true,
            "rotatedAt": now,
            "certPath": ncrt,
            "keyPath": nk,
        }),
        "Sertifikat mTLS node berhasil dirotasi",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollingExecBody {
    pub command: String,
    pub role: Option<String>,
    pub tag: Option<String>,
    pub canary_node_id: Option<String>,
    pub abort_on_failure: Option<bool>,
}

pub async fn rolling_exec(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<RollingExecBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;

    let mut parts = body.command.trim().split_whitespace();
    let program = parts
        .next()
        .ok_or_else(|| AppError::BadRequest("Command cannot be empty".into()))?
        .to_string();
    let args: Vec<String> = parts.map(str::to_string).collect();

    let rows: Vec<(String, String, String, i64, String)> = sqlx::query_as(
        "SELECT id, name, ip_address, port, api_key FROM cluster_nodes ORDER BY name ASC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let meta_map = load_node_meta_map(&ctx.db).await;
    let role_filter = body.role.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_lowercase);
    let tag_filter = body.tag.as_deref().map(str::trim).filter(|s| !s.is_empty());

    let mut targets: Vec<(String, String, String, i64, String)> = rows
        .into_iter()
        .filter(|(id, _, _, _, _)| {
            let meta = meta_map.get(id);
            if let Some(ref rf) = role_filter {
                let node_role = meta
                    .and_then(|m| m.get("role"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("worker");
                if node_role != rf {
                    return false;
                }
            }
            if let Some(tf) = tag_filter {
                let has_tag = meta
                    .and_then(|m| m.get("tags"))
                    .and_then(|v| v.as_array())
                    .is_some_and(|arr| arr.iter().any(|t| t.as_str() == Some(tf)));
                if !has_tag {
                    return false;
                }
            }
            true
        })
        .collect();

    if targets.is_empty() {
        return Err(AppError::BadRequest("Tidak ada node cluster yang sesuai filter".into()));
    }

    if let Some(ref canary_id) = body.canary_node_id {
        if let Some(pos) = targets.iter().position(|(id, _, _, _, _)| id == canary_id) {
            let canary = targets.remove(pos);
            targets.insert(0, canary);
        }
    }

    let abort_on_failure = body.abort_on_failure.unwrap_or(true);
    let payload = json!({ "command": program, "args": args });
    let mut results = Vec::new();
    let mut aborted = false;
    let mut failed_node: Option<String> = None;
    let mut skipped_nodes = Vec::new();

    for (idx, (node_id, node_name, ip, port, encrypted_key)) in targets.iter().enumerate() {
        let is_canary = body.canary_node_id.as_deref() == Some(node_id.as_str()) || (idx == 0 && targets.len() > 1);
        let t0 = std::time::Instant::now();
        let res = call_remote_agent(
            &ctx,
            node_id,
            ip,
            *port,
            encrypted_key,
            "POST",
            "/api/agent/exec",
            Some(&payload),
        )
        .await;
        let duration_ms = t0.elapsed().as_millis() as u64;

        let node_failed = match res {
            Ok(data) => {
                let exec_ok = data["ok"].as_bool().unwrap_or(false);
                let exit_code = data["exitCode"].as_i64().unwrap_or(if exec_ok { 0 } else { 1 });
                let success = exec_ok && exit_code == 0;
                results.push(json!({
                    "nodeId": node_id,
                    "nodeName": node_name,
                    "canary": is_canary,
                    "status": if success { "success" } else { "failed" },
                    "ok": exec_ok,
                    "exitCode": exit_code,
                    "stdout": data["stdout"].as_str().unwrap_or(""),
                    "stderr": data["stderr"].as_str().unwrap_or(""),
                    "durationMs": duration_ms,
                }));
                !success
            }
            Err(err_msg) => {
                results.push(json!({
                    "nodeId": node_id,
                    "nodeName": node_name,
                    "canary": is_canary,
                    "status": "failed",
                    "ok": false,
                    "exitCode": -1,
                    "error": err_msg,
                    "durationMs": duration_ms,
                }));
                true
            }
        };

        if node_failed && abort_on_failure {
            aborted = true;
            failed_node = Some(node_id.clone());
            for (skip_id, skip_name, _, _, _) in targets.iter().skip(idx + 1) {
                skipped_nodes.push(json!({ "nodeId": skip_id, "nodeName": skip_name }));
            }
            break;
        }
    }

    Ok(ok(
        json!({
            "aborted": aborted,
            "failedNode": failed_node,
            "executedCount": results.len(),
            "skippedNodes": skipped_nodes,
            "results": results,
        }),
        if aborted {
            "Rolling execution dihentikan karena kegagalan node"
        } else {
            "Rolling execution selesai pada seluruh node target"
        },
    ))
}
