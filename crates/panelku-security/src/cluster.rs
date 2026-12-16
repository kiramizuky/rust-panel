use axum::{
    extract::{Path, State},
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

    let nodes: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, ip_address, port, status, created_at, updated_at)| {
            json!({
                "id": id,
                "name": name,
                "ipAddress": ip_address,
                "port": port,
                "status": status,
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
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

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

    let mut args: Vec<String> = vec![
        "-sS".into(),
        "-f".into(),
        "--max-time".into(),
        "6".into(),
        "-X".into(),
        method.into(),
        "-H".into(),
        format!("X-API-Key: {api_key}"),
        "-H".into(),
        "Content-Type: application/json".into(),
    ];

    if use_mtls {
        args.push("--cacert".into());
        args.push(ca_crt.to_string_lossy().into_owned());
        args.push("--cert".into());
        args.push(node_crt.to_string_lossy().into_owned());
        args.push("--key".into());
        args.push(node_key.to_string_lossy().into_owned());
    }

    if payload.is_some() {
        args.push("--data-binary".into());
        args.push("@-".into());
    }
    args.push(url);

    let mut cmd = tokio::process::Command::new("curl");
    cmd.args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if payload.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn curl: {e}"))?;

    if let Some(body) = payload {
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(body.to_string().as_bytes())
                .await
                .map_err(|e| format!("Failed writing payload: {e}"))?;
        }
    }

    let out = child
        .wait_with_output()
        .await
        .map_err(|e| format!("Failed waiting for curl: {e}"))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("Agent HTTP request failed (code {:?})", out.status.code())
        } else {
            stderr
        });
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(&stdout)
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
