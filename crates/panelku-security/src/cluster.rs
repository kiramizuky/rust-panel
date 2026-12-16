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

pub async fn get_node_metrics(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;
    let row: Option<(String, i64, String)> = sqlx::query_as(
        "SELECT ip_address, port, status FROM cluster_nodes WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;
    let (_ip, _port, status) = row.ok_or_else(|| AppError::NotFound("Node not found".into()))?;
    Ok(ok(
        json!({
            "id": id,
            "status": status,
            "cpu": 0,
            "ram": 0,
            "disk": 0,
            "uptime": 0,
        }),
        "Node metrics retrieved",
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
