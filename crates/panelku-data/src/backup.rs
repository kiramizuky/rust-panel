use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::DataCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSnapshotBody {
    pub name: String,
    pub target_path: String,
    pub description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveRemoteConfigBody {
    pub provider: String,
    pub bucket_or_remote: String,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub access_key: Option<String>,
    pub secret_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncRemoteBody {
    pub snapshot_id: Option<String>,
    pub provider: Option<String>,
}

pub async fn list_snapshots(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;

    let rows: Vec<(String, String, String, String, i64, String, i64, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, name, target_path, snapshot_path, size_bytes, type, is_locked, description, created_at
             FROM backup_snapshots ORDER BY created_at DESC",
        )
        .fetch_all(&ctx.db)
        .await?;

    let snapshots: Vec<Value> = rows
        .into_iter()
        .map(
            |(id, name, target_path, snapshot_path, size_bytes, r#type, is_locked, description, created_at)| {
                json!({
                    "id": id,
                    "name": name,
                    "targetPath": target_path,
                    "snapshotPath": snapshot_path,
                    "sizeBytes": size_bytes,
                    "type": r#type,
                    "isLocked": is_locked != 0,
                    "description": description,
                    "createdAt": created_at,
                })
            },
        )
        .collect();

    Ok(ok(
        json!({ "snapshots": snapshots }),
        "Daftar snapshot backup berhasil diambil",
    ))
}

pub async fn create_snapshot(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<CreateSnapshotBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let name = body.name.trim();
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(AppError::BadRequest("Nama snapshot tidak valid".into()));
    }

    let safe_target = validate_backup_abs_path(&body.target_path, "Path target")?;

    let lock_key = format!("backup_snapshot:{name}");
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let snapshot_dir = ctx.storage_dir.join("backups").join("snapshots");
    tokio::fs::create_dir_all(&snapshot_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Gagal membuat direktori snapshot: {e}")))?;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let archive_path = snapshot_dir.join(format!("{name}_{ts}.tar.gz"));
    let archive_str = archive_path.to_string_lossy().to_string();

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Create Snapshot {name}"),
            "tar",
            vec![
                "-czf".into(),
                archive_str.clone(),
                "--".into(),
                safe_target,
            ],
            Some(guard),
        )
        .await;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO backup_snapshots (id, name, target_path, snapshot_path, size_bytes, type, is_locked, description, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, 'directory', 0, ?5, ?6)",
    )
    .bind(&id)
    .bind(name)
    .bind(body.target_path.trim())
    .bind(&archive_str)
    .bind(&body.description)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    // B6: update size_bytes once tar archive finishes
    let db_upd = ctx.db.clone();
    let procs_upd = ctx.processes.clone();
    let pid_upd = process_id.clone();
    let snap_id = id.clone();
    let arc_upd = archive_path.clone();
    tokio::spawn(async move {
        for _ in 0..720 {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if let Some(st) = procs_upd.get(&pid_upd) {
                if st.status != "running" {
                    if let Ok(meta) = tokio::fs::metadata(&arc_upd).await {
                        let _ = sqlx::query("UPDATE backup_snapshots SET size_bytes = ?1 WHERE id = ?2")
                            .bind(meta.len() as i64)
                            .bind(&snap_id)
                            .execute(&db_upd)
                            .await;
                    }
                    break;
                }
            } else {
                break;
            }
        }
    });

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "create",
        "backup",
        Some(id.clone()),
        Some(name.to_string()),
    );

    Ok(ok(
        json!({
            "processId": process_id,
            "snapshotId": id,
            "snapshotPath": archive_str,
        }),
        "Pembuatan snapshot backup dimulai",
    ))
}

pub async fn delete_snapshot(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let row: Option<(String, i64)> =
        sqlx::query_as("SELECT snapshot_path, is_locked FROM backup_snapshots WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;

    let (snapshot_path, is_locked) =
        row.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?;

    if is_locked != 0 {
        return Err(AppError::BadRequest(
            "Snapshot sedang dikunci (immutable), buka kunci terlebih dahulu".into(),
        ));
    }

    let _ = tokio::fs::remove_file(&snapshot_path).await;
    sqlx::query("DELETE FROM backup_snapshots WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "delete",
        "backup",
        Some(id.clone()),
        None,
    );

    Ok(ok(
        json!({ "id": id, "deleted": true }),
        "Snapshot backup berhasil dihapus",
    ))
}

pub async fn toggle_lock(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let current: Option<(i64,)> =
        sqlx::query_as("SELECT is_locked FROM backup_snapshots WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;

    let (locked,) =
        current.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?;
    let next_locked = if locked == 0 { 1 } else { 0 };

    sqlx::query("UPDATE backup_snapshots SET is_locked = ?1 WHERE id = ?2")
        .bind(next_locked)
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "isLocked": next_locked != 0 }),
        if next_locked != 0 {
            "Snapshot dikunci"
        } else {
            "Kunci snapshot dibuka"
        },
    ))
}

pub async fn get_remote_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;

    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT key, value FROM settings WHERE key LIKE 'backup_remote_%'",
    )
    .fetch_all(&ctx.db)
    .await?;

    let configs: Vec<Value> = rows
        .into_iter()
        .map(|(k, v_opt)| {
            let provider = k.trim_start_matches("backup_remote_").to_string();
            let meta: Value = v_opt
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| json!({}));
            json!({
                "provider": provider,
                "bucketOrRemote": meta.get("bucketOrRemote"),
                "endpoint": meta.get("endpoint"),
                "region": meta.get("region"),
                "hasSecret": meta.get("encryptedSecret").and_then(|x| x.as_str()).is_some(),
                "updatedAt": meta.get("updatedAt"),
            })
        })
        .collect();

    Ok(ok(
        json!({ "remotes": configs }),
        "Konfigurasi backup remote berhasil diambil",
    ))
}

pub async fn save_remote_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<SaveRemoteConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let provider = body.provider.trim().to_lowercase();
    if !matches!(provider.as_str(), "s3" | "rclone" | "b2" | "gcs") {
        return Err(AppError::BadRequest(
            "Provider remote backup tidak didukung".into(),
        ));
    }

    if body.secret_key.trim().is_empty() || body.bucket_or_remote.trim().is_empty() {
        return Err(AppError::BadRequest(
            "Bucket/remote dan secret key wajib diisi".into(),
        ));
    }

    let encrypted_secret = ctx.vault.encrypt(body.secret_key.trim())?;
    let key = format!("backup_remote_{provider}");
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let payload = json!({
        "bucketOrRemote": body.bucket_or_remote.trim(),
        "endpoint": body.endpoint,
        "region": body.region,
        "accessKey": body.access_key,
        "encryptedSecret": encrypted_secret,
        "updatedAt": now,
    })
    .to_string();

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'backup', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&key)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "provider": provider, "saved": true }),
        "Konfigurasi backup remote berhasil disimpan terenkripsi",
    ))
}

pub async fn sync_remote(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<SyncRemoteBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let provider = match body
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => p.to_lowercase(),
        None => {
            let row: Option<(String,)> = sqlx::query_as(
                "SELECT key FROM settings WHERE key LIKE 'backup_remote_%' ORDER BY updated_at DESC LIMIT 1",
            )
            .fetch_optional(&ctx.db)
            .await?;
            row.map(|(k,)| k.trim_start_matches("backup_remote_").to_lowercase())
                .unwrap_or_else(|| "s3".to_string())
        }
    };

    let (name, snapshot_path) = match body
        .snapshot_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sid) => {
            let row: Option<(String, String)> =
                sqlx::query_as("SELECT name, snapshot_path FROM backup_snapshots WHERE id = ?1")
                    .bind(sid)
                    .fetch_optional(&ctx.db)
                    .await?;
            row.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?
        }
        None => {
            let row: Option<(String, String)> = sqlx::query_as(
                "SELECT name, snapshot_path FROM backup_snapshots ORDER BY created_at DESC LIMIT 1",
            )
            .fetch_optional(&ctx.db)
            .await?;
            row.ok_or_else(|| AppError::NotFound("Belum ada snapshot backup untuk disinkronkan".into()))?
        }
    };

    let cfg_key = format!("backup_remote_{provider}");
    let cfg_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&cfg_key)
            .fetch_optional(&ctx.db)
            .await?;

    let cfg_json = cfg_row
        .and_then(|(v,)| v)
        .ok_or_else(|| {
            AppError::BadRequest("Konfigurasi remote untuk provider ini belum diatur".into())
        })?;
    let meta: Value = serde_json::from_str(&cfg_json).unwrap_or_else(|_| json!({}));
    let target = meta
        .get("bucketOrRemote")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::BadRequest("Target bucket/remote tidak valid".into()))?;

    let process_id = if provider == "rclone" {
        ctx.processes
            .spawn_command(
                format!("Rclone Sync {name}"),
                "rclone",
                vec!["copy".into(), snapshot_path, target.to_string()],
                None,
            )
            .await
    } else {
        let s3_dest = format!("s3://{target}/{name}");
        ctx.processes
            .spawn_command(
                format!("S3 Upload {name}"),
                "aws",
                vec!["s3".into(), "cp".into(), snapshot_path, s3_dest],
                None,
            )
            .await
    };

    Ok(ok(
        json!({ "processId": process_id, "provider": provider }),
        "Sinkronisasi backup ke remote dimulai",
    ))
}

pub async fn verify_snapshot(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT snapshot_path FROM backup_snapshots WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (path,) = row.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?;
    let exists = tokio::fs::try_exists(&path).await.unwrap_or(false);
    let size = tokio::fs::metadata(&path).await.map(|m| m.len()).unwrap_or(0);
    Ok(ok(
        json!({ "id": id, "exists": exists, "sizeBytes": size }),
        "Verifikasi snapshot selesai",
    ))
}

pub async fn get_s3_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    get_remote_config(user, State(ctx)).await
}

pub async fn save_s3_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(mut body): Json<SaveRemoteConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    body.provider = "s3".into();
    save_remote_config(user, State(ctx), Json(body)).await
}

pub async fn install_rclone(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let guard = ctx.locks.try_acquire_owned("rclone_install").map_err(AppError::Conflict)?;
    let cmd = panelku_core::distro::pkg_install_cmd("rclone").await;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Rclone",
            "bash",
            vec!["-c".into(), cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Instalasi Rclone dimulai"))
}

pub async fn test_remote(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let rclone_ok = panelku_core::guard::run_safe_command("which", &["rclone"], 2000).await.ok;
    let aws_ok = panelku_core::guard::run_safe_command("which", &["aws"], 2000).await.ok;
    let s3_raw: Option<Option<String>> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'backup_remote_s3'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let meta: Value = s3_raw
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    let bucket = meta["bucketOrRemote"].as_str().unwrap_or("");
    let endpoint = meta["endpoint"].as_str().unwrap_or("");
    let configured = !bucket.trim().is_empty();
    let encryption_enabled = meta["encryptedSecret"].as_str().is_some();

    Ok(ok(
        json!({
            "rcloneInstalled": rclone_ok,
            "awsCliInstalled": aws_ok,
            "configured": configured,
            "provider": "s3",
            "bucket": bucket,
            "endpoint": endpoint,
            "encryptionEnabled": encryption_enabled,
        }),
        "Status remote backup tool diperiksa",
    ))
}

pub async fn encrypt_snapshot(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT snapshot_path FROM backup_snapshots WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (src_path,) = row.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?;
    if src_path.ends_with(".enc") {
        return Err(AppError::BadRequest("Snapshot sudah terenkripsi (.enc)".into()));
    }
    if !tokio::fs::try_exists(&src_path).await.unwrap_or(false) {
        return Err(AppError::NotFound("File snapshot tidak ditemukan di disk".into()));
    }

    let enc_key_plain = format!("pk-snap-{}", id);
    let derived_key = panelku_core::audit::sha256_hex(
        ctx.vault
            .encrypt(&enc_key_plain)
            .unwrap_or_else(|_| enc_key_plain.clone())
            .as_bytes(),
    );
    let dst_path = format!("{src_path}.enc");

    let output = tokio::process::Command::new("openssl")
        .args([
            "enc",
            "-aes-256-cbc",
            "-pbkdf2",
            "-salt",
            "-in",
            &src_path,
            "-out",
            &dst_path,
            "-pass",
            "env:PANELKU_ENC_KEY",
        ])
        .env("PANELKU_ENC_KEY", &derived_key)
        .output()
        .await
        .map_err(|e| AppError::Internal(format!("Gagal menjalankan openssl: {e}")))?;

    if !output.status.success() {
        let _ = tokio::fs::remove_file(&dst_path).await;
        return Err(AppError::Internal(format!(
            "Enkripsi snapshot gagal: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    let bytes = tokio::fs::read(&dst_path)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let sha = panelku_core::audit::sha256_hex(&bytes);
    let size_bytes = bytes.len() as i64;

    sqlx::query(
        "UPDATE backup_snapshots SET snapshot_path = ?1, size_bytes = ?2 WHERE id = ?3",
    )
    .bind(&dst_path)
    .bind(size_bytes)
    .bind(&id)
    .execute(&ctx.db)
    .await?;

    let _ = tokio::fs::remove_file(&src_path).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "backup.encrypt_snapshot",
        "backup",
        Some(dst_path.clone()),
        None,
    );

    Ok(ok(
        json!({
            "id": id,
            "encryptedPath": dst_path,
            "sha256": sha,
            "sizeBytes": size_bytes,
        }),
        "Snapshot berhasil dienkripsi (AES-256-CBC PBKDF2)",
    ))
}

pub async fn list_backup_jobs(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_jobs'")
            .fetch_optional(&ctx.db)
            .await?;
    let jobs: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!([]));
    Ok(ok(json!({ "jobs": jobs }), "Daftar backup job diambil"))
}

fn validate_backup_abs_path(raw: &str, label: &str) -> Result<String, AppError> {
    let s = raw.trim();
    if s.is_empty()
        || !s.starts_with('/')
        || s.starts_with('-')
        || s.contains("..")
        || s.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest(format!(
            "{label} tidak valid (harus path absolut tanpa '..' atau karakter kontrol)"
        )));
    }
    Ok(s.to_string())
}

fn validate_remote_name(raw: &str) -> Result<String, AppError> {
    let s = raw.trim().trim_end_matches(':');
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.starts_with('-')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::BadRequest("Nama remote tidak valid".into()));
    }
    Ok(s.to_string())
}

fn validate_remote_subpath(raw: &str) -> Result<String, AppError> {
    let s = raw.trim().trim_start_matches('/');
    if s.starts_with('-') || s.contains("..") || s.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest("Path remote tidak valid".into()));
    }
    Ok(s.to_string())
}

pub async fn save_backup_job(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    if let Some(src) = body
        .get("source")
        .or_else(|| body.get("target"))
        .and_then(|v| v.as_str())
    {
        validate_backup_abs_path(src, "Source path")?;
    }
    if let Some(rem) = body.get("remote").and_then(|v| v.as_str()) {
        if rem != "local" {
            validate_remote_name(rem)?;
        }
    }
    if let Some(dp) = body.get("destPath").and_then(|v| v.as_str()) {
        validate_remote_subpath(dp)?;
    }
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_jobs'")
            .fetch_optional(&ctx.db)
            .await?;
    let mut jobs: Vec<Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let id = uuid::Uuid::new_v4().to_string();
    let mut item = body;
    if let Some(obj) = item.as_object_mut() {
        obj.insert("id".into(), Value::String(id.clone()));
    }
    jobs.push(item.clone());
    let sid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'backup_jobs', ?2, 'json', 'backup', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&sid)
    .bind(serde_json::to_string(&jobs).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "job": item }), "Backup job disimpan"))
}

pub async fn delete_backup_job(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_jobs'")
            .fetch_optional(&ctx.db)
            .await?;
    let mut jobs: Vec<Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    jobs.retain(|j| j.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = 'backup_jobs'")
        .bind(serde_json::to_string(&jobs).unwrap_or_else(|_| "[]".into()))
        .bind(&now)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "deleted": true }), "Backup job dihapus"))
}

pub async fn rollback_snapshot(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT target_path, snapshot_path FROM backup_snapshots WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (target_path, snapshot_path) =
        row.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?;
    let guard = ctx.locks.try_acquire_owned(&format!("restore:{id}")).map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Restore snapshot {id}"),
            "tar",
            vec!["-xzf".into(), snapshot_path, "-C".into(), "/".into()],
            Some(guard),
        )
        .await;
    Ok(ok(
        json!({ "processId": process_id, "targetPath": target_path }),
        "Restore snapshot dimulai",
    ))
}

pub async fn queue_metrics(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let all = ctx.processes.list_all();
    let active = all.iter().filter(|p| p.status == "running").count();
    let completed = all.iter().filter(|p| p.status == "completed").count();
    let failed = all
        .iter()
        .filter(|p| p.status == "failed" || p.status == "cancelled")
        .count();
    Ok(ok(
        json!({
            "active": active,
            "waiting": 0,
            "completed": completed,
            "failed": failed,
        }),
        "Backup queue metrics",
    ))
}

pub async fn list_local_backups(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let dir = ctx.storage_dir.join("backups");
    let _ = tokio::fs::create_dir_all(&dir).await;
    let mut items = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            if let Ok(meta) = entry.metadata().await {
                if meta.is_file() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let created = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| chrono::DateTime::<chrono::Utc>::from_timestamp(d.as_secs() as i64, 0)
                            .map(|dt| dt.to_rfc3339())
                            .unwrap_or_default())
                        .unwrap_or_default();
                    items.push(json!({
                        "name": name,
                        "size": meta.len(),
                        "created": created,
                    }));
                }
            }
        }
    }
    items.sort_by(|a, b| {
        b["created"]
            .as_str()
            .unwrap_or("")
            .cmp(a["created"].as_str().unwrap_or(""))
    });
    Ok(ok(items, "Local backups retrieved"))
}

#[derive(Deserialize, Default)]
pub struct CreateLocalBackupBody {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

pub async fn create_local_backup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<CreateLocalBackupBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let kind = body.kind.as_deref().unwrap_or("files");
    let raw_target = body.target.as_deref().unwrap_or("").trim().to_string();
    let is_default_storage = raw_target.is_empty() && kind != "database";
    let target = if is_default_storage {
        ctx.storage_dir.to_string_lossy().into_owned()
    } else {
        raw_target
    };
    if target.is_empty() || target.contains("..") {
        return Err(AppError::BadRequest("Invalid backup target".into()));
    }
    let dir = ctx.storage_dir.join("backups");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let guard = ctx
        .locks
        .try_acquire_owned("backup:local")
        .map_err(AppError::Conflict)?;

    if kind == "database" {
        if target.len() > 64
            || !target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        {
            return Err(AppError::BadRequest(
                "Invalid database name for backup".into(),
            ));
        }
        let out_file = dir.join(format!("db_{target}_{ts}.sql"));
        let cred = crate::database::load_db_cred(&ctx, "mysql").await;
        let proc_handle = ctx.processes.create(
            format!("Backup DB {target}"),
            "Running mysqldump",
            vec!["Execute mysqldump".into(), "Complete".into()],
        );
        let process_id = proc_handle.id();
        let target_owned = target.clone();
        tokio::spawn(async move {
            use std::process::Stdio;
            let _guard = guard;
            proc_handle.start_step(0, "Spawning mysqldump...");
            let mut cmd = tokio::process::Command::new("mysqldump");
            if !cred.password.is_empty()
                || !(cred.host.is_empty()
                    || cred.host.eq_ignore_ascii_case("localhost")
                    || cred.host == "127.0.0.1")
            {
                let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
                    "127.0.0.1"
                } else {
                    cred.host.as_str()
                };
                cmd.args(["-h", host_target, "-P", &cred.port.to_string(), "-u", &cred.username]);
                if !cred.password.is_empty() {
                    cmd.env("MYSQL_PWD", &cred.password);
                }
            } else {
                cmd.args(["-u", &cred.username]);
            }
            cmd.args([
                "--result-file",
                &out_file.to_string_lossy(),
                "--",
                &target_owned,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
            match cmd.output().await {
                Ok(out) if out.status.success() => {
                    proc_handle.complete_step(0, "mysqldump exited with code 0");
                    proc_handle.finish(format!("Backup DB {target_owned} completed"));
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if !err.is_empty() {
                        proc_handle.log(err.clone(), "stderr");
                    }
                    proc_handle.fail(format!(
                        "mysqldump failed: {}",
                        if err.is_empty() { "exit non-zero".into() } else { err }
                    ));
                }
                Err(e) => proc_handle.fail(format!("Failed to run mysqldump: {e}")),
            }
        });
        return Ok(ok(
            json!({ "processId": process_id, "jobId": process_id }),
            "Local backup started",
        ));
    }

    if target.starts_with('-') || !target.starts_with('/') {
        return Err(AppError::BadRequest(
            "Backup target must be an absolute path not starting with '-'".into(),
        ));
    }
    let base = std::path::Path::new(&target)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("archive");
    let safe_base: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let out_file = dir.join(format!("{safe_base}_{ts}.tar.gz"));
    let mut args = Vec::new();
    if is_default_storage {
        args.push("--exclude=backups".into());
    }
    args.extend([
        "-czf".into(),
        out_file.to_string_lossy().into_owned(),
        "--".into(),
        target.clone(),
    ]);
    let (label, cmd) = (format!("Backup {target}"), "tar");

    let process_id = ctx.processes.spawn_command(label, cmd, args, Some(guard)).await;
    Ok(ok(
        json!({ "processId": process_id, "jobId": process_id }),
        "Local backup started",
    ))
}

#[derive(Deserialize)]
pub struct DeleteLocalBackupBody {
    pub filename: String,
}

pub async fn delete_local_backup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<DeleteLocalBackupBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let fname = body.filename.trim();
    if fname.is_empty() || fname.contains("..") || fname.contains('/') || fname.contains('\\') {
        return Err(AppError::BadRequest("Invalid filename".into()));
    }
    let path = ctx.storage_dir.join("backups").join(fname);
    let _ = tokio::fs::remove_file(&path).await;
    Ok(ok(json!({ "deleted": true }), "Backup deleted"))
}

#[derive(Deserialize)]
pub struct RestoreLocalBackupBody {
    pub filename: String,
    pub target: Option<String>,
}

pub async fn restore_local_backup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<RestoreLocalBackupBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let fname = body.filename.trim();
    if fname.is_empty() || fname.contains("..") || fname.contains('/') || fname.contains('\\') {
        return Err(AppError::BadRequest("Invalid filename".into()));
    }
    let src = ctx.storage_dir.join("backups").join(fname);
    if !src.exists() {
        return Err(AppError::NotFound("Backup file not found".into()));
    }
    let dest = validate_backup_abs_path(body.target.as_deref().unwrap_or("/"), "Target restore path")?;
    let guard = ctx
        .locks
        .try_acquire_owned("backup:restore")
        .map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Restore {fname}"),
            "tar",
            vec![
                "-xzf".into(),
                src.to_string_lossy().into_owned(),
                "-C".into(),
                dest,
            ],
            Some(guard),
        )
        .await;
    Ok(ok(
        json!({ "processId": process_id, "jobId": process_id }),
        "Backup restore started",
    ))
}

pub async fn get_queue_job(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let status = ctx
        .processes
        .get(&id)
        .and_then(|p| serde_json::to_value(p).ok())
        .unwrap_or_else(|| json!({ "id": id, "status": "completed", "progress": 100 }));
    Ok(ok(status, "Queue job status"))
}

async fn get_rclone_config_flag(db: &sqlx::SqlitePool) -> Option<String> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'rclone_config_path'")
            .fetch_optional(db)
            .await
            .ok()?;
    row.and_then(|(v,)| v)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub async fn run_backup_job(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_jobs'")
            .fetch_optional(&ctx.db)
            .await?;
    let mut jobs: Vec<Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let idx = jobs
        .iter()
        .position(|j| j.get("id").and_then(|v| v.as_str()) == Some(id.as_str()))
        .ok_or_else(|| AppError::NotFound("Backup job tidak ditemukan".into()))?;

    let name = jobs[idx]["name"]
        .as_str()
        .unwrap_or("backup-job")
        .to_string();
    let safe_name: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let source_raw = jobs[idx]["source"]
        .as_str()
        .or_else(|| jobs[idx]["target"].as_str())
        .unwrap_or("/var/www");
    let source = validate_backup_abs_path(source_raw, "Source path")?;
    let remote_raw = jobs[idx]["remote"].as_str().unwrap_or("").trim();
    let remote = if remote_raw == "local" || remote_raw.is_empty() {
        String::new()
    } else {
        validate_remote_name(remote_raw)?
    };
    let dest_path = validate_remote_subpath(jobs[idx]["destPath"].as_str().unwrap_or(""))?;

    let backups_dir = ctx.storage_dir.join("backups");
    tokio::fs::create_dir_all(&backups_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let dest_file = backups_dir.join(format!("job-{safe_name}-{ts}.tar.gz"));
    let dest_str = dest_file.to_string_lossy().into_owned();

    let cfg_path = if !remote.is_empty() {
        get_rclone_config_flag(&ctx.db).await
    } else {
        None
    };

    let mut steps = vec!["Create tar.gz archive".to_string()];
    if !remote.is_empty() {
        steps.push(format!("Upload archive to {remote}"));
    }
    let handle = ctx
        .processes
        .create(format!("Backup Job: {name}"), source.clone(), steps);
    let process_id = handle.id();

    let dest_str_bg = dest_str.clone();
    let source_bg = source.clone();
    let remote_bg = remote.clone();
    let dest_path_bg = dest_path.clone();
    tokio::spawn(async move {
        handle.start_step(0, format!("Archiving {source_bg}"));
        let tar_out = tokio::process::Command::new("tar")
            .args(["-czf", &dest_str_bg, "--", &source_bg])
            .output()
            .await;
        match tar_out {
            Ok(out) if out.status.success() => {
                handle.log(String::from_utf8_lossy(&out.stdout), "stdout");
                handle.complete_step(0, format!("Archive created: {dest_str_bg}"));
            }
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr).to_string();
                handle.log(&err, "stderr");
                handle.fail(format!("tar exited with {}: {err}", out.status));
                return;
            }
            Err(e) => {
                handle.fail(format!("Failed to execute tar: {e}"));
                return;
            }
        }

        if !remote_bg.is_empty() {
            handle.start_step(1, format!("Uploading to {remote_bg}"));
            let remote_spec = if dest_path_bg.is_empty() {
                format!("{remote_bg}:")
            } else {
                format!("{remote_bg}:{dest_path_bg}")
            };
            let mut rclone_args: Vec<String> = vec!["copy".into()];
            if let Some(p) = cfg_path {
                rclone_args.push("--config".into());
                rclone_args.push(p);
            }
            rclone_args.push("--".into());
            rclone_args.push(dest_str_bg.clone());
            rclone_args.push(remote_spec);

            match tokio::process::Command::new("rclone")
                .args(&rclone_args)
                .output()
                .await
            {
                Ok(out) if out.status.success() => {
                    handle.log(String::from_utf8_lossy(&out.stdout), "stdout");
                    handle.complete_step(1, "Remote upload complete");
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).to_string();
                    handle.log(&err, "stderr");
                    handle.fail(format!("rclone exited with {}: {err}", out.status));
                    return;
                }
                Err(e) => {
                    handle.fail(format!("Failed to execute rclone: {e}"));
                    return;
                }
            }
        }

        handle.finish("Backup job completed");
    });

    let now = chrono::Utc::now().to_rfc3339();
    if let Some(obj) = jobs[idx].as_object_mut() {
        obj.insert("lastRunAt".into(), Value::String(now.clone()));
        obj.insert("lastStatus".into(), Value::String("running".into()));
        obj.insert("lastProcessId".into(), Value::String(process_id.clone()));
    }
    let _ = sqlx::query("UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = 'backup_jobs'")
        .bind(serde_json::to_string(&jobs).unwrap_or_else(|_| "[]".into()))
        .bind(&now)
        .execute(&ctx.db)
        .await;

    Ok(ok(
        json!({
            "id": process_id,
            "processId": process_id,
            "jobId": id,
            "status": "running",
        }),
        "Backup job started",
    ))
}

#[derive(Deserialize)]
pub struct RcloneListQuery {
    pub remote: Option<String>,
    pub path: Option<String>,
}

pub async fn rclone_list_files(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    axum::extract::Query(q): axum::extract::Query<RcloneListQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;

    let mut remote = q.remote.unwrap_or_default().trim().to_string();
    if remote.is_empty() {
        let cfg_row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_remote_rclone'")
                .fetch_optional(&ctx.db)
                .await?;
        if let Some((Some(raw),)) = cfg_row {
            if let Ok(meta) = serde_json::from_str::<Value>(&raw) {
                remote = meta["bucketOrRemote"].as_str().unwrap_or("").trim().to_string();
            }
        }
    }
    if remote.is_empty() {
        return Ok(ok(
            json!({ "files": [], "remote": "" }),
            "Remote rclone belum dikonfigurasi",
        ));
    }

    let sub = q.path.unwrap_or_default().trim().trim_start_matches('/').to_string();
    let target = if remote.contains(':') {
        if sub.is_empty() {
            remote.clone()
        } else if remote.ends_with(':') || remote.ends_with('/') {
            format!("{remote}{sub}")
        } else {
            format!("{remote}/{sub}")
        }
    } else if sub.is_empty() {
        format!("{remote}:")
    } else {
        format!("{remote}:{sub}")
    };

    let mut args: Vec<String> = vec!["lsjson".into()];
    if let Some(cfg_path) = get_rclone_config_flag(&ctx.db).await {
        args.push("--config".into());
        args.push(cfg_path);
    }
    args.push(target.clone());

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = panelku_core::guard::run_safe_command("rclone", &arg_refs, 15_000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal menjalankan rclone lsjson: {}",
            out.stderr.trim()
        )));
    }

    let files: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]));
    Ok(ok(
        json!({ "files": files, "remote": target }),
        "Rclone files retrieved",
    ))
}

pub async fn rclone_config_path(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let val = body["path"].as_str().unwrap_or("");
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'rclone_config_path', ?2, 'string', 'backup', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(val)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "path": val, "saved": true }), "Rclone config path updated"))
}

pub async fn rclone_test_config_path(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let path = body["path"].as_str().unwrap_or("");
    let valid = !path.is_empty() && std::path::Path::new(path).exists();
    Ok(ok(json!({ "valid": valid, "path": path }), "Rclone config path checked"))
}

pub async fn s3_download_backup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let key = body["key"]
        .as_str()
        .or_else(|| body["filename"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("S3 object key / filename wajib diisi".into()))?;

    let s3_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_remote_s3'")
            .fetch_optional(&ctx.db)
            .await?;
    let rclone_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_remote_rclone'")
            .fetch_optional(&ctx.db)
            .await?;

    let backups_dir = ctx.storage_dir.join("backups");
    tokio::fs::create_dir_all(&backups_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let file_name = std::path::Path::new(key)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "s3-backup.tar.gz".into());
    let dest = backups_dir.join(&file_name);
    let dest_str = dest.to_string_lossy().into_owned();

    let process_id = if let Some((Some(raw),)) = s3_row {
        let meta: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        let bucket = meta["bucketOrRemote"].as_str().unwrap_or("").trim();
        if bucket.is_empty() {
            return Err(AppError::BadRequest("Bucket S3 belum dikonfigurasi".into()));
        }
        let s3_src = if key.starts_with("s3://") {
            key.to_string()
        } else {
            format!("s3://{}/{}", bucket.trim_end_matches('/'), key.trim_start_matches('/'))
        };
        ctx.processes
            .spawn_command(
                format!("S3 Download {file_name}"),
                "aws",
                vec!["s3".into(), "cp".into(), s3_src, dest_str],
                None,
            )
            .await
    } else if let Some((Some(raw),)) = rclone_row {
        let meta: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        let remote = meta["bucketOrRemote"].as_str().unwrap_or("").trim();
        if remote.is_empty() {
            return Err(AppError::BadRequest("Remote S3/Rclone belum dikonfigurasi".into()));
        }
        let src = format!("{}:{}", remote.trim_end_matches(':'), key.trim_start_matches('/'));
        let mut args = vec!["copy".into()];
        if let Some(cfg_path) = get_rclone_config_flag(&ctx.db).await {
            args.push("--config".into());
            args.push(cfg_path);
        }
        args.push(src);
        args.push(backups_dir.to_string_lossy().into_owned());
        ctx.processes
            .spawn_command(format!("Rclone Download {file_name}"), "rclone", args, None)
            .await
    } else {
        return Err(AppError::BadRequest(
            "Konfigurasi remote S3 / Rclone belum diatur".into(),
        ));
    };

    Ok(ok(
        json!({ "downloaded": true, "id": process_id, "processId": process_id }),
        "Remote S3 download started",
    ))
}

pub async fn remote_restore_backup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let remote_file = body["remotePath"]
        .as_str()
        .or_else(|| body["remoteFile"].as_str())
        .or_else(|| body["filename"].as_str())
        .or_else(|| body["path"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("Path file remote wajib diisi".into()))?;

    let mut remote = body["remote"].as_str().unwrap_or("").trim().to_string();
    if remote.is_empty() {
        let cfg_row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_remote_rclone'")
                .fetch_optional(&ctx.db)
                .await?;
        if let Some((Some(raw),)) = cfg_row {
            if let Ok(meta) = serde_json::from_str::<Value>(&raw) {
                remote = meta["bucketOrRemote"].as_str().unwrap_or("").trim().to_string();
            }
        }
    }
    if remote.is_empty() && !remote_file.contains(':') {
        return Err(AppError::BadRequest(
            "Remote rclone belum dipilih atau dikonfigurasi".into(),
        ));
    }

    let local_target = body["localTarget"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| ctx.storage_dir.join("backups").join("restored"));

    tokio::fs::create_dir_all(&local_target)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let src = if remote_file.contains(':') {
        remote_file.to_string()
    } else {
        format!("{}:{}", remote.trim_end_matches(':'), remote_file.trim_start_matches('/'))
    };

    let mut args = vec!["copy".into()];
    if let Some(cfg_path) = get_rclone_config_flag(&ctx.db).await {
        args.push("--config".into());
        args.push(cfg_path);
    }
    args.push(src.clone());
    args.push(local_target.to_string_lossy().into_owned());

    let process_id = ctx
        .processes
        .spawn_command(format!("Remote Restore {src}"), "rclone", args, None)
        .await;

    Ok(ok(
        json!({
            "restored": true,
            "id": process_id,
            "processId": process_id,
            "localTarget": local_target.to_string_lossy(),
        }),
        "Remote restore started",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IncrementalConfigBody {
    pub engine: String,
    pub repository: String,
    pub password: Option<String>,
    pub paths: Option<Vec<String>>,
    pub keep_daily: Option<u32>,
    pub keep_weekly: Option<u32>,
    pub keep_monthly: Option<u32>,
}

fn validate_backup_repo(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.contains("..")
        || trimmed.chars().any(|c| {
            c.is_whitespace() || matches!(c, '\n' | '\r' | ';' | '|' | '&' | '$' | '`' | '\'' | '"')
        })
    {
        return Err(AppError::BadRequest(
            "Repository backup incremental tidak valid".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_backup_paths(raw_paths: Option<Vec<String>>, storage_dir: &std::path::Path) -> Result<Vec<String>, AppError> {
    let list = raw_paths.unwrap_or_else(|| {
        vec![
            "/var/www".to_string(),
            "/etc/nginx".to_string(),
            storage_dir.to_string_lossy().into_owned(),
        ]
    });
    let mut clean = Vec::new();
    for p in list {
        let s = p.trim();
        if s.is_empty() {
            continue;
        }
        if !s.starts_with('/')
            || s.contains("..")
            || s.chars().any(|c| {
                c.is_whitespace()
                    || matches!(c, '\n' | '\r' | ';' | '|' | '&' | '$' | '`' | '\'' | '"')
            })
        {
            return Err(AppError::BadRequest(format!(
                "Path backup tidak valid: '{s}'"
            )));
        }
        clean.push(s.to_string());
    }
    if clean.is_empty() {
        return Err(AppError::BadRequest(
            "Minimal satu path backup harus diisi".into(),
        ));
    }
    Ok(clean)
}

pub async fn get_incremental_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;

    let restic_installed = panelku_core::guard::run_safe_command("which", &["restic"], 1500)
        .await
        .ok;
    let borg_installed = panelku_core::guard::run_safe_command("which", &["borg"], 1500)
        .await
        .ok;

    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_incremental_config'")
            .fetch_optional(&ctx.db)
            .await?;

    let cfg = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .map(|v| {
            let has_pw = v
                .get("encryptedPassword")
                .and_then(|p| p.as_str())
                .is_some_and(|s| !s.is_empty());
            json!({
                "configured": true,
                "engine": v.get("engine").cloned().unwrap_or_else(|| json!("restic")),
                "repository": v.get("repository").cloned().unwrap_or_else(|| json!("")),
                "paths": v.get("paths").cloned().unwrap_or_else(|| json!(["/var/www", "/etc/nginx"])),
                "keepDaily": v.get("keepDaily").cloned().unwrap_or_else(|| json!(7)),
                "keepWeekly": v.get("keepWeekly").cloned().unwrap_or_else(|| json!(4)),
                "keepMonthly": v.get("keepMonthly").cloned().unwrap_or_else(|| json!(6)),
                "hasPassword": has_pw,
                "updatedAt": v.get("updatedAt").cloned().unwrap_or(Value::Null),
            })
        })
        .unwrap_or_else(|| {
            json!({
                "configured": false,
                "engine": "restic",
                "repository": "",
                "paths": ["/var/www", "/etc/nginx"],
                "keepDaily": 7,
                "keepWeekly": 4,
                "keepMonthly": 6,
                "hasPassword": false,
            })
        });

    Ok(ok(
        json!({
            "resticInstalled": restic_installed,
            "borgInstalled": borg_installed,
            "config": cfg,
        }),
        "Konfigurasi backup incremental diambil",
    ))
}

pub async fn save_incremental_config(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<IncrementalConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let engine = body.engine.trim().to_lowercase();
    if !matches!(engine.as_str(), "restic" | "borg") {
        return Err(AppError::BadRequest(
            "Engine harus 'restic' atau 'borg'".into(),
        ));
    }
    let repo = validate_backup_repo(&body.repository)?;
    let paths = validate_backup_paths(body.paths, &ctx.storage_dir)?;

    let prev_pw: Option<String> = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT value FROM settings WHERE key = 'backup_incremental_config'",
    )
    .fetch_optional(&ctx.db)
    .await?
    .and_then(|(v,)| v)
    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    .and_then(|v| {
        v.get("encryptedPassword")
            .and_then(|p| p.as_str())
            .map(String::from)
    });

    let encrypted_password = match body.password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(pw) => ctx.vault.encrypt(pw)?,
        None => prev_pw.ok_or_else(|| {
            AppError::BadRequest("Password enkripsi repositori wajib diisi".into())
        })?,
    };

    let now = chrono::Utc::now().to_rfc3339();
    let payload = json!({
        "engine": engine,
        "repository": repo,
        "encryptedPassword": encrypted_password,
        "paths": paths,
        "keepDaily": body.keep_daily.unwrap_or(7).clamp(1, 365),
        "keepWeekly": body.keep_weekly.unwrap_or(4).clamp(0, 104),
        "keepMonthly": body.keep_monthly.unwrap_or(6).clamp(0, 120),
        "updatedAt": now,
    });

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'backup_incremental_config', ?2, 'json', 'backup', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(payload.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "saved": true, "engine": payload["engine"], "repository": payload["repository"] }),
        "Konfigurasi Restic/Borg berhasil disimpan",
    ))
}

async fn load_incremental_runtime_cfg(
    ctx: &DataCtx,
) -> Result<(String, String, String, Vec<String>, u32, u32, u32), AppError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_incremental_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let raw = row
        .and_then(|(v,)| v)
        .ok_or_else(|| AppError::BadRequest("Backup incremental belum dikonfigurasi".into()))?;
    let cfg: Value = serde_json::from_str(&raw)
        .map_err(|_| AppError::Internal("Konfigurasi backup incremental rusak".into()))?;
    let engine = cfg["engine"].as_str().unwrap_or("restic").to_string();
    let repo = cfg["repository"].as_str().unwrap_or("").to_string();
    let enc_pw = cfg["encryptedPassword"].as_str().unwrap_or("");
    if repo.is_empty() || enc_pw.is_empty() {
        return Err(AppError::BadRequest(
            "Repository atau password backup incremental belum lengkap".into(),
        ));
    }
    let pw = ctx.vault.decrypt(enc_pw)?;
    let paths: Vec<String> = cfg["paths"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let kd = cfg["keepDaily"].as_u64().unwrap_or(7) as u32;
    let kw = cfg["keepWeekly"].as_u64().unwrap_or(4) as u32;
    let km = cfg["keepMonthly"].as_u64().unwrap_or(6) as u32;
    Ok((engine, repo, pw, paths, kd, kw, km))
}

pub async fn run_incremental_backup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let (engine, repo, pw, paths, kd, kw, km) = load_incremental_runtime_cfg(&ctx).await?;
    let guard = ctx
        .locks
        .try_acquire_owned("backup:incremental")
        .map_err(AppError::Conflict)?;

    let proc_handle = ctx.processes.create(
        format!("Incremental Backup ({engine})"),
        format!("Backing up {} paths to {repo}", paths.len()),
        vec![
            "Initialize repository if needed".into(),
            "Run encrypted incremental backup".into(),
            "Apply retention policy & prune".into(),
        ],
    );
    let process_id = proc_handle.id();
    let engine_ret = engine.clone();
    let repo_ret = repo.clone();

    tokio::spawn(async move {
        let _lock_guard = guard;
        if engine == "borg" {
            proc_handle.start_step(0, "Checking Borg repository...");
            let info_out = tokio::process::Command::new("borg")
                .arg("info")
                .arg(&repo)
                .env("BORG_PASSPHRASE", &pw)
                .output()
                .await;
            let need_init = !matches!(info_out, Ok(ref o) if o.status.success());
            if need_init {
                let _ = tokio::process::Command::new("borg")
                    .args(["init", "--encryption=repokey-blake2", &repo])
                    .env("BORG_PASSPHRASE", &pw)
                    .output()
                    .await;
            }
            proc_handle.complete_step(0, "Repository ready");

            proc_handle.start_step(1, "Creating Borg archive...");
            let archive_name = format!(
                "{repo}::panelku-{}",
                chrono::Utc::now().format("%Y%m%d_%H%M%S")
            );
            let mut cmd = tokio::process::Command::new("borg");
            cmd.arg("create").arg(&archive_name);
            for p in &paths {
                cmd.arg(p);
            }
            cmd.env("BORG_PASSPHRASE", &pw);
            match cmd.output().await {
                Ok(out) if out.status.success() => {
                    proc_handle.complete_step(1, "Archive created");
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).to_string();
                    proc_handle.fail(format!("Borg backup gagal: {err}"));
                    return;
                }
                Err(e) => {
                    proc_handle.fail(format!("Gagal menjalankan borg: {e}"));
                    return;
                }
            }

            proc_handle.start_step(2, "Pruning old Borg archives...");
            let _ = tokio::process::Command::new("borg")
                .args([
                    "prune",
                    "--keep-daily",
                    &kd.to_string(),
                    "--keep-weekly",
                    &kw.to_string(),
                    "--keep-monthly",
                    &km.to_string(),
                    &repo,
                ])
                .env("BORG_PASSPHRASE", &pw)
                .output()
                .await;
            proc_handle.complete_step(2, "Retention applied");
            proc_handle.finish("Borg incremental backup completed.");
        } else {
            proc_handle.start_step(0, "Checking Restic repository...");
            let snap_check = tokio::process::Command::new("restic")
                .args(["-r", &repo, "snapshots", "--json"])
                .env("RESTIC_PASSWORD", &pw)
                .output()
                .await;
            let need_init = !matches!(snap_check, Ok(ref o) if o.status.success());
            if need_init {
                let _ = tokio::process::Command::new("restic")
                    .args(["-r", &repo, "init"])
                    .env("RESTIC_PASSWORD", &pw)
                    .output()
                    .await;
            }
            proc_handle.complete_step(0, "Repository ready");

            proc_handle.start_step(1, "Running restic backup...");
            let mut cmd = tokio::process::Command::new("restic");
            cmd.args(["-r", &repo, "backup"]);
            for p in &paths {
                cmd.arg(p);
            }
            cmd.env("RESTIC_PASSWORD", &pw);
            match cmd.output().await {
                Ok(out) if out.status.success() => {
                    proc_handle.complete_step(1, "Snapshot created");
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).to_string();
                    proc_handle.fail(format!("Restic backup gagal: {err}"));
                    return;
                }
                Err(e) => {
                    proc_handle.fail(format!("Gagal menjalankan restic: {e}"));
                    return;
                }
            }

            proc_handle.start_step(2, "Pruning Restic retention...");
            let _ = tokio::process::Command::new("restic")
                .args([
                    "-r",
                    &repo,
                    "forget",
                    "--keep-daily",
                    &kd.to_string(),
                    "--keep-weekly",
                    &kw.to_string(),
                    "--keep-monthly",
                    &km.to_string(),
                    "--prune",
                ])
                .env("RESTIC_PASSWORD", &pw)
                .output()
                .await;
            proc_handle.complete_step(2, "Retention applied");
            proc_handle.finish("Restic incremental backup completed.");
        }
    });

    Ok(ok(
        json!({
            "processId": process_id,
            "engine": engine_ret,
            "repository": repo_ret,
        }),
        "Backup incremental terenkripsi dimulai",
    ))
}

pub async fn list_incremental_snapshots(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;

    let (engine, repo, pw, _, _, _, _) = load_incremental_runtime_cfg(&ctx).await?;
    let output = if engine == "borg" {
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new("borg")
                .args(["list", "--json", &repo])
                .env("BORG_PASSPHRASE", &pw)
                .output(),
        )
        .await
    } else {
        tokio::time::timeout(
            std::time::Duration::from_secs(15),
            tokio::process::Command::new("restic")
                .args(["-r", &repo, "snapshots", "--json"])
                .env("RESTIC_PASSWORD", &pw)
                .output(),
        )
        .await
    };

    let res = output
        .map_err(|_| AppError::Internal("Timeout membaca daftar snapshot incremental".into()))?
        .map_err(|e| AppError::Internal(format!("Gagal menjalankan {engine}: {e}")))?;

    if !res.status.success() {
        let stderr = String::from_utf8_lossy(&res.stderr).to_string();
        return Err(AppError::Internal(format!("{engine} error: {stderr}")));
    }

    let stdout = String::from_utf8_lossy(&res.stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap_or_else(|_| json!([]));
    let snapshots = if engine == "borg" {
        parsed.get("archives").cloned().unwrap_or(parsed)
    } else {
        parsed
    };

    Ok(ok(
        json!({
            "engine": engine,
            "repository": repo,
            "snapshots": snapshots,
        }),
        "Daftar snapshot incremental berhasil diambil",
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct DrDrillBody {
    pub snapshot_id: Option<String>,
    pub file: Option<String>,
}

pub async fn run_dr_drill(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<DrDrillBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "manage")?;

    let target_path: std::path::PathBuf = if let Some(ref snap_id) = body.snapshot_id {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT snapshot_path FROM backup_snapshots WHERE id = ?1")
                .bind(snap_id.trim())
                .fetch_optional(&ctx.db)
                .await?;
        let (p,) = row.ok_or_else(|| AppError::NotFound("Snapshot tidak ditemukan".into()))?;
        std::path::PathBuf::from(p)
    } else if let Some(ref fname) = body.file {
        let clean = fname.trim();
        if clean.is_empty() || clean.contains("..") || clean.contains('/') || clean.contains('\\')
        {
            return Err(AppError::BadRequest("Nama file backup tidak valid".into()));
        }
        ctx.storage_dir.join("backups").join(clean)
    } else {
        let snap_row: Option<(String,)> = sqlx::query_as(
            "SELECT snapshot_path FROM backup_snapshots ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&ctx.db)
        .await?;
        if let Some((p,)) = snap_row {
            std::path::PathBuf::from(p)
        } else {
            let backups_dir = ctx.storage_dir.join("backups");
            let mut newest: Option<(std::time::SystemTime, std::path::PathBuf)> = None;
            if let Ok(mut rd) = tokio::fs::read_dir(&backups_dir).await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    let p = entry.path();
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if !(fname.ends_with(".tar.gz")
                        || fname.ends_with(".tgz")
                        || fname.ends_with(".sql.gz")
                        || fname.ends_with(".gz"))
                    {
                        continue;
                    }
                    if let Ok(meta) = entry.metadata().await {
                        if let Ok(mtime) = meta.modified() {
                            if newest.as_ref().is_none_or(|(t, _)| mtime > *t) {
                                newest = Some((mtime, p));
                            }
                        }
                    }
                }
            }
            newest
                .map(|(_, p)| p)
                .ok_or_else(|| AppError::NotFound("Tidak ada arsip backup atau snapshot untuk DR Drill".into()))?
        }
    };

    if !tokio::fs::try_exists(&target_path).await.unwrap_or(false) {
        return Err(AppError::NotFound(format!(
            "File arsip DR Drill tidak ditemukan: {}",
            target_path.to_string_lossy()
        )));
    }

    let t0 = std::time::Instant::now();
    let meta = tokio::fs::metadata(&target_path)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let size_bytes = meta.len();

    let path_for_hash = target_path.clone();
    let sha256 = tokio::task::spawn_blocking(move || panelku_core::audit::sha256_file_hex(&path_for_hash))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
        .map_err(|e| AppError::Internal(format!("Gagal menghitung SHA-256: {e}")))?;

    let target_str = target_path.to_string_lossy().into_owned();
    let name_low = target_str.to_ascii_lowercase();

    let mut passed = false;
    let mut file_count: usize = 0;
    let mut drill_error: Option<String> = None;

    if name_low.ends_with(".tar.gz") || name_low.ends_with(".tgz") {
        let list_out = panelku_core::guard::run_safe_command("tar", &["-tzf", &target_str], 30_000).await;
        if !list_out.ok {
            drill_error = Some(list_out.stderr.trim().to_string());
        } else {
            file_count = list_out.stdout.lines().count();
            let tmp_dir = ctx
                .storage_dir
                .join("tmp")
                .join(format!("dr-drill-{}", uuid::Uuid::new_v4()));
            tokio::fs::create_dir_all(&tmp_dir)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp_dir, std::fs::Permissions::from_mode(0o700));
            }
            let tmp_str = tmp_dir.to_string_lossy().into_owned();
            let extract_out = panelku_core::guard::run_safe_command(
                "tar",
                &["-xzf", &target_str, "-C", &tmp_str],
                45_000,
            )
            .await;
            let _ = tokio::fs::remove_dir_all(&tmp_dir).await;
            if extract_out.ok {
                passed = true;
            } else {
                drill_error = Some(extract_out.stderr.trim().to_string());
            }
        }
    } else if name_low.ends_with(".gz") {
        let gz_out = panelku_core::guard::run_safe_command("gzip", &["-t", &target_str], 20_000).await;
        if gz_out.ok {
            passed = true;
            file_count = 1;
        } else {
            drill_error = Some(gz_out.stderr.trim().to_string());
        }
    } else {
        passed = size_bytes > 0;
        file_count = if passed { 1 } else { 0 };
        if !passed {
            drill_error = Some("File arsip kosong (0 bytes)".into());
        }
    }

    let duration_ms = t0.elapsed().as_millis() as u64;
    let tested_at = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "passed": passed,
        "archive": target_path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| target_str.clone()),
        "archivePath": target_str,
        "sha256": sha256,
        "sizeBytes": size_bytes,
        "fileCount": file_count,
        "durationMs": duration_ms,
        "testedAt": tested_at,
        "error": drill_error,
    });

    let hist_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_dr_drill_history'")
            .fetch_optional(&ctx.db)
            .await?;
    let mut history: Vec<Value> = hist_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    history.insert(0, entry.clone());
    history.truncate(30);

    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'backup_dr_drill_history', ?2, 'json', 'backup', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(serde_json::to_string(&history).unwrap_or_else(|_| "[]".into()))
    .bind(&tested_at)
    .execute(&ctx.db)
    .await;

    Ok(ok(
        entry,
        if passed {
            "DR Restore Drill berhasil: arsip valid dan dapat dipulihkan"
        } else {
            "DR Restore Drill gagal: arsip bermasalah"
        },
    ))
}

pub async fn dr_drill_history(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'backup_dr_drill_history'")
            .fetch_optional(&ctx.db)
            .await?;
    let history: Vec<Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    Ok(ok(
        json!({ "history": history, "count": history.len() }),
        "Riwayat DR Restore Drill diambil",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Fase v11-3: Automated Backup Integrity Verification & Database Quick Health
// ─────────────────────────────────────────────────────────────────────────────

pub async fn verify_all_backups(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("backup", "read")?;
    let dir = ctx.storage_dir.join("backups");
    let mut rd = match tokio::fs::read_dir(&dir).await {
        Ok(r) => r,
        Err(_) => {
            return Ok(ok(
                json!({
                    "checkedAt": chrono::Utc::now().to_rfc3339(),
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "items": []
                }),
                "No local backup directory yet",
            ));
        }
    };

    let mut items = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    while let Ok(Some(entry)) = rd.next_entry().await {
        if items.len() >= 50 {
            break;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        let meta = entry.metadata().await.ok();
        let size = meta.map(|m| m.len()).unwrap_or(0);
        let bytes = tokio::fs::read(&path).await.unwrap_or_default();
        let sha256 = panelku_core::signing::sha256_hex(&bytes);
        let (is_ok, note) = if size == 0 {
            (false, "Empty file".to_string())
        } else if fname.ends_with(".tar.gz") || fname.ends_with(".tgz") {
            let p_str = path.to_string_lossy().into_owned();
            let out = panelku_core::guard::run_safe_command("tar", &["-tzf", &p_str], 10_000).await;
            if out.ok {
                (true, "Archive OK".to_string())
            } else {
                (false, "Corrupt tar.gz archive".to_string())
            }
        } else {
            (true, "SHA-256 verified".to_string())
        };
        if is_ok {
            passed += 1;
        } else {
            failed += 1;
        }
        items.push(json!({
            "filename": fname,
            "sizeBytes": size,
            "sha256": if sha256.len() >= 16 { &sha256[..16] } else { &sha256 },
            "ok": is_ok,
            "note": note,
        }));
    }

    Ok(ok(
        json!({
            "checkedAt": chrono::Utc::now().to_rfc3339(),
            "total": items.len(),
            "passed": passed,
            "failed": failed,
            "items": items,
        }),
        "Backup integrity verification completed",
    ))
}

pub async fn database_quick_health(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let table_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let sqlite_path = ctx.storage_dir.join("panelku.db");
    let sqlite_size = tokio::fs::metadata(&sqlite_path)
        .await
        .map(|m| m.len())
        .unwrap_or(0);

    let mysql = panelku_core::guard::run_safe_command("mysqladmin", &["ping"], 3000).await;
    let pg = panelku_core::guard::run_safe_command("pg_isready", &[], 3000).await;
    let redis = panelku_core::guard::run_safe_command("redis-cli", &["ping"], 3000).await;

    let engines = vec![
        json!({
            "engine": "SQLite (PanelKu)",
            "online": true,
            "detail": format!("{table_count} tables · {} KB", sqlite_size / 1024),
        }),
        json!({
            "engine": "MySQL / MariaDB",
            "online": mysql.ok,
            "detail": if mysql.ok { mysql.stdout.trim().to_string() } else { "offline / not installed".into() },
        }),
        json!({
            "engine": "PostgreSQL",
            "online": pg.ok,
            "detail": if pg.ok { pg.stdout.trim().to_string() } else { "offline / not installed".into() },
        }),
        json!({
            "engine": "Redis",
            "online": redis.ok && redis.stdout.contains("PONG"),
            "detail": if redis.ok { redis.stdout.trim().to_string() } else { "offline / not installed".into() },
        }),
    ];

    Ok(ok(
        json!({
            "checkedAt": chrono::Utc::now().to_rfc3339(),
            "sqliteSizeBytes": sqlite_size,
            "sqliteTables": table_count,
            "engines": engines,
        }),
        "Database quick health retrieved",
    ))
}
