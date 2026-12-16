use std::process::Stdio;

use axum::{
    body::Body,
    extract::{Query, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::process::Command;
use tokio_util::io::ReaderStream;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::DataCtx;

#[derive(Deserialize)]
pub struct DbEngineQuery {
    pub engine: Option<String>,
    pub database: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateDropDbBody {
    pub engine: Option<String>,
    pub name: String,
}

#[derive(Deserialize)]
pub struct QueryBody {
    pub engine: Option<String>,
    pub database: String,
    pub sql: String,
}

#[derive(Deserialize)]
pub struct BackupDbBody {
    pub engine: Option<String>,
    pub database: String,
    pub description: Option<String>,
}

fn normalize_engine(engine: Option<&str>) -> Result<&'static str, AppError> {
    match engine.unwrap_or("mysql").to_lowercase().as_str() {
        "mysql" | "mariadb" => Ok("mysql"),
        "postgres" | "postgresql" => Ok("postgres"),
        "sqlite" | "sqlite3" => Ok("sqlite"),
        _ => Err(AppError::BadRequest("Engine database tidak didukung".into())),
    }
}

fn validate_identifier(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::BadRequest(
            "Nama database hanya boleh berisi huruf, angka, '_' atau '-'".into(),
        ));
    }
    Ok(())
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;

    let mysql_bin = run_safe_command("which", &["mysql"], 3000).await.ok;
    let mariadb_svc = run_safe_command("systemctl", &["is-active", "mariadb"], 3000).await;
    let mysql_svc = run_safe_command("systemctl", &["is-active", "mysql"], 3000).await;
    let pg_bin = run_safe_command("which", &["psql"], 3000).await.ok;
    let pg_svc = run_safe_command("systemctl", &["is-active", "postgresql"], 3000).await;
    let sqlite_bin = run_safe_command("which", &["sqlite3"], 3000).await.ok;

    Ok(ok(
        json!({
            "mysql": {
                "installed": mysql_bin,
                "running": (mariadb_svc.ok && mariadb_svc.stdout.trim() == "active")
                    || (mysql_svc.ok && mysql_svc.stdout.trim() == "active"),
            },
            "postgres": {
                "installed": pg_bin,
                "running": pg_svc.ok && pg_svc.stdout.trim() == "active",
            },
            "sqlite": {
                "installed": sqlite_bin,
            }
        }),
        "Status engine database berhasil diambil",
    ))
}

pub async fn list_databases(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;

    let fetch_mysql = async || -> Vec<String> {
        let out = run_safe_command("mysql", &["-N", "-e", "SHOW DATABASES;"], 8_000).await;
        if !out.ok {
            return Vec::new();
        }
        out.stdout
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    };

    let fetch_pg = async || -> Vec<String> {
        let out = run_safe_command(
            "psql",
            &[
                "-U",
                "postgres",
                "-Atc",
                "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;",
            ],
            8_000,
        )
        .await;
        if !out.ok {
            return Vec::new();
        }
        out.stdout
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect()
    };

    if let Some(ref eng) = q.engine {
        let engine = normalize_engine(Some(eng))?;
        let dbs = match engine {
            "mysql" => fetch_mysql().await,
            "postgres" => fetch_pg().await,
            _ => Vec::new(),
        };
        return Ok(ok(
            json!({ "engine": engine, "databases": dbs }),
            "Daftar database berhasil diambil",
        ));
    }

    let (mysql_dbs, pg_dbs) = tokio::join!(fetch_mysql(), fetch_pg());
    Ok(ok(
        json!({
            "mysql": mysql_dbs,
            "postgres": pg_dbs,
            "sqlite": Vec::<String>::new(),
            "databases": mysql_dbs,
        }),
        "Daftar database berhasil diambil",
    ))
}

pub async fn create_database(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<CreateDropDbBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.name)?;

    let out = match engine {
        "mysql" => {
            let sql = format!("CREATE DATABASE `{}`;", body.name);
            run_safe_command("mysql", &["-e", &sql], 10_000).await
        }
        "postgres" => {
            let sql = format!("CREATE DATABASE \"{}\";", body.name);
            run_safe_command("psql", &["-U", "postgres", "-c", &sql], 10_000).await
        }
        _ => {
            return Err(AppError::BadRequest(
                "Pembuatan database tidak berlaku untuk SQLite".into(),
            ))
        }
    };

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal membuat database: {}",
            out.stderr
        )));
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "create",
        "database",
        Some(body.name.clone()),
        Some(format!("engine={engine}")),
    );

    Ok(ok(
        json!({ "engine": engine, "name": body.name }),
        "Database berhasil dibuat",
    ))
}

pub async fn drop_database(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<CreateDropDbBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.name)?;

    if matches!(
        body.name.as_str(),
        "mysql" | "information_schema" | "performance_schema" | "sys" | "postgres"
    ) {
        return Err(AppError::BadRequest(
            "Database sistem tidak boleh dihapus".into(),
        ));
    }

    let out = match engine {
        "mysql" => {
            let sql = format!("DROP DATABASE `{}`;", body.name);
            run_safe_command("mysql", &["-e", &sql], 10_000).await
        }
        "postgres" => {
            let sql = format!("DROP DATABASE \"{}\";", body.name);
            run_safe_command("psql", &["-U", "postgres", "-c", &sql], 10_000).await
        }
        _ => {
            return Err(AppError::BadRequest(
                "Penghapusan database tidak berlaku untuk SQLite".into(),
            ))
        }
    };

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal menghapus database: {}",
            out.stderr
        )));
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "delete",
        "database",
        Some(body.name.clone()),
        Some(format!("engine={engine}")),
    );

    Ok(ok(
        json!({ "engine": engine, "name": body.name, "dropped": true }),
        "Database berhasil dihapus",
    ))
}

pub async fn list_tables(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    let db_name = q
        .database
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Parameter database wajib diisi".into()))?;
    validate_identifier(db_name)?;

    let tables: Vec<String> = match engine {
        "mysql" => {
            let out = run_safe_command("mysql", &["-N", db_name, "-e", "SHOW TABLES;"], 10_000).await;
            if !out.ok {
                return Err(AppError::Internal(format!(
                    "Gagal mengambil daftar tabel: {}",
                    out.stderr
                )));
            }
            out.stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        }
        "postgres" => {
            let out = run_safe_command(
                "psql",
                &[
                    "-U",
                    "postgres",
                    "-d",
                    db_name,
                    "-Atc",
                    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename;",
                ],
                10_000,
            )
            .await;
            if !out.ok {
                return Err(AppError::Internal(format!(
                    "Gagal mengambil daftar tabel PostgreSQL: {}",
                    out.stderr
                )));
            }
            out.stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect()
        }
        _ => Vec::new(),
    };

    Ok(ok(
        json!({ "engine": engine, "database": db_name, "tables": tables }),
        "Daftar tabel berhasil diambil",
    ))
}

pub async fn execute_query(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<QueryBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.database)?;

    let sql = body.sql.trim();
    if sql.is_empty() || sql.len() > 16_384 {
        return Err(AppError::BadRequest("Query SQL tidak valid".into()));
    }

    let out = match engine {
        "mysql" => run_safe_command("mysql", &[&body.database, "-e", sql], 15_000).await,
        "postgres" => {
            run_safe_command("psql", &["-U", "postgres", "-d", &body.database, "-c", sql], 15_000)
                .await
        }
        _ => {
            return Err(AppError::BadRequest(
                "Eksekusi query langsung belum didukung untuk SQLite".into(),
            ))
        }
    };

    if !out.ok {
        return Err(AppError::BadRequest(format!("Query error: {}", out.stderr)));
    }

    // Record query in persistent query history (capped at 100 entries)
    let mut history: Vec<Value> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM settings WHERE key = 'db_query_history'",
    )
    .fetch_optional(&ctx.db)
    .await
    .ok()
    .flatten()
    .flatten()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_default();
    let now = chrono::Utc::now().to_rfc3339();
    history.insert(
        0,
        json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "engine": engine,
            "database": body.database,
            "sql": sql,
            "user": user.username,
            "executedAt": now,
        }),
    );
    history.truncate(100);
    let sid = uuid::Uuid::new_v4().to_string();
    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'db_query_history', ?2, 'json', 'database', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&sid)
    .bind(serde_json::to_string(&history).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await;

    Ok(ok(
        json!({
            "engine": engine,
            "database": body.database,
            "output": out.stdout,
        }),
        "Query berhasil dieksekusi",
    ))
}

/// Streaming dump (mysqldump / pg_dump) langsung ke HTTP chunked response
/// tanpa buffering di RAM agar database berukuran besar tidak timeout / OOM.
pub async fn dump_database(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<Response, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    let db_name = q
        .database
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Parameter database wajib diisi".into()))?;
    validate_identifier(db_name)?;

    let mut cmd = match engine {
        "mysql" => {
            let mut c = Command::new("mysqldump");
            c.args([
                "--single-transaction",
                "--quick",
                "--routines",
                "--triggers",
                db_name,
            ]);
            c
        }
        "postgres" => {
            let mut c = Command::new("pg_dump");
            c.args(["-U", "postgres", "--no-owner", "--no-acl", db_name]);
            c
        }
        _ => {
            return Err(AppError::BadRequest(
                "Streaming dump hanya mendukung MySQL/MariaDB dan PostgreSQL".into(),
            ))
        }
    };

    cmd.stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::Internal(format!("Gagal menjalankan dump process: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::Internal("Gagal membuka stdout stream dump".into()))?;

    // Reap child process when stream finishes without dropping early
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    let stream = ReaderStream::new(stdout);
    let body = Body::from_stream(stream);
    let filename = format!("{db_name}.sql");

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/sql; charset=utf-8"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, cd);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));

    Ok(resp)
}

/// Async background backup ke file .sql.gz + pencatatan ke tabel backup_snapshots.
pub async fn backup_database_to_file(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<BackupDbBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.database)?;

    let lock_key = format!("db_backup:{}:{}", engine, body.database);
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let backup_dir = ctx.storage_dir.join("backups").join("databases");
    tokio::fs::create_dir_all(&backup_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Gagal membuat direktori backup: {e}")))?;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let filename = format!("{}_{}_{}.sql.gz", engine, body.database, ts);
    let dest_path = backup_dir.join(&filename);
    let dest_str = dest_path.to_string_lossy().to_string();

    let shell_cmd = match engine {
        "mysql" => format!(
            "mysqldump --single-transaction --quick --routines --triggers {} | gzip > '{}'",
            body.database, dest_str
        ),
        "postgres" => format!(
            "pg_dump -U postgres --no-owner --no-acl {} | gzip > '{}'",
            body.database, dest_str
        ),
        _ => {
            return Err(AppError::BadRequest(
                "Backup file async hanya mendukung MySQL dan PostgreSQL".into(),
            ))
        }
    };

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Backup DB {} ({})", body.database, engine),
            "bash",
            vec!["-c".into(), shell_cmd],
            Some(guard),
        )
        .await;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let desc = body
        .description
        .unwrap_or_else(|| format!("Database dump ({engine})"));

    sqlx::query(
        "INSERT INTO backup_snapshots (id, name, target_path, snapshot_path, size_bytes, type, is_locked, description, created_at)
         VALUES (?1, ?2, ?3, ?4, 0, 'database', 0, ?5, ?6)",
    )
    .bind(&id)
    .bind(&filename)
    .bind(&body.database)
    .bind(&dest_str)
    .bind(&desc)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    // B6: update size_bytes once background dump finishes
    let db_upd = ctx.db.clone();
    let procs_upd = ctx.processes.clone();
    let pid_upd = process_id.clone();
    let snap_id = id.clone();
    let dest_upd = dest_path.clone();
    tokio::spawn(async move {
        for _ in 0..720 {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if let Some(st) = procs_upd.get(&pid_upd) {
                if st.status != "running" {
                    if let Ok(meta) = tokio::fs::metadata(&dest_upd).await {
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
        "backup",
        "database",
        Some(body.database.clone()),
        Some(filename.clone()),
    );

    Ok(ok(
        json!({
            "processId": process_id,
            "snapshotId": id,
            "path": dest_str,
        }),
        "Backup database dimulai di latar belakang",
    ))
}

pub async fn list_backups(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let backup_dir = ctx.storage_dir.join("backups").join("databases");
    let mut files = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&backup_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            let size = entry.metadata().await.map(|m| m.len()).unwrap_or(0);
            files.push(json!({ "filename": name, "sizeBytes": size }));
        }
    }
    Ok(ok(json!({ "backups": files }), "Daftar backup database berhasil diambil"))
}

pub async fn download_backup_file(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    axum::extract::Path(filename): axum::extract::Path<String>,
) -> Result<Response, AppError> {
    user.require_permission("database", "read")?;
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(AppError::BadRequest("Nama file backup tidak valid".into()));
    }
    let path = ctx.storage_dir.join("backups").join("databases").join(&filename);
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| AppError::NotFound("File backup tidak ditemukan".into()))?;
    let stream = ReaderStream::new(file);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

pub async fn delete_backup_file(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    axum::extract::Path(filename): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
        return Err(AppError::BadRequest("Nama file backup tidak valid".into()));
    }
    let path = ctx.storage_dir.join("backups").join("databases").join(&filename);
    let _ = tokio::fs::remove_file(&path).await;
    Ok(ok(json!({ "filename": filename, "deleted": true }), "File backup berhasil dihapus"))
}

#[derive(Deserialize)]
pub struct TableInfoQuery {
    pub engine: Option<String>,
    pub database: String,
    pub table: String,
}

pub async fn table_info(
    user: AuthUser,
    Query(q): Query<TableInfoQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    validate_identifier(&q.database)?;
    validate_identifier(&q.table)?;
    let out = match engine {
        "mysql" => run_safe_command("mysql", &[&q.database, "-e", &format!("DESCRIBE `{}`;", q.table)], 5000).await,
        "postgres" => run_safe_command("psql", &["-U", "postgres", "-d", &q.database, "-c", &format!("\\d \"{}\"", q.table)], 5000).await,
        _ => return Err(AppError::BadRequest("Engine tidak didukung".into())),
    };
    Ok(ok(json!({ "table": q.table, "output": out.stdout }), "Info tabel diambil"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveDbCredBody {
    pub engine: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: String,
    pub password: String,
}

pub async fn get_db_credentials(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT key, value FROM settings WHERE key LIKE 'db_cred_%'")
            .fetch_all(&ctx.db)
            .await?;
    let creds: Vec<_> = rows
        .into_iter()
        .map(|(k, v)| {
            let meta: Value = v.as_deref().and_then(|s| serde_json::from_str(s).ok()).unwrap_or_else(|| json!({}));
            json!({
                "engine": k.trim_start_matches("db_cred_"),
                "host": meta.get("host"),
                "port": meta.get("port"),
                "username": meta.get("username"),
                "hasPassword": meta.get("encryptedPassword").is_some(),
            })
        })
        .collect();
    Ok(ok(json!({ "credentials": creds }), "Kredensial database diambil"))
}

pub async fn save_db_credentials(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<SaveDbCredBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(Some(&body.engine))?;
    let enc_pw = ctx.vault.encrypt(&body.password)?;
    let key = format!("db_cred_{engine}");
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let payload = json!({
        "host": body.host.unwrap_or_else(|| "127.0.0.1".into()),
        "port": body.port.unwrap_or(if engine == "postgres" { 5432 } else { 3306 }),
        "username": body.username,
        "encryptedPassword": enc_pw,
        "updatedAt": now,
    })
    .to_string();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'database', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&key)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "engine": engine, "saved": true }), "Kredensial database disimpan terenkripsi"))
}

pub async fn query_history(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let history: Vec<Value> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM settings WHERE key = 'db_query_history'",
    )
    .fetch_optional(&ctx.db)
    .await?
    .flatten()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_default();
    Ok(ok(json!({ "history": history }), "Riwayat query diambil"))
}

pub async fn clear_query_history(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let sid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'db_query_history', '[]', 'json', 'database', ?2, ?2)
         ON CONFLICT(key) DO UPDATE SET value = '[]', updated_at = excluded.updated_at",
    )
    .bind(&sid)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "cleared": true, "history": [] }), "Riwayat query dibersihkan"))
}

#[derive(Deserialize)]
pub struct RestoreDbBody {
    pub engine: Option<String>,
    pub database: String,
    pub filename: Option<String>,
    #[serde(rename = "snapshotId")]
    pub snapshot_id: Option<String>,
}

pub async fn restore_database_file(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<RestoreDbBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.database)?;
    if engine != "mysql" && engine != "postgres" {
        return Err(AppError::BadRequest(
            "Restore file hanya mendukung MySQL dan PostgreSQL".into(),
        ));
    }

    let backup_dir = ctx.storage_dir.join("backups").join("databases");
    let source_path = if let Some(sid) = body.snapshot_id.as_deref().filter(|s| !s.trim().is_empty()) {
        let p: Option<(String,)> = sqlx::query_as(
            "SELECT snapshot_path FROM backup_snapshots WHERE id = ?1 AND type = 'database'",
        )
        .bind(sid.trim())
        .fetch_optional(&ctx.db)
        .await?;
        let raw = p.ok_or_else(|| AppError::NotFound("Snapshot backup tidak ditemukan".into()))?.0;
        std::path::PathBuf::from(raw)
    } else if let Some(fname) = body.filename.as_deref().filter(|s| !s.trim().is_empty()) {
        let fname = fname.trim();
        if fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            return Err(AppError::BadRequest("Nama file backup tidak valid".into()));
        }
        backup_dir.join(fname)
    } else {
        return Err(AppError::BadRequest("filename atau snapshotId wajib diisi".into()));
    };

    if !source_path.exists() {
        return Err(AppError::NotFound("File backup database tidak ditemukan".into()));
    }

    let sql_bytes = if source_path.extension().and_then(|e| e.to_str()) == Some("gz") {
        let src_str = source_path.to_string_lossy().to_string();
        let gz = tokio::process::Command::new("gzip")
            .args(["-dc", &src_str])
            .output()
            .await
            .map_err(|e| AppError::Internal(format!("Gagal dekompresi backup: {e}")))?;
        if !gz.status.success() {
            return Err(AppError::Internal(
                String::from_utf8_lossy(&gz.stderr).into_owned(),
            ));
        }
        gz.stdout
    } else {
        tokio::fs::read(&source_path)
            .await
            .map_err(|e| AppError::Internal(format!("Gagal membaca file backup: {e}")))?
    };

    let (ok_flag, err_msg) = match engine {
        "mysql" => run_sql_stdin("mysql", &[&body.database], &sql_bytes).await?,
        "postgres" => {
            run_sql_stdin("psql", &["-U", "postgres", "-d", &body.database], &sql_bytes).await?
        }
        _ => unreachable!(),
    };
    if !ok_flag {
        return Err(AppError::Internal(format!("Restore SQL gagal: {err_msg}")));
    }

    panelku_core::record_audit(
        &ctx.db,
        Some(&user.id),
        Some(&user.username),
        "database.restore",
        "database",
        Some(&body.database),
        Some(&source_path.to_string_lossy()),
    )
    .await;

    Ok(ok(
        json!({ "restored": true, "engine": engine, "database": body.database }),
        "Database berhasil direstore",
    ))
}

pub async fn run_autobackup_now(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let body_val = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    if let Some(db) = body_val["database"].as_str().filter(|s| !s.is_empty()) {
        return backup_database_to_file(
            user,
            State(ctx),
            Json(BackupDbBody {
                engine: body_val["engine"].as_str().map(String::from),
                database: db.to_string(),
                description: Some("Manual autobackup trigger".into()),
            }),
        )
        .await
        .map(|r| r.into_response());
    }

    let cfg: Value = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM settings WHERE key = 'db_autobackup'",
    )
    .fetch_optional(&ctx.db)
    .await?
    .flatten()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({}));
    let engine = cfg["engine"].as_str().unwrap_or("mysql").to_string();
    let dbs_cfg: Vec<String> = cfg["databases"]
        .as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let target_db = dbs_cfg
        .into_iter()
        .next()
        .unwrap_or_else(|| if engine == "postgres" { "postgres".into() } else { "mysql".into() });

    backup_database_to_file(
        user,
        State(ctx),
        Json(BackupDbBody {
            engine: Some(engine),
            database: target_db,
            description: Some("Scheduled/manual database autobackup".into()),
        }),
    )
    .await
    .map(|r| r.into_response())
}

pub async fn get_autobackup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'db_autobackup'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "enabled": false, "schedule": "0 2 * * *" }));
    Ok(ok(cfg, "Konfigurasi autobackup database diambil"))
}

pub async fn save_autobackup(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'db_autobackup', ?2, 'json', 'database', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(body.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "saved": true }), "Konfigurasi autobackup disimpan"))
}

fn find_pg_config_paths() -> (Option<std::path::PathBuf>, Option<std::path::PathBuf>) {
    let mut conf = None;
    let mut hba = None;
    if let Ok(entries) = std::fs::read_dir("/etc/postgresql") {
        let mut versions: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        versions.sort();
        if let Some(last) = versions.pop() {
            let c = last.join("main/postgresql.conf");
            let h = last.join("main/pg_hba.conf");
            if c.exists() {
                conf = Some(c);
            }
            if h.exists() {
                hba = Some(h);
            }
        }
    }
    for (c, h) in [
        ("/var/lib/pgsql/data/postgresql.conf", "/var/lib/pgsql/data/pg_hba.conf"),
        ("/var/lib/postgres/data/postgresql.conf", "/var/lib/postgres/data/pg_hba.conf"),
    ] {
        if conf.is_none() && std::path::Path::new(c).exists() {
            conf = Some(c.into());
        }
        if hba.is_none() && std::path::Path::new(h).exists() {
            hba = Some(h.into());
        }
    }
    (conf, hba)
}

fn parse_pg_setting(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let (k, rest) = trimmed.split_once('=')?;
        if k.trim() != key {
            return None;
        }
        let val = rest.split('#').next().unwrap_or("").trim();
        Some(val.trim_matches('\'').to_string())
    })
}

fn upsert_pg_setting(content: &str, key: &str, value: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('#') {
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim() == key {
                    lines.push(format!("{key} = {value}"));
                    replaced = true;
                    continue;
                }
            }
        }
        lines.push(line.to_string());
    }
    if !replaced {
        lines.push(format!("{key} = {value}"));
    }
    lines.join("\n") + "\n"
}

pub async fn get_pg_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let (conf_path, hba_path) = find_pg_config_paths();
    let content = match &conf_path {
        Some(p) => tokio::fs::read_to_string(p).await.unwrap_or_default(),
        None => String::new(),
    };
    let hba_content = match &hba_path {
        Some(p) => tokio::fs::read_to_string(p).await.unwrap_or_default(),
        None => String::new(),
    };
    let listen = parse_pg_setting(&content, "listen_addresses").unwrap_or_else(|| "localhost".into());
    let port = parse_pg_setting(&content, "port").unwrap_or_else(|| "5432".into());
    let max_connections = parse_pg_setting(&content, "max_connections").unwrap_or_else(|| "100".into());
    let shared_buffers = parse_pg_setting(&content, "shared_buffers").unwrap_or_else(|| "128MB".into());
    let remote_enabled = listen == "*" || listen.contains("0.0.0.0") || hba_content.contains("0.0.0.0/0");
    Ok(ok(
        json!({
            "installed": conf_path.is_some(),
            "configPath": conf_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            "hbaPath": hba_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            "listenAddresses": listen,
            "port": port,
            "maxConnections": max_connections,
            "sharedBuffers": shared_buffers,
            "remoteEnabled": remote_enabled,
        }),
        "Konfigurasi PostgreSQL diambil",
    ))
}

pub async fn save_pg_config(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let (conf_path, _) = find_pg_config_paths();
    let conf_path = conf_path.ok_or_else(|| AppError::NotFound("postgresql.conf tidak ditemukan".into()))?;
    let mut content = tokio::fs::read_to_string(&conf_path)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    if let Some(v) = body["listenAddresses"].as_str().filter(|s| !s.trim().is_empty()) {
        if v.contains('\n') || v.contains('\'') {
            return Err(AppError::BadRequest("listenAddresses tidak valid".into()));
        }
        content = upsert_pg_setting(&content, "listen_addresses", &format!("'{}'", v.trim()));
    }
    if let Some(p) = body["port"].as_u64().or_else(|| body["port"].as_str().and_then(|s| s.parse().ok())) {
        content = upsert_pg_setting(&content, "port", &p.clamp(1024, 65535).to_string());
    }
    if let Some(mc) = body["maxConnections"].as_u64().or_else(|| body["maxConnections"].as_str().and_then(|s| s.parse().ok())) {
        content = upsert_pg_setting(&content, "max_connections", &mc.clamp(10, 10000).to_string());
    }
    if let Some(sb) = body["sharedBuffers"].as_str().filter(|s| s.chars().all(|c| c.is_ascii_alphanumeric())) {
        content = upsert_pg_setting(&content, "shared_buffers", sb);
    }

    tokio::fs::write(&conf_path, content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let reload = panelku_core::distro::service_control("postgresql", "reload").await;
    Ok(ok(
        json!({ "saved": true, "reloaded": reload.ok, "path": conf_path.to_string_lossy() }),
        "Konfigurasi PostgreSQL disimpan",
    ))
}

pub async fn enable_pg_remote(
    user: AuthUser,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let enable = body
        .as_ref()
        .and_then(|b| b.0["enabled"].as_bool())
        .unwrap_or(true);
    let (conf_path, hba_path) = find_pg_config_paths();
    let conf_path = conf_path.ok_or_else(|| AppError::NotFound("postgresql.conf tidak ditemukan".into()))?;
    let mut content = tokio::fs::read_to_string(&conf_path)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let target_listen = if enable { "'*'" } else { "'localhost'" };
    content = upsert_pg_setting(&content, "listen_addresses", target_listen);
    tokio::fs::write(&conf_path, content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    if let Some(hp) = hba_path {
        let mut hba = tokio::fs::read_to_string(&hp).await.unwrap_or_default();
        let rule = "host all all 0.0.0.0/0 scram-sha-256";
        if enable && !hba.lines().any(|l| l.trim().contains("0.0.0.0/0")) {
            if !hba.ends_with('\n') {
                hba.push('\n');
            }
            hba.push_str(rule);
            hba.push('\n');
            let _ = tokio::fs::write(&hp, hba.as_bytes()).await;
        } else if !enable {
            let filtered: Vec<&str> = hba.lines().filter(|l| !l.trim().starts_with("host all all 0.0.0.0/0")).collect();
            let _ = tokio::fs::write(&hp, (filtered.join("\n") + "\n").as_bytes()).await;
        }
    }

    let reload = panelku_core::distro::service_control("postgresql", "restart").await;
    Ok(ok(
        json!({ "remoteEnabled": enable, "restarted": reload.ok }),
        if enable { "Akses remote PostgreSQL diaktifkan" } else { "Akses remote PostgreSQL dinonaktifkan" },
    ))
}

pub async fn list_migrations(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let migrations: Vec<Value> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM settings WHERE key = 'db_migrations'",
    )
    .fetch_optional(&ctx.db)
    .await?
    .flatten()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_default();
    Ok(ok(json!({ "migrations": migrations }), "Daftar migrasi diambil"))
}

pub async fn run_migration(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str())?;
    let db = body["database"].as_str().unwrap_or("");
    validate_identifier(db)?;
    let name = body["name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("manual_migration");
    let sql = body["sql"]
        .as_str()
        .or_else(|| body["upSql"].as_str())
        .unwrap_or("");
    if sql.trim().is_empty() {
        return Err(AppError::BadRequest("SQL migrasi tidak boleh kosong".into()));
    }

    let (ok_flag, err_msg) = match engine {
        "mysql" => run_sql_stdin("mysql", &[db], sql.as_bytes()).await?,
        "postgres" => run_sql_stdin("psql", &["-U", "postgres", "-d", db], sql.as_bytes()).await?,
        _ => return Err(AppError::BadRequest("Migrasi hanya mendukung MySQL dan PostgreSQL".into())),
    };
    if !ok_flag {
        return Err(AppError::BadRequest(format!("Migrasi gagal: {err_msg}")));
    }

    let mut list: Vec<Value> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM settings WHERE key = 'db_migrations'",
    )
    .fetch_optional(&ctx.db)
    .await?
    .flatten()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_default();

    let mig_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let entry = json!({
        "id": mig_id,
        "name": name,
        "engine": engine,
        "database": db,
        "sql": sql,
        "downSql": body["downSql"].as_str().unwrap_or(""),
        "status": "applied",
        "appliedAt": now,
        "appliedBy": user.username,
    });
    list.insert(0, entry.clone());
    let sid = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'db_migrations', ?2, 'json', 'database', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&sid)
    .bind(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(json!({ "applied": true, "migration": entry }), "Migrasi berhasil dijalankan"))
}

pub async fn rollback_migration(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let target_id = body["id"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    let mut list: Vec<Value> = sqlx::query_scalar::<_, Option<String>>(
        "SELECT value FROM settings WHERE key = 'db_migrations'",
    )
    .fetch_optional(&ctx.db)
    .await?
    .flatten()
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_default();

    let idx = if target_id.is_empty() {
        list.iter().position(|m| m["status"].as_str() == Some("applied"))
    } else {
        list.iter()
            .position(|m| m["id"].as_str() == Some(target_id) || m["name"].as_str() == Some(target_id))
    }
    .ok_or_else(|| AppError::NotFound("Migrasi untuk rollback tidak ditemukan".into()))?;

    let engine = normalize_engine(body["engine"].as_str().or_else(|| list[idx]["engine"].as_str()))?;
    let db = body["database"]
        .as_str()
        .or_else(|| list[idx]["database"].as_str())
        .unwrap_or("");
    validate_identifier(db)?;
    let down_sql = body["downSql"]
        .as_str()
        .or_else(|| body["sql"].as_str())
        .or_else(|| list[idx]["downSql"].as_str())
        .unwrap_or("");
    if down_sql.trim().is_empty() {
        return Err(AppError::BadRequest("downSql kosong untuk migrasi ini".into()));
    }

    let (ok_flag, err_msg) = match engine {
        "mysql" => run_sql_stdin("mysql", &[db], down_sql.as_bytes()).await?,
        "postgres" => {
            run_sql_stdin("psql", &["-U", "postgres", "-d", db], down_sql.as_bytes()).await?
        }
        _ => return Err(AppError::BadRequest("Rollback hanya mendukung MySQL dan PostgreSQL".into())),
    };
    if !ok_flag {
        return Err(AppError::BadRequest(format!("Rollback gagal: {err_msg}")));
    }

    let now = chrono::Utc::now().to_rfc3339();
    list[idx]["status"] = json!("rolled_back");
    list[idx]["rolledBackAt"] = json!(now);
    let sid = uuid::Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'db_migrations', ?2, 'json', 'database', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&sid)
    .bind(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(json!({ "rolledBack": true, "migration": list[idx] }), "Rollback migrasi berhasil"))
}

async fn run_sql_stdin(program: &str, args: &[&str], sql: &[u8]) -> Result<(bool, String), AppError> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let mut child = tokio::process::Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Internal(format!("Failed to spawn {program}: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(sql)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to write SQL to {program} stdin: {e}")))?;
    }

    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| AppError::Internal(format!("{program} SQL import timed out")))?
    .map_err(|e| AppError::Internal(format!("Failed waiting for {program}: {e}")))?;

    Ok((
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

pub async fn import_sql(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str())?;
    let db = body["database"].as_str().unwrap_or("");
    validate_identifier(db)?;
    let sql = body["sql"].as_str().unwrap_or("");
    if sql.trim().is_empty() {
        return Err(AppError::BadRequest("SQL content is empty".into()));
    }
    let (ok_flag, err_msg) = match engine {
        "mysql" => run_sql_stdin("mysql", &[db], sql.as_bytes()).await?,
        "postgres" => run_sql_stdin("psql", &["-U", "postgres", "-v", "ON_ERROR_STOP=1", "-d", db], sql.as_bytes()).await?,
        _ => return Err(AppError::BadRequest("Unsupported engine for SQL import".into())),
    };
    if !ok_flag {
        return Err(AppError::Internal(err_msg));
    }
    Ok(ok(json!({ "imported": true }), "SQL imported successfully"))
}

pub async fn explain_query(
    user: AuthUser,
    Json(body): Json<QueryBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.database)?;
    let sql = format!("EXPLAIN {}", body.sql.trim());
    let out = match engine {
        "mysql" => run_safe_command("mysql", &[&body.database, "-e", &sql], 10_000).await,
        "postgres" => run_safe_command("psql", &["-U", "postgres", "-d", &body.database, "-c", &sql], 10_000).await,
        _ => return Err(AppError::BadRequest("Unsupported engine".into())),
    };
    Ok(ok(json!({ "plan": out.stdout, "ok": out.ok }), "Query plan retrieved"))
}

pub async fn mutate_row(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str())?;
    let db = body["database"].as_str().unwrap_or("");
    validate_identifier(db)?;
    let sql = body["sql"].as_str().unwrap_or("");
    if sql.trim().is_empty() {
        return Err(AppError::BadRequest("SQL statement required".into()));
    }
    let out = match engine {
        "mysql" => run_safe_command("mysql", &[db, "-e", sql], 10_000).await,
        "postgres" => run_safe_command("psql", &["-U", "postgres", "-d", db, "-c", sql], 10_000).await,
        _ => return Err(AppError::BadRequest("Unsupported engine".into())),
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "affected": true }), "Row operation completed"))
}
