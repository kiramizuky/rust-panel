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
    State(_ctx): State<DataCtx>,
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

pub async fn query_history(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    Ok(ok(json!({ "history": [] }), "Riwayat query diambil"))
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

pub async fn get_pg_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    Ok(ok(json!({ "remoteEnabled": false }), "Konfigurasi PostgreSQL diambil"))
}

pub async fn list_migrations(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    Ok(ok(json!({ "migrations": [] }), "Daftar migrasi diambil"))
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
        "mysql" => {
            use std::process::Stdio;
            use tokio::io::AsyncWriteExt;

            let mut child = tokio::process::Command::new("mysql")
                .arg(db)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| AppError::Internal(format!("Failed to spawn mysql: {e}")))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(sql.as_bytes())
                    .await
                    .map_err(|e| AppError::Internal(format!("Failed to write SQL to mysql stdin: {e}")))?;
            }
            let output = child
                .wait_with_output()
                .await
                .map_err(|e| AppError::Internal(format!("Failed waiting for mysql: {e}")))?;
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        }
        "postgres" => {
            let tmp = format!("/tmp/panelku_import_{}.sql", uuid::Uuid::new_v4());
            tokio::fs::write(&tmp, sql.as_bytes())
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let out = run_safe_command("psql", &["-U", "postgres", "-d", db, "-f", &tmp], 30_000).await;
            let _ = tokio::fs::remove_file(&tmp).await;
            (out.ok, out.stderr)
        }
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
