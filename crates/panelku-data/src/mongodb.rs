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
pub struct MongoActionBody {
    pub action: String,
}

#[derive(Deserialize)]
pub struct MongoDbQuery {
    pub database: String,
}

#[derive(Deserialize)]
pub struct MongoDumpBody {
    pub database: Option<String>,
}

fn validate_mongo_name(name: &str) -> Result<(), AppError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(AppError::BadRequest("Nama database MongoDB tidak valid".into()));
    }
    Ok(())
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;

    let installed = run_safe_command("which", &["mongod"], 3000).await.ok;
    if !installed {
        return Ok(ok(
            json!({ "installed": false, "running": false }),
            "MongoDB tidak terpasang",
        ));
    }

    let svc = run_safe_command("systemctl", &["is-active", "mongod"], 3000).await;
    let ver = run_safe_command("mongod", &["--version"], 3000).await;

    Ok(ok(
        json!({
            "installed": true,
            "running": svc.ok && svc.stdout.trim() == "active",
            "version": ver.stdout.lines().next().unwrap_or("").trim(),
        }),
        "Status MongoDB berhasil diambil",
    ))
}

pub async fn server_info(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;
    let status_out = run_safe_command(
        "mongosh",
        &[
            "--quiet",
            "--eval",
            "JSON.stringify((function(){ var s = db.serverStatus(); return { uptime: s.uptime, connections: s.connections, storageEngine: s.storageEngine ? s.storageEngine.name : '', mem: s.mem, opcounters: s.opcounters }; })())",
        ],
        10_000,
    )
    .await;
    let dbs_out = run_safe_command(
        "mongosh",
        &[
            "--quiet",
            "--eval",
            "JSON.stringify(db.adminCommand({ listDatabases: 1 }).databases || [])",
        ],
        10_000,
    )
    .await;
    let server_val: Value =
        serde_json::from_str(status_out.stdout.trim()).unwrap_or_else(|_| json!({}));
    let databases_val: Value =
        serde_json::from_str(dbs_out.stdout.trim()).unwrap_or_else(|_| json!([]));
    Ok(ok(
        json!({
            "server": { "server": server_val },
            "databases": databases_val,
        }),
        "Informasi server MongoDB diambil",
    ))
}

pub async fn service_action(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<MongoActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;

    if !matches!(body.action.as_str(), "start" | "stop" | "restart") {
        return Err(AppError::BadRequest("Aksi MongoDB tidak valid".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire("mongodb_service")
        .map_err(AppError::Conflict)?;

    let out = run_safe_command("systemctl", &[&body.action, "mongod"], 15_000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal {} MongoDB: {}",
            body.action, out.stderr
        )));
    }

    Ok(ok(
        json!({ "action": body.action, "status": "ok" }),
        format!("MongoDB berhasil di-{}", body.action),
    ))
}

pub async fn list_databases(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;

    let out = run_safe_command(
        "mongosh",
        &[
            "--quiet",
            "--eval",
            "JSON.stringify(db.adminCommand({ listDatabases: 1 }).databases)",
        ],
        10_000,
    )
    .await;

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal mengambil database MongoDB: {}",
            out.stderr
        )));
    }

    let databases: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|_| json!([]));
    Ok(ok(
        json!({ "databases": databases }),
        "Daftar database MongoDB berhasil diambil",
    ))
}

pub async fn list_collections(
    user: AuthUser,
    State(_ctx): State<DataCtx>,
    Query(q): Query<MongoDbQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;
    validate_mongo_name(&q.database)?;

    let out = run_safe_command(
        "mongosh",
        &[
            &q.database,
            "--quiet",
            "--eval",
            "JSON.stringify(db.getCollectionNames().map(function(n){ return { name: n, count: db.getCollection(n).estimatedDocumentCount() }; }))",
        ],
        10_000,
    )
    .await;

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal mengambil koleksi MongoDB: {}",
            out.stderr
        )));
    }

    let collections: Value =
        serde_json::from_str(out.stdout.trim()).unwrap_or_else(|_| json!([]));
    Ok(ok(
        json!({ "database": q.database, "collections": collections }),
        "Daftar koleksi MongoDB berhasil diambil",
    ))
}

pub async fn dump_database(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<MongoDumpBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    let db_opt = body
        .database
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(db) = db_opt {
        validate_mongo_name(db)?;
    }

    let label = db_opt.unwrap_or("all");
    let lock_key = format!("mongo_dump:{label}");
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let backup_dir = ctx.storage_dir.join("backups").join("mongodb");
    tokio::fs::create_dir_all(&backup_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Gagal membuat direktori backup: {e}")))?;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let archive_path = backup_dir.join(format!("{label}_{ts}.archive.gz"));
    let archive_arg = format!("--archive={}", archive_path.to_string_lossy());

    let mut args = Vec::new();
    if let Some(db) = db_opt {
        args.push("--db".into());
        args.push(db.to_string());
    }
    args.push(archive_arg);
    args.push("--gzip".into());

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Mongodump {label}"),
            "mongodump",
            args,
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({
            "processId": process_id,
            "database": label,
            "archivePath": archive_path.to_string_lossy(),
        }),
        "Proses dump MongoDB dimulai",
    ))
}

pub async fn install_mongodb(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    let guard = ctx.locks.try_acquire_owned("mongodb_install").map_err(AppError::Conflict)?;
    let cmd = panelku_core::distro::pkg_install_cmd("mongodb").await;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install MongoDB",
            "bash",
            vec!["-c".into(), cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Instalasi MongoDB dimulai"))
}

pub async fn drop_database(
    user: AuthUser,
    axum::extract::Path(db): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    validate_mongo_name(&db)?;
    let out = run_safe_command(
        "mongosh",
        &[&db, "--quiet", "--eval", "db.dropDatabase()"],
        10_000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "database": db, "dropped": true }), "Database MongoDB dihapus"))
}

pub async fn list_collections_by_path(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    axum::extract::Path(db): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    list_collections(user, State(ctx), Query(MongoDbQuery { database: db })).await
}

#[derive(Deserialize)]
pub struct CreateCollectionBody {
    pub name: String,
}

pub async fn create_collection(
    user: AuthUser,
    axum::extract::Path(db): axum::extract::Path<String>,
    Json(body): Json<CreateCollectionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    validate_mongo_name(&db)?;
    validate_mongo_name(&body.name)?;
    let eval = format!("db.createCollection('{}')", body.name);
    let out = run_safe_command("mongosh", &[&db, "--quiet", "--eval", &eval], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "database": db, "collection": body.name }), "Koleksi MongoDB dibuat"))
}

pub async fn drop_collection(
    user: AuthUser,
    axum::extract::Path((db, col)): axum::extract::Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    validate_mongo_name(&db)?;
    validate_mongo_name(&col)?;
    let eval = format!("db.getCollection('{col}').drop()");
    let out = run_safe_command("mongosh", &[&db, "--quiet", "--eval", &eval], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "database": db, "collection": col, "dropped": true }), "Koleksi MongoDB dihapus"))
}

pub async fn list_users(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;
    let out = run_safe_command(
        "mongosh",
        &["admin", "--quiet", "--eval", "JSON.stringify(db.getUsers().users || [])"],
        10_000,
    )
    .await;
    let users: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|_| json!([]));
    Ok(ok(json!({ "users": users }), "Daftar user MongoDB"))
}

#[derive(Deserialize)]
pub struct MongoQueryBody {
    pub database: String,
    pub collection: Option<String>,
    pub filter: Option<Value>,
    pub query: Option<String>,
}

pub async fn run_query(
    user: AuthUser,
    Json(body): Json<MongoQueryBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;
    validate_mongo_name(&body.database)?;
    let col = body
        .collection
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("collection wajib diisi".into()))?;
    validate_mongo_name(col)?;

    let filter_val = if let Some(f) = body.filter {
        f
    } else if let Some(q) = body.query.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        serde_json::from_str::<Value>(q).map_err(|_| {
            AppError::BadRequest("Query must be a valid JSON filter object (raw JS eval is disabled for security)".into())
        })?
    } else {
        json!({})
    };
    if !filter_val.is_object() {
        return Err(AppError::BadRequest("MongoDB filter must be a JSON object".into()));
    }
    let filter_str = serde_json::to_string(&filter_val).unwrap_or_else(|_| "{}".into());
    let eval = format!(
        "JSON.stringify(db.getCollection('{col}').find({filter_str}).limit(50).toArray())"
    );
    let out = run_safe_command("mongosh", &[&body.database, "--quiet", "--eval", &eval], 10_000).await;
    if !out.ok {
        return Err(AppError::BadRequest(format!("MongoDB query error: {}", out.stderr)));
    }
    let parsed: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|_| json!(out.stdout.trim()));
    Ok(ok(
        json!({ "result": parsed, "documents": parsed }),
        "Query MongoDB selesai",
    ))
}

pub async fn create_database(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    let name = body["name"].as_str().unwrap_or("").trim();
    validate_mongo_name(name)?;
    let col = body["collection"].as_str().unwrap_or("init").trim();
    validate_mongo_name(col)?;
    let eval = format!("db.createCollection('{col}')");
    let out = run_safe_command("mongosh", &[name, "--quiet", "--eval", &eval], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "database": name, "created": true }), "Database MongoDB dibuat"))
}

pub async fn create_user(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    let uname = body["username"].as_str().unwrap_or("").trim();
    let pwd = body["password"].as_str().unwrap_or("");
    let db = body["database"].as_str().unwrap_or("admin").trim();
    validate_mongo_name(uname)?;
    validate_mongo_name(db)?;
    let roles_json = if let Some(roles_arr) = body["roles"].as_array().filter(|a| !a.is_empty()) {
        let mut sanitized = Vec::new();
        for r in roles_arr {
            if let (Some(role), Some(rdb)) = (r["role"].as_str(), r["db"].as_str()) {
                let role_t = role.trim();
                let rdb_t = rdb.trim();
                if role_t.chars().all(|c| c.is_ascii_alphanumeric())
                    && validate_mongo_name(rdb_t).is_ok()
                {
                    sanitized.push(json!({ "role": role_t, "db": rdb_t }));
                }
            }
        }
        if sanitized.is_empty() {
            json!([{ "role": "readWrite", "db": db }]).to_string()
        } else {
            serde_json::to_string(&sanitized).unwrap_or_else(|_| "[]".into())
        }
    } else {
        json!([{ "role": "readWrite", "db": db }]).to_string()
    };
    let user_js = serde_json::to_string(uname).unwrap_or_else(|_| "\"\"".into());
    let pwd_js = serde_json::to_string(pwd).unwrap_or_else(|_| "\"\"".into());
    let eval = format!(
        "db.createUser({{ user: {user_js}, pwd: {pwd_js}, roles: {roles_json} }})"
    );
    let out = run_safe_command("mongosh", &[db, "--quiet", "--eval", &eval], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "username": uname, "created": true }), "User MongoDB dibuat"))
}

pub async fn drop_user(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    validate_mongo_name(&name)?;
    let eval = format!("db.dropUser('{name}')");
    let out = run_safe_command("mongosh", &["admin", "--quiet", "--eval", &eval], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "username": name, "deleted": true }), "User MongoDB dihapus"))
}

pub async fn restore_database(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    let raw_path = body["path"].as_str().unwrap_or("").trim();
    if raw_path.is_empty()
        || raw_path.starts_with('-')
        || raw_path.contains("..")
        || raw_path.chars().any(|c| c.is_control())
    {
        return Err(AppError::BadRequest("Invalid restore path".into()));
    }
    let backups_dir = ctx.storage_dir.join("backups");
    let canon_backups = std::fs::canonicalize(&backups_dir)
        .map_err(|_| AppError::BadRequest("Backups directory does not exist".into()))?;
    let candidate = if std::path::Path::new(raw_path).is_absolute() {
        std::path::PathBuf::from(raw_path)
    } else {
        backups_dir.join(raw_path.trim_start_matches('/'))
    };
    let canon_target = std::fs::canonicalize(&candidate)
        .map_err(|_| AppError::NotFound("Restore path not found".into()))?;
    if !canon_target.starts_with(&canon_backups) {
        return Err(AppError::Forbidden(
            "Restore path must stay inside backups directory".into(),
        ));
    }
    let path = canon_target.to_string_lossy().into_owned();
    let db_opt = body["database"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(db) = db_opt {
        validate_mongo_name(db)?;
    }
    let is_archive = path.ends_with(".gz") || path.ends_with(".archive");
    let archive_arg = format!("--archive={path}");
    let ns_arg = db_opt.map(|d| format!("--nsInclude={d}.*"));
    let mut args: Vec<&str> = Vec::new();
    if is_archive {
        args.push(&archive_arg);
        if path.ends_with(".gz") {
            args.push("--gzip");
        }
        if let Some(ref ns) = ns_arg {
            args.push(ns);
        }
    } else {
        if let Some(db) = db_opt {
            args.push("--db");
            args.push(db);
        }
        args.push("--");
        args.push(&path);
    }
    let out = run_safe_command("mongorestore", &args, 60_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "restored": true }), "Restore MongoDB selesai"))
}
