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
    pub database: String,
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
            "JSON.stringify(db.getCollectionNames())",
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
    validate_mongo_name(&body.database)?;

    let lock_key = format!("mongo_dump:{}", body.database);
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let backup_dir = ctx.storage_dir.join("backups").join("mongodb");
    tokio::fs::create_dir_all(&backup_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Gagal membuat direktori backup: {e}")))?;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let archive_path = backup_dir.join(format!("{}_{}.archive.gz", body.database, ts));
    let archive_arg = format!("--archive={}", archive_path.to_string_lossy());

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Mongodump {}", body.database),
            "mongodump",
            vec![
                "--db".into(),
                body.database.clone(),
                archive_arg,
                "--gzip".into(),
            ],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({
            "processId": process_id,
            "database": body.database,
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
    let process_id = ctx
        .processes
        .spawn_command(
            "Install MongoDB",
            "bash",
            vec![
                "-c".into(),
                "DEBIAN_FRONTEND=noninteractive apt-get update && apt-get install -y mongodb || apt-get install -y mongodb-org".into(),
            ],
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
    pub collection: String,
    pub filter: Option<Value>,
}

pub async fn run_query(
    user: AuthUser,
    Json(body): Json<MongoQueryBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "read")?;
    validate_mongo_name(&body.database)?;
    validate_mongo_name(&body.collection)?;
    let filter_str = body.filter.unwrap_or_else(|| json!({})).to_string();
    let eval = format!(
        "JSON.stringify(db.getCollection('{}').find({}).limit(50).toArray())",
        body.collection, filter_str
    );
    let out = run_safe_command("mongosh", &[&body.database, "--quiet", "--eval", &eval], 10_000).await;
    let docs: Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|_| json!([]));
    Ok(ok(json!({ "documents": docs }), "Query MongoDB selesai"))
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
    let eval = format!(
        "db.createUser({{ user: '{uname}', pwd: '{}', roles: [{{ role: 'readWrite', db: '{db}' }}] }})",
        pwd.replace('\'', "\\'")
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
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("mongodb", "manage")?;
    let path = body["path"].as_str().unwrap_or("").trim();
    if path.is_empty() || path.contains("..") {
        return Err(AppError::BadRequest("Invalid restore path".into()));
    }
    let out = run_safe_command("mongorestore", &[path], 60_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "restored": true }), "Restore MongoDB selesai"))
}
