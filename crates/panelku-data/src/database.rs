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
    #[serde(alias = "type")]
    pub engine: Option<String>,
    #[serde(alias = "name")]
    pub database: Option<String>,
    pub schema: Option<String>,
    #[serde(alias = "profileId")]
    pub profile_id: Option<String>,
}

#[derive(Deserialize)]
pub struct CreateDropDbBody {
    #[serde(alias = "type")]
    pub engine: Option<String>,
    pub name: String,
}

#[derive(Deserialize)]
pub struct QueryBody {
    #[serde(alias = "type")]
    pub engine: Option<String>,
    #[serde(alias = "name")]
    pub database: String,
    #[serde(alias = "query")]
    pub sql: String,
}

#[derive(Deserialize)]
pub struct BackupDbBody {
    #[serde(alias = "type")]
    pub engine: Option<String>,
    #[serde(alias = "name")]
    pub database: String,
    pub description: Option<String>,
}

fn parse_tsv_rows(raw: &str) -> (Vec<String>, Vec<Value>) {
    let mut lines = raw.lines().filter(|l| !l.is_empty());
    let Some(header_line) = lines.next() else {
        return (Vec::new(), Vec::new());
    };
    let columns: Vec<String> = header_line.split('\t').map(|s| s.to_string()).collect();
    let mut rows: Vec<Value> = Vec::new();
    for line in lines {
        let vals: Vec<&str> = line.split('\t').collect();
        let mut obj = serde_json::Map::new();
        for (i, col) in columns.iter().enumerate() {
            let v = vals.get(i).copied().unwrap_or("");
            if v == "NULL" || v == "\\N" {
                obj.insert(col.clone(), Value::Null);
            } else {
                obj.insert(col.clone(), Value::String(v.to_string()));
            }
        }
        rows.push(Value::Object(obj));
    }
    (columns, rows)
}

fn sql_quote_val(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Bool(b) => if *b { "TRUE".to_string() } else { "FALSE".to_string() },
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "''")),
        other => format!("'{}'", other.to_string().replace('\\', "\\\\").replace('\'', "''")),
    }
}

fn pg_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn mysql_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn parse_port_value(v: &Option<Value>, default_port: u16) -> u16 {
    v.as_ref()
        .and_then(|val| {
            val.as_u64()
                .or_else(|| val.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .map(|n| n.clamp(1, 65535) as u16)
        .unwrap_or(default_port)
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

    let mysql_ver = run_safe_command("mysql", &["--version"], 3000).await;
    let pg_ver = run_safe_command("psql", &["--version"], 3000).await;
    let sqlite_ver = run_safe_command("sqlite3", &["--version"], 3000).await;
    let mysql_running = (mariadb_svc.ok && mariadb_svc.stdout.trim() == "active")
        || (mysql_svc.ok && mysql_svc.stdout.trim() == "active");
    let pg_running = pg_svc.ok && pg_svc.stdout.trim() == "active";
    let mysql_v = mysql_ver.stdout.trim().to_string();
    let pg_v = pg_ver.stdout.trim().to_string();
    let sqlite_v = sqlite_ver.stdout.trim().to_string();

    Ok(ok(
        json!({
            "mysql": {
                "installed": mysql_bin,
                "running": mysql_running,
                "version": mysql_v,
            },
            "postgres": {
                "installed": pg_bin,
                "running": pg_running,
                "version": pg_v,
            },
            "sqlite": {
                "installed": sqlite_bin,
                "version": sqlite_v,
            },
            "native": {
                "mysql": { "installed": mysql_bin, "running": mysql_running, "version": mysql_v },
                "postgres": { "installed": pg_bin, "running": pg_running, "version": pg_v },
                "sqlite": { "installed": sqlite_bin, "version": sqlite_v },
            },
            "docker": [],
            "otherPanels": [],
            "ports": { "mysql": 3306, "postgres": 5432 },
            "versionMatrix": {
                "mysql": { "installed": mysql_bin, "version": mysql_v },
                "postgres": { "installed": pg_bin, "version": pg_v },
                "sqlite": { "installed": sqlite_bin, "version": sqlite_v },
            },
        }),
        "Status engine database berhasil diambil",
    ))
}

#[derive(Debug, Clone)]
pub(crate) struct DbCred {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCredProfile {
    id: String,
    label: String,
    host: String,
    port: u16,
    username: String,
    encrypted_password: String,
    #[serde(default)]
    is_active: bool,
    #[serde(default)]
    updated_at: String,
}

async fn load_cred_profiles(ctx: &DataCtx, engine: &str) -> Vec<StoredCredProfile> {
    let list_key = format!("db_cred_profiles_{engine}");
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
        .bind(&list_key)
        .fetch_optional(&ctx.db)
        .await
        .ok()
        .flatten();

    if let Some(raw) = row.and_then(|(v,)| v) {
        if let Ok(mut profiles) = serde_json::from_str::<Vec<StoredCredProfile>>(&raw) {
            if !profiles.is_empty() {
                if !profiles.iter().any(|p| p.is_active) {
                    profiles[0].is_active = true;
                }
                return profiles;
            }
        }
    }

    // Migrate legacy single-profile `db_cred_{engine}` if present
    let legacy_key = format!("db_cred_{engine}");
    let legacy_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&legacy_key)
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();

    if let Some(meta) = legacy_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    {
        let default_port: u16 = if engine == "postgres" { 5432 } else { 3306 };
        let default_user = if engine == "postgres" { "postgres" } else { "root" };
        let host = meta
            .get("host")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("127.0.0.1")
            .to_string();
        let port = meta
            .get("port")
            .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.trim().parse().ok())))
            .map(|n| n.clamp(1, 65535) as u16)
            .unwrap_or(default_port);
        let username = meta
            .get("username")
            .or_else(|| meta.get("user"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(default_user)
            .to_string();
        let enc_pw = meta
            .get("encryptedPassword")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_default();
        let updated_at = meta
            .get("updatedAt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        return vec![StoredCredProfile {
            id: "default".to_string(),
            label: format!("{username}@{host}:{port}"),
            host,
            port,
            username,
            encrypted_password: enc_pw,
            is_active: true,
            updated_at,
        }];
    }

    Vec::new()
}

async fn save_cred_profiles(
    ctx: &DataCtx,
    engine: &str,
    profiles: &[StoredCredProfile],
) -> Result<(), AppError> {
    let list_key = format!("db_cred_profiles_{engine}");
    let now = chrono::Utc::now().to_rfc3339();
    let json_str = serde_json::to_string(profiles)
        .map_err(|e| AppError::Internal(format!("Serialize profiles error: {e}")))?;
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'database', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&list_key)
    .bind(&json_str)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    // Sync active profile to legacy `db_cred_{engine}` for full compatibility
    let legacy_key = format!("db_cred_{engine}");
    if let Some(active) = profiles.iter().find(|p| p.is_active).or_else(|| profiles.first()) {
        let legacy_payload = json!({
            "host": active.host,
            "port": active.port,
            "username": active.username,
            "encryptedPassword": active.encrypted_password,
            "updatedAt": now,
        })
        .to_string();
        sqlx::query(
            "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'json', 'database', ?4, ?4)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&legacy_key)
        .bind(&legacy_payload)
        .bind(&now)
        .execute(&ctx.db)
        .await?;
    } else {
        let _ = sqlx::query("DELETE FROM settings WHERE key = ?1")
            .bind(&legacy_key)
            .execute(&ctx.db)
            .await;
    }

    Ok(())
}

async fn load_db_cred_for(ctx: &DataCtx, engine: &str, profile_id: Option<&str>) -> DbCred {
    let default_port: u16 = if engine == "postgres" { 5432 } else { 3306 };
    let default_user = if engine == "postgres" { "postgres" } else { "root" };
    let profiles = load_cred_profiles(ctx, engine).await;

    let selected = if let Some(pid) = profile_id.map(str::trim).filter(|s| !s.is_empty()) {
        profiles.iter().find(|p| p.id == pid)
    } else {
        profiles.iter().find(|p| p.is_active).or_else(|| profiles.first())
    };

    if let Some(p) = selected {
        let password = if p.encrypted_password.is_empty() {
            String::new()
        } else {
            ctx.vault.decrypt(&p.encrypted_password).unwrap_or_default()
        };
        return DbCred {
            host: p.host.clone(),
            port: p.port,
            username: p.username.clone(),
            password,
        };
    }

    let env_host = if engine == "postgres" {
        std::env::var("DB_PG_HOST").ok()
    } else {
        std::env::var("DB_MYSQL_HOST").ok()
    };
    let env_port = if engine == "postgres" {
        std::env::var("DB_PG_PORT").ok().and_then(|s| s.parse::<u16>().ok())
    } else {
        std::env::var("DB_MYSQL_PORT").ok().and_then(|s| s.parse::<u16>().ok())
    };
    let env_user = if engine == "postgres" {
        std::env::var("DB_PG_USER").ok()
    } else {
        std::env::var("DB_MYSQL_USER").ok()
    };
    let env_pass = if engine == "postgres" {
        std::env::var("DB_PG_PASSWORD").ok()
    } else {
        std::env::var("DB_MYSQL_PASSWORD").ok()
    };

    DbCred {
        host: env_host.unwrap_or_else(|| "127.0.0.1".into()),
        port: env_port.unwrap_or(default_port),
        username: env_user.unwrap_or_else(|| default_user.into()),
        password: env_pass.unwrap_or_default(),
    }
}

pub(crate) async fn load_db_cred(ctx: &DataCtx, engine: &str) -> DbCred {
    load_db_cred_for(ctx, engine, None).await
}

async fn run_cli_with_env(
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout_ms: u64,
) -> panelku_core::guard::CommandOutput {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), cmd.output()).await {
        Ok(Ok(out)) => panelku_core::guard::CommandOutput {
            ok: out.status.success(),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
            exit_code: out.status.code().unwrap_or(if out.status.success() { 0 } else { 1 }),
        },
        Ok(Err(e)) => panelku_core::guard::CommandOutput {
            ok: false,
            stdout: String::new(),
            stderr: e.to_string(),
            exit_code: 1,
        },
        Err(_) => panelku_core::guard::CommandOutput {
            ok: false,
            stdout: String::new(),
            stderr: format!("Command {program} timed out after {timeout_ms}ms"),
            exit_code: 124,
        },
    }
}

fn is_local_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h.is_empty() || h == "localhost" || h == "127.0.0.1" || h == "::1"
}

async fn run_mysql_cmd(
    ctx: &DataCtx,
    db: Option<&str>,
    extra_args: &[&str],
    sql: &str,
    timeout_ms: u64,
) -> panelku_core::guard::CommandOutput {
    let cred = load_db_cred(ctx, "mysql").await;
    run_mysql_cmd_with_cred(&cred, db, extra_args, sql, timeout_ms).await
}

async fn run_mysql_cmd_with_cred(
    cred: &DbCred,
    db: Option<&str>,
    extra_args: &[&str],
    sql: &str,
    timeout_ms: u64,
) -> panelku_core::guard::CommandOutput {
    let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else {
        cred.host.clone()
    };

    let mut args = vec![
        "-h".to_string(),
        host_target,
        "-P".to_string(),
        cred.port.to_string(),
        "-u".to_string(),
        cred.username.clone(),
    ];
    for a in extra_args {
        args.push((*a).to_string());
    }
    if let Some(d) = db {
        args.push(d.to_string());
    }
    args.push("-e".to_string());
    args.push(sql.to_string());

    let envs: Vec<(&str, &str)> = if cred.password.is_empty() {
        Vec::new()
    } else {
        vec![("MYSQL_PWD", cred.password.as_str())]
    };
    let out = run_cli_with_env("mysql", &args, &envs, timeout_ms).await;
    if out.ok || !is_local_host(&cred.host) {
        return out;
    }

    // Fallback for local unix_socket auth (Debian/Ubuntu/Rocky MariaDB default)
    let mut sock_args = vec!["-u".to_string(), "root".to_string()];
    for a in extra_args {
        sock_args.push((*a).to_string());
    }
    if let Some(d) = db {
        sock_args.push(d.to_string());
    }
    sock_args.push("-e".to_string());
    sock_args.push(sql.to_string());
    let sock_out = run_cli_with_env("mysql", &sock_args, &[], timeout_ms).await;
    if sock_out.ok {
        return sock_out;
    }

    // Final bare fallback (uses ~/.my.cnf if present)
    let mut bare_args: Vec<String> = extra_args.iter().map(|s| (*s).to_string()).collect();
    if let Some(d) = db {
        bare_args.push(d.to_string());
    }
    bare_args.push("-e".to_string());
    bare_args.push(sql.to_string());
    let bare_out = run_cli_with_env("mysql", &bare_args, &[], timeout_ms).await;
    if bare_out.ok {
        bare_out
    } else {
        out
    }
}

async fn run_pg_cmd(
    ctx: &DataCtx,
    db: Option<&str>,
    extra_args: &[&str],
    sql: &str,
    timeout_ms: u64,
) -> panelku_core::guard::CommandOutput {
    let cred = load_db_cred(ctx, "postgres").await;
    run_pg_cmd_with_cred(&cred, db, extra_args, sql, timeout_ms).await
}

async fn run_pg_cmd_with_cred(
    cred: &DbCred,
    db: Option<&str>,
    extra_args: &[&str],
    sql: &str,
    timeout_ms: u64,
) -> panelku_core::guard::CommandOutput {
    let is_local = is_local_host(&cred.host);
    let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else {
        cred.host.clone()
    };

    let build_tcp_args = || {
        let mut a = vec![
            "-h".to_string(),
            host_target.clone(),
            "-p".to_string(),
            cred.port.to_string(),
            "-U".to_string(),
            cred.username.clone(),
        ];
        if let Some(d) = db {
            a.push("-d".to_string());
            a.push(d.to_string());
        }
        for ea in extra_args {
            a.push((*ea).to_string());
        }
        a.push("-c".to_string());
        a.push(sql.to_string());
        a
    };

    // 1. If password is provided or host is remote, try TCP with PGPASSWORD first
    let mut last_out = None;
    if !cred.password.is_empty() || !is_local {
        let args = build_tcp_args();
        let envs: Vec<(&str, &str)> = if cred.password.is_empty() {
            Vec::new()
        } else {
            vec![("PGPASSWORD", cred.password.as_str())]
        };
        let out = run_cli_with_env("psql", &args, &envs, timeout_ms).await;
        if out.ok || !is_local {
            return out;
        }
        last_out = Some(out);
    }

    // 2. Local Linux peer authentication via `runuser -u postgres -- psql`
    if is_local {
        let mut peer_args = vec![
            "-u".to_string(),
            "postgres".to_string(),
            "--".to_string(),
            "psql".to_string(),
        ];
        if let Some(d) = db {
            peer_args.push("-d".to_string());
            peer_args.push(d.to_string());
        }
        for ea in extra_args {
            peer_args.push((*ea).to_string());
        }
        peer_args.push("-c".to_string());
        peer_args.push(sql.to_string());
        let peer_out = run_cli_with_env("runuser", &peer_args, &[], timeout_ms).await;
        if peer_out.ok {
            return peer_out;
        }
        if last_out.is_none() {
            last_out = Some(peer_out);
        }
    }

    // 3. Fallback direct `psql -U postgres`
    let mut direct_args = vec!["-U".to_string(), "postgres".to_string()];
    if let Some(d) = db {
        direct_args.push("-d".to_string());
        direct_args.push(d.to_string());
    }
    for ea in extra_args {
        direct_args.push((*ea).to_string());
    }
    direct_args.push("-c".to_string());
    direct_args.push(sql.to_string());
    let direct_out = run_cli_with_env("psql", &direct_args, &[], timeout_ms).await;
    if direct_out.ok {
        return direct_out;
    }

    last_out.unwrap_or(direct_out)
}

fn scan_sqlite_files(storage_dir: &std::path::Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut roots = vec![storage_dir.to_path_buf()];
    let www = std::path::PathBuf::from("/var/www");
    if www.is_dir() {
        roots.push(www);
    }

    fn walk(dir: &std::path::Path, depth: usize, out: &mut Vec<String>) {
        if depth > 2 || out.len() >= 50 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= 50 {
                break;
            }
            let path = entry.path();
            if path.is_dir() {
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !name.starts_with('.') && name != "node_modules" && name != "vendor" {
                    walk(&path, depth + 1, out);
                }
            } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                let lower = ext.to_ascii_lowercase();
                if matches!(lower.as_str(), "db" | "sqlite" | "sqlite3") {
                    out.push(path.to_string_lossy().to_string());
                }
            }
        }
    }

    for root in roots {
        if root.is_dir() {
            walk(&root, 0, &mut found);
        }
    }
    found.sort();
    found.dedup();
    found
}

pub async fn list_databases(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;

    let ctx_my = ctx.clone();
    let fetch_mysql = async move || -> Vec<String> {
        let out = run_mysql_cmd(&ctx_my, None, &["-N"], "SHOW DATABASES;", 8_000).await;
        if !out.ok {
            return Vec::new();
        }
        out.stdout
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| {
                !l.is_empty()
                    && !matches!(
                        l.as_str(),
                        "information_schema" | "performance_schema" | "sys"
                    )
            })
            .collect()
    };

    let ctx_pg = ctx.clone();
    let fetch_pg = async move || -> Vec<String> {
        let out = run_pg_cmd(
            &ctx_pg,
            Some("postgres"),
            &["-At"],
            "SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname;",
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

    let sqlite_dbs = scan_sqlite_files(&ctx.storage_dir);

    if let Some(ref eng) = q.engine {
        let engine = normalize_engine(Some(eng))?;
        let dbs = match engine {
            "mysql" => fetch_mysql().await,
            "postgres" => fetch_pg().await,
            "sqlite" => sqlite_dbs,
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
            "sqlite": sqlite_dbs,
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
            run_mysql_cmd(&ctx, None, &[], &sql, 10_000).await
        }
        "postgres" => {
            let sql = format!("CREATE DATABASE \"{}\";", body.name);
            run_pg_cmd(&ctx, Some("postgres"), &[], &sql, 10_000).await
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
            run_mysql_cmd(&ctx, None, &[], &sql, 10_000).await
        }
        "postgres" => {
            let sql = format!("DROP DATABASE \"{}\";", body.name);
            run_pg_cmd(&ctx, Some("postgres"), &[], &sql, 10_000).await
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

pub async fn list_schemas(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    if engine != "postgres" {
        return Ok(ok(json!([]), "Schemas only apply to PostgreSQL"));
    }
    let db_name = q
        .database
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Parameter database wajib diisi".into()))?;
    validate_identifier(db_name)?;
    let out = run_pg_cmd(
        &ctx,
        Some(db_name),
        &["-At"],
        "SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT LIKE 'pg_%' AND schema_name <> 'information_schema' ORDER BY schema_name;",
        10_000,
    )
    .await;
    let schemas: Vec<String> = if out.ok {
        let mut s: Vec<String> = out
            .stdout
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if s.is_empty() {
            s.push("public".into());
        }
        s
    } else {
        vec!["public".into()]
    };
    Ok(ok(json!(schemas), "Daftar schema PostgreSQL diambil"))
}

pub async fn list_tables(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    let db_name = q
        .database
        .as_deref()
        .ok_or_else(|| AppError::BadRequest("Parameter database wajib diisi".into()))?;
    validate_identifier(db_name)?;
    let schema = q
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("public");
    validate_identifier(schema)?;

    let tables: Vec<String> = match engine {
        "mysql" => {
            let out = run_mysql_cmd(&ctx, Some(db_name), &["-N"], "SHOW TABLES;", 10_000).await;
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
            let query = format!(
                "SELECT tablename FROM pg_tables WHERE schemaname = '{}' ORDER BY tablename;",
                schema.replace('\'', "''")
            );
            let out = run_pg_cmd(&ctx, Some(db_name), &["-At"], &query, 10_000).await;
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
        json!({ "engine": engine, "database": db_name, "schema": schema, "tables": tables }),
        "Daftar tabel berhasil diambil",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TableDataQuery {
    #[serde(alias = "type")]
    pub engine: Option<String>,
    #[serde(alias = "name")]
    pub database: String,
    pub table: String,
    pub schema: Option<String>,
    pub page: Option<usize>,
    pub limit: Option<usize>,
    pub sort_column: Option<String>,
    pub sort_dir: Option<String>,
}

pub async fn table_data(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Query(q): Query<TableDataQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    validate_identifier(&q.database)?;
    validate_identifier(&q.table)?;
    let schema = q
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("public");
    validate_identifier(schema)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let page = q.page.unwrap_or(1).max(1);
    let offset = (page - 1) * limit;

    let order_clause = match q.sort_column.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(col) if validate_identifier(col).is_ok() => {
            let dir = if q.sort_dir.as_deref().is_some_and(|d| d.eq_ignore_ascii_case("DESC")) {
                "DESC"
            } else {
                "ASC"
            };
            if engine == "postgres" {
                format!(" ORDER BY {} {dir}", pg_ident(col))
            } else {
                format!(" ORDER BY {} {dir}", mysql_ident(col))
            }
        }
        _ => String::new(),
    };

    let (count_out, data_out) = match engine {
        "mysql" => {
            let tbl = mysql_ident(&q.table);
            let c_sql = format!("SELECT COUNT(*) FROM {tbl};");
            let d_sql = format!("SELECT * FROM {tbl}{order_clause} LIMIT {limit} OFFSET {offset};");
            (
                run_mysql_cmd(&ctx, Some(&q.database), &["-N"], &c_sql, 10_000).await,
                run_mysql_cmd(&ctx, Some(&q.database), &["-B"], &d_sql, 10_000).await,
            )
        }
        "postgres" => {
            let tbl = format!("{}.{}", pg_ident(schema), pg_ident(&q.table));
            let c_sql = format!("SELECT COUNT(*) FROM {tbl};");
            let d_sql = format!("SELECT * FROM {tbl}{order_clause} LIMIT {limit} OFFSET {offset};");
            (
                run_pg_cmd(&ctx, Some(&q.database), &["-At"], &c_sql, 10_000).await,
                run_pg_cmd(
                    &ctx,
                    Some(&q.database),
                    &["-A", "-F", "\t", "-P", "footer=off"],
                    &d_sql,
                    10_000,
                )
                .await,
            )
        }
        _ => return Err(AppError::BadRequest("Engine tidak didukung untuk browse tabel".into())),
    };

    if !data_out.ok {
        return Err(AppError::Internal(format!("Gagal membaca data tabel: {}", data_out.stderr)));
    }
    let total: usize = count_out.stdout.trim().parse().unwrap_or(0);
    let (columns, rows) = parse_tsv_rows(&data_out.stdout);
    Ok(ok(
        json!({ "rows": rows, "columns": columns, "total": total, "page": page, "limit": limit }),
        "Data tabel berhasil diambil",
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
        "mysql" => run_mysql_cmd(&ctx, Some(&body.database), &["-B"], sql, 15_000).await,
        "postgres" => {
            run_pg_cmd(
                &ctx,
                Some(&body.database),
                &["-A", "-F", "\t", "-P", "footer=off"],
                sql,
                15_000,
            )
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
            "type": engine,
            "database": body.database,
            "sql": sql,
            "query": sql,
            "user": user.username,
            "executedAt": now,
            "timestamp": now,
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

    let (columns, rows) = parse_tsv_rows(&out.stdout);
    let affected = rows.len();
    Ok(ok(
        json!({
            "engine": engine,
            "database": body.database,
            "columns": columns,
            "rows": rows,
            "affected": affected,
            "output": out.stdout,
        }),
        "Query berhasil dieksekusi",
    ))
}

/// Streaming dump (mysqldump / pg_dump) langsung ke HTTP chunked response
/// tanpa buffering di RAM agar database berukuran besar tidak timeout / OOM.
pub async fn dump_database(
    user: AuthUser,
    State(ctx): State<DataCtx>,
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
            let cred = load_db_cred(&ctx, "mysql").await;
            let mut c = Command::new("mysqldump");
            if !cred.password.is_empty() || !is_local_host(&cred.host) {
                let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
                    "127.0.0.1"
                } else {
                    cred.host.as_str()
                };
                c.args(["-h", host_target, "-P", &cred.port.to_string(), "-u", &cred.username]);
                if !cred.password.is_empty() {
                    c.env("MYSQL_PWD", &cred.password);
                }
            } else {
                c.args(["-u", &cred.username]);
            }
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
            let cred = load_db_cred(&ctx, "postgres").await;
            if !cred.password.is_empty() || !is_local_host(&cred.host) {
                let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
                    "127.0.0.1"
                } else {
                    cred.host.as_str()
                };
                let mut c = Command::new("pg_dump");
                c.args([
                    "-h",
                    host_target,
                    "-p",
                    &cred.port.to_string(),
                    "-U",
                    &cred.username,
                    "--no-owner",
                    "--no-acl",
                    db_name,
                ]);
                if !cred.password.is_empty() {
                    c.env("PGPASSWORD", &cred.password);
                }
                c
            } else {
                let mut c = Command::new("runuser");
                c.args([
                    "-u",
                    "postgres",
                    "--",
                    "pg_dump",
                    "--no-owner",
                    "--no-acl",
                    db_name,
                ]);
                c
            }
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

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let desc = body
        .description
        .unwrap_or_else(|| format!("Database dump ({engine})"));

    let cred = load_db_cred(&ctx, engine).await;
    let proc_handle = ctx.processes.create(
        format!("Backup DB {} ({})", body.database, engine),
        format!("Dumping {engine} database"),
        vec!["Dump database".into(), "Compress & finalize".into()],
    );
    let process_id = proc_handle.id();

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

    let db_name = body.database.clone();
    let engine_owned = engine.to_string();
    let db_upd = ctx.db.clone();
    let snap_id = id.clone();
    let dest_upd = dest_path.clone();

    tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, BufReader};
        let _guard = guard;
        proc_handle.start_step(0, format!("Running {engine_owned} dump for {db_name}..."));

        let mut dump_cmd = match engine_owned.as_str() {
            "mysql" => {
                let mut c = Command::new("mysqldump");
                if !cred.password.is_empty() || !is_local_host(&cred.host) {
                    let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
                        "127.0.0.1"
                    } else {
                        cred.host.as_str()
                    };
                    c.args(["-h", host_target, "-P", &cred.port.to_string(), "-u", &cred.username]);
                    if !cred.password.is_empty() {
                        c.env("MYSQL_PWD", &cred.password);
                    }
                } else {
                    c.args(["-u", &cred.username]);
                }
                c.args([
                    "--single-transaction",
                    "--quick",
                    "--routines",
                    "--triggers",
                    &db_name,
                ]);
                c
            }
            "postgres" => {
                if !cred.password.is_empty() || !is_local_host(&cred.host) {
                    let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
                        "127.0.0.1"
                    } else {
                        cred.host.as_str()
                    };
                    let mut c = Command::new("pg_dump");
                    c.args([
                        "-h",
                        host_target,
                        "-p",
                        &cred.port.to_string(),
                        "-U",
                        &cred.username,
                        "--no-owner",
                        "--no-acl",
                        &db_name,
                    ]);
                    if !cred.password.is_empty() {
                        c.env("PGPASSWORD", &cred.password);
                    }
                    c
                } else {
                    let mut c = Command::new("runuser");
                    c.args([
                        "-u",
                        "postgres",
                        "--",
                        "pg_dump",
                        "--no-owner",
                        "--no-acl",
                        &db_name,
                    ]);
                    c
                }
            }
            _ => {
                proc_handle.fail("Unsupported engine");
                return;
            }
        };

        dump_cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let Ok(out_file) = std::fs::File::create(&dest_upd) else {
            proc_handle.fail("Failed to create output backup file");
            return;
        };

        let mut gzip_cmd = Command::new("gzip");
        gzip_cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::from(out_file))
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut dump_child = match dump_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = tokio::fs::remove_file(&dest_upd).await;
                proc_handle.fail(format!("Failed to start dump process: {e}"));
                return;
            }
        };
        let mut gzip_child = match gzip_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = dump_child.kill().await;
                let _ = tokio::fs::remove_file(&dest_upd).await;
                proc_handle.fail(format!("Failed to start gzip process: {e}"));
                return;
            }
        };

        let stderr_task = dump_child.stderr.take().map(|err| {
            let h = proc_handle.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    h.log(line, "stderr");
                }
            })
        });

        let copy_res = match (dump_child.stdout.take(), gzip_child.stdin.take()) {
            (Some(mut out), Some(mut gzin)) => tokio::io::copy(&mut out, &mut gzin).await,
            _ => Err(std::io::Error::other("Missing dump/gzip pipe")),
        };

        let dump_status = dump_child.wait().await;
        let gzip_status = gzip_child.wait().await;
        if let Some(t) = stderr_task {
            let _ = t.await;
        }

        let dump_ok = dump_status.as_ref().is_ok_and(|s| s.success());
        let gzip_ok = gzip_status.as_ref().is_ok_and(|s| s.success());

        if copy_res.is_ok() && dump_ok && gzip_ok {
            if let Ok(meta) = tokio::fs::metadata(&dest_upd).await {
                let _ = sqlx::query("UPDATE backup_snapshots SET size_bytes = ?1 WHERE id = ?2")
                    .bind(meta.len() as i64)
                    .bind(&snap_id)
                    .execute(&db_upd)
                    .await;
            }
            proc_handle.complete_step(0, "Database dump complete");
            proc_handle.start_step(1, "Compression finished");
            proc_handle.finish(format!("Backup DB {db_name} ({engine_owned}) completed successfully"));
        } else {
            let _ = tokio::fs::remove_file(&dest_upd).await;
            let code = dump_status.ok().and_then(|s| s.code()).unwrap_or(1);
            proc_handle.fail(format!("Backup dump exited with code {code}"));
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
            "filename": filename,
            "path": dest_str,
        }),
        "Backup database dimulai di latar belakang",
    ))
}

pub async fn list_backups(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Query(q): Query<DbEngineQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let backup_dir = ctx.storage_dir.join("backups").join("databases");
    let mut files = Vec::new();
    let filter_db = q.database.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Ok(mut rd) = tokio::fs::read_dir(&backup_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(db) = filter_db {
                if !name.contains(db) {
                    continue;
                }
            }
            let meta = entry.metadata().await.ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let created = meta
                .and_then(|m| m.modified().ok())
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                .unwrap_or_default();
            files.push(json!({
                "filename": name,
                "sizeBytes": size,
                "size": size,
                "created": created,
            }));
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
    #[serde(alias = "type")]
    pub engine: Option<String>,
    #[serde(alias = "name")]
    pub database: String,
    pub table: String,
    pub schema: Option<String>,
}

pub async fn table_info(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Query(q): Query<TableInfoQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(q.engine.as_deref())?;
    validate_identifier(&q.database)?;
    validate_identifier(&q.table)?;
    let schema = q
        .schema
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("public");
    validate_identifier(schema)?;

    let (columns, row_count, create_table, raw_out) = match engine {
        "mysql" => {
            let desc_sql = format!("DESCRIBE {};", mysql_ident(&q.table));
            let desc = run_mysql_cmd(&ctx, Some(&q.database), &["-B"], &desc_sql, 5000).await;
            let (_, rows) = parse_tsv_rows(&desc.stdout);
            let cols: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    json!({
                        "field": r["Field"],
                        "type": r["Type"],
                        "nullable": r["Null"],
                        "key": r["Key"],
                        "default": r["Default"],
                        "extra": r["Extra"],
                    })
                })
                .collect();
            let cnt_sql = format!("SELECT COUNT(*) FROM {};", mysql_ident(&q.table));
            let cnt = run_mysql_cmd(&ctx, Some(&q.database), &["-N"], &cnt_sql, 5000).await;
            let ct_sql_q = format!("SHOW CREATE TABLE {};", mysql_ident(&q.table));
            let ct = run_mysql_cmd(&ctx, Some(&q.database), &["-N"], &ct_sql_q, 5000).await;
            let ct_sql = ct.stdout.split_once('\t').map(|x| x.1).unwrap_or("").trim().to_string();
            (cols, cnt.stdout.trim().parse::<u64>().unwrap_or(0), ct_sql, desc.stdout)
        }
        "postgres" => {
            let sql = format!(
                "SELECT column_name AS field, data_type AS type, is_nullable AS nullable, '' AS key, COALESCE(column_default,'') AS default, '' AS extra FROM information_schema.columns WHERE table_schema = '{}' AND table_name = '{}' ORDER BY ordinal_position;",
                schema.replace('\'', "''"),
                q.table.replace('\'', "''"),
            );
            let desc = run_pg_cmd(
                &ctx,
                Some(&q.database),
                &["-A", "-F", "\t", "-P", "footer=off"],
                &sql,
                5000,
            )
            .await;
            let (_, cols) = parse_tsv_rows(&desc.stdout);
            let cnt_sql = format!("SELECT COUNT(*) FROM {}.{};", pg_ident(schema), pg_ident(&q.table));
            let cnt = run_pg_cmd(&ctx, Some(&q.database), &["-At"], &cnt_sql, 5000).await;
            (cols, cnt.stdout.trim().parse::<u64>().unwrap_or(0), String::new(), desc.stdout)
        }
        _ => return Err(AppError::BadRequest("Engine tidak didukung".into())),
    };

    Ok(ok(
        json!({
            "table": q.table,
            "columns": columns,
            "indexes": [],
            "foreignKeys": [],
            "rowCount": row_count,
            "createTable": create_table,
            "output": raw_out,
        }),
        "Info tabel diambil",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveDbCredBody {
    pub id: Option<String>,
    pub label: Option<String>,
    #[serde(alias = "type")]
    pub engine: String,
    pub host: Option<String>,
    pub port: Option<Value>,
    #[serde(alias = "user")]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub set_active: Option<bool>,
    #[serde(default)]
    pub clear_password: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivateCredBody {
    #[serde(alias = "type")]
    pub engine: String,
    pub id: String,
}

fn profile_to_public_json(ctx: &DataCtx, engine: &str, p: &StoredCredProfile) -> Value {
    let has_pw = !p.encrypted_password.is_empty()
        && ctx
            .vault
            .decrypt(&p.encrypted_password)
            .is_ok_and(|s| !s.is_empty());
    json!({
        "id": p.id,
        "engine": engine,
        "label": p.label,
        "host": p.host,
        "port": p.port,
        "username": p.username,
        "user": p.username,
        "password": "",
        "hasPassword": has_pw,
        "isActive": p.is_active,
        "updatedAt": p.updated_at,
    })
}

pub async fn get_db_credentials(
    user: AuthUser,
    State(ctx): State<DataCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let pg_profiles = load_cred_profiles(&ctx, "postgres").await;
    let my_profiles = load_cred_profiles(&ctx, "mysql").await;

    let pg_public: Vec<Value> = pg_profiles
        .iter()
        .map(|p| profile_to_public_json(&ctx, "postgres", p))
        .collect();
    let my_public: Vec<Value> = my_profiles
        .iter()
        .map(|p| profile_to_public_json(&ctx, "mysql", p))
        .collect();

    let pg_active = pg_profiles
        .iter()
        .find(|p| p.is_active)
        .or_else(|| pg_profiles.first())
        .map(|p| profile_to_public_json(&ctx, "postgres", p))
        .unwrap_or_else(|| {
            json!({ "id": "", "label": "Default", "host": "127.0.0.1", "port": 5432, "user": "postgres", "username": "postgres", "password": "", "hasPassword": false, "isActive": true })
        });
    let my_active = my_profiles
        .iter()
        .find(|p| p.is_active)
        .or_else(|| my_profiles.first())
        .map(|p| profile_to_public_json(&ctx, "mysql", p))
        .unwrap_or_else(|| {
            json!({ "id": "", "label": "Default", "host": "127.0.0.1", "port": 3306, "user": "root", "username": "root", "password": "", "hasPassword": false, "isActive": true })
        });

    let mut all_creds = pg_public.clone();
    all_creds.extend(my_public.clone());

    Ok(ok(
        json!({
            "credentials": all_creds,
            "postgres": pg_active,
            "mysql": my_active,
            "profiles": {
                "postgres": pg_public,
                "mysql": my_public,
            }
        }),
        "Kredensial database diambil",
    ))
}

pub async fn test_db_connection(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<SaveDbCredBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(Some(&body.engine))?;
    if engine == "sqlite" {
        return Ok(ok(
            json!({ "connected": true, "latencyMs": 0, "version": "SQLite local" }),
            "SQLite siap digunakan",
        ));
    }
    let default_port = if engine == "postgres" { 5432 } else { 3306 };
    let port = parse_port_value(&body.port, default_port);
    let host = body
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1")
        .to_string();
    let username = body.username.trim().to_string();

    // If password is blank and profile id is provided, reuse stored password for testing
    let mut password = body.password.clone();
    if password.is_empty() {
        if let Some(pid) = body.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let profiles = load_cred_profiles(&ctx, engine).await;
            if let Some(found) = profiles.iter().find(|p| p.id == pid) {
                if !found.encrypted_password.is_empty() {
                    password = ctx.vault.decrypt(&found.encrypted_password).unwrap_or_default();
                }
            }
        }
    }

    let cred = DbCred {
        host: host.clone(),
        port,
        username: username.clone(),
        password,
    };
    let started = std::time::Instant::now();
    let out = match engine {
        "mysql" => run_mysql_cmd_with_cred(&cred, None, &["-N"], "SELECT VERSION();", 6_000).await,
        "postgres" => {
            run_pg_cmd_with_cred(&cred, Some("postgres"), &["-At"], "SELECT version();", 6_000)
                .await
        }
        _ => unreachable!(),
    };
    let latency_ms = started.elapsed().as_millis() as u64;

    if !out.ok {
        let err_msg = out.stderr.trim();
        return Err(AppError::BadRequest(format!(
            "Uji koneksi {engine} ({username}@{host}:{port}) gagal: {}",
            if err_msg.is_empty() { "Connection failed" } else { err_msg }
        )));
    }

    let version = out.stdout.lines().next().unwrap_or("").trim().to_string();
    Ok(ok(
        json!({
            "connected": true,
            "engine": engine,
            "host": host,
            "port": port,
            "username": username,
            "latencyMs": latency_ms,
            "version": version,
        }),
        format!("Koneksi berhasil ({latency_ms}ms)"),
    ))
}

pub async fn save_db_credentials(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<SaveDbCredBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(Some(&body.engine))?;
    if engine == "sqlite" {
        return Err(AppError::BadRequest("SQLite tidak memerlukan kredensial".into()));
    }

    let mut profiles = load_cred_profiles(&ctx, engine).await;
    let default_port = if engine == "postgres" { 5432 } else { 3306 };
    let port = parse_port_value(&body.port, default_port);
    let host = body
        .host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("127.0.0.1")
        .to_string();
    let username = body.username.trim().to_string();
    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{username}@{host}:{port}"));

    let req_id = body
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let existing_idx = req_id
        .as_ref()
        .and_then(|rid| profiles.iter().position(|p| &p.id == rid));

    let enc_pw = if body.password.is_empty() && body.clear_password != Some(true) {
        if let Some(idx) = existing_idx {
            let prev = &profiles[idx].encrypted_password;
            if !prev.is_empty() && ctx.vault.decrypt(prev).is_ok_and(|p| !p.is_empty()) {
                prev.clone()
            } else {
                ctx.vault.encrypt("")?
            }
        } else {
            ctx.vault.encrypt("")?
        }
    } else {
        ctx.vault.encrypt(&body.password)?
    };

    let set_active = body.set_active.unwrap_or(true);
    if set_active {
        for p in &mut profiles {
            p.is_active = false;
        }
    }

    let now = chrono::Utc::now().to_rfc3339();
    let profile_id = if let Some(idx) = existing_idx {
        profiles[idx].label = label;
        profiles[idx].host = host.clone();
        profiles[idx].port = port;
        profiles[idx].username = username.clone();
        profiles[idx].encrypted_password = enc_pw.clone();
        if set_active {
            profiles[idx].is_active = true;
        }
        profiles[idx].updated_at = now.clone();
        profiles[idx].id.clone()
    } else {
        let new_id = format!("prof_{}", uuid::Uuid::new_v4().simple());
        profiles.push(StoredCredProfile {
            id: new_id.clone(),
            label,
            host: host.clone(),
            port,
            username: username.clone(),
            encrypted_password: enc_pw.clone(),
            is_active: set_active || profiles.is_empty(),
            updated_at: now,
        });
        new_id
    };

    save_cred_profiles(&ctx, engine, &profiles).await?;

    // Verify connection immediately with the saved profile
    let plain_pw = ctx.vault.decrypt(&enc_pw).unwrap_or_default();
    let cred = DbCred {
        host,
        port,
        username,
        password: plain_pw,
    };
    let test_out = match engine {
        "mysql" => run_mysql_cmd_with_cred(&cred, None, &["-N"], "SELECT 1;", 6_000).await,
        "postgres" => run_pg_cmd_with_cred(&cred, Some("postgres"), &["-At"], "SELECT 1;", 6_000).await,
        _ => unreachable!(),
    };

    if !test_out.ok {
        let err_msg = test_out.stderr.trim();
        return Err(AppError::BadRequest(format!(
            "Profil disimpan, tetapi koneksi gagal: {}",
            if err_msg.is_empty() { "Connection failed" } else { err_msg }
        )));
    }

    Ok(ok(
        json!({
            "engine": engine,
            "id": profile_id,
            "saved": true,
            "connected": true,
        }),
        "Profil kredensial disimpan dan berhasil terhubung",
    ))
}

pub async fn activate_db_credential(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<ActivateCredBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(Some(&body.engine))?;
    let mut profiles = load_cred_profiles(&ctx, engine).await;
    let Some(idx) = profiles.iter().position(|p| p.id == body.id.trim()) else {
        return Err(AppError::NotFound("Profil kredensial tidak ditemukan".into()));
    };
    for p in &mut profiles {
        p.is_active = false;
    }
    profiles[idx].is_active = true;
    save_cred_profiles(&ctx, engine, &profiles).await?;
    Ok(ok(
        json!({ "engine": engine, "id": profiles[idx].id, "activated": true }),
        format!("Profil '{}' diaktifkan untuk {engine}", profiles[idx].label),
    ))
}

pub async fn delete_db_credential(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    axum::extract::Path((engine_raw, id)): axum::extract::Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(Some(&engine_raw))?;
    let mut profiles = load_cred_profiles(&ctx, engine).await;
    let before = profiles.len();
    profiles.retain(|p| p.id != id.trim());
    if profiles.len() == before {
        return Err(AppError::NotFound("Profil kredensial tidak ditemukan".into()));
    }
    if !profiles.is_empty() && !profiles.iter().any(|p| p.is_active) {
        profiles[0].is_active = true;
    }
    save_cred_profiles(&ctx, engine, &profiles).await?;
    Ok(ok(
        json!({ "engine": engine, "deleted": true }),
        "Profil kredensial dihapus",
    ))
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
    #[serde(alias = "type")]
    pub engine: Option<String>,
    #[serde(alias = "name")]
    pub database: String,
    #[serde(alias = "backupFilename")]
    pub filename: Option<String>,
    #[serde(rename = "snapshotId")]
    pub snapshot_id: Option<String>,
}

fn parse_multipart_form(content_type: &str, body: &[u8]) -> Option<(std::collections::HashMap<String, String>, Option<(String, Vec<u8>)>)> {
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))?
        .trim_matches('"');
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();
    let mut fields = std::collections::HashMap::new();
    let mut uploaded: Option<(String, Vec<u8>)> = None;

    let mut pos = 0usize;
    while let Some(rel) = body[pos..].windows(delim_bytes.len()).position(|w| w == delim_bytes) {
        let part_start = pos + rel + delim_bytes.len();
        if body[part_start..].starts_with(b"--") {
            break;
        }
        let header_start = if body[part_start..].starts_with(b"\r\n") {
            part_start + 2
        } else {
            part_start
        };
        let Some(next_rel) = body[header_start..].windows(delim_bytes.len()).position(|w| w == delim_bytes) else {
            break;
        };
        let part = &body[header_start..header_start + next_rel];
        pos = header_start + next_rel;
        let sep = b"\r\n\r\n";
        let Some(h_end) = part.windows(sep.len()).position(|w| w == sep) else {
            continue;
        };
        let headers = String::from_utf8_lossy(&part[..h_end]);
        let mut data = &part[h_end + sep.len()..];
        if data.ends_with(b"\r\n") {
            data = &data[..data.len() - 2];
        }
        let name = headers
            .split("name=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_string();
        if let Some(fname_part) = headers.split("filename=\"").nth(1) {
            let fname = fname_part.split('"').next().unwrap_or("upload.sql").to_string();
            uploaded = Some((fname, data.to_vec()));
        } else if !name.is_empty() {
            fields.insert(name, String::from_utf8_lossy(data).trim().to_string());
        }
    }
    Some((fields, uploaded))
}

pub async fn restore_database_file(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    headers: axum::http::HeaderMap,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let (engine, db_name, sql_bytes, audit_source) = if ctype.contains("multipart/form-data") {
        let (fields, uploaded) = parse_multipart_form(ctype, &raw_body)
            .ok_or_else(|| AppError::BadRequest("Invalid multipart form payload".into()))?;
        let eng = normalize_engine(
            fields
                .get("engine")
                .or_else(|| fields.get("type"))
                .map(String::as_str),
        )?;
        let db = fields
            .get("database")
            .or_else(|| fields.get("name"))
            .map(String::as_str)
            .unwrap_or("")
            .to_string();
        validate_identifier(&db)?;
        let (fname, file_bytes) =
            uploaded.ok_or_else(|| AppError::BadRequest("File SQL upload tidak ditemukan".into()))?;
        let sql = if fname.ends_with(".gz") {
            let tmp_dir = ctx.storage_dir.join("tmp");
            tokio::fs::create_dir_all(&tmp_dir)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let tmp_path = tmp_dir.join(format!("restore-{}.gz", uuid::Uuid::new_v4()));
            tokio::fs::write(&tmp_path, &file_bytes)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let src_str = tmp_path.to_string_lossy().to_string();
            let gz = tokio::process::Command::new("gzip")
                .args(["-dc", &src_str])
                .output()
                .await
                .map_err(|e| AppError::Internal(format!("Gagal dekompresi backup: {e}")))?;
            let _ = tokio::fs::remove_file(&tmp_path).await;
            if !gz.status.success() {
                return Err(AppError::Internal(String::from_utf8_lossy(&gz.stderr).into_owned()));
            }
            gz.stdout
        } else {
            file_bytes
        };
        (eng, db, sql, format!("upload:{fname}"))
    } else {
        let body: RestoreDbBody = serde_json::from_slice(&raw_body)
            .map_err(|e| AppError::BadRequest(format!("Invalid restore payload: {e}")))?;
        let eng = normalize_engine(body.engine.as_deref())?;
        validate_identifier(&body.database)?;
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
        let sql = if source_path.extension().and_then(|e| e.to_str()) == Some("gz") {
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
        (eng, body.database, sql, source_path.to_string_lossy().to_string())
    };

    if engine != "mysql" && engine != "postgres" {
        return Err(AppError::BadRequest(
            "Restore file hanya mendukung MySQL dan PostgreSQL".into(),
        ));
    }

    let (ok_flag, err_msg) = match engine {
        "mysql" => run_mysql_stdin(&ctx, &db_name, &sql_bytes).await?,
        "postgres" => run_pg_stdin(&ctx, &db_name, &[], &sql_bytes).await?,
        _ => unreachable!(),
    };
    if !ok_flag {
        return Err(AppError::Internal(format!("Restore SQL gagal: {err_msg}")));
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "database.restore",
        "database",
        Some(db_name.clone()),
        Some(audit_source),
    );

    Ok(ok(
        json!({ "restored": true, "engine": engine, "database": db_name }),
        "Database berhasil direstore",
    ))
}

pub async fn run_autobackup_now(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let body_val: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
    };
    if let Some(db) = body_val["database"].as_str().filter(|s| !s.is_empty()) {
        return backup_database_to_file(
            user,
            State(ctx),
            Json(BackupDbBody {
                engine: body_val["engine"]
                    .as_str()
                    .or_else(|| body_val["type"].as_str())
                    .map(String::from),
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
    let (engine, target_db) = if let Some(eng) = cfg["engine"].as_str() {
        let dbs_cfg: Vec<String> = cfg["databases"]
            .as_array()
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let db = dbs_cfg
            .into_iter()
            .next()
            .unwrap_or_else(|| if eng == "postgres" { "postgres".into() } else { "mysql".into() });
        (eng.to_string(), db)
    } else if cfg["targets"]["postgres"].as_bool() == Some(true) {
        ("postgres".to_string(), "postgres".to_string())
    } else {
        ("mysql".to_string(), "mysql".to_string())
    };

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
            "confPath": conf_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            "confContent": content,
            "hbaPath": hba_path.as_ref().map(|p| p.to_string_lossy().to_string()),
            "hbaContent": hba_content,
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
    let (conf_path, hba_path) = find_pg_config_paths();
    if let (Some(file_type), Some(raw_content)) =
        (body["fileType"].as_str(), body["content"].as_str())
    {
        let target_path = if file_type == "hba" || file_type == "pg_hba" {
            hba_path.ok_or_else(|| AppError::NotFound("pg_hba.conf tidak ditemukan".into()))?
        } else {
            conf_path.ok_or_else(|| AppError::NotFound("postgresql.conf tidak ditemukan".into()))?
        };
        tokio::fs::write(&target_path, raw_content.as_bytes())
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let reload = panelku_core::distro::service_control("postgresql", "reload").await;
        return Ok(ok(
            json!({ "saved": true, "reloaded": reload.ok, "path": target_path.to_string_lossy() }),
            "Konfigurasi PostgreSQL disimpan",
        ));
    }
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
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let body = body.map(|b| b.0).unwrap_or_else(|| json!({}));
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().unwrap_or("");
    if db.trim().is_empty() {
        return Ok(ok(
            json!({ "applied": false, "message": "No pending migrations (specify database and sql to execute a custom migration)" }),
            "Tidak ada migrasi pending",
        ));
    }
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
        "mysql" => run_mysql_stdin(&ctx, db, sql.as_bytes()).await?,
        "postgres" => run_pg_stdin(&ctx, db, &[], sql.as_bytes()).await?,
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
        "version": name,
        "name": name,
        "engine": engine,
        "database": db,
        "sql": sql,
        "downSql": body["downSql"].as_str().unwrap_or(""),
        "status": "applied",
        "appliedAt": now,
        "applied_at": now,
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
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let body = body.map(|b| b.0).unwrap_or_else(|| json!({}));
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
        "mysql" => run_mysql_stdin(&ctx, db, down_sql.as_bytes()).await?,
        "postgres" => run_pg_stdin(&ctx, db, &[], down_sql.as_bytes()).await?,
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

async fn run_sql_stdin_env(
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    sql: &[u8],
) -> Result<(bool, String), AppError> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }

    let mut child = cmd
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

async fn run_mysql_stdin(ctx: &DataCtx, db: &str, sql: &[u8]) -> Result<(bool, String), AppError> {
    let cred = load_db_cred(ctx, "mysql").await;
    let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else {
        cred.host.clone()
    };
    let tcp_args = vec![
        "-h".to_string(),
        host_target,
        "-P".to_string(),
        cred.port.to_string(),
        "-u".to_string(),
        cred.username.clone(),
        db.to_string(),
    ];
    let envs: Vec<(&str, &str)> = if cred.password.is_empty() {
        Vec::new()
    } else {
        vec![("MYSQL_PWD", cred.password.as_str())]
    };
    let res = run_sql_stdin_env("mysql", &tcp_args, &envs, sql).await;
    if matches!(&res, Ok((true, _))) || !is_local_host(&cred.host) {
        return res;
    }

    let sock_args = vec!["-u".to_string(), "root".to_string(), db.to_string()];
    let sock_res = run_sql_stdin_env("mysql", &sock_args, &[], sql).await;
    if matches!(&sock_res, Ok((true, _))) {
        return sock_res;
    }
    res
}

async fn run_pg_stdin(
    ctx: &DataCtx,
    db: &str,
    extra_args: &[&str],
    sql: &[u8],
) -> Result<(bool, String), AppError> {
    let cred = load_db_cred(ctx, "postgres").await;
    let is_local = is_local_host(&cred.host);
    let host_target = if cred.host.eq_ignore_ascii_case("localhost") {
        "127.0.0.1".to_string()
    } else {
        cred.host.clone()
    };

    let mut last_res = None;
    if !cred.password.is_empty() || !is_local {
        let mut args = vec![
            "-h".to_string(),
            host_target,
            "-p".to_string(),
            cred.port.to_string(),
            "-U".to_string(),
            cred.username.clone(),
        ];
        for ea in extra_args {
            args.push((*ea).to_string());
        }
        args.push("-d".to_string());
        args.push(db.to_string());
        let envs: Vec<(&str, &str)> = if cred.password.is_empty() {
            Vec::new()
        } else {
            vec![("PGPASSWORD", cred.password.as_str())]
        };
        let res = run_sql_stdin_env("psql", &args, &envs, sql).await;
        if matches!(&res, Ok((true, _))) || !is_local {
            return res;
        }
        last_res = Some(res);
    }

    if is_local {
        let mut peer_args = vec![
            "-u".to_string(),
            "postgres".to_string(),
            "--".to_string(),
            "psql".to_string(),
        ];
        for ea in extra_args {
            peer_args.push((*ea).to_string());
        }
        peer_args.push("-d".to_string());
        peer_args.push(db.to_string());
        let peer_res = run_sql_stdin_env("runuser", &peer_args, &[], sql).await;
        if matches!(&peer_res, Ok((true, _))) {
            return peer_res;
        }
        if last_res.is_none() {
            last_res = Some(peer_res);
        }
    }

    let mut direct_args = vec!["-U".to_string(), "postgres".to_string()];
    for ea in extra_args {
        direct_args.push((*ea).to_string());
    }
    direct_args.push("-d".to_string());
    direct_args.push(db.to_string());
    let direct_res = run_sql_stdin_env("psql", &direct_args, &[], sql).await;
    if matches!(&direct_res, Ok((true, _))) {
        return direct_res;
    }
    last_res.unwrap_or(direct_res)
}

pub async fn import_sql(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    validate_identifier(db)?;
    let sql = body["sql"].as_str().unwrap_or("");
    if sql.trim().is_empty() {
        return Err(AppError::BadRequest("SQL content is empty".into()));
    }
    let (ok_flag, err_msg) = match engine {
        "mysql" => run_mysql_stdin(&ctx, db, sql.as_bytes()).await?,
        "postgres" => run_pg_stdin(&ctx, db, &["-v", "ON_ERROR_STOP=1"], sql.as_bytes()).await?,
        _ => return Err(AppError::BadRequest("Unsupported engine for SQL import".into())),
    };
    if !ok_flag {
        return Err(AppError::Internal(err_msg));
    }
    Ok(ok(json!({ "imported": true }), "SQL imported successfully"))
}

pub async fn import_csv(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    let table = body["table"].as_str().unwrap_or("");
    let schema = body["schema"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("public");
    validate_identifier(db)?;
    validate_identifier(table)?;
    validate_identifier(schema)?;
    let csv = body["csv"].as_str().unwrap_or("");
    let mut lines = csv.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines
        .next()
        .ok_or_else(|| AppError::BadRequest("CSV content is empty".into()))?;
    let cols: Vec<&str> = header_line.split(',').map(|s| s.trim().trim_matches('"')).collect();
    for c in &cols {
        validate_identifier(c)?;
    }
    let target_tbl = if engine == "postgres" {
        format!("{}.{}", pg_ident(schema), pg_ident(table))
    } else {
        mysql_ident(table)
    };
    let cols_sql = cols
        .iter()
        .map(|c| if engine == "postgres" { pg_ident(c) } else { mysql_ident(c) })
        .collect::<Vec<_>>()
        .join(", ");
    let mut stmts = String::new();
    let mut row_count = 0usize;
    for line in lines {
        let vals: Vec<String> = line
            .split(',')
            .map(|v| {
                let cleaned = v.trim().trim_matches('"');
                if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("NULL") {
                    "NULL".to_string()
                } else {
                    format!("'{}'", cleaned.replace('\\', "\\\\").replace('\'', "''"))
                }
            })
            .collect();
        if vals.len() != cols.len() {
            continue;
        }
        stmts.push_str(&format!(
            "INSERT INTO {target_tbl} ({cols_sql}) VALUES ({});\n",
            vals.join(", ")
        ));
        row_count += 1;
    }
    if stmts.is_empty() {
        return Err(AppError::BadRequest("No valid CSV rows to import".into()));
    }
    let (ok_flag, err_msg) = match engine {
        "mysql" => run_mysql_stdin(&ctx, db, stmts.as_bytes()).await?,
        "postgres" => run_pg_stdin(&ctx, db, &["-v", "ON_ERROR_STOP=1"], stmts.as_bytes()).await?,
        _ => return Err(AppError::BadRequest("Unsupported engine".into())),
    };
    if !ok_flag {
        return Err(AppError::Internal(err_msg));
    }
    Ok(ok(json!({ "imported": true, "rows": row_count }), format!("{row_count} CSV rows imported")))
}

pub async fn export_table(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    let table = body["table"].as_str().unwrap_or("");
    let schema = body["schema"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("public");
    let format = body["format"].as_str().unwrap_or("json").to_lowercase();
    validate_identifier(db)?;
    validate_identifier(table)?;
    validate_identifier(schema)?;

    let out = match engine {
        "mysql" => {
            let sql = format!("SELECT * FROM {} LIMIT 5000;", mysql_ident(table));
            run_mysql_cmd(&ctx, Some(db), &["-B"], &sql, 15_000).await
        }
        "postgres" => {
            let sql = format!("SELECT * FROM {}.{} LIMIT 5000;", pg_ident(schema), pg_ident(table));
            run_pg_cmd(
                &ctx,
                Some(db),
                &["-A", "-F", "\t", "-P", "footer=off"],
                &sql,
                15_000,
            )
            .await
        }
        _ => return Err(AppError::BadRequest("Unsupported engine for table export".into())),
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let (columns, rows) = parse_tsv_rows(&out.stdout);
    let (content, ext, mime) = match format.as_str() {
        "csv" => {
            let mut csv = columns.join(",") + "\n";
            for r in &rows {
                let line: Vec<String> = columns
                    .iter()
                    .map(|c| {
                        let s = match &r[c] {
                            Value::Null => String::new(),
                            Value::String(v) => v.clone(),
                            other => other.to_string(),
                        };
                        format!("\"{}\"", s.replace('"', "\"\""))
                    })
                    .collect();
                csv.push_str(&line.join(","));
                csv.push('\n');
            }
            (csv, "csv", "text/csv")
        }
        "sql" => {
            let tbl = if engine == "postgres" {
                format!("{}.{}", pg_ident(schema), pg_ident(table))
            } else {
                mysql_ident(table)
            };
            let cols_sql = columns
                .iter()
                .map(|c| if engine == "postgres" { pg_ident(c) } else { mysql_ident(c) })
                .collect::<Vec<_>>()
                .join(", ");
            let mut sql_out = String::new();
            for r in &rows {
                let vals: Vec<String> = columns.iter().map(|c| sql_quote_val(&r[c])).collect();
                sql_out.push_str(&format!(
                    "INSERT INTO {tbl} ({cols_sql}) VALUES ({});\n",
                    vals.join(", ")
                ));
            }
            (sql_out, "sql", "application/sql")
        }
        _ => (
            serde_json::to_string_pretty(&rows).unwrap_or_else(|_| "[]".into()),
            "json",
            "application/json",
        ),
    };
    let filename = format!("{db}_{table}.{ext}");
    Ok(ok(
        json!({ "content": content, "filename": filename, "mime": mime }),
        "Table exported",
    ))
}

pub async fn explain_query(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<QueryBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "read")?;
    let engine = normalize_engine(body.engine.as_deref())?;
    validate_identifier(&body.database)?;
    let raw_sql = body.sql.trim();
    let stripped = raw_sql.strip_suffix(';').unwrap_or(raw_sql).trim();
    let upper = stripped.to_ascii_uppercase();
    if stripped.is_empty()
        || stripped.contains(';')
        || stripped.contains("--")
        || stripped.contains("/*")
        || stripped.contains("*/")
        || !upper.starts_with("SELECT ")
        || upper.contains("INTO OUTFILE")
        || upper.contains("INTO DUMPFILE")
        || upper.contains("COPY ")
        || upper.contains("PROGRAM")
    {
        return Err(AppError::BadRequest(
            "EXPLAIN only permits a single read-only SELECT statement without comments".into(),
        ));
    }
    let sql = format!("EXPLAIN {stripped}");
    let out = match engine {
        "mysql" => run_mysql_cmd(&ctx, Some(&body.database), &["-B"], &sql, 10_000).await,
        "postgres" => {
            run_pg_cmd(
                &ctx,
                Some(&body.database),
                &["-A", "-F", "\t", "-P", "footer=off"],
                &sql,
                10_000,
            )
            .await
        }
        _ => return Err(AppError::BadRequest("Unsupported engine".into())),
    };
    let (columns, rows) = parse_tsv_rows(&out.stdout);
    Ok(ok(
        json!({ "columns": columns, "rows": rows, "plan": out.stdout, "ok": out.ok }),
        "Query plan retrieved",
    ))
}

async fn exec_row_sql(
    ctx: &DataCtx,
    engine: &str,
    db: &str,
    sql: &str,
) -> Result<impl IntoResponse, AppError> {
    let out = match engine {
        "mysql" => run_mysql_cmd(ctx, Some(db), &[], sql, 10_000).await,
        "postgres" => run_pg_cmd(ctx, Some(db), &[], sql, 10_000).await,
        _ => return Err(AppError::BadRequest("Unsupported engine".into())),
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "affected": true }), "Row operation completed"))
}

pub async fn insert_row(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    let table = body["table"].as_str().unwrap_or("");
    let schema = body["schema"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or("public");
    validate_identifier(db)?;
    validate_identifier(table)?;
    validate_identifier(schema)?;
    let row_obj = body["rowData"]
        .as_object()
        .or_else(|| body["updatedFields"].as_object())
        .ok_or_else(|| AppError::BadRequest("rowData object required".into()))?;
    if row_obj.is_empty() {
        return Err(AppError::BadRequest("rowData cannot be empty".into()));
    }
    let mut cols = Vec::new();
    let mut vals = Vec::new();
    for (k, v) in row_obj {
        validate_identifier(k)?;
        cols.push(if engine == "postgres" { pg_ident(k) } else { mysql_ident(k) });
        vals.push(sql_quote_val(v));
    }
    let tbl = if engine == "postgres" {
        format!("{}.{}", pg_ident(schema), pg_ident(table))
    } else {
        mysql_ident(table)
    };
    let sql = format!("INSERT INTO {tbl} ({}) VALUES ({});", cols.join(", "), vals.join(", "));
    exec_row_sql(&ctx, engine, db, &sql).await
}

pub async fn update_row(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    let table = body["table"].as_str().unwrap_or("");
    let schema = body["schema"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or("public");
    let pk_col = body["pkColumn"].as_str().unwrap_or("");
    validate_identifier(db)?;
    validate_identifier(table)?;
    validate_identifier(schema)?;
    validate_identifier(pk_col)?;
    let fields = body["updatedFields"]
        .as_object()
        .ok_or_else(|| AppError::BadRequest("updatedFields object required".into()))?;
    if fields.is_empty() {
        return Err(AppError::BadRequest("updatedFields cannot be empty".into()));
    }
    let mut assigns = Vec::new();
    for (k, v) in fields {
        validate_identifier(k)?;
        let col_q = if engine == "postgres" { pg_ident(k) } else { mysql_ident(k) };
        assigns.push(format!("{col_q} = {}", sql_quote_val(v)));
    }
    let tbl = if engine == "postgres" {
        format!("{}.{}", pg_ident(schema), pg_ident(table))
    } else {
        mysql_ident(table)
    };
    let pk_q = if engine == "postgres" { pg_ident(pk_col) } else { mysql_ident(pk_col) };
    let pk_val = sql_quote_val(&body["pkValue"]);
    let sql = format!("UPDATE {tbl} SET {} WHERE {pk_q} = {pk_val};", assigns.join(", "));
    exec_row_sql(&ctx, engine, db, &sql).await
}

pub async fn delete_row(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().or_else(|| body["name"].as_str()).unwrap_or("");
    let table = body["table"].as_str().unwrap_or("");
    let schema = body["schema"].as_str().filter(|s| !s.trim().is_empty()).unwrap_or("public");
    let pk_col = body["pkColumn"].as_str().unwrap_or("");
    validate_identifier(db)?;
    validate_identifier(table)?;
    validate_identifier(schema)?;
    validate_identifier(pk_col)?;
    let tbl = if engine == "postgres" {
        format!("{}.{}", pg_ident(schema), pg_ident(table))
    } else {
        mysql_ident(table)
    };
    let pk_q = if engine == "postgres" { pg_ident(pk_col) } else { mysql_ident(pk_col) };
    let pk_val = sql_quote_val(&body["pkValue"]);
    let sql = format!("DELETE FROM {tbl} WHERE {pk_q} = {pk_val};");
    exec_row_sql(&ctx, engine, db, &sql).await
}

pub async fn mutate_row(
    user: AuthUser,
    State(ctx): State<DataCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("database", "manage")?;
    let engine = normalize_engine(body["engine"].as_str().or_else(|| body["type"].as_str()))?;
    let db = body["database"].as_str().unwrap_or("");
    validate_identifier(db)?;
    let sql = body["sql"].as_str().unwrap_or("");
    if sql.trim().is_empty() {
        return Err(AppError::BadRequest("SQL statement required".into()));
    }
    exec_row_sql(&ctx, engine, db, sql).await
}
