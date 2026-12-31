use axum::body::Body;
use axum::extract::{Multipart, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::{Component, PathBuf};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

use crate::router::OpsCtx;

type HmacSha256 = Hmac<Sha256>;

#[derive(Deserialize)]
pub struct PathQuery {
    pub path: Option<String>,
    pub permanent: Option<bool>,
}

#[derive(Deserialize)]
pub struct WriteFileRequest {
    pub path: String,
    pub content: String,
}

#[derive(Deserialize)]
pub struct MkdirRequest {
    pub path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenameRequest {
    #[serde(alias = "old_path")]
    pub old_path: Option<String>,
    #[serde(alias = "new_path")]
    pub new_path: Option<String>,
    pub path: Option<String>,
    pub new_name: Option<String>,
}

#[derive(Deserialize)]
pub struct TokenRequest {
    pub path: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    #[serde(rename = "type")]
    pub entry_type: &'static str,
    pub is_dir: bool,
    pub size: u64,
    pub modified: Option<String>,
    pub permissions: String,
}

#[derive(Serialize, Deserialize)]
struct DownloadTokenPayload {
    path: String,
    exp: i64,
}

#[derive(Serialize, Deserialize)]
struct SignedTokenEnvelope {
    payload: String,
    hmac: String,
}

pub fn resolve_safe_path(root: &std::path::Path, req_path: &str) -> Result<PathBuf, AppError> {
    if req_path.contains('\0') {
        return Err(AppError::BadRequest("Invalid path".into()));
    }
    let trimmed = req_path.trim().trim_start_matches(['/', '\\']);
    let mut joined = root.to_path_buf();
    for comp in PathBuf::from(trimmed).components() {
        match comp {
            Component::Normal(p) => joined.push(p),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::BadRequest("Path traversal is not allowed".into()));
            }
        }
    }

    // Prevent symlink escape outside the configured root directory.
    let canon_root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    if let Ok(smeta) = joined.symlink_metadata() {
        match std::fs::canonicalize(&joined) {
            Ok(canon_target) => {
                if !canon_target.starts_with(&canon_root) {
                    return Err(AppError::Forbidden(
                        "Symlink escape outside allowed root is not allowed".into(),
                    ));
                }
            }
            Err(_) => {
                if smeta.file_type().is_symlink() {
                    return Err(AppError::Forbidden(
                        "Broken symlink outside allowed root is not allowed".into(),
                    ));
                }
                // Verify parent directory stays inside root.
                if let Some(parent) = joined.parent() {
                    if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                        if !canon_parent.starts_with(&canon_root) {
                            return Err(AppError::Forbidden(
                                "Symlink escape outside allowed root is not allowed".into(),
                            ));
                        }
                    }
                }
            }
        }
    } else {
        // Path does not exist yet: verify nearest existing ancestor within root stays inside root.
        for anc in joined.ancestors() {
            if !anc.starts_with(root) {
                break;
            }
            if let Ok(smeta) = anc.symlink_metadata() {
                match std::fs::canonicalize(anc) {
                    Ok(canon_anc) if !canon_anc.starts_with(&canon_root) => {
                        return Err(AppError::Forbidden(
                            "Symlink escape outside allowed root is not allowed".into(),
                        ));
                    }
                    Err(_) if smeta.file_type().is_symlink() => {
                        return Err(AppError::Forbidden(
                            "Broken symlink outside allowed root is not allowed".into(),
                        ));
                    }
                    _ => {}
                }
                break;
            }
        }
    }

    Ok(joined)
}

pub fn create_download_token(path: &str, secret: &str, ttl_ms: i64) -> anyhow::Result<String> {
    let payload = serde_json::to_string(&DownloadTokenPayload {
        path: path.to_string(),
        exp: Utc::now().timestamp_millis() + ttl_ms,
    })?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(payload.as_bytes());
    let hmac_hex = hex::encode(mac.finalize().into_bytes());
    let env = serde_json::to_string(&SignedTokenEnvelope {
        payload,
        hmac: hmac_hex,
    })?;
    Ok(URL_SAFE_NO_PAD.encode(env.as_bytes()))
}

pub fn verify_download_token(token: &str, secret: &str) -> Option<String> {
    let raw = URL_SAFE_NO_PAD.decode(token).ok()?;
    let env: SignedTokenEnvelope = serde_json::from_slice(&raw).ok()?;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(env.payload.as_bytes());
    let provided = hex::decode(env.hmac).ok()?;
    mac.verify_slice(&provided).ok()?;
    let parsed: DownloadTokenPayload = serde_json::from_str(&env.payload).ok()?;
    if Utc::now().timestamp_millis() > parsed.exp {
        return None;
    }
    Some(parsed.path)
}

pub async fn list_dir(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q.path.unwrap_or_else(|| "/".into());
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    let mut rd = tokio::fs::read_dir(&target)
        .await
        .map_err(|e| AppError::NotFound(format!("Cannot read directory: {e}")))?;

    let mut items = Vec::new();
    while let Some(entry) = rd.next_entry().await.map_err(|e| AppError::Internal(e.to_string()))? {
        let meta = entry.metadata().await.ok();
        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = if req_path == "/" {
            format!("/{name}")
        } else {
            format!("{}/{}", req_path.trim_end_matches('/'), name)
        };
        let modified = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339());

        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            meta.as_ref()
                .map(|m| format!("{:04o}", m.permissions().mode() & 0o7777))
                .unwrap_or_else(|| "-".into())
        };
        #[cfg(not(unix))]
        let permissions = if meta.as_ref().map(|m| m.permissions().readonly()).unwrap_or(false) {
            "0444".to_string()
        } else {
            "0644".to_string()
        };

        items.push(FileEntry {
            name,
            path: rel,
            entry_type: if is_dir { "dir" } else { "file" },
            is_dir,
            size: meta.as_ref().map(|m| m.len()).unwrap_or(0),
            modified,
            permissions,
        });
    }
    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
    Ok(ok(json!({ "path": req_path, "items": items }), "Directory listed"))
}

pub async fn read_file(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q.path.ok_or_else(|| AppError::BadRequest("path is required".into()))?;
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    let content = tokio::fs::read_to_string(&target)
        .await
        .map_err(|e| AppError::BadRequest(format!("Cannot read file as UTF-8: {e}")))?;
    Ok(ok(json!({ "path": req_path, "content": content }), "File read"))
}

async fn load_json_setting_vec(db: &sqlx::SqlitePool, key: &str) -> Vec<serde_json::Value> {
    sqlx::query_scalar::<_, Option<String>>("SELECT value FROM settings WHERE key = ?1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn save_json_setting_vec(
    db: &sqlx::SqlitePool,
    key: &str,
    items: &[serde_json::Value],
) -> Result<(), AppError> {
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let val = serde_json::to_string(items).unwrap_or_else(|_| "[]".into());
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'filemanager', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(key)
    .bind(&val)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

fn is_sensitive_config_path(rel_path: &str) -> bool {
    let p = rel_path.trim().to_lowercase();
    if p.starts_with("/etc/") {
        return true;
    }
    let name = p.rsplit('/').next().unwrap_or(&p);
    if matches!(
        name,
        "caddyfile" | "dockerfile" | "docker-compose.yml" | "docker-compose.yaml" | ".htaccess" | ".env"
    ) {
        return true;
    }
    name.ends_with(".conf")
        || name.ends_with(".cfg")
        || name.ends_with(".ini")
        || name.ends_with(".env")
        || name.ends_with(".yaml")
        || name.ends_with(".yml")
        || name.ends_with(".toml")
        || name.ends_with(".json")
}

async fn dir_size_quick(path: &std::path::Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    let mut seen = 0usize;
    while let Some(cur) = stack.pop() {
        if seen > 5000 {
            break;
        }
        let Ok(mut rd) = tokio::fs::read_dir(&cur).await else {
            continue;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            seen += 1;
            if let Ok(meta) = entry.metadata().await {
                if meta.is_dir() {
                    stack.push(entry.path());
                } else {
                    total += meta.len();
                }
            }
        }
    }
    total
}

async fn move_cross_device(src: &std::path::Path, dst: &std::path::Path, is_dir: bool) -> Result<(), AppError> {
    if tokio::fs::rename(src, dst).await.is_ok() {
        return Ok(());
    }
    if is_dir {
        let src_s = src.to_string_lossy().to_string();
        let dst_s = dst.to_string_lossy().to_string();
        let cp = panelku_core::guard::run_safe_command("cp", &["-a", &src_s, &dst_s], 60_000).await;
        if !cp.ok {
            return Err(AppError::Internal(format!("Move (copy) failed: {}", cp.stderr)));
        }
        tokio::fs::remove_dir_all(src)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
    } else {
        tokio::fs::copy(src, dst)
            .await
            .map_err(|e| AppError::Internal(format!("Move (copy) failed: {e}")))?;
        tokio::fs::remove_file(src)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
    }
    Ok(())
}

pub async fn write_file(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<WriteFileRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "update")?;
    let target = resolve_safe_path(&ctx.fs_root, &body.path)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }

    let mut backup_id: Option<String> = None;
    if is_sensitive_config_path(&body.path) {
        if let Ok(meta) = tokio::fs::metadata(&target).await {
            if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
                if let Ok(old_bytes) = tokio::fs::read(&target).await {
                    let b_dir = ctx.storage_dir.join("file_backups");
                    if tokio::fs::create_dir_all(&b_dir).await.is_ok() {
                        let id = uuid::Uuid::new_v4().to_string();
                        let fname = format!("{id}.bak");
                        if tokio::fs::write(b_dir.join(&fname), &old_bytes).await.is_ok() {
                            let mut backups = load_json_setting_vec(&ctx.db, "fm_config_backups").await;
                            backups.insert(
                                0,
                                json!({
                                    "id": id,
                                    "path": body.path,
                                    "backupFile": fname,
                                    "size": old_bytes.len(),
                                    "createdAt": Utc::now().to_rfc3339(),
                                    "createdBy": user.username,
                                }),
                            );
                            // Keep up to 10 snapshots per path and 100 total
                            let mut per_path = std::collections::HashMap::<String, usize>::new();
                            let mut kept = Vec::new();
                            for item in backups {
                                let p = item["path"].as_str().unwrap_or("").to_string();
                                let cnt = per_path.entry(p).or_insert(0);
                                if *cnt < 10 && kept.len() < 100 {
                                    *cnt += 1;
                                    kept.push(item);
                                } else if let Some(bf) = item["backupFile"].as_str() {
                                    let _ = tokio::fs::remove_file(b_dir.join(bf)).await;
                                }
                            }
                            let _ = save_json_setting_vec(&ctx.db, "fm_config_backups", &kept).await;
                            backup_id = Some(id);
                        }
                    }
                }
            }
        }
    }

    tokio::fs::write(&target, body.content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("Write failed: {e}")))?;
    Ok(ok(
        json!({ "path": body.path, "backupId": backup_id }),
        if backup_id.is_some() {
            "File saved (auto-backup created)"
        } else {
            "File saved"
        },
    ))
}

pub async fn mkdir(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<MkdirRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "create")?;
    let target = resolve_safe_path(&ctx.fs_root, &body.path)?;
    tokio::fs::create_dir_all(&target)
        .await
        .map_err(|e| AppError::Internal(format!("mkdir failed: {e}")))?;
    Ok(ok(json!({ "path": body.path }), "Directory created"))
}

pub async fn rename(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<RenameRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "update")?;
    let (old_rel, new_rel) = match (body.old_path.as_deref(), body.new_path.as_deref()) {
        (Some(o), Some(n)) if !o.trim().is_empty() && !n.trim().is_empty() => {
            (o.trim().to_string(), n.trim().to_string())
        }
        _ => {
            let p = body
                .path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::BadRequest("path/old_path required".into()))?;
            let nn = body
                .new_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::BadRequest("newName/new_path required".into()))?;
            if nn == "." || nn == ".." || nn.contains('/') || nn.contains('\\') || nn.contains('\0') {
                return Err(AppError::BadRequest("Invalid new name".into()));
            }
            let parent = std::path::Path::new(p)
                .parent()
                .map(|pr| pr.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|| "/".into());
            let new_p = if parent.is_empty() || parent == "/" {
                format!("/{nn}")
            } else {
                format!("{}/{nn}", parent.trim_end_matches('/'))
            };
            (p.to_string(), new_p)
        }
    };
    let src = resolve_safe_path(&ctx.fs_root, &old_rel)?;
    let dst = resolve_safe_path(&ctx.fs_root, &new_rel)?;
    tokio::fs::rename(src, dst)
        .await
        .map_err(|e| AppError::Internal(format!("Rename failed: {e}")))?;
    Ok(ok(json!({ "oldPath": old_rel, "newPath": new_rel }), "Renamed successfully"))
}

pub async fn delete_path(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "delete")?;
    let req_path = q.path.ok_or_else(|| AppError::BadRequest("path is required".into()))?;
    if req_path.trim() == "/" || req_path.trim().is_empty() {
        return Err(AppError::BadRequest("Cannot delete root directory".into()));
    }
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|e| AppError::NotFound(e.to_string()))?;
    let is_dir = meta.is_dir();

    if q.permanent.unwrap_or(false) {
        if is_dir {
            tokio::fs::remove_dir_all(&target).await.map_err(|e| AppError::Internal(e.to_string()))?;
        } else {
            tokio::fs::remove_file(&target).await.map_err(|e| AppError::Internal(e.to_string()))?;
        }
        return Ok(ok(json!({ "deleted": true, "permanent": true }), "Deleted permanently"));
    }

    let trash_dir = ctx.storage_dir.join("trash");
    tokio::fs::create_dir_all(&trash_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let orig_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("item")
        .to_string();
    let safe_name: String = orig_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect();
    let stored_name = format!("{id}_{safe_name}");
    let size = if is_dir {
        dir_size_quick(&target).await
    } else {
        meta.len()
    };
    move_cross_device(&target, &trash_dir.join(&stored_name), is_dir).await?;

    let mut items = load_json_setting_vec(&ctx.db, "fm_trash_index").await;
    items.insert(
        0,
        json!({
            "id": id,
            "name": orig_name,
            "originalPath": req_path,
            "storedName": stored_name,
            "isDir": is_dir,
            "size": size,
            "deletedAt": Utc::now().to_rfc3339(),
            "deletedBy": user.username,
        }),
    );
    while items.len() > 200 {
        if let Some(old) = items.pop() {
            if let Some(sn) = old["storedName"].as_str() {
                let p = trash_dir.join(sn);
                if old["isDir"].as_bool().unwrap_or(false) {
                    let _ = tokio::fs::remove_dir_all(&p).await;
                } else {
                    let _ = tokio::fs::remove_file(&p).await;
                }
            }
        }
    }
    save_json_setting_vec(&ctx.db, "fm_trash_index", &items).await?;
    Ok(ok(
        json!({ "trashed": true, "id": id, "path": req_path }),
        "Moved to Recycle Bin",
    ))
}

fn resolve_relative_upload_path(
    dest_dir: &std::path::Path,
    raw_rel: &str,
) -> Result<PathBuf, AppError> {
    if raw_rel.contains('\0') {
        return Err(AppError::BadRequest("Invalid upload path".into()));
    }
    let normalized = raw_rel.replace('\\', "/");
    let trimmed = normalized.trim().trim_start_matches('/');
    let mut out = dest_dir.to_path_buf();
    let mut pushed = false;
    for comp in std::path::Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                out.push(seg);
                pushed = true;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::BadRequest("Path traversal in upload path is not allowed".into()));
            }
        }
    }
    if !pushed {
        return Err(AppError::BadRequest("Empty upload filename".into()));
    }
    Ok(out)
}

pub async fn upload(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "create")?;
    let has_query_path = q.path.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
    let mut current_rel_dir = q.path.unwrap_or_else(|| "/".into());
    let mut base_dir = resolve_safe_path(&ctx.fs_root, &current_rel_dir)?;
    tokio::fs::create_dir_all(&base_dir).await.ok();

    let mut uploaded = Vec::new();
    let mut pending_rel: Option<String> = None;
    while let Some(mut field) = multipart.next_field().await.map_err(|e| AppError::BadRequest(e.to_string()))? {
        let field_name = field.name().map(|s| s.to_string());
        if field.file_name().is_none() {
            if field_name.as_deref() == Some("path") && !has_query_path {
                if let Ok(text) = field.text().await {
                    let p = text.trim();
                    if !p.is_empty() {
                        current_rel_dir = p.to_string();
                        base_dir = resolve_safe_path(&ctx.fs_root, &current_rel_dir)?;
                        tokio::fs::create_dir_all(&base_dir).await.ok();
                    }
                }
            } else if field_name.as_deref() == Some("relpath") {
                pending_rel = field
                    .text()
                    .await
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
            continue;
        }
        let Some(name) = field.file_name().map(|s| s.to_string()) else {
            continue;
        };
        let raw_rel = pending_rel.take().unwrap_or(name);
        let candidate = resolve_relative_upload_path(&base_dir, &raw_rel)?;
        let rel_from_base = candidate
            .strip_prefix(&base_dir)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| raw_rel.clone());
        let combined_rel = if current_rel_dir.trim() == "/" || current_rel_dir.trim().is_empty() {
            format!("/{rel_from_base}")
        } else {
            format!("{}/{}", current_rel_dir.trim_end_matches('/'), rel_from_base)
        };
        let file_path = resolve_safe_path(&ctx.fs_root, &combined_rel)?;
        if let Some(parent) = file_path.parent() {
            tokio::fs::create_dir_all(parent).await.ok();
            // Re-verify after creating parent dirs in case an existing symlink was traversed.
            let _ = resolve_safe_path(&ctx.fs_root, &combined_rel)?;
        }
        if file_path
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(AppError::Forbidden(
                "Refusing to overwrite symlink during upload".into(),
            ));
        }
        let mut out = tokio::fs::File::create(&file_path)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        while let Some(chunk) = field.chunk().await.map_err(|e| AppError::BadRequest(e.to_string()))? {
            out.write_all(&chunk).await.map_err(|e| AppError::Internal(e.to_string()))?;
        }
        uploaded.push(rel_from_base);
    }
    Ok(ok(json!({ "files": uploaded, "count": uploaded.len() }), "Files uploaded"))
}

pub async fn generate_download_token(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<TokenRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let target = resolve_safe_path(&ctx.fs_root, &body.path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;
    if meta.is_dir() {
        return Err(AppError::BadRequest("Cannot download a directory directly".into()));
    }
    let token = create_download_token(&body.path, &ctx.app_secret, 60_000)?;
    Ok(ok(
        json!({
            "token": token,
            "url": format!("/api/filemanager/download-token/{token}")
        }),
        "Download token generated",
    ))
}

pub async fn download_by_token(
    State(ctx): State<OpsCtx>,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let rel_path = verify_download_token(&token, &ctx.app_secret)
        .ok_or_else(|| AppError::Unauthorized("Invalid or expired download token".into()))?;
    let target = resolve_safe_path(&ctx.fs_root, &rel_path)?;
    let file = tokio::fs::File::open(&target)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;
    let filename = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin")
        .replace(['\r', '\n', '"'], "_");

    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(res)
}



#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferRequest {
    pub source: String,
    pub destination: String,
}

#[derive(Deserialize)]
pub struct ZipRequest {
    #[serde(default)]
    pub paths: Vec<String>,
    pub path: Option<String>,
    pub output: String,
}

#[derive(Deserialize)]
pub struct UnzipRequest {
    #[serde(alias = "path")]
    pub archive: String,
    pub destination: Option<String>,
}

#[derive(Deserialize)]
pub struct SearchQuery {
    pub path: Option<String>,
    pub query: String,
}

pub async fn get_info(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let rel = q.path.unwrap_or_else(|| "/".into());
    let target = resolve_safe_path(&ctx.fs_root, &rel)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("Path not found".into()))?;
    let modified = meta
        .modified()
        .ok()
        .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339());
    #[cfg(unix)]
    let permissions = {
        use std::os::unix::fs::PermissionsExt;
        format!("{:04o}", meta.permissions().mode() & 0o7777)
    };
    #[cfg(not(unix))]
    let permissions = if meta.permissions().readonly() {
        "0444".to_string()
    } else {
        "0644".to_string()
    };
    let t_str = target.to_string_lossy().to_string();
    let stat_out = panelku_core::guard::run_safe_command("stat", &["-c", "%U:%G", &t_str], 2000).await;
    let owner_group = if stat_out.ok {
        stat_out.stdout.trim().to_string()
    } else {
        String::new()
    };
    let (owner, group) = owner_group
        .split_once(':')
        .map(|(o, g)| (o.to_string(), g.to_string()))
        .unwrap_or_else(|| (String::new(), String::new()));

    Ok(ok(
        json!({
            "path": rel,
            "isDir": meta.is_dir(),
            "isDirectory": meta.is_dir(),
            "isFile": meta.is_file(),
            "size": meta.len(),
            "readonly": meta.permissions().readonly(),
            "modified": modified,
            "permissions": permissions,
            "owner": owner,
            "group": group,
            "ownerGroup": owner_group,
        }),
        "File metadata retrieved",
    ))
}

pub async fn download_direct(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<Response, AppError> {
    user.require_permission("filemanager", "read")?;
    let rel = q.path.ok_or_else(|| AppError::BadRequest("path required".into()))?;
    let target = resolve_safe_path(&ctx.fs_root, &rel)?;
    let file = tokio::fs::File::open(&target)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;
    let filename = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin")
        .replace(['\r', '\n', '"'], "_");

    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(res)
}


pub async fn search_files(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<SearchQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let needle = q.query.trim().to_lowercase();
    if needle.is_empty() {
        return Err(AppError::BadRequest("Search query cannot be empty".into()));
    }
    let root_rel = q.path.unwrap_or_else(|| "/".into());
    let start_dir = resolve_safe_path(&ctx.fs_root, &root_rel)?;

    let mut results = Vec::new();
    let mut stack = vec![(start_dir, 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 || results.len() >= 200 {
            continue;
        }
        let Ok(mut rd) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = rd.next_entry().await {
            if results.len() >= 200 {
                break;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let path = entry.path();
            let is_dir = entry.file_type().await.map(|t| t.is_dir()).unwrap_or(false);
            if name.to_lowercase().contains(&needle) {
                let rel_str = path
                    .strip_prefix(&ctx.fs_root)
                    .map(|p| format!("/{}", p.to_string_lossy().replace('\\', "/")))
                    .unwrap_or_default();
                results.push(json!({
                    "name": name,
                    "path": rel_str,
                    "type": if is_dir { "dir" } else { "file" },
                    "isDir": is_dir,
                }));
            }
            if is_dir {
                stack.push((path, depth + 1));
            }
        }
    }

    Ok(ok(json!({ "results": results }), "Search completed"))
}

pub async fn move_path(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<TransferRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let src = resolve_safe_path(&ctx.fs_root, &body.source)?;
    let dst = resolve_safe_path(&ctx.fs_root, &body.destination)?;
    tokio::fs::rename(&src, &dst)
        .await
        .map_err(|e| AppError::Internal(format!("Move failed: {e}")))?;
    Ok(ok(json!({ "moved": true }), "Moved successfully"))
}

pub async fn copy_path(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<TransferRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let src = resolve_safe_path(&ctx.fs_root, &body.source)?;
    let dst = resolve_safe_path(&ctx.fs_root, &body.destination)?;
    tokio::fs::copy(&src, &dst)
        .await
        .map_err(|e| AppError::Internal(format!("Copy failed: {e}")))?;
    Ok(ok(json!({ "copied": true }), "Copied successfully"))
}

pub async fn zip_paths(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ZipRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let mut target_paths = body.paths;
    if target_paths.is_empty() {
        if let Some(p) = body.path.filter(|s| !s.trim().is_empty()) {
            target_paths.push(p);
        }
    }
    if target_paths.is_empty() {
        return Err(AppError::BadRequest("No paths provided".into()));
    }
    let out_path = resolve_safe_path(&ctx.fs_root, &body.output)?;
    let mut args = vec!["-r".to_string(), out_path.to_string_lossy().to_string()];
    for p in &target_paths {
        let resolved = resolve_safe_path(&ctx.fs_root, p)?;
        args.push(resolved.to_string_lossy().to_string());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = panelku_core::guard::run_safe_command("zip", &arg_refs, 30_000).await;
    if !out.ok {
        return Err(AppError::Internal(format!("Zip failed: {}", out.stderr)));
    }
    Ok(ok(json!({ "output": body.output }), "Archive created"))
}

pub async fn unzip_archive(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<UnzipRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let arc = resolve_safe_path(&ctx.fs_root, &body.archive)?;
    let dst = resolve_safe_path(&ctx.fs_root, body.destination.as_deref().unwrap_or("/"))?;
    let arc_s = arc.to_string_lossy().to_string();
    let dst_s = dst.to_string_lossy().to_string();
    // Block ZIP archives containing symbolic links to prevent symlink escape attacks.
    let inspect = panelku_core::guard::run_safe_command("unzip", &["-Z", &arc_s], 10_000).await;
    if !inspect.ok {
        return Err(AppError::BadRequest(format!(
            "Failed to inspect archive before extraction: {}",
            inspect.stderr.trim()
        )));
    }
    let has_symlink = inspect
        .stdout
        .lines()
        .any(|line| line.starts_with('l') && line.len() > 10);
    if has_symlink {
        return Err(AppError::BadRequest(
            "Archives containing symbolic links are not allowed for security reasons".into(),
        ));
    }
    let out = panelku_core::guard::run_safe_command("unzip", &["-o", &arc_s, "-d", &dst_s], 30_000).await;
    if !out.ok {
        return Err(AppError::Internal(format!("Unzip failed: {}", out.stderr)));
    }
    Ok(ok(json!({ "extracted": true }), "Archive extracted"))
}

#[derive(Deserialize)]
pub struct ChmodRequest {
    pub path: String,
    pub mode: String,
    #[serde(default)]
    pub recursive: bool,
}

pub async fn chmod_path(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ChmodRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let mode = body.mode.trim();
    if mode.len() < 3 || mode.len() > 4 || !mode.chars().all(|c| matches!(c, '0'..='7')) {
        return Err(AppError::BadRequest("Invalid octal mode".into()));
    }
    let target = resolve_safe_path(&ctx.fs_root, &body.path)?;
    let t_str = target.to_string_lossy().to_string();
    let out = if body.recursive {
        panelku_core::guard::run_safe_command("chmod", &["-R", mode, &t_str], 15_000).await
    } else {
        panelku_core::guard::run_safe_command("chmod", &[mode, &t_str], 5000).await
    };
    if !out.ok {
        return Err(AppError::Internal(format!("chmod failed: {}", out.stderr)));
    }
    Ok(ok(
        json!({ "path": body.path, "mode": mode, "recursive": body.recursive }),
        "Permissions updated",
    ))
}

#[derive(Deserialize)]
pub struct ChownRequest {
    pub path: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    #[serde(default)]
    pub recursive: bool,
}

fn valid_unix_owner(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub async fn chown_path(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ChownRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let owner = body.owner.as_deref().map(str::trim).unwrap_or("");
    let group = body.group.as_deref().map(str::trim).unwrap_or("");
    if owner.is_empty() && group.is_empty() {
        return Err(AppError::BadRequest("owner or group is required".into()));
    }
    if !owner.is_empty() && !valid_unix_owner(owner) {
        return Err(AppError::BadRequest("Invalid owner name".into()));
    }
    if !group.is_empty() && !valid_unix_owner(group) {
        return Err(AppError::BadRequest("Invalid group name".into()));
    }
    let spec = match (owner.is_empty(), group.is_empty()) {
        (false, false) => format!("{owner}:{group}"),
        (false, true) => owner.to_string(),
        (true, false) => format!(":{group}"),
        _ => unreachable!(),
    };
    let target = resolve_safe_path(&ctx.fs_root, &body.path)?;
    let t_str = target.to_string_lossy().to_string();
    let out = if body.recursive {
        panelku_core::guard::run_safe_command("chown", &["-R", &spec, &t_str], 15_000).await
    } else {
        panelku_core::guard::run_safe_command("chown", &[&spec, &t_str], 5000).await
    };
    if !out.ok {
        return Err(AppError::Internal(format!("chown failed: {}", out.stderr)));
    }
    Ok(ok(
        json!({ "path": body.path, "ownerGroup": spec, "recursive": body.recursive }),
        "Ownership updated",
    ))
}

// ── Recycle Bin / Trash ──────────────────────────────────────────────────

pub async fn list_trash(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let items = load_json_setting_vec(&ctx.db, "fm_trash_index").await;
    Ok(ok(json!({ "items": items, "count": items.len() }), "Trash listed"))
}

#[derive(Deserialize)]
pub struct IdBody {
    pub id: String,
}

pub async fn restore_trash(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<IdBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "write")?;
    let mut items = load_json_setting_vec(&ctx.db, "fm_trash_index").await;
    let pos = items
        .iter()
        .position(|i| i["id"].as_str() == Some(body.id.trim()))
        .ok_or_else(|| AppError::NotFound("Trash item not found".into()))?;
    let item = items.remove(pos);
    let stored = item["storedName"].as_str().unwrap_or("");
    let orig_rel = item["originalPath"].as_str().unwrap_or("/");
    let is_dir = item["isDir"].as_bool().unwrap_or(false);
    if stored.contains('/') || stored.contains('\\') || stored.contains("..") || stored.is_empty() {
        return Err(AppError::BadRequest("Invalid stored trash filename".into()));
    }
    let src = ctx.storage_dir.join("trash").join(stored);
    if !src.exists() {
        save_json_setting_vec(&ctx.db, "fm_trash_index", &items).await?;
        return Err(AppError::NotFound("Trashed file no longer exists on disk".into()));
    }
    let mut dst = resolve_safe_path(&ctx.fs_root, orig_rel)?;
    let mut final_rel = orig_rel.to_string();
    if dst.exists() {
        final_rel = format!("{orig_rel}.restored");
        dst = resolve_safe_path(&ctx.fs_root, &final_rel)?;
    }
    if let Some(parent) = dst.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }
    move_cross_device(&src, &dst, is_dir).await?;
    save_json_setting_vec(&ctx.db, "fm_trash_index", &items).await?;
    Ok(ok(json!({ "restored": true, "path": final_rel }), "Restored from Recycle Bin"))
}

pub async fn delete_trash_item(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "delete")?;
    let mut items = load_json_setting_vec(&ctx.db, "fm_trash_index").await;
    let pos = items
        .iter()
        .position(|i| i["id"].as_str() == Some(id.trim()))
        .ok_or_else(|| AppError::NotFound("Trash item not found".into()))?;
    let item = items.remove(pos);
    if let Some(stored) = item["storedName"].as_str() {
        if !stored.contains('/') && !stored.contains('\\') && !stored.contains("..") {
            let p = ctx.storage_dir.join("trash").join(stored);
            if item["isDir"].as_bool().unwrap_or(false) {
                let _ = tokio::fs::remove_dir_all(&p).await;
            } else {
                let _ = tokio::fs::remove_file(&p).await;
            }
        }
    }
    save_json_setting_vec(&ctx.db, "fm_trash_index", &items).await?;
    Ok(ok(json!({ "deleted": true }), "Trash item permanently deleted"))
}

pub async fn empty_trash(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "delete")?;
    let trash_dir = ctx.storage_dir.join("trash");
    if let Ok(mut rd) = tokio::fs::read_dir(&trash_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let p = entry.path();
            if p.is_dir() {
                let _ = tokio::fs::remove_dir_all(&p).await;
            } else {
                let _ = tokio::fs::remove_file(&p).await;
            }
        }
    }
    save_json_setting_vec(&ctx.db, "fm_trash_index", &[]).await?;
    Ok(ok(json!({ "emptied": true }), "Recycle Bin emptied"))
}

// ── Global Content Search (grep) ─────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrepQuery {
    pub path: Option<String>,
    pub query: String,
    pub regex: Option<bool>,
    pub case_sensitive: Option<bool>,
    pub max_results: Option<usize>,
}

pub async fn grep_files(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<GrepQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let needle = q.query.trim();
    if needle.is_empty() || needle.len() > 256 {
        return Err(AppError::BadRequest("Search query must be 1..=256 characters".into()));
    }
    let root_rel = q.path.unwrap_or_else(|| "/".into());
    let start_dir = resolve_safe_path(&ctx.fs_root, &root_rel)?;
    let start_str = start_dir.to_string_lossy().to_string();
    let max_res = q.max_results.unwrap_or(100).clamp(1, 300);
    let max_str = max_res.to_string();
    let use_regex = q.regex.unwrap_or(false);
    let case_sens = q.case_sensitive.unwrap_or(false);

    let mut args = vec![
        "-rnI".to_string(),
        "--binary-files=without-match".to_string(),
        "--exclude-dir=.git".to_string(),
        "--exclude-dir=node_modules".to_string(),
        "--exclude-dir=target".to_string(),
        "-m".to_string(),
        "5".to_string(),
    ];
    if !case_sens {
        args.push("-i".to_string());
    }
    if !use_regex {
        args.push("-F".to_string());
    } else {
        args.push("-E".to_string());
    }
    args.push("-e".to_string());
    args.push(needle.to_string());
    args.push("--".to_string());
    args.push(start_str.clone());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = panelku_core::guard::run_safe_command("grep", &arg_refs, 12_000).await;
    let fs_root_str = ctx.fs_root.to_string_lossy().to_string();
    let mut matches = Vec::new();
    for line in out.stdout.lines() {
        if matches.len() >= max_res {
            break;
        }
        // Format: /abs/path:line_num:content
        let mut parts = line.splitn(3, ':');
        let Some(abs_file) = parts.next() else {
            continue;
        };
        let Some(line_num_s) = parts.next() else {
            continue;
        };
        let preview = parts.next().unwrap_or("");
        let Ok(line_num) = line_num_s.parse::<usize>() else {
            continue;
        };
        let rel = abs_file
            .strip_prefix(&fs_root_str)
            .map(|r| {
                let norm = r.replace('\\', "/");
                if norm.starts_with('/') { norm } else { format!("/{norm}") }
            })
            .unwrap_or_else(|| abs_file.to_string());
        let trimmed_prev: String = preview.trim().chars().take(220).collect();
        matches.push(json!({
            "path": rel,
            "line": line_num,
            "preview": trimmed_prev,
        }));
    }
    let _ = max_str;
    Ok(ok(
        json!({ "matches": matches, "count": matches.len(), "query": needle }),
        "Content search completed",
    ))
}

// ── Custom Bookmarks ─────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct BookmarkBody {
    pub path: String,
    pub label: Option<String>,
}

pub async fn list_bookmarks(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let key = format!("fm_bookmarks_{}", user.id);
    let bookmarks = load_json_setting_vec(&ctx.db, &key).await;
    Ok(ok(json!({ "bookmarks": bookmarks }), "Bookmarks retrieved"))
}

pub async fn add_bookmark(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<BookmarkBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let path_clean = body.path.trim();
    if path_clean.is_empty() {
        return Err(AppError::BadRequest("path is required".into()));
    }
    let _ = resolve_safe_path(&ctx.fs_root, path_clean)?;
    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            path_clean
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("/")
                .to_string()
        });
    let key = format!("fm_bookmarks_{}", user.id);
    let mut bookmarks = load_json_setting_vec(&ctx.db, &key).await;
    bookmarks.retain(|b| b["path"].as_str() != Some(path_clean));
    bookmarks.insert(0, json!({ "label": label, "path": path_clean }));
    bookmarks.truncate(30);
    save_json_setting_vec(&ctx.db, &key, &bookmarks).await?;
    Ok(ok(json!({ "bookmarks": bookmarks }), "Folder pinned"))
}

pub async fn delete_bookmark(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let path_clean = q.path.ok_or_else(|| AppError::BadRequest("path is required".into()))?;
    let key = format!("fm_bookmarks_{}", user.id);
    let mut bookmarks = load_json_setting_vec(&ctx.db, &key).await;
    bookmarks.retain(|b| b["path"].as_str() != Some(path_clean.trim()));
    save_json_setting_vec(&ctx.db, &key, &bookmarks).await?;
    Ok(ok(json!({ "bookmarks": bookmarks }), "Bookmark removed"))
}

// ── Config Auto-Backup & Rollback ────────────────────────────────────────

pub async fn list_file_backups(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let mut backups = load_json_setting_vec(&ctx.db, "fm_config_backups").await;
    if let Some(p) = q.path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        backups.retain(|b| b["path"].as_str() == Some(p));
    }
    Ok(ok(json!({ "backups": backups }), "File backups retrieved"))
}

pub async fn restore_file_backup(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<IdBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "update")?;
    let backups = load_json_setting_vec(&ctx.db, "fm_config_backups").await;
    let entry = backups
        .iter()
        .find(|b| b["id"].as_str() == Some(body.id.trim()))
        .ok_or_else(|| AppError::NotFound("Backup snapshot not found".into()))?;
    let bfile = entry["backupFile"].as_str().unwrap_or("");
    let orig_path = entry["path"].as_str().unwrap_or("");
    if bfile.contains('/') || bfile.contains('\\') || bfile.contains("..") || bfile.is_empty() {
        return Err(AppError::BadRequest("Invalid backup filename".into()));
    }
    let src = ctx.storage_dir.join("file_backups").join(bfile);
    let data = tokio::fs::read(&src)
        .await
        .map_err(|_| AppError::NotFound("Backup file missing on disk".into()))?;
    let dst = resolve_safe_path(&ctx.fs_root, orig_path)?;
    if let Some(parent) = dst.parent() {
        tokio::fs::create_dir_all(parent).await.ok();
    }
    tokio::fs::write(&dst, &data)
        .await
        .map_err(|e| AppError::Internal(format!("Restore failed: {e}")))?;
    let content = String::from_utf8_lossy(&data).into_owned();
    Ok(ok(
        json!({ "restored": true, "path": orig_path, "content": content }),
        "Config restored from backup",
    ))
}

// ── Paket 2: Disk Usage Analyzer ─────────────────────────────────────────

pub async fn disk_usage(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    if !target.is_dir() {
        return Err(AppError::BadRequest("Path is not a directory".into()));
    }

    let t_str = target.to_string_lossy().to_string();
    let t_norm = t_str.trim_end_matches(['/', '\\']).to_string();
    let out = panelku_core::guard::run_safe_command(
        "du",
        &["-B1", "--max-depth=1", &t_str],
        15_000,
    )
    .await;

    let mut total_bytes: u64 = 0;
    let mut children: Vec<(String, String, bool, u64)> = Vec::new();

    if out.ok || !out.stdout.trim().is_empty() {
        for line in out.stdout.lines() {
            let Some((size_s, path_s)) = line.split_once('\t') else {
                continue;
            };
            let Ok(sz) = size_s.trim().parse::<u64>() else {
                continue;
            };
            let p_trimmed = path_s.trim().trim_end_matches(['/', '\\']);
            if p_trimmed == t_norm {
                total_bytes = sz;
                continue;
            }
            let p_buf = std::path::Path::new(p_trimmed);
            let name = p_buf
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(p_trimmed)
                .to_string();
            let rel = if req_path == "/" {
                format!("/{name}")
            } else {
                format!("{}/{}", req_path.trim_end_matches('/'), name)
            };
            let is_dir = tokio::fs::metadata(p_buf)
                .await
                .map(|m| m.is_dir())
                .unwrap_or(false);
            children.push((name, rel, is_dir, sz));
        }
    }

    if children.is_empty() && total_bytes == 0 {
        if let Ok(mut rd) = tokio::fs::read_dir(&target).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                let name = entry.file_name().to_string_lossy().into_owned();
                let p = entry.path();
                let meta = entry.metadata().await.ok();
                let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let sz = if is_dir {
                    dir_size_quick(&p).await
                } else {
                    meta.as_ref().map(|m| m.len()).unwrap_or(0)
                };
                total_bytes = total_bytes.saturating_add(sz);
                let rel = if req_path == "/" {
                    format!("/{name}")
                } else {
                    format!("{}/{}", req_path.trim_end_matches('/'), name)
                };
                children.push((name, rel, is_dir, sz));
            }
        }
    }

    if total_bytes == 0 {
        total_bytes = children.iter().map(|c| c.3).sum();
    }
    children.sort_by_key(|a| std::cmp::Reverse(a.3));
    children.truncate(100);

    let denom = total_bytes.max(1) as f64;
    let items: Vec<serde_json::Value> = children
        .into_iter()
        .map(|(name, rel, is_dir, size)| {
            let pct = ((size as f64 / denom) * 1000.0).round() / 10.0;
            json!({
                "name": name,
                "path": rel,
                "isDir": is_dir,
                "size": size,
                "percent": pct,
            })
        })
        .collect();

    Ok(ok(
        json!({
            "path": req_path,
            "totalBytes": total_bytes,
            "items": items,
        }),
        "Disk usage analyzed",
    ))
}

// ── Paket 2: Remote URL Fetch ────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FetchUrlRequest {
    pub url: String,
    pub path: Option<String>,
    pub filename: Option<String>,
}

fn is_blocked_ssrf_host(url: &str) -> Result<(), AppError> {
    let lower = url.to_ascii_lowercase();
    let after_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .ok_or_else(|| AppError::BadRequest("Only http:// and https:// URLs are allowed".into()))?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or(host_port)
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    if host.is_empty()
        || host == "localhost"
        || host == "0.0.0.0"
        || host == "::1"
        || host.starts_with("127.")
        || host.starts_with("169.254.")
        || host == "metadata.google.internal"
        || host == "metadata.goog"
    {
        return Err(AppError::BadRequest("Target host is blocked for security reasons".into()));
    }
    Ok(())
}

pub async fn fetch_url(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<FetchUrlRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "create")?;
    let url = body.url.trim();
    if url.is_empty() || url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::BadRequest("Invalid URL".into()));
    }
    is_blocked_ssrf_host(url)?;
    panelku_core::http::validate_public_url(url)
        .await
        .map_err(AppError::BadRequest)?;

    let dir_rel = body
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    let dest_dir = resolve_safe_path(&ctx.fs_root, &dir_rel)?;
    tokio::fs::create_dir_all(&dest_dir).await.ok();

    let raw_name = body
        .filename
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let no_q = url.split(['?', '#']).next().unwrap_or(url);
            no_q.rsplit('/')
                .next()
                .filter(|s| !s.is_empty() && !s.contains("://"))
                .unwrap_or("downloaded_file")
                .to_string()
        });
    let safe_name: String = raw_name
        .replace(['/', '\\'], "_")
        .replace("..", "_")
        .chars()
        .filter(|c| !c.is_control())
        .take(180)
        .collect();
    let safe_name = if safe_name.trim().is_empty() || safe_name == "." {
        "downloaded_file".to_string()
    } else {
        safe_name
    };

    let final_rel = if dir_rel == "/" {
        format!("/{safe_name}")
    } else {
        format!("{}/{}", dir_rel.trim_end_matches('/'), safe_name)
    };
    let dest_file = resolve_safe_path(&ctx.fs_root, &final_rel)?;
    if dest_file
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(AppError::Forbidden(
            "Refusing to overwrite symlink during remote fetch".into(),
        ));
    }
    let size = panelku_core::http::download_to_file(
        url,
        &dest_file,
        500 * 1024 * 1024,
        120,
    )
    .await
    .map_err(AppError::BadRequest)?;
    Ok(ok(
        json!({ "path": final_rel, "filename": safe_name, "size": size }),
        "Remote file downloaded",
    ))
}

// ── Paket 2: Archive Contents Preview ────────────────────────────────────

pub async fn archive_list(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q
        .path
        .ok_or_else(|| AppError::BadRequest("path is required".into()))?;
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("Archive not found".into()))?;
    if !meta.is_file() {
        return Err(AppError::BadRequest("Path is not a file".into()));
    }
    let lower = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let t_str = target.to_string_lossy().to_string();

    let mut entries: Vec<serde_json::Value> = Vec::new();
    let kind: &str;

    if lower.ends_with(".zip") {
        kind = "zip";
        let out = panelku_core::guard::run_safe_command("unzip", &["-l", &t_str], 10_000).await;
        if !out.ok && out.stdout.trim().is_empty() {
            return Err(AppError::Internal(format!("unzip -l failed: {}", out.stderr.trim())));
        }
        let mut inside = false;
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("----") {
                if inside {
                    break;
                }
                inside = true;
                continue;
            }
            if !inside || trimmed.is_empty() {
                continue;
            }
            let Some((size_s, r1)) = trimmed.split_once(char::is_whitespace) else {
                continue;
            };
            let r1 = r1.trim_start();
            let Some((date_s, r2)) = r1.split_once(char::is_whitespace) else {
                continue;
            };
            let r2 = r2.trim_start();
            let Some((time_s, r3)) = r2.split_once(char::is_whitespace) else {
                continue;
            };
            let name = r3.trim().to_string();
            if name.is_empty() {
                continue;
            }
            if let Ok(sz) = size_s.parse::<u64>() {
                let is_dir = name.ends_with('/');
                let date = format!("{date_s} {time_s}");
                entries.push(json!({ "name": name, "size": sz, "isDir": is_dir, "modified": date }));
            }
        }
    } else if lower.ends_with(".tar")
        || lower.ends_with(".tar.gz")
        || lower.ends_with(".tgz")
        || lower.ends_with(".tar.bz2")
        || lower.ends_with(".tbz2")
        || lower.ends_with(".tar.xz")
        || lower.ends_with(".txz")
    {
        kind = "tar";
        let out = panelku_core::guard::run_safe_command("tar", &["-tvf", &t_str], 10_000).await;
        if !out.ok && out.stdout.trim().is_empty() {
            return Err(AppError::Internal(format!("tar -tvf failed: {}", out.stderr.trim())));
        }
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut it = trimmed.split_whitespace();
            let Some(perms) = it.next() else { continue };
            let _owner = it.next();
            let size_s = it.next().unwrap_or("0");
            let date = it.next().unwrap_or("");
            let time = it.next().unwrap_or("");
            let rest: Vec<&str> = it.collect();
            if rest.is_empty() {
                continue;
            }
            let name = rest.join(" ");
            let is_dir = perms.starts_with('d') || name.ends_with('/');
            let sz = size_s.parse::<u64>().unwrap_or(0);
            entries.push(json!({
                "name": name,
                "size": sz,
                "isDir": is_dir,
                "modified": format!("{date} {time}").trim(),
            }));
        }
    } else if lower.ends_with(".7z") {
        kind = "7z";
        let out = panelku_core::guard::run_safe_command("7z", &["l", &t_str], 10_000).await;
        if !out.ok && out.stdout.trim().is_empty() {
            return Err(AppError::Internal(format!("7z l failed: {}", out.stderr.trim())));
        }
        let mut inside = false;
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("----") {
                if inside {
                    break;
                }
                inside = true;
                continue;
            }
            if !inside || trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 6 {
                let date = format!("{} {}", parts[0], parts[1]);
                let is_dir = parts[2].contains('D');
                let sz = parts[3].parse::<u64>().unwrap_or(0);
                let name = parts[5..].join(" ");
                entries.push(json!({ "name": name, "size": sz, "isDir": is_dir, "modified": date }));
            }
        }
    } else if lower.ends_with(".gz") {
        kind = "gz";
        let out = panelku_core::guard::run_safe_command("gzip", &["-l", &t_str], 5_000).await;
        if !out.ok && out.stdout.trim().is_empty() {
            return Err(AppError::Internal(format!("gzip -l failed: {}", out.stderr.trim())));
        }
        for line in out.stdout.lines().skip(1) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                let sz = parts[1].parse::<u64>().unwrap_or(0);
                let name = parts[3..].join(" ");
                entries.push(json!({ "name": name, "size": sz, "isDir": false, "modified": "" }));
            }
        }
    } else {
        return Err(AppError::BadRequest("Unsupported archive format for preview".into()));
    }

    let total = entries.len();
    let truncated = total > 500;
    if truncated {
        entries.truncate(500);
    }

    Ok(ok(
        json!({
            "path": req_path,
            "archiveType": kind,
            "totalEntries": total,
            "truncated": truncated,
            "entries": entries,
        }),
        "Archive contents listed",
    ))
}

// ── Paket 2: Temporary Share Links ───────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareLinkRequest {
    pub path: String,
    pub ttl_minutes: Option<i64>,
    pub max_downloads: Option<u32>,
}

fn prune_expired_shares(shares: Vec<serde_json::Value>) -> Vec<serde_json::Value> {
    let now = Utc::now().timestamp_millis();
    shares
        .into_iter()
        .filter(|s| {
            let exp_ms = s["expiresAt"]
                .as_str()
                .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
                .map(|dt| dt.timestamp_millis())
                .unwrap_or(0);
            exp_ms > now
        })
        .collect()
}

pub async fn create_share_link(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ShareLinkRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let target = resolve_safe_path(&ctx.fs_root, &body.path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;
    if meta.is_dir() {
        return Err(AppError::BadRequest("Cannot create a share link for a directory".into()));
    }
    let ttl_minutes = body.ttl_minutes.unwrap_or(60).clamp(5, 43_200);
    let max_downloads = body.max_downloads.unwrap_or(0).min(1000);
    let id = uuid::Uuid::new_v4().to_string();
    let token = create_download_token(
        &format!("{id}:{}", body.path),
        &ctx.app_secret,
        ttl_minutes * 60_000,
    )?;
    let expires_at = (Utc::now() + chrono::Duration::minutes(ttl_minutes)).to_rfc3339();
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_string();
    let url = format!("/api/filemanager/shared/{token}");
    let entry = json!({
        "id": id,
        "path": body.path,
        "name": name,
        "size": meta.len(),
        "url": url,
        "ttlMinutes": ttl_minutes,
        "maxDownloads": max_downloads,
        "downloads": 0u32,
        "createdAt": Utc::now().to_rfc3339(),
        "expiresAt": expires_at,
        "createdBy": user.username,
    });
    let mut shares = prune_expired_shares(load_json_setting_vec(&ctx.db, "fm_share_links").await);
    shares.insert(0, entry.clone());
    shares.truncate(100);
    save_json_setting_vec(&ctx.db, "fm_share_links", &shares).await?;
    Ok(ok(
        json!({ "share": entry, "url": url }),
        "Temporary share link created",
    ))
}

pub async fn list_share_links(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let active = prune_expired_shares(load_json_setting_vec(&ctx.db, "fm_share_links").await);
    Ok(ok(json!({ "shares": active }), "Share links retrieved"))
}

pub async fn revoke_share_link(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let mut shares = prune_expired_shares(load_json_setting_vec(&ctx.db, "fm_share_links").await);
    let before = shares.len();
    shares.retain(|s| s["id"].as_str() != Some(id.trim()));
    if shares.len() == before {
        return Err(AppError::NotFound("Share link not found".into()));
    }
    save_json_setting_vec(&ctx.db, "fm_share_links", &shares).await?;
    Ok(ok(json!({ "revoked": true }), "Share link revoked"))
}

pub async fn download_shared(
    State(ctx): State<OpsCtx>,
    Path(token): Path<String>,
) -> Result<Response, AppError> {
    let payload = verify_download_token(&token, &ctx.app_secret)
        .ok_or_else(|| AppError::Unauthorized("Invalid or expired share link".into()))?;
    let (id, rel_path) = payload
        .split_once(':')
        .ok_or_else(|| AppError::Unauthorized("Malformed share token".into()))?;
    let mut shares = load_json_setting_vec(&ctx.db, "fm_share_links").await;
    let now_ms = Utc::now().timestamp_millis();
    let pos = shares
        .iter()
        .position(|s| s["id"].as_str() == Some(id))
        .ok_or_else(|| AppError::NotFound("Share link has been revoked or expired".into()))?;
    let exp_ms = shares[pos]["expiresAt"]
        .as_str()
        .and_then(|ts| chrono::DateTime::parse_from_rfc3339(ts).ok())
        .map(|dt| dt.timestamp_millis())
        .unwrap_or(0);
    if now_ms > exp_ms {
        return Err(AppError::Unauthorized("Share link has expired".into()));
    }
    let max_dl = shares[pos]["maxDownloads"].as_u64().unwrap_or(0);
    let cur_dl = shares[pos]["downloads"].as_u64().unwrap_or(0);
    if max_dl > 0 && cur_dl >= max_dl {
        return Err(AppError::Forbidden("Share link download limit reached".into()));
    }

    let target = resolve_safe_path(&ctx.fs_root, rel_path)?;
    let file = tokio::fs::File::open(&target)
        .await
        .map_err(|_| AppError::NotFound("Shared file not found".into()))?;

    shares[pos]["downloads"] = json!(cur_dl + 1);
    let _ = save_json_setting_vec(&ctx.db, "fm_share_links", &shares).await;

    let filename = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("download.bin")
        .replace(['\r', '\n', '"'], "_");
    let stream = ReaderStream::new(file);
    let body = Body::from_stream(stream);
    let mut res = Response::new(body);
    *res.status_mut() = StatusCode::OK;
    if let Ok(val) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
        res.headers_mut().insert(header::CONTENT_DISPOSITION, val);
    }
    Ok(res)
}

// ── Paket 3: Live Log Tail ───────────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TailQuery {
    pub path: String,
    pub lines: Option<usize>,
    pub filter: Option<String>,
}

pub async fn tail_file(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<TailQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let target = resolve_safe_path(&ctx.fs_root, &q.path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;
    if !meta.is_file() {
        return Err(AppError::BadRequest("Path is not a file".into()));
    }
    let max_lines = q.lines.unwrap_or(200).clamp(10, 1000);
    let max_lines_s = max_lines.to_string();
    let t_str = target.to_string_lossy().to_string();

    let out = panelku_core::guard::run_safe_command("tail", &["-n", &max_lines_s, &t_str], 5000).await;
    let raw_lines: Vec<String> = if out.ok {
        out.stdout.lines().map(str::to_string).collect()
    } else {
        // Pure-Rust fallback: read up to the last 512 KB of the file
        let mut f = tokio::fs::File::open(&target)
            .await
            .map_err(|e| AppError::Internal(format!("Cannot open file: {e}")))?;
        let file_len = meta.len();
        let read_start = file_len.saturating_sub(512 * 1024);
        if read_start > 0 {
            let _ = f.seek(std::io::SeekFrom::Start(read_start)).await;
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .await
            .map_err(|e| AppError::Internal(format!("Cannot read file: {e}")))?;
        let text = String::from_utf8_lossy(&buf);
        let mut collected: Vec<String> = text.lines().map(str::to_string).collect();
        if collected.len() > max_lines {
            collected.drain(0..collected.len() - max_lines);
        }
        collected
    };

    let filter_needle = q
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_lowercase());
    let filtered_lines: Vec<String> = if let Some(needle) = filter_needle {
        raw_lines
            .into_iter()
            .filter(|l| l.to_lowercase().contains(&needle))
            .collect()
    } else {
        raw_lines
    };

    let modified = meta
        .modified()
        .ok()
        .map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339());
    Ok(ok(
        json!({
            "path": q.path,
            "lines": filtered_lines,
            "count": filtered_lines.len(),
            "size": meta.len(),
            "modified": modified,
        }),
        "Tail retrieved",
    ))
}

// ── Paket 3: Side-by-Side Diff ───────────────────────────────────────────

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffRequest {
    pub left_path: String,
    pub right_path: Option<String>,
    pub backup_id: Option<String>,
}

const MAX_DIFF_BYTES: u64 = 1024 * 1024;

pub async fn diff_files(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<DiffRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let left_target = resolve_safe_path(&ctx.fs_root, &body.left_path)?;
    let left_meta = tokio::fs::metadata(&left_target)
        .await
        .map_err(|_| AppError::NotFound("Left file not found".into()))?;
    if !left_meta.is_file() {
        return Err(AppError::BadRequest("Left path is not a file".into()));
    }
    if left_meta.len() > MAX_DIFF_BYTES {
        return Err(AppError::BadRequest("Left file exceeds 1 MB diff limit".into()));
    }
    let left_bytes = tokio::fs::read(&left_target)
        .await
        .map_err(|e| AppError::Internal(format!("Failed reading left file: {e}")))?;
    let left_text = String::from_utf8_lossy(&left_bytes).into_owned();

    let (right_label, right_text) = if let Some(bid) = body.backup_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let backups = load_json_setting_vec(&ctx.db, "fm_config_backups").await;
        let entry = backups
            .iter()
            .find(|b| b["id"].as_str() == Some(bid))
            .ok_or_else(|| AppError::NotFound("Backup snapshot not found".into()))?;
        let bfile = entry["backupFile"].as_str().unwrap_or("");
        if bfile.is_empty() || bfile.contains('/') || bfile.contains('\\') || bfile.contains("..") {
            return Err(AppError::BadRequest("Invalid backup filename".into()));
        }
        let bpath = ctx.storage_dir.join("file_backups").join(bfile);
        let bmeta = tokio::fs::metadata(&bpath)
            .await
            .map_err(|_| AppError::NotFound("Backup file missing on disk".into()))?;
        if bmeta.len() > MAX_DIFF_BYTES {
            return Err(AppError::BadRequest("Backup snapshot exceeds 1 MB diff limit".into()));
        }
        let bytes = tokio::fs::read(&bpath)
            .await
            .map_err(|e| AppError::Internal(format!("Failed reading backup: {e}")))?;
        let label = format!("Backup ({})", entry["createdAt"].as_str().unwrap_or(bid));
        (label, String::from_utf8_lossy(&bytes).into_owned())
    } else if let Some(rp) = body.right_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let right_target = resolve_safe_path(&ctx.fs_root, rp)?;
        let right_meta = tokio::fs::metadata(&right_target)
            .await
            .map_err(|_| AppError::NotFound("Right file not found".into()))?;
        if !right_meta.is_file() {
            return Err(AppError::BadRequest("Right path is not a file".into()));
        }
        if right_meta.len() > MAX_DIFF_BYTES {
            return Err(AppError::BadRequest("Right file exceeds 1 MB diff limit".into()));
        }
        let bytes = tokio::fs::read(&right_target)
            .await
            .map_err(|e| AppError::Internal(format!("Failed reading right file: {e}")))?;
        (rp.to_string(), String::from_utf8_lossy(&bytes).into_owned())
    } else {
        return Err(AppError::BadRequest("Provide either rightPath or backupId".into()));
    };

    Ok(ok(
        json!({
            "leftPath": body.left_path,
            "rightLabel": right_label,
            "leftContent": left_text,
            "rightContent": right_text,
        }),
        "Diff content loaded",
    ))
}

// ── Paket 3: Git Status / Diff / Pull ────────────────────────────────────

async fn resolve_git_dir(fs_root: &std::path::Path, req_path: &str) -> Result<PathBuf, AppError> {
    let target = resolve_safe_path(fs_root, req_path)?;
    if target.is_file() {
        return Ok(target.parent().unwrap_or(fs_root).to_path_buf());
    }
    if target.is_dir() {
        return Ok(target);
    }
    Err(AppError::NotFound("Path not found".into()))
}

pub async fn git_status(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/")
        .to_string();
    let dir = resolve_git_dir(&ctx.fs_root, &req_path).await?;
    let dir_s = dir.to_string_lossy().to_string();

    let check = panelku_core::guard::run_safe_command(
        "git",
        &["-C", &dir_s, "rev-parse", "--is-inside-work-tree"],
        3000,
    )
    .await;
    if !check.ok || check.stdout.trim() != "true" {
        return Ok(ok(
            json!({ "isRepo": false, "path": req_path }),
            "Not a git repository",
        ));
    }

    let status_out = panelku_core::guard::run_safe_command(
        "git",
        &["-C", &dir_s, "status", "--porcelain=v1", "-b"],
        5000,
    )
    .await;
    let top_out = panelku_core::guard::run_safe_command(
        "git",
        &["-C", &dir_s, "rev-parse", "--show-toplevel"],
        3000,
    )
    .await;
    let log_out = panelku_core::guard::run_safe_command(
        "git",
        &["-C", &dir_s, "log", "-n", "8", "--pretty=format:%h|%an|%ar|%s"],
        5000,
    )
    .await;

    let mut branch = String::new();
    let mut files = Vec::new();
    for line in status_out.stdout.lines() {
        if let Some(b) = line.strip_prefix("## ") {
            branch = b.trim().to_string();
        } else if line.len() >= 4 {
            let st = line[..2].trim().to_string();
            let file = line[3..].trim().to_string();
            files.push(json!({ "status": st, "file": file }));
        }
    }

    let commits: Vec<serde_json::Value> = log_out
        .stdout
        .lines()
        .filter_map(|line| {
            let mut it = line.splitn(4, '|');
            let hash = it.next()?.trim();
            let author = it.next().unwrap_or("").trim();
            let rel_date = it.next().unwrap_or("").trim();
            let subject = it.next().unwrap_or("").trim();
            if hash.is_empty() {
                return None;
            }
            Some(json!({
                "hash": hash,
                "author": author,
                "relativeDate": rel_date,
                "subject": subject,
            }))
        })
        .collect();

    let toplevel_raw = top_out.stdout.trim();
    let fs_root_s = ctx.fs_root.to_string_lossy().to_string();
    let toplevel_rel = toplevel_raw
        .strip_prefix(&fs_root_s)
        .map(|r| {
            let norm = r.replace('\\', "/");
            if norm.starts_with('/') { norm } else { format!("/{norm}") }
        })
        .unwrap_or_else(|| req_path.clone());

    Ok(ok(
        json!({
            "isRepo": true,
            "path": req_path,
            "topLevel": toplevel_rel,
            "branch": branch,
            "files": files,
            "commits": commits,
        }),
        "Git status retrieved",
    ))
}

pub async fn git_diff(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let dir = resolve_git_dir(&ctx.fs_root, req_path).await?;
    let dir_s = dir.to_string_lossy().to_string();
    let out = panelku_core::guard::run_safe_command(
        "git",
        &["-C", &dir_s, "diff", "--no-color"],
        8000,
    )
    .await;
    let mut diff_text = out.stdout;
    if diff_text.len() > 200_000 {
        let mut end = 200_000;
        while !diff_text.is_char_boundary(end) {
            end -= 1;
        }
        diff_text.truncate(end);
        diff_text.push_str("\n... [diff truncated at 200 KB] ...");
    }
    Ok(ok(json!({ "diff": diff_text }), "Git diff retrieved"))
}

#[derive(Deserialize)]
pub struct GitPathBody {
    pub path: String,
}

pub async fn git_pull(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<GitPathBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "update")?;
    let dir = resolve_git_dir(&ctx.fs_root, body.path.trim()).await?;
    let dir_s = dir.to_string_lossy().to_string();
    let out = panelku_core::guard::run_safe_command(
        "git",
        &["-C", &dir_s, "pull", "--ff-only"],
        30_000,
    )
    .await;
    let combined = format!("{}\n{}", out.stdout.trim(), out.stderr.trim())
        .trim()
        .to_string();
    if !out.ok {
        return Err(AppError::BadRequest(if combined.is_empty() {
            "git pull --ff-only failed".into()
        } else {
            combined
        }));
    }
    Ok(ok(
        json!({ "ok": true, "output": combined }),
        "Git pull completed",
    ))
}

// ── Paket 3: SHA-256 Checksum ────────────────────────────────────────────

pub async fn file_checksum(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "read")?;
    let req_path = q
        .path
        .ok_or_else(|| AppError::BadRequest("path is required".into()))?;
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|_| AppError::NotFound("File not found".into()))?;
    if !meta.is_file() {
        return Err(AppError::BadRequest("Checksum requires a file path".into()));
    }
    let mut file = tokio::fs::File::open(&target)
        .await
        .map_err(|e| AppError::Internal(format!("Cannot open file: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| AppError::Internal(format!("Read error while hashing: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256_hex = hex::encode(hasher.finalize());
    Ok(ok(
        json!({
            "path": req_path,
            "size": meta.len(),
            "sha256": sha256_hex,
        }),
        "Checksum computed",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_traversal_is_blocked() {
        let root = PathBuf::from("/var/panelku");
        assert!(resolve_safe_path(&root, "../../etc/passwd").is_err());
        assert!(resolve_safe_path(&root, "a/../../etc/shadow").is_err());
        assert!(resolve_safe_path(&root, "foo\0bar").is_err());
        assert!(resolve_safe_path(&root, "app/index.html").is_ok());
        assert!(resolve_safe_path(&root, "/subdir/file.txt").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_outside_root_is_blocked() {
        let nonce = uuid::Uuid::new_v4();
        let root = std::env::temp_dir().join(format!("panelku_fm_root_{nonce}"));
        let outside = std::env::temp_dir().join(format!("panelku_fm_outside_{nonce}.txt"));
        std::fs::create_dir_all(&root).expect("create root");
        std::fs::write(&outside, b"secret").expect("create outside");
        let link = root.join("escape_link");
        std::os::unix::fs::symlink(&outside, &link).expect("create symlink");

        let res = resolve_safe_path(&root, "escape_link");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_file(&outside);
        assert!(matches!(res, Err(AppError::Forbidden(_))));
    }

    #[test]
    fn download_token_roundtrip() {
        let tok = create_download_token("/logs/app.log", "secret", 60_000).expect("token");
        assert_eq!(verify_download_token(&tok, "secret").as_deref(), Some("/logs/app.log"));
        assert!(verify_download_token(&tok, "wrong").is_none());
    }
}
