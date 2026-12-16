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
use sha2::Sha256;
use std::path::{Component, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

use crate::router::OpsCtx;

type HmacSha256 = Hmac<Sha256>;

#[derive(Deserialize)]
pub struct PathQuery {
    pub path: Option<String>,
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
pub struct RenameRequest {
    pub old_path: String,
    pub new_path: String,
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
    tokio::fs::write(&target, body.content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("Write failed: {e}")))?;
    Ok(ok(json!({ "path": body.path }), "File saved"))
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
    let src = resolve_safe_path(&ctx.fs_root, &body.old_path)?;
    let dst = resolve_safe_path(&ctx.fs_root, &body.new_path)?;
    tokio::fs::rename(src, dst)
        .await
        .map_err(|e| AppError::Internal(format!("Rename failed: {e}")))?;
    Ok(ok(json!({}), "Renamed successfully"))
}

pub async fn delete_path(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "delete")?;
    let req_path = q.path.ok_or_else(|| AppError::BadRequest("path is required".into()))?;
    let target = resolve_safe_path(&ctx.fs_root, &req_path)?;
    let meta = tokio::fs::metadata(&target)
        .await
        .map_err(|e| AppError::NotFound(e.to_string()))?;
    if meta.is_dir() {
        tokio::fs::remove_dir_all(&target).await.map_err(|e| AppError::Internal(e.to_string()))?;
    } else {
        tokio::fs::remove_file(&target).await.map_err(|e| AppError::Internal(e.to_string()))?;
    }
    Ok(ok(json!({}), "Deleted successfully"))
}

pub async fn upload(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<PathQuery>,
    mut multipart: Multipart,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("filemanager", "create")?;
    let dir_path = q.path.unwrap_or_else(|| "/".into());
    let dest_dir = resolve_safe_path(&ctx.fs_root, &dir_path)?;
    tokio::fs::create_dir_all(&dest_dir).await.ok();

    let mut uploaded = Vec::new();
    while let Some(mut field) = multipart.next_field().await.map_err(|e| AppError::BadRequest(e.to_string()))? {
        let Some(name) = field.file_name().map(|s| s.to_string()) else {
            continue;
        };
        let safe_name = name.replace(['/', '\\'], "_");
        let file_path = dest_dir.join(&safe_name);
        let mut out = tokio::fs::File::create(&file_path)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        while let Some(chunk) = field.chunk().await.map_err(|e| AppError::BadRequest(e.to_string()))? {
            out.write_all(&chunk).await.map_err(|e| AppError::Internal(e.to_string()))?;
        }
        uploaded.push(safe_name);
    }
    Ok(ok(json!({ "files": uploaded }), "Files uploaded"))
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
    pub paths: Vec<String>,
    pub output: String,
}

#[derive(Deserialize)]
pub struct UnzipRequest {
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
    Ok(ok(
        json!({
            "path": rel,
            "isDir": meta.is_dir(),
            "isDirectory": meta.is_dir(),
            "isFile": meta.is_file(),
            "size": meta.len(),
            "readonly": meta.permissions().readonly(),
            "modified": modified,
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
    if body.paths.is_empty() {
        return Err(AppError::BadRequest("No paths provided".into()));
    }
    let out_path = resolve_safe_path(&ctx.fs_root, &body.output)?;
    let mut args = vec!["-r".to_string(), out_path.to_string_lossy().to_string()];
    for p in &body.paths {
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
    let out = panelku_core::guard::run_safe_command("chmod", &[mode, &t_str], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(format!("chmod failed: {}", out.stderr)));
    }
    Ok(ok(json!({ "path": body.path, "mode": mode }), "Permissions updated"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_traversal_is_blocked() {
        let root = PathBuf::from("/var/panelku");
        assert!(resolve_safe_path(&root, "../../etc/passwd").is_err());
        assert!(resolve_safe_path(&root, "app/index.html").is_ok());
    }

    #[test]
    fn download_token_roundtrip() {
        let tok = create_download_token("/logs/app.log", "secret", 60_000).expect("token");
        assert_eq!(verify_download_token(&tok, "secret").as_deref(), Some("/logs/app.log"));
        assert!(verify_download_token(&tok, "wrong").is_none());
    }
}
