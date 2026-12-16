use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::Utc;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::router::InfraCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWebsiteRequest {
    pub domain: String,
    #[serde(rename = "type")]
    pub site_type: Option<String>,
    pub root_directory: Option<String>,
    pub port: Option<i64>,
    pub target_host: Option<String>,
    pub php_version: Option<String>,
}

pub async fn list_websites(State(ctx): State<InfraCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let rows: Vec<(String, String, String, String, Option<i64>, String, String, String)> = sqlx::query_as(
        "SELECT id, domain, type, root_directory, port, status, ssl, created_at FROM websites ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let websites: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let ssl: serde_json::Value = serde_json::from_str(&r.6).unwrap_or_else(|_| json!({}));
            json!({
                "id": r.0, "_id": r.0, "domain": r.1, "type": r.2,
                "rootDirectory": r.3, "port": r.4, "status": r.5, "ssl": ssl, "createdAt": r.7
            })
        })
        .collect();
    Ok(ok(json!({ "websites": websites }), "Websites retrieved"))
}

pub async fn create_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<CreateWebsiteRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "create")?;
    let domain = body.domain.trim().to_lowercase();
    if domain.is_empty()
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Invalid domain name".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire(&format!("website:{domain}"))
        .map_err(AppError::Conflict)?;

    let proc = ctx.processes.create(
        format!("Create Website: {domain}"),
        "Configuring Nginx vhost and reloading",
        vec!["Save website record".into(), "Validate & reload Nginx".into()],
    );
    proc.start_step(0, "Saving website configuration...");

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let site_type = body.site_type.unwrap_or_else(|| "static".into());
    let root_dir = body
        .root_directory
        .unwrap_or_else(|| format!("/var/www/{domain}"));
    let target_host = body.target_host.unwrap_or_else(|| "127.0.0.1".into());
    let php_version = body.php_version.unwrap_or_else(|| "8.2".into());

    sqlx::query(
        "INSERT INTO websites (id, domain, type, root_directory, target_host, php_version, port, owner_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&domain)
    .bind(&site_type)
    .bind(&root_dir)
    .bind(&target_host)
    .bind(&php_version)
    .bind(body.port)
    .bind(&user.id)
    .bind(&now)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    proc.complete_step(0, "Saved");
    proc.start_step(1, "Testing Nginx syntax (nginx -t)...");
    let test_out = run_safe_command("nginx", &["-t"], 8000).await;
    if test_out.ok {
        let _ = panelku_core::distro::service_control("nginx", "reload").await;
    }
    proc.complete_step(1, if test_out.ok { "Reloaded" } else { "Saved (nginx not active)" });
    proc.finish(format!("Website {domain} created."));

    Ok(ok(
        json!({ "website": { "id": id, "domain": domain }, "processId": proc.id() }),
        "Website created successfully",
    ))
}

pub async fn delete_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "delete")?;
    sqlx::query("DELETE FROM websites WHERE id = ?")
        .bind(id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({}), "Website deleted"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateWebsiteRequest {
    pub root_directory: Option<String>,
    pub port: Option<i64>,
    pub status: Option<String>,
}

#[derive(Deserialize)]
pub struct NginxConfigBody {
    pub config: String,
}

pub async fn get_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let row: Option<(String, String, String, String, Option<i64>, String, String)> = sqlx::query_as(
        "SELECT id, domain, type, root_directory, port, status, created_at FROM websites WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;

    let (wid, domain, wtype, root_dir, port, status, created_at) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    Ok(ok(
        json!({
            "id": wid, "domain": domain, "type": wtype,
            "rootDirectory": root_dir, "port": port, "status": status, "createdAt": created_at
        }),
        "Website retrieved",
    ))
}

pub async fn update_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<UpdateWebsiteRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "update")?;
    let now = Utc::now().to_rfc3339();
    if let Some(root) = &body.root_directory {
        sqlx::query("UPDATE websites SET root_directory = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(root.trim())
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(port) = body.port {
        sqlx::query("UPDATE websites SET port = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(port)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(status) = &body.status {
        sqlx::query("UPDATE websites SET status = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(status.trim())
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    Ok(ok(json!({ "id": id, "updated": true }), "Website updated"))
}

pub async fn deploy_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT domain, root_directory, git_repo FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir, git_repo) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    if git_repo.trim().is_empty() {
        return Err(AppError::BadRequest("No Git repository configured for this website".into()));
    }
    let guard = ctx
        .locks
        .try_acquire_owned(&format!("website_deploy:{id}"))
        .map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(
            format!("Deploy {domain}"),
            "git",
            vec!["-C".into(), root_dir, "pull".into()],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Deployment started"))
}

pub async fn get_nginx_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let (avail_path, _) = panelku_core::distro::nginx_vhost_paths(&domain);
    let conf_path = if tokio::fs::try_exists(&avail_path).await.unwrap_or(false) {
        avail_path
    } else {
        format!("/etc/nginx/conf.d/{domain}.conf")
    };
    let config = tokio::fs::read_to_string(&conf_path).await.unwrap_or_default();
    Ok(ok(json!({ "domain": domain, "path": conf_path, "config": config }), "Nginx config retrieved"))
}

pub async fn save_nginx_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<NginxConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let (avail_path, _) = panelku_core::distro::nginx_vhost_paths(&domain);
    let conf_path = if tokio::fs::try_exists(&avail_path).await.unwrap_or(false)
        || std::path::Path::new(&avail_path).parent().is_some_and(|p| p.exists())
    {
        avail_path
    } else {
        format!("/etc/nginx/conf.d/{domain}.conf")
    };
    let prev = tokio::fs::read_to_string(&conf_path).await.ok();
    tokio::fs::write(&conf_path, body.config.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let test = run_safe_command("nginx", &["-t"], 5000).await;
    if !test.ok {
        if let Some(old) = prev {
            let _ = tokio::fs::write(&conf_path, old.as_bytes()).await;
        }
        return Err(AppError::BadRequest(format!("Nginx config test failed: {}", test.stderr)));
    }
    let _ = panelku_core::distro::service_control("nginx", "reload").await;
    Ok(ok(json!({ "saved": true }), "Nginx configuration saved and reloaded"))
}

pub async fn get_logs(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let access_log = tokio::fs::read_to_string(format!("/var/log/nginx/{domain}.access.log"))
        .await
        .unwrap_or_default();
    let error_log = tokio::fs::read_to_string(format!("/var/log/nginx/{domain}.error.log"))
        .await
        .unwrap_or_default();
    Ok(ok(json!({ "accessLog": access_log, "errorLog": error_log }), "Website logs retrieved"))
}

pub async fn clear_logs(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let _ = tokio::fs::write(format!("/var/log/nginx/{domain}.access.log"), b"").await;
    let _ = tokio::fs::write(format!("/var/log/nginx/{domain}.error.log"), b"").await;
    Ok(ok(json!({ "cleared": true }), "Website logs cleared"))
}

pub async fn reset_nginx_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT domain, root_directory FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let default_conf = format!(
        "server {{\n    listen 80;\n    server_name {domain};\n    root {root_dir};\n    index index.html index.htm;\n    location / {{ try_files $uri $uri/ =404; }}\n}}\n"
    );
    let (avail_path, enabled_path) = panelku_core::distro::nginx_vhost_paths(&domain);
    if let Some(parent) = std::path::Path::new(&avail_path).parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    tokio::fs::write(&avail_path, default_conf.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if let Some(en) = enabled_path {
        if let Some(parent) = std::path::Path::new(&en).parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        #[cfg(unix)]
        let _ = tokio::fs::symlink(&avail_path, &en).await;
    }
    let _ = run_safe_command("nginx", &["-t"], 5000).await;
    let _ = panelku_core::distro::service_control("nginx", "reload").await;
    Ok(ok(json!({ "reset": true }), "Nginx configuration reset to default"))
}
