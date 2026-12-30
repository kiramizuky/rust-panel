use axum::extract::{Path, Query, State};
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

pub(crate) fn deserialize_opt_string_vec<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let opt = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(opt.map(|v| match v {
        serde_json::Value::Array(arr) => arr
            .into_iter()
            .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect(),
        serde_json::Value::String(s) => s
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        _ => Vec::new(),
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWebsiteRequest {
    pub domain: String,
    #[serde(default, deserialize_with = "deserialize_opt_string_vec")]
    pub aliases: Option<Vec<String>>,
    #[serde(rename = "type")]
    pub site_type: Option<String>,
    pub root_directory: Option<String>,
    pub port: Option<i64>,
    pub target_host: Option<String>,
    pub php_version: Option<String>,
    pub git_repo: Option<String>,
    pub git_branch: Option<String>,
    pub auto_deploy: Option<bool>,
}

fn sanitize_config_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | ';' | '{' | '}' | '\0'))
        .collect()
}

pub(crate) fn render_nginx_vhost_config(
    domain: &str,
    aliases: &[String],
    site_type: &str,
    root_dir: &str,
    target_host: &str,
    port: Option<i64>,
    php_version: &str,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
) -> String {
    let domain = sanitize_config_token(domain);
    let root_dir = sanitize_config_token(root_dir);
    let php_version = sanitize_config_token(php_version);
    let mut server_names = vec![domain.clone()];
    for a in aliases {
        let trimmed = sanitize_config_token(a);
        if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) && !server_names.iter().any(|s| s == &trimmed) {
            server_names.push(trimmed);
        }
    }
    let server_name_line = server_names.join(" ");
    let host_clean = sanitize_config_token(target_host);
    let host = if host_clean.is_empty() {
        "127.0.0.1"
    } else {
        host_clean.as_str()
    };
    let port_num = port.unwrap_or(3000);

    let location_block = match site_type {
        "proxy" | "node" => format!(
            "    location / {{\n        proxy_pass http://{host}:{port_num};\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection 'upgrade';\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_cache_bypass $http_upgrade;\n    }}\n"
        ),
        "php" => format!(
            "    root {root_dir};\n    index index.php index.html index.htm;\n    location / {{\n        try_files $uri $uri/ /index.php?$query_string;\n    }}\n    location ~ \\.php$ {{\n        include snippets/fastcgi-php.conf;\n        fastcgi_pass unix:/run/php/php{php_version}-fpm.sock;\n    }}\n    location ~ /\\.ht {{\n        deny all;\n    }}\n"
        ),
        _ => format!(
            "    root {root_dir};\n    index index.html index.htm;\n    location / {{\n        try_files $uri $uri/ =404;\n    }}\n"
        ),
    };

    let logs = format!(
        "    access_log /var/log/nginx/{domain}.access.log;\n    error_log /var/log/nginx/{domain}.error.log;\n"
    );

    if let (Some(cert), Some(key)) = (ssl_cert, ssl_key) {
        format!(
            "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {server_name_line};\n    return 301 https://$host$request_uri;\n}}\n\nserver {{\n    listen 443 ssl http2;\n    listen [::]:443 ssl http2;\n    server_name {server_name_line};\n\n    ssl_certificate {cert};\n    ssl_certificate_key {key};\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n\n{logs}{location_block}}}\n"
        )
    } else {
        format!(
            "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {server_name_line};\n\n{logs}{location_block}}}\n"
        )
    }
}

pub(crate) async fn write_and_reload_nginx_vhost(
    domain: &str,
    config: &str,
    enable: bool,
) -> Result<(String, bool), AppError> {
    let (avail_path, enabled_path) = panelku_core::distro::nginx_vhost_paths(domain);
    let conf_path = if std::path::Path::new(&avail_path).parent().is_some_and(|p| p.exists()) {
        avail_path.clone()
    } else {
        format!("/etc/nginx/conf.d/{domain}.conf")
    };
    if let Some(parent) = std::path::Path::new(&conf_path).parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    tokio::fs::write(&conf_path, config.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write Nginx config: {e}")))?;

    if let Some(en) = enabled_path {
        if enable {
            if let Some(parent) = std::path::Path::new(&en).parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            if tokio::fs::symlink_metadata(&en).await.is_err() {
                #[cfg(unix)]
                let _ = tokio::fs::symlink(&conf_path, &en).await;
            }
        } else {
            let _ = tokio::fs::remove_file(&en).await;
        }
    }

    let test_out = run_safe_command("nginx", &["-t"], 8000).await;
    if test_out.ok {
        let _ = panelku_core::distro::service_control("nginx", "reload").await;
    }
    Ok((conf_path, test_out.ok))
}

pub async fn list_websites(State(ctx): State<InfraCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let rows: Vec<(String, String, String, String, String, String, Option<i64>, String, String, String)> = sqlx::query_as(
        "SELECT id, domain, aliases, type, root_directory, target_host, port, status, ssl, created_at FROM websites ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let websites: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let aliases: serde_json::Value = serde_json::from_str(&r.2).unwrap_or_else(|_| json!([]));
            let ssl: serde_json::Value = serde_json::from_str(&r.8).unwrap_or_else(|_| json!({}));
            json!({
                "id": r.0, "_id": r.0, "domain": r.1, "aliases": aliases, "type": r.3,
                "rootDirectory": r.4, "targetHost": r.5, "port": r.6, "status": r.7, "ssl": ssl, "createdAt": r.9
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
        vec![
            "Save website record".into(),
            "Create document root & vhost".into(),
            "Validate & reload Nginx".into(),
        ],
    );
    proc.start_step(0, "Saving website configuration...");

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let aliases = body.aliases.unwrap_or_default();
    let aliases_json = serde_json::to_string(&aliases).unwrap_or_else(|_| "[]".into());
    let site_type = body.site_type.unwrap_or_else(|| "static".into());
    let root_dir = body
        .root_directory
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("/var/www/{domain}"));
    let target_host = body
        .target_host
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1".into());
    let php_version = body
        .php_version
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "8.2".into());
    let git_repo = body.git_repo.unwrap_or_default();
    let git_branch = body.git_branch.unwrap_or_default();
    let auto_deploy = body.auto_deploy.unwrap_or(false);
    let webhook_token = if auto_deploy {
        Uuid::new_v4().simple().to_string()
    } else {
        String::new()
    };

    sqlx::query(
        "INSERT INTO websites (id, domain, aliases, type, root_directory, target_host, php_version, port, git_repo, git_branch, auto_deploy, webhook_token, owner_id, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&domain)
    .bind(&aliases_json)
    .bind(&site_type)
    .bind(&root_dir)
    .bind(&target_host)
    .bind(&php_version)
    .bind(body.port)
    .bind(git_repo.trim())
    .bind(git_branch.trim())
    .bind(if auto_deploy { 1i64 } else { 0i64 })
    .bind(&webhook_token)
    .bind(&user.id)
    .bind(&now)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    proc.complete_step(0, "Saved");
    proc.start_step(1, "Creating document root & Nginx vhost...");
    if site_type != "proxy" && site_type != "node" {
        let _ = tokio::fs::create_dir_all(&root_dir).await;
    }
    let vhost_conf = render_nginx_vhost_config(
        &domain,
        &aliases,
        &site_type,
        &root_dir,
        &target_host,
        body.port,
        &php_version,
        None,
        None,
    );
    let (_, test_ok) = write_and_reload_nginx_vhost(&domain, &vhost_conf, true)
        .await
        .unwrap_or_else(|_| (String::new(), false));
    proc.complete_step(1, "Vhost written");
    proc.start_step(2, "Testing Nginx syntax (nginx -t)...");
    proc.complete_step(
        2,
        if test_ok {
            "Reloaded"
        } else {
            "Saved (nginx not active or syntax warning)"
        },
    );
    proc.finish(format!("Website {domain} created."));

    Ok(ok(
        json!({
            "website": { "id": id, "_id": id, "domain": domain, "webhookToken": webhook_token },
            "processId": proc.id()
        }),
        "Website created successfully",
    ))
}

pub async fn delete_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "delete")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    sqlx::query("DELETE FROM websites WHERE id = ?")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if let Some((domain,)) = row {
        let (avail_path, enabled_path) = panelku_core::distro::nginx_vhost_paths(&domain);
        if let Some(en) = enabled_path {
            let _ = tokio::fs::remove_file(&en).await;
        }
        let _ = tokio::fs::remove_file(&avail_path).await;
        let _ = tokio::fs::remove_file(format!("/etc/nginx/conf.d/{domain}.conf")).await;
        let test = run_safe_command("nginx", &["-t"], 5000).await;
        if test.ok {
            let _ = panelku_core::distro::service_control("nginx", "reload").await;
        }
    }
    Ok(ok(json!({}), "Website deleted"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateWebsiteRequest {
    pub domain: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_string_vec")]
    pub aliases: Option<Vec<String>>,
    #[serde(rename = "type")]
    pub site_type: Option<String>,
    pub root_directory: Option<String>,
    pub target_host: Option<String>,
    pub php_version: Option<String>,
    pub port: Option<i64>,
    pub status: Option<String>,
    pub git_repo: Option<String>,
    pub git_branch: Option<String>,
    pub auto_deploy: Option<bool>,
}

#[derive(Deserialize)]
pub struct NginxConfigBody {
    #[serde(alias = "content")]
    pub config: String,
}

pub async fn get_website(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let row: Option<(
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        String,
        String,
        String,
        String,
        i64,
        String,
        String,
    )> = sqlx::query_as(
        "SELECT id, domain, aliases, type, root_directory, target_host, php_version, port, status, ssl, git_repo, git_branch, auto_deploy, webhook_token, created_at FROM websites WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;

    let (
        wid,
        domain,
        aliases_raw,
        wtype,
        root_dir,
        target_host,
        php_version,
        port,
        status,
        ssl_raw,
        git_repo,
        git_branch,
        auto_deploy,
        webhook_token,
        created_at,
    ) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let aliases: serde_json::Value =
        serde_json::from_str(&aliases_raw).unwrap_or_else(|_| json!([]));
    let ssl: serde_json::Value = serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
    Ok(ok(
        json!({
            "id": wid,
            "_id": wid,
            "domain": domain,
            "aliases": aliases,
            "type": wtype,
            "rootDirectory": root_dir,
            "targetHost": target_host,
            "phpVersion": php_version,
            "port": port,
            "status": status,
            "ssl": ssl,
            "gitRepo": git_repo,
            "gitBranch": git_branch,
            "autoDeploy": auto_deploy != 0,
            "hasWebhookToken": !webhook_token.trim().is_empty(),
            "createdAt": created_at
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
    let existing: Option<(String, String, String, String, String, String, Option<i64>, String, String, String, String, i64, String)> =
        sqlx::query_as(
            "SELECT domain, aliases, type, root_directory, target_host, php_version, port, status, ssl, git_repo, git_branch, auto_deploy, webhook_token FROM websites WHERE id = ?1",
        )
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (
        cur_domain,
        cur_aliases_raw,
        cur_type,
        cur_root,
        cur_host,
        cur_php,
        cur_port,
        cur_status,
        cur_ssl_raw,
        cur_git_repo,
        cur_git_branch,
        cur_auto_deploy,
        cur_webhook_token,
    ) = existing.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let new_domain = body
        .domain
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cur_domain.clone());
    if !new_domain
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Invalid domain name".into()));
    }
    let cur_aliases: Vec<String> = serde_json::from_str(&cur_aliases_raw).unwrap_or_default();
    let new_aliases = body.aliases.unwrap_or(cur_aliases);
    let new_aliases_json = serde_json::to_string(&new_aliases).unwrap_or_else(|_| "[]".into());
    let new_type = body
        .site_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cur_type)
        .to_string();
    let new_root = body
        .root_directory
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cur_root)
        .to_string();
    let new_host = body
        .target_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cur_host)
        .to_string();
    let new_php = body
        .php_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cur_php)
        .to_string();
    let new_port = body.port.or(cur_port);
    let new_status = body
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&cur_status)
        .to_string();
    let new_git_repo = body
        .git_repo
        .as_deref()
        .map(str::trim)
        .unwrap_or(&cur_git_repo)
        .to_string();
    let new_git_branch = body
        .git_branch
        .as_deref()
        .map(str::trim)
        .unwrap_or(&cur_git_branch)
        .to_string();
    let new_auto_deploy = body.auto_deploy.unwrap_or(cur_auto_deploy != 0);
    let new_webhook_token = if new_auto_deploy && cur_webhook_token.trim().is_empty() {
        Uuid::new_v4().simple().to_string()
    } else {
        cur_webhook_token
    };
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "UPDATE websites SET domain = ?1, aliases = ?2, type = ?3, root_directory = ?4, target_host = ?5, php_version = ?6, port = ?7, status = ?8, git_repo = ?9, git_branch = ?10, auto_deploy = ?11, webhook_token = ?12, updated_at = ?13 WHERE id = ?14",
    )
    .bind(&new_domain)
    .bind(&new_aliases_json)
    .bind(&new_type)
    .bind(&new_root)
    .bind(&new_host)
    .bind(&new_php)
    .bind(new_port)
    .bind(&new_status)
    .bind(&new_git_repo)
    .bind(&new_git_branch)
    .bind(if new_auto_deploy { 1i64 } else { 0i64 })
    .bind(&new_webhook_token)
    .bind(&now)
    .bind(&id)
    .execute(&ctx.db)
    .await?;

    // Sync Nginx vhost if status or routing/domain changed
    let ssl_json: serde_json::Value =
        serde_json::from_str(&cur_ssl_raw).unwrap_or_else(|_| json!({}));
    let ssl_enabled = ssl_json
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (cert_opt, key_opt) = if ssl_enabled {
        resolve_default_ssl_paths(&new_domain).await
    } else {
        (None, None)
    };
    let vhost_conf = render_nginx_vhost_config(
        &new_domain,
        &new_aliases,
        &new_type,
        &new_root,
        &new_host,
        new_port,
        &new_php,
        cert_opt.as_deref(),
        key_opt.as_deref(),
    );
    let enabled = matches!(new_status.as_str(), "active" | "enabled" | "running");
    let _ = write_and_reload_nginx_vhost(&new_domain, &vhost_conf, enabled).await;
    if new_domain != cur_domain {
        let (old_avail, old_enabled) = panelku_core::distro::nginx_vhost_paths(&cur_domain);
        if let Some(en) = old_enabled {
            let _ = tokio::fs::remove_file(&en).await;
        }
        let _ = tokio::fs::remove_file(&old_avail).await;
        let _ = tokio::fs::remove_file(format!("/etc/nginx/conf.d/{cur_domain}.conf")).await;
    }

    Ok(ok(
        json!({ "id": id, "_id": id, "updated": true, "webhookToken": new_webhook_token }),
        "Website updated",
    ))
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
    let is_custom = !config.trim().is_empty();
    Ok(ok(
        json!({
            "domain": domain,
            "path": conf_path,
            "confPath": conf_path,
            "config": config,
            "content": config,
            "isCustom": is_custom
        }),
        "Nginx config retrieved",
    ))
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

#[derive(Deserialize)]
pub struct WebsiteLogsQuery {
    #[serde(rename = "type")]
    pub log_type: Option<String>,
    pub lines: Option<usize>,
}

#[derive(Deserialize)]
pub struct ClearWebsiteLogsBody {
    #[serde(rename = "type")]
    pub log_type: Option<String>,
}

pub async fn get_logs(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::extract::Query(q): axum::extract::Query<WebsiteLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT domain, root_directory FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let kind = q.log_type.as_deref().unwrap_or("access");
    let max_lines = q.lines.unwrap_or(150).clamp(10, 1000);
    let log_file = match kind {
        "error" => format!("/var/log/nginx/{domain}.error.log"),
        "deploy" | "git" => format!("{root_dir}/.panelku-deploy.log"),
        _ => format!("/var/log/nginx/{domain}.access.log"),
    };
    let raw = tokio::fs::read_to_string(&log_file).await.unwrap_or_default();
    let lines: Vec<String> = raw
        .lines()
        .rev()
        .take(max_lines)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(str::to_string)
        .collect();
    let empty = lines.is_empty();
    Ok(ok(
        json!({
            "logFile": log_file,
            "lines": lines,
            "empty": empty,
            "timestamp": Utc::now().to_rfc3339()
        }),
        "Website logs retrieved",
    ))
}

pub async fn clear_logs(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    body: Option<axum::Json<ClearWebsiteLogsBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let target = body.and_then(|b| b.0.log_type).unwrap_or_default();
    match target.as_str() {
        "access" => {
            let _ = tokio::fs::write(format!("/var/log/nginx/{domain}.access.log"), b"").await;
        }
        "error" => {
            let _ = tokio::fs::write(format!("/var/log/nginx/{domain}.error.log"), b"").await;
        }
        _ => {
            let _ = tokio::fs::write(format!("/var/log/nginx/{domain}.access.log"), b"").await;
            let _ = tokio::fs::write(format!("/var/log/nginx/{domain}.error.log"), b"").await;
        }
    }
    Ok(ok(json!({ "cleared": true }), "Website logs cleared"))
}

pub async fn reset_nginx_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let row: Option<(String, String, String, String, String, String, Option<i64>)> =
        sqlx::query_as(
            "SELECT domain, aliases, type, root_directory, target_host, php_version, port FROM websites WHERE id = ?1",
        )
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain, aliases_raw, site_type, root_dir, target_host, php_version, port) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let aliases: Vec<String> = serde_json::from_str(&aliases_raw).unwrap_or_default();
    let default_conf = render_nginx_vhost_config(
        &domain,
        &aliases,
        &site_type,
        &root_dir,
        &target_host,
        port,
        &php_version,
        None,
        None,
    );
    let _ = write_and_reload_nginx_vhost(&domain, &default_conf, true).await?;
    Ok(ok(
        json!({ "reset": true, "content": default_conf, "config": default_conf }),
        "Nginx configuration reset to default",
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct EdgeConfigBody {
    pub engine: Option<String>,
    pub site_type: Option<String>,
    pub root_directory: Option<String>,
    pub php_version: Option<String>,
    pub upstreams: Option<Vec<crate::edge_config::UpstreamTarget>>,
    pub http3: Option<bool>,
    pub brotli: Option<bool>,
    pub zstd: Option<bool>,
    pub ocsp_stapling: Option<bool>,
    pub hsts_preload: Option<bool>,
    pub rate_limit_rps: Option<u32>,
    pub keepalive: Option<u32>,
    pub waf_enabled: Option<bool>,
    pub ssl_cert_path: Option<String>,
    pub ssl_key_path: Option<String>,
}

async fn resolve_default_ssl_paths(domain: &str) -> (Option<String>, Option<String>) {
    let le_cert = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
    let le_key = format!("/etc/letsencrypt/live/{domain}/privkey.pem");
    if tokio::fs::try_exists(&le_cert).await.unwrap_or(false)
        && tokio::fs::try_exists(&le_key).await.unwrap_or(false)
    {
        return (Some(le_cert), Some(le_key));
    }
    let self_cert = format!("/etc/nginx/ssl/{domain}/fullchain.pem");
    let self_key = format!("/etc/nginx/ssl/{domain}/privkey.pem");
    if tokio::fs::try_exists(&self_cert).await.unwrap_or(false)
        && tokio::fs::try_exists(&self_key).await.unwrap_or(false)
    {
        return (Some(self_cert), Some(self_key));
    }
    (None, None)
}

async fn build_edge_spec_for_website(
    db: &sqlx::SqlitePool,
    id: &str,
    body: EdgeConfigBody,
) -> Result<crate::edge_config::EdgeVhostSpec, AppError> {
    let row: Option<(String, String, String, String, Option<i64>, String, String)> =
        sqlx::query_as(
            "SELECT domain, type, root_directory, target_host, port, php_version, ssl
             FROM websites WHERE id = ?1",
        )
        .bind(id)
        .fetch_optional(db)
        .await?;

    let (domain, db_type, db_root, target_host, port, php_ver, ssl_raw) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;
    let ssl_json: serde_json::Value =
        serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
    let ssl_enabled = ssl_json
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let default_upstreams = match port {
        Some(p) if p > 0 => vec![crate::edge_config::UpstreamTarget {
            address: format!("{target_host}:{p}"),
            weight: 100,
        }],
        _ => Vec::new(),
    };

    let (mut cert_path, mut key_path) = if body.ssl_cert_path.is_some() || body.ssl_key_path.is_some()
    {
        (body.ssl_cert_path, body.ssl_key_path)
    } else if ssl_enabled {
        resolve_default_ssl_paths(&domain).await
    } else {
        (None, None)
    };
    if cert_path.is_none() || key_path.is_none() {
        cert_path = None;
        key_path = None;
    }

    let spec = crate::edge_config::EdgeVhostSpec {
        domain,
        engine: body.engine.unwrap_or_else(|| "nginx".into()),
        site_type: body.site_type.unwrap_or(db_type),
        root_directory: body.root_directory.or(Some(db_root)),
        php_version: body.php_version.or(Some(php_ver)),
        upstreams: body.upstreams.unwrap_or(default_upstreams),
        http3: body.http3.unwrap_or(false),
        brotli: body.brotli.unwrap_or(false),
        zstd: body.zstd.unwrap_or(false),
        ocsp_stapling: body.ocsp_stapling.unwrap_or(ssl_enabled),
        hsts_preload: body.hsts_preload.unwrap_or_else(|| {
            ssl_json
                .get("hstsPreload")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        }),
        rate_limit_rps: body.rate_limit_rps,
        keepalive: body.keepalive.or(Some(32)),
        waf_enabled: body.waf_enabled.unwrap_or(false),
        ssl_cert_path: cert_path,
        ssl_key_path: key_path,
    };
    crate::edge_config::validate_spec(&spec)
}

pub async fn preview_edge_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<EdgeConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let spec = build_edge_spec_for_website(&ctx.db, &id, body).await?;
    let config = crate::edge_config::generate_for_engine(&spec)?;
    Ok(ok(
        json!({ "domain": spec.domain, "engine": spec.engine, "config": config, "spec": spec }),
        "Edge configuration preview generated",
    ))
}

pub async fn apply_edge_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<EdgeConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let spec = build_edge_spec_for_website(&ctx.db, &id, body).await?;
    let _guard = ctx
        .locks
        .try_acquire(&format!("edge_apply:{}", spec.domain))
        .map_err(AppError::Conflict)?;

    let config = crate::edge_config::generate_for_engine(&spec)?;
    let conf_path = match spec.engine.as_str() {
        "caddy" => {
            let p = format!("/etc/caddy/sites-enabled/{}.caddy", spec.domain);
            crate::edge_config::atomic_write_and_validate(
                &p,
                &config,
                "caddy",
                &["validate", "--config", &p, "--adapter", "caddyfile"],
                "caddy",
            )
            .await?;
            p
        }
        "apache" => {
            let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
            let p = format!("{avail_dir}/{}.conf", spec.domain);
            if let Some(en_dir) = enabled_opt {
                let _ = tokio::fs::create_dir_all(en_dir).await;
                let en_path = format!("{en_dir}/{}.conf", spec.domain);
                if !tokio::fs::try_exists(&en_path).await.unwrap_or(false) {
                    #[cfg(unix)]
                    let _ = tokio::fs::symlink(&p, &en_path).await;
                }
            }
            let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
                "apachectl"
            } else {
                "httpd"
            };
            crate::edge_config::atomic_write_and_validate(&p, &config, bin, &["-t"], "apache")
                .await?;
            p
        }
        _ => {
            let (avail, enabled_opt) = panelku_core::distro::nginx_vhost_paths(&spec.domain);
            let p = if tokio::fs::try_exists(&avail).await.unwrap_or(false)
                || std::path::Path::new(&avail)
                    .parent()
                    .is_some_and(|parent| parent.exists())
            {
                if let Some(en) = enabled_opt {
                    if !tokio::fs::try_exists(&en).await.unwrap_or(false) {
                        if let Some(en_parent) = std::path::Path::new(&en).parent() {
                            let _ = tokio::fs::create_dir_all(en_parent).await;
                        }
                        #[cfg(unix)]
                        let _ = tokio::fs::symlink(&avail, &en).await;
                    }
                }
                avail
            } else {
                format!("/etc/nginx/conf.d/{}.conf", spec.domain)
            };
            crate::edge_config::atomic_write_and_validate(
                &p,
                &config,
                "nginx",
                &["-t"],
                "nginx",
            )
            .await?;
            p
        }
    };

    Ok(ok(
        json!({
            "applied": true,
            "domain": spec.domain,
            "engine": spec.engine,
            "path": conf_path,
            "config": config,
        }),
        "Edge configuration validated and applied",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSwitchBody {
    pub strategy: Option<String>,
    pub active_slot: Option<String>,
    pub blue_upstream: String,
    pub green_upstream: String,
    pub canary_weight: Option<u32>,
    pub health_path: Option<String>,
    pub protocol: Option<String>,
    pub skip_health_check: Option<bool>,
}

async fn probe_upstream_slot(upstream: &str, health_path: &str, timeout_secs: u64) -> serde_json::Value {
    let url = format!("http://{upstream}{health_path}");
    match panelku_core::http::probe_url("GET", &url, timeout_secs).await {
        Ok((status, _)) => json!({
            "upstream": upstream,
            "url": url,
            "healthy": (200..400).contains(&status),
            "status": status,
        }),
        Err(err) => json!({
            "upstream": upstream,
            "url": url,
            "healthy": false,
            "error": err,
        }),
    }
}

pub async fn get_traffic_routing(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let exists: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = exists.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let key = format!("website_traffic_{id}");
    let row: Option<(Option<String>,)> = sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
        .bind(&key)
        .fetch_optional(&ctx.db)
        .await?;

    let saved: serde_json::Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| {
            json!({
                "strategy": "blue_green",
                "activeSlot": "blue",
                "canaryWeight": 0,
                "healthPath": "/health",
                "protocol": "proxy",
                "configured": false,
            })
        });

    let health_path = saved
        .get("healthPath")
        .and_then(|v| v.as_str())
        .unwrap_or("/health");
    let blue_health = match saved.get("blueUpstream").and_then(|v| v.as_str()) {
        Some(u) if !u.is_empty() => Some(probe_upstream_slot(u, health_path, 2).await),
        _ => None,
    };
    let green_health = match saved.get("greenUpstream").and_then(|v| v.as_str()) {
        Some(u) if !u.is_empty() => Some(probe_upstream_slot(u, health_path, 2).await),
        _ => None,
    };

    Ok(ok(
        json!({
            "websiteId": id,
            "domain": domain,
            "routing": saved,
            "health": {
                "blue": blue_health,
                "green": green_health,
            }
        }),
        "Traffic routing status retrieved",
    ))
}

pub async fn switch_traffic_routing(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<TrafficSwitchBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;

    let row: Option<(String, String, String, String)> = sqlx::query_as(
        "SELECT domain, root_directory, php_version, ssl FROM websites WHERE id = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;
    let (domain, root_dir, php_ver, ssl_raw) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let strategy = body
        .strategy
        .as_deref()
        .unwrap_or("blue_green")
        .trim()
        .to_lowercase();
    if !matches!(strategy.as_str(), "blue_green" | "canary") {
        return Err(AppError::BadRequest(
            "Strategy harus 'blue_green' atau 'canary'".into(),
        ));
    }

    let active_slot = body
        .active_slot
        .as_deref()
        .unwrap_or("blue")
        .trim()
        .to_lowercase();
    if !matches!(active_slot.as_str(), "blue" | "green") {
        return Err(AppError::BadRequest(
            "activeSlot harus 'blue' atau 'green'".into(),
        ));
    }

    let protocol = body
        .protocol
        .as_deref()
        .unwrap_or("proxy")
        .trim()
        .to_lowercase();
    if !matches!(protocol.as_str(), "proxy" | "ws" | "grpc") {
        return Err(AppError::BadRequest(
            "protocol harus 'proxy', 'ws', atau 'grpc'".into(),
        ));
    }

    let blue_up = crate::edge_config::validate_upstream(&body.blue_upstream)?;
    let green_up = crate::edge_config::validate_upstream(&body.green_upstream)?;

    let raw_health = body.health_path.as_deref().unwrap_or("/health").trim();
    if raw_health.chars().any(|c| c.is_whitespace()) {
        return Err(AppError::BadRequest("healthPath tidak boleh mengandung spasi".into()));
    }
    let health_path = if raw_health.starts_with('/') {
        raw_health.to_string()
    } else {
        format!("/{raw_health}")
    };

    let (upstreams, weights_summary) = if strategy == "blue_green" {
        let target = if active_slot == "green" {
            green_up.clone()
        } else {
            blue_up.clone()
        };
        if !body.skip_health_check.unwrap_or(false) {
            let probe = probe_upstream_slot(&target, &health_path, 5).await;
            if !probe.get("healthy").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Err(AppError::BadRequest(format!(
                    "Pre-switch health check gagal untuk slot {active_slot} ({target}{health_path}): {}",
                    probe
                )));
            }
        }
        let summary = if active_slot == "green" {
            json!({ "blue": 0, "green": 100 })
        } else {
            json!({ "blue": 100, "green": 0 })
        };
        (
            vec![crate::edge_config::UpstreamTarget {
                address: target,
                weight: 100,
            }],
            summary,
        )
    } else {
        let w = body.canary_weight.unwrap_or(10).clamp(1, 99);
        let primary_w = 100 - w;
        let (blue_w, green_w) = if active_slot == "green" {
            (w, primary_w)
        } else {
            (primary_w, w)
        };
        if !body.skip_health_check.unwrap_or(false) {
            for (slot_name, addr) in [("blue", &blue_up), ("green", &green_up)] {
                let probe = probe_upstream_slot(addr, &health_path, 5).await;
                if !probe.get("healthy").and_then(|v| v.as_bool()).unwrap_or(false) {
                    return Err(AppError::BadRequest(format!(
                        "Pre-switch health check gagal untuk slot {slot_name} ({addr}{health_path}): {}",
                        probe
                    )));
                }
            }
        }
        (
            vec![
                crate::edge_config::UpstreamTarget {
                    address: blue_up.clone(),
                    weight: blue_w,
                },
                crate::edge_config::UpstreamTarget {
                    address: green_up.clone(),
                    weight: green_w,
                },
            ],
            json!({ "blue": blue_w, "green": green_w }),
        )
    };

    let _guard = ctx
        .locks
        .try_acquire(&format!("edge_apply:{domain}"))
        .map_err(AppError::Conflict)?;

    let ssl_json: serde_json::Value =
        serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
    let ssl_enabled = ssl_json
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let (cert_path, key_path) = if ssl_enabled {
        resolve_default_ssl_paths(&domain).await
    } else {
        (None, None)
    };

    let spec = crate::edge_config::EdgeVhostSpec {
        domain: domain.clone(),
        engine: "nginx".into(),
        site_type: protocol.clone(),
        root_directory: Some(root_dir),
        php_version: Some(php_ver),
        upstreams,
        http3: false,
        brotli: true,
        zstd: false,
        ocsp_stapling: ssl_enabled,
        hsts_preload: ssl_json
            .get("hstsPreload")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        rate_limit_rps: None,
        keepalive: Some(32),
        waf_enabled: false,
        ssl_cert_path: cert_path,
        ssl_key_path: key_path,
    };

    let config = crate::edge_config::generate_nginx_config(&spec);
    let (avail, enabled_opt) = panelku_core::distro::nginx_vhost_paths(&domain);
    let conf_path = if tokio::fs::try_exists(&avail).await.unwrap_or(false)
        || std::path::Path::new(&avail)
            .parent()
            .is_some_and(|parent| parent.exists())
    {
        if let Some(en) = enabled_opt {
            if !tokio::fs::try_exists(&en).await.unwrap_or(false) {
                if let Some(en_parent) = std::path::Path::new(&en).parent() {
                    let _ = tokio::fs::create_dir_all(en_parent).await;
                }
                #[cfg(unix)]
                let _ = tokio::fs::symlink(&avail, &en).await;
            }
        }
        avail
    } else {
        format!("/etc/nginx/conf.d/{domain}.conf")
    };

    crate::edge_config::atomic_write_and_validate(&conf_path, &config, "nginx", &["-t"], "nginx")
        .await?;

    let setting_key = format!("website_traffic_{id}");
    let setting_id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let state_json = json!({
        "configured": true,
        "strategy": strategy,
        "activeSlot": active_slot,
        "blueUpstream": blue_up,
        "greenUpstream": green_up,
        "canaryWeight": body.canary_weight.unwrap_or(0),
        "weights": weights_summary,
        "healthPath": health_path,
        "protocol": protocol,
        "updatedAt": now,
    });
    sqlx::query(
        "INSERT INTO settings (id, key, value, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'websites', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&setting_id)
    .bind(&setting_key)
    .bind(state_json.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({
            "switched": true,
            "websiteId": id,
            "domain": domain,
            "routing": state_json,
            "path": conf_path,
        }),
        "Traffic routing berhasil diterapkan tanpa downtime",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveGitopsConfigBody {
    pub enabled: Option<bool>,
    pub repo_url: Option<String>,
    pub branch: Option<String>,
    pub build_command: Option<String>,
    pub health_url: Option<String>,
    pub webhook_secret: Option<String>,
    pub notify_webhook_url: Option<String>,
    pub strategy: Option<String>,
    pub blue_port: Option<u16>,
    pub green_port: Option<u16>,
    pub active_slot: Option<String>,
    pub canary_weight: Option<u8>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwitchGitopsTrafficBody {
    pub active_slot: Option<String>,
    pub canary_weight: Option<u8>,
    pub blue_port: Option<u16>,
    pub green_port: Option<u16>,
    pub verify_health: Option<bool>,
}

fn validate_git_branch(raw: &str) -> Result<String, AppError> {
    let b = raw.trim();
    if b.is_empty()
        || b.len() > 80
        || b.contains("..")
        || b.starts_with('-')
        || !b
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '/'))
    {
        return Err(AppError::BadRequest("Nama branch Git tidak valid".into()));
    }
    Ok(b.to_string())
}

fn resolve_allowlisted_build(cmd: &str) -> Result<Option<(&'static str, &'static [&'static str])>, AppError> {
    let clean = cmd.trim();
    if clean.is_empty() {
        return Ok(None);
    }
    match clean {
        "npm run build" => Ok(Some(("npm", &["run", "build"]))),
        "npm ci" => Ok(Some(("npm", &["ci"]))),
        "yarn build" => Ok(Some(("yarn", &["build"]))),
        "pnpm build" => Ok(Some(("pnpm", &["build"]))),
        "cargo build --release" => Ok(Some(("cargo", &["build", "--release"]))),
        "composer install" => Ok(Some(("composer", &["install", "--no-dev", "--no-interaction"]))),
        _ => Err(AppError::BadRequest(
            "buildCommand harus berasal dari allowlist aman (npm run build, npm ci, yarn build, pnpm build, cargo build --release, composer install)".into(),
        )),
    }
}

fn const_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub async fn get_gitops_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT domain, git_repo, git_branch FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, git_repo, git_branch) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let key = format!("website_gitops_{id}");
    let cfg_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(&ctx.db)
            .await?;

    let saved = cfg_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .unwrap_or_else(|| json!({}));

    Ok(ok(
        json!({
            "websiteId": id,
            "domain": domain,
            "enabled": saved.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            "repoUrl": saved.get("repoUrl").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(&git_repo),
            "branch": saved.get("branch").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).unwrap_or(if git_branch.is_empty() { "main" } else { &git_branch }),
            "buildCommand": saved.get("buildCommand").and_then(|v| v.as_str()).unwrap_or(""),
            "healthUrl": saved.get("healthUrl").and_then(|v| v.as_str()).unwrap_or(""),
            "notifyWebhookUrl": saved.get("notifyWebhookUrl").and_then(|v| v.as_str()).unwrap_or(""),
            "hasWebhookSecret": saved.get("encryptedSecret").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()),
            "webhookEndpoint": format!("/api/gitops/webhook/{id}"),
            "strategy": saved.get("strategy").and_then(|v| v.as_str()).unwrap_or("rolling"),
            "bluePort": saved.get("bluePort").and_then(|v| v.as_u64()).unwrap_or(3001),
            "greenPort": saved.get("greenPort").and_then(|v| v.as_u64()).unwrap_or(3002),
            "activeSlot": saved.get("activeSlot").and_then(|v| v.as_str()).unwrap_or("blue"),
            "canaryWeight": saved.get("canaryWeight").and_then(|v| v.as_u64()).unwrap_or(0),
            "lastSwitchAt": saved.get("lastSwitchAt").cloned().unwrap_or(serde_json::Value::Null),
            "lastDeploy": saved.get("lastDeploy").cloned().unwrap_or(serde_json::Value::Null),
        }),
        "Konfigurasi GitOps website diambil",
    ))
}

pub async fn save_gitops_config(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<SaveGitopsConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;

    let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    if exists.is_none() {
        return Err(AppError::NotFound("Website not found".into()));
    }

    let branch = validate_git_branch(body.branch.as_deref().unwrap_or("main"))?;
    let build_cmd = body.build_command.as_deref().unwrap_or("").trim().to_string();
    let _ = resolve_allowlisted_build(&build_cmd)?;

    let health_url = body.health_url.as_deref().unwrap_or("").trim().to_string();
    if !health_url.is_empty() {
        panelku_core::http::validate_public_url(&health_url)
            .await
            .map_err(|e| AppError::BadRequest(format!("healthUrl tidak valid: {e}")))?;
    }
    let notify_url = body.notify_webhook_url.as_deref().unwrap_or("").trim().to_string();
    if !notify_url.is_empty() {
        panelku_core::http::validate_public_url(&notify_url)
            .await
            .map_err(|e| AppError::BadRequest(format!("notifyWebhookUrl tidak valid: {e}")))?;
    }

    let key = format!("website_gitops_{id}");
    let prev: serde_json::Value = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT value FROM settings WHERE key = ?1",
    )
    .bind(&key)
    .fetch_optional(&ctx.db)
    .await?
    .and_then(|(v,)| v)
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({}));

    let encrypted_secret = match body.webhook_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(sec) => ctx.vault.encrypt(sec)?,
        None => prev
            .get("encryptedSecret")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                let gen_sec = format!("gk_{}", Uuid::new_v4().simple());
                ctx.vault.encrypt(&gen_sec).unwrap_or(gen_sec)
            }),
    };

    let now = Utc::now().to_rfc3339();
    let repo_url = body.repo_url.as_deref().unwrap_or("").trim().to_string();
    let strategy = match body.strategy.as_deref().unwrap_or_else(|| prev.get("strategy").and_then(|v| v.as_str()).unwrap_or("rolling")) {
        "blue-green" => "blue-green",
        "canary" => "canary",
        _ => "rolling",
    };
    let blue_port = body.blue_port.unwrap_or_else(|| prev.get("bluePort").and_then(|v| v.as_u64()).unwrap_or(3001) as u16);
    let green_port = body.green_port.unwrap_or_else(|| prev.get("greenPort").and_then(|v| v.as_u64()).unwrap_or(3002) as u16);
    if (strategy == "blue-green" || strategy == "canary") && (blue_port < 1024 || green_port < 1024 || blue_port == green_port) {
        return Err(AppError::BadRequest("Blue and Green ports must be distinct ports >= 1024".into()));
    }
    let active_slot = match body.active_slot.as_deref().unwrap_or_else(|| prev.get("activeSlot").and_then(|v| v.as_str()).unwrap_or("blue")) {
        "green" => "green",
        _ => "blue",
    };
    let canary_weight = body.canary_weight.unwrap_or_else(|| prev.get("canaryWeight").and_then(|v| v.as_u64()).unwrap_or(0) as u8).min(100);
    let payload = json!({
        "enabled": body.enabled.unwrap_or(true),
        "repoUrl": repo_url,
        "branch": branch,
        "buildCommand": build_cmd,
        "healthUrl": health_url,
        "notifyWebhookUrl": notify_url,
        "strategy": strategy,
        "bluePort": blue_port,
        "greenPort": green_port,
        "activeSlot": active_slot,
        "canaryWeight": canary_weight,
        "lastSwitchAt": prev.get("lastSwitchAt").cloned().unwrap_or(serde_json::Value::Null),
        "encryptedSecret": encrypted_secret,
        "lastDeploy": prev.get("lastDeploy").cloned().unwrap_or(serde_json::Value::Null),
        "updatedAt": now,
    });

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'gitops', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&key)
    .bind(payload.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    if !repo_url.is_empty() {
        let _ = sqlx::query(
            "UPDATE websites SET git_repo = ?1, git_branch = ?2, auto_deploy = ?3, updated_at = ?4 WHERE id = ?5",
        )
        .bind(&repo_url)
        .bind(&branch)
        .bind(if body.enabled.unwrap_or(true) { 1_i64 } else { 0_i64 })
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await;
    }

    Ok(ok(
        json!({
            "saved": true,
            "websiteId": id,
            "enabled": payload["enabled"],
            "branch": branch,
            "webhookEndpoint": format!("/api/gitops/webhook/{id}"),
        }),
        "Konfigurasi GitOps berhasil disimpan",
    ))
}

pub async fn trigger_gitops_webhook(
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
    headers: axum::http::HeaderMap,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    let key = format!("website_gitops_{website_id}");
    let cfg_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(&ctx.db)
            .await?;

    let mut cfg: serde_json::Value = cfg_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .ok_or_else(|| AppError::NotFound("GitOps webhook belum dikonfigurasi".into()))?;

    if cfg.get("enabled").and_then(|v| v.as_bool()) != Some(true) {
        return Err(AppError::Forbidden("GitOps webhook dinonaktifkan untuk website ini".into()));
    }

    let enc_sec = cfg["encryptedSecret"]
        .as_str()
        .ok_or_else(|| AppError::Unauthorized("Webhook secret tidak tersedia".into()))?;
    let secret = ctx.vault.decrypt(enc_sec)?;

    let sig_hdr = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    let tok_hdr = headers
        .get("x-webhook-token")
        .or_else(|| headers.get("x-gitlab-token"))
        .and_then(|v| v.to_str().ok())
        .map(str::trim);

    let sig_valid = sig_hdr
        .is_some_and(|s| panelku_core::audit::verify_hmac_sha256_hex(&secret, &raw_body, s));
    let tok_valid = tok_hdr.is_some_and(|t| const_eq_str(t, secret.trim()));

    if !sig_valid && !tok_valid {
        return Err(AppError::Unauthorized("Signature / token webhook GitOps tidak valid".into()));
    }

    let row: Option<(String, String)> =
        sqlx::query_as("SELECT domain, root_directory FROM websites WHERE id = ?1")
            .bind(&website_id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir) =
        row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;

    let _guard = ctx
        .locks
        .try_acquire(&format!("website_deploy:{website_id}"))
        .map_err(AppError::Conflict)?;

    let started = std::time::Instant::now();
    let prev_sha = read_git_head_sha(&root_dir, false).await;
    let branch = validate_git_branch(cfg["branch"].as_str().unwrap_or("main"))?;
    let pull_out = run_safe_command(
        "git",
        &["-C", &root_dir, "pull", "origin", &branch],
        30_000,
    )
    .await;
    let build_cmd = cfg["buildCommand"].as_str().unwrap_or("").trim();
    if !pull_out.ok {
        let log_out = format!("$ git pull origin {branch}\n{}\n{}", pull_out.stdout.trim(), pull_out.stderr.trim()).trim().to_string();
        record_gitops_release(
            &ctx.db,
            &website_id,
            &prev_sha,
            &prev_sha,
            &branch,
            "failed",
            "webhook",
            build_cmd,
            &log_out,
            started.elapsed().as_millis() as i64,
        )
        .await;
        return Err(AppError::Internal(format!(
            "git pull gagal untuk {domain}: {}",
            pull_out.stderr.trim()
        )));
    }

    let mut build_output = String::new();
    if let Some((prog, args)) = resolve_allowlisted_build(build_cmd)? {
        let out = tokio::process::Command::new(prog)
            .args(args)
            .current_dir(&root_dir)
            .output()
            .await
            .map_err(|e| AppError::Internal(format!("Build command gagal: {e}")))?;
        build_output = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string();
        if !out.status.success() {
            let new_sha = read_git_head_sha(&root_dir, true).await;
            let log_out = format!("$ git pull origin {branch}\n{}\n\n$ {build_cmd}\n{build_output}", pull_out.stdout.trim()).trim().to_string();
            record_gitops_release(
                &ctx.db,
                &website_id,
                &new_sha,
                &prev_sha,
                &branch,
                "failed",
                "webhook",
                build_cmd,
                &log_out,
                started.elapsed().as_millis() as i64,
            )
            .await;
            return Err(AppError::Internal(format!(
                "Build '{build_cmd}' gagal: {build_output}"
            )));
        }
    }

    let health_url = cfg["healthUrl"].as_str().unwrap_or("").trim();
    if !health_url.is_empty() {
        panelku_core::http::validate_public_url(health_url)
            .await
            .map_err(|e| AppError::BadRequest(format!("healthUrl tidak valid: {e}")))?;
        let (status, _) = panelku_core::http::probe_url("GET", health_url, 5)
            .await
            .map_err(|e| AppError::BadRequest(format!("Pre-deploy health check gagal: {e}")))?;
        if !(200..400).contains(&status) {
            return Err(AppError::BadRequest(format!(
                "Pre-deploy health check mengembalikan HTTP {status}"
            )));
        }
    }

    let nginx_test = run_safe_command("nginx", &["-t"], 5000).await;
    if nginx_test.ok {
        let _ = panelku_core::distro::service_control("nginx", "reload").await;
    }

    let commit_sha = read_git_head_sha(&root_dir, true).await;
    let duration_ms = started.elapsed().as_millis() as i64;
    let log_output = build_deploy_log(
        &branch,
        pull_out.stdout.trim(),
        build_cmd,
        &build_output,
        health_url,
        nginx_test.ok,
    );
    record_gitops_release(
        &ctx.db,
        &website_id,
        &commit_sha,
        &prev_sha,
        &branch,
        "success",
        "webhook",
        build_cmd,
        &log_output,
        duration_ms,
    )
    .await;

    let now = Utc::now().to_rfc3339();
    cfg["lastDeploy"] = json!({
        "at": now,
        "status": "success",
        "branch": branch,
        "commitSha": commit_sha,
        "durationMs": duration_ms,
        "gitOutput": pull_out.stdout.trim(),
        "buildOutput": build_output,
    });
    let _ = sqlx::query("UPDATE settings SET value = ?1, updated_at = ?2 WHERE key = ?3")
        .bind(cfg.to_string())
        .bind(&now)
        .bind(&key)
        .execute(&ctx.db)
        .await;

    let notify_url = cfg["notifyWebhookUrl"].as_str().unwrap_or("").trim();
    if !notify_url.is_empty() && panelku_core::http::validate_public_url(notify_url).await.is_ok() {
        let _ = panelku_core::http::post_json(
            notify_url,
            &json!({
                "event": "gitops.deploy.success",
                "websiteId": website_id,
                "domain": domain,
                "branch": branch,
                "commitSha": commit_sha,
                "timestamp": now,
            }),
            5,
        )
        .await;
    }

    Ok(ok(
        json!({
            "deployed": true,
            "websiteId": website_id,
            "domain": domain,
            "branch": branch,
            "commitSha": commit_sha,
            "durationMs": duration_ms,
            "deployedAt": now,
        }),
        "GitOps deployment selesai",
    ))
}

async fn ensure_gitops_releases_table(db: &sqlx::SqlitePool) -> Result<(), AppError> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS gitops_releases (
            id            TEXT PRIMARY KEY,
            website_id    TEXT NOT NULL,
            commit_sha    TEXT NOT NULL,
            prev_commit_sha TEXT NOT NULL,
            branch        TEXT NOT NULL,
            status        TEXT NOT NULL,
            triggered_by  TEXT NOT NULL,
            build_command TEXT NOT NULL,
            log_output    TEXT NOT NULL,
            duration_ms   INTEGER NOT NULL,
            created_at    TEXT NOT NULL
        )",
    )
    .execute(db)
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn record_gitops_release(
    db: &sqlx::SqlitePool,
    website_id: &str,
    commit_sha: &str,
    prev_commit_sha: &str,
    branch: &str,
    status: &str,
    triggered_by: &str,
    build_command: &str,
    log_output: &str,
    duration_ms: i64,
) {
    if ensure_gitops_releases_table(db).await.is_err() {
        return;
    }
    let trimmed_log: String = log_output.chars().take(32_000).collect();
    let _ = sqlx::query(
        "INSERT INTO gitops_releases
            (id, website_id, commit_sha, prev_commit_sha, branch, status, triggered_by, build_command, log_output, duration_ms, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(website_id)
    .bind(commit_sha)
    .bind(prev_commit_sha)
    .bind(branch)
    .bind(status)
    .bind(triggered_by)
    .bind(build_command)
    .bind(trimmed_log)
    .bind(duration_ms)
    .bind(Utc::now().to_rfc3339())
    .execute(db)
    .await;
}

async fn read_git_head_sha(root_dir: &str, short: bool) -> String {
    let args: &[&str] = if short {
        &["-C", root_dir, "rev-parse", "--short", "HEAD"]
    } else {
        &["-C", root_dir, "rev-parse", "HEAD"]
    };
    let out = run_safe_command("git", args, 4000).await;
    if out.ok {
        let s = out.stdout.trim();
        if !s.is_empty() {
            return s.to_string();
        }
    }
    "unknown".to_string()
}

fn build_deploy_log(
    branch: &str,
    git_stdout: &str,
    build_cmd: &str,
    build_output: &str,
    health_url: &str,
    nginx_reloaded: bool,
) -> String {
    let mut parts = Vec::new();
    parts.push(format!("$ git pull origin {branch}\n{}", if git_stdout.is_empty() { "(no output)" } else { git_stdout }));
    if !build_cmd.is_empty() {
        parts.push(format!("$ {build_cmd}\n{}", if build_output.is_empty() { "(completed with no output)" } else { build_output }));
    }
    if !health_url.is_empty() {
        parts.push(format!("$ health-check {health_url}\nOK"));
    }
    parts.push(if nginx_reloaded {
        "$ nginx -t && reload\nOK (reloaded)".to_string()
    } else {
        "$ nginx -t\nSkipped (test failed or nginx not installed)".to_string()
    });
    parts.join("\n\n")
}

fn validate_commit_sha(raw: &str) -> Result<String, AppError> {
    let clean = raw.trim();
    if !(7..=40).contains(&clean.len()) || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(
            "Commit SHA tidak valid (harus 7-40 karakter heksadesimal)".into(),
        ));
    }
    Ok(clean.to_ascii_lowercase())
}

fn validate_env_key(raw: &str) -> Result<(), AppError> {
    let k = raw.trim();
    if k.is_empty() || k.len() > 128 {
        return Err(AppError::BadRequest(
            "Nama environment variable harus 1-128 karakter".into(),
        ));
    }
    let mut chars = k.chars();
    let first = chars.next().unwrap_or('0');
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(AppError::BadRequest(format!(
            "Nama environment variable '{k}' tidak valid (harus diawali huruf atau underscore)"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(AppError::BadRequest(format!(
            "Nama environment variable '{k}' hanya boleh mengandung huruf, angka, dan underscore"
        )));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackReleaseBody {
    pub commit_sha: Option<String>,
    pub release_id: Option<String>,
}

#[derive(Deserialize)]
pub struct EnvRevealQuery {
    pub reveal: Option<bool>,
}

#[derive(Deserialize, serde::Serialize, Clone)]
pub struct EnvEntryItem {
    pub key: String,
    pub value: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveWebsiteEnvBody {
    pub entries: Vec<EnvEntryItem>,
    pub sync_to_file: Option<bool>,
}

pub async fn list_gitops_releases(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    ensure_gitops_releases_table(&ctx.db).await?;

    let row: Option<(String, String)> =
        sqlx::query_as("SELECT domain, root_directory FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let current_commit = read_git_head_sha(&root_dir, true).await;

    let log_out = run_safe_command(
        "git",
        &["-C", &root_dir, "log", "-n", "10", "--pretty=format:%H|%h|%s|%ci"],
        5000,
    )
    .await;
    let recent_commits: Vec<serde_json::Value> = if log_out.ok {
        log_out
            .stdout
            .lines()
            .filter_map(|line| {
                let mut parts = line.splitn(4, '|');
                let sha = parts.next()?.trim();
                let short_sha = parts.next()?.trim();
                let subject = parts.next().unwrap_or("").trim();
                let date = parts.next().unwrap_or("").trim();
                if sha.is_empty() {
                    return None;
                }
                Some(json!({
                    "sha": sha,
                    "shortSha": short_sha,
                    "message": subject,
                    "date": date,
                }))
            })
            .collect()
    } else {
        Vec::new()
    };

    #[allow(clippy::type_complexity)]
    let rows: Vec<(String, String, String, String, String, String, String, String, i64, String)> =
        sqlx::query_as(
            "SELECT id, commit_sha, prev_commit_sha, branch, status, triggered_by, build_command, log_output, duration_ms, created_at
             FROM gitops_releases
             WHERE website_id = ?1
             ORDER BY created_at DESC
             LIMIT 30",
        )
        .bind(&id)
        .fetch_all(&ctx.db)
        .await?;

    let releases: Vec<serde_json::Value> = rows
        .into_iter()
        .map(
            |(rid, sha, prev_sha, branch, status, triggered_by, build_cmd, log_out, dur_ms, created_at)| {
                json!({
                    "id": rid,
                    "commitSha": sha,
                    "prevCommitSha": prev_sha,
                    "branch": branch,
                    "status": status,
                    "triggeredBy": triggered_by,
                    "buildCommand": build_cmd,
                    "logOutput": log_out,
                    "durationMs": dur_ms,
                    "createdAt": created_at,
                })
            },
        )
        .collect();

    Ok(ok(
        json!({
            "websiteId": id,
            "domain": domain,
            "currentCommit": current_commit,
            "releases": releases,
            "recentCommits": recent_commits,
        }),
        "Riwayat release GitOps diambil",
    ))
}

pub async fn run_gitops_deploy(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;

    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT domain, root_directory, git_branch FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir, db_branch) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let key = format!("website_gitops_{id}");
    let mut cfg: serde_json::Value = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT value FROM settings WHERE key = ?1",
    )
    .bind(&key)
    .fetch_optional(&ctx.db)
    .await?
    .and_then(|(v,)| v)
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({}));

    let _guard = ctx
        .locks
        .try_acquire(&format!("website_deploy:{id}"))
        .map_err(AppError::Conflict)?;

    let raw_branch = cfg["branch"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(if db_branch.trim().is_empty() { "main" } else { &db_branch });
    let branch = validate_git_branch(raw_branch)?;
    let build_cmd = cfg["buildCommand"].as_str().unwrap_or("").trim().to_string();
    let health_url = cfg["healthUrl"].as_str().unwrap_or("").trim().to_string();

    let started = std::time::Instant::now();
    let prev_sha = read_git_head_sha(&root_dir, true).await;

    let pull_out = run_safe_command(
        "git",
        &["-C", &root_dir, "pull", "origin", &branch],
        30_000,
    )
    .await;
    if !pull_out.ok {
        let log_out = format!(
            "$ git pull origin {branch}\n{}\n{}",
            pull_out.stdout.trim(),
            pull_out.stderr.trim()
        )
        .trim()
        .to_string();
        let dur_ms = started.elapsed().as_millis() as i64;
        record_gitops_release(
            &ctx.db,
            &id,
            &prev_sha,
            &prev_sha,
            &branch,
            "failed",
            &user.username,
            &build_cmd,
            &log_out,
            dur_ms,
        )
        .await;
        panelku_core::record_audit(
            &ctx.db,
            user.id,
            user.username,
            "gitops.deploy.failed",
            "websites",
            Some(id.clone()),
            Some(format!("git pull gagal untuk {domain}")),
        );
        return Err(AppError::Internal(format!(
            "git pull gagal untuk {domain}: {}",
            pull_out.stderr.trim()
        )));
    }

    let mut build_output = String::new();
    if let Some((prog, args)) = resolve_allowlisted_build(&build_cmd)? {
        let out = tokio::process::Command::new(prog)
            .args(args)
            .current_dir(&root_dir)
            .output()
            .await
            .map_err(|e| AppError::Internal(format!("Build command gagal: {e}")))?;
        build_output = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string();
        if !out.status.success() {
            let new_sha = read_git_head_sha(&root_dir, true).await;
            let log_out = format!(
                "$ git pull origin {branch}\n{}\n\n$ {build_cmd}\n{build_output}",
                pull_out.stdout.trim()
            )
            .trim()
            .to_string();
            let dur_ms = started.elapsed().as_millis() as i64;
            record_gitops_release(
                &ctx.db,
                &id,
                &new_sha,
                &prev_sha,
                &branch,
                "failed",
                &user.username,
                &build_cmd,
                &log_out,
                dur_ms,
            )
            .await;
            return Err(AppError::Internal(format!(
                "Build '{build_cmd}' gagal: {build_output}"
            )));
        }
    }

    if !health_url.is_empty() {
        panelku_core::http::validate_public_url(&health_url)
            .await
            .map_err(|e| AppError::BadRequest(format!("healthUrl tidak valid: {e}")))?;
        let (status, _) = panelku_core::http::probe_url("GET", &health_url, 5)
            .await
            .map_err(|e| AppError::BadRequest(format!("Pre-deploy health check gagal: {e}")))?;
        if !(200..400).contains(&status) {
            return Err(AppError::BadRequest(format!(
                "Pre-deploy health check mengembalikan HTTP {status}"
            )));
        }
    }

    let nginx_test = run_safe_command("nginx", &["-t"], 5000).await;
    if nginx_test.ok {
        let _ = panelku_core::distro::service_control("nginx", "reload").await;
    }

    let commit_sha = read_git_head_sha(&root_dir, true).await;
    let duration_ms = started.elapsed().as_millis() as i64;
    let log_output = build_deploy_log(
        &branch,
        pull_out.stdout.trim(),
        &build_cmd,
        &build_output,
        &health_url,
        nginx_test.ok,
    );
    record_gitops_release(
        &ctx.db,
        &id,
        &commit_sha,
        &prev_sha,
        &branch,
        "success",
        &user.username,
        &build_cmd,
        &log_output,
        duration_ms,
    )
    .await;

    let now = Utc::now().to_rfc3339();
    cfg["lastDeploy"] = json!({
        "at": now,
        "status": "success",
        "branch": branch,
        "commitSha": commit_sha,
        "durationMs": duration_ms,
    });
    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'gitops', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&key)
    .bind(cfg.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await;

    panelku_core::record_audit(
        &ctx.db,
        user.id,
        user.username,
        "gitops.deploy",
        "websites",
        Some(id.clone()),
        Some(format!("Deployed {domain} ({branch}@{commit_sha}) in {duration_ms}ms")),
    );

    Ok(ok(
        json!({
            "deployed": true,
            "websiteId": id,
            "domain": domain,
            "branch": branch,
            "commitSha": commit_sha,
            "prevCommitSha": prev_sha,
            "durationMs": duration_ms,
            "logOutput": log_output,
            "deployedAt": now,
        }),
        "Deploy GitOps berhasil dijalankan",
    ))
}

pub async fn switch_gitops_traffic(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<SwitchGitopsTrafficBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;

    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let key = format!("website_gitops_{id}");
    let mut cfg: serde_json::Value = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT value FROM settings WHERE key = ?1",
    )
    .bind(&key)
    .fetch_optional(&ctx.db)
    .await?
    .and_then(|(v,)| v)
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({}));

    let active_slot = match body
        .active_slot
        .as_deref()
        .unwrap_or_else(|| cfg.get("activeSlot").and_then(|v| v.as_str()).unwrap_or("blue"))
    {
        "green" => "green",
        "blue" => "blue",
        _ => return Err(AppError::BadRequest("activeSlot must be 'blue' or 'green'".into())),
    };
    let standby_slot = if active_slot == "blue" { "green" } else { "blue" };
    let canary_weight = body
        .canary_weight
        .unwrap_or_else(|| cfg.get("canaryWeight").and_then(|v| v.as_u64()).unwrap_or(0) as u8)
        .min(100);
    let blue_port = body
        .blue_port
        .unwrap_or_else(|| cfg.get("bluePort").and_then(|v| v.as_u64()).unwrap_or(3001) as u16);
    let green_port = body
        .green_port
        .unwrap_or_else(|| cfg.get("greenPort").and_then(|v| v.as_u64()).unwrap_or(3002) as u16);
    if blue_port < 1024 || green_port < 1024 || blue_port == green_port {
        return Err(AppError::BadRequest(
            "Blue and Green ports must be distinct ports >= 1024".into(),
        ));
    }

    let target_port = if active_slot == "blue" { blue_port } else { green_port };
    let standby_port = if active_slot == "blue" { green_port } else { blue_port };
    if body.verify_health.unwrap_or(false) {
        let probe_port = if canary_weight > 0 { standby_port } else { target_port };
        let ok_tcp = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(("127.0.0.1", probe_port)),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
        if !ok_tcp {
            return Err(AppError::BadRequest(format!(
                "Health check failed: target slot port {probe_port} is not listening on 127.0.0.1"
            )));
        }
    }

    let safe_domain: String = domain
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let active_weight = 100 - canary_weight;
    let mut upstream_lines = vec![format!("upstream panelku_bg_{safe_domain} {{")];
    if active_weight > 0 {
        upstream_lines.push(format!("    server 127.0.0.1:{target_port} weight={active_weight};"));
    }
    if canary_weight > 0 {
        upstream_lines.push(format!("    server 127.0.0.1:{standby_port} weight={canary_weight};"));
    }
    upstream_lines.push("}".to_string());
    let upstream_conf = upstream_lines.join("\n") + "\n";

    let mut nginx_reloaded = false;
    let conf_dir = std::path::Path::new("/etc/nginx/conf.d");
    if conf_dir.exists() {
        let conf_path = conf_dir.join(format!("panelku_upstream_{safe_domain}.conf"));
        let prev_conf = tokio::fs::read_to_string(&conf_path).await.ok();
        tokio::fs::write(&conf_path, &upstream_conf)
            .await
            .map_err(|e| AppError::Internal(format!("Failed writing upstream config: {e}")))?;
        let test_out = run_safe_command("nginx", &["-t"], 5000).await;
        if test_out.ok {
            let reload_out = run_safe_command("systemctl", &["reload", "nginx"], 5000).await;
            nginx_reloaded = reload_out.ok;
        } else {
            // Roll back config on nginx -t failure so traffic is never dropped
            if let Some(old) = prev_conf {
                let _ = tokio::fs::write(&conf_path, old).await;
            } else {
                let _ = tokio::fs::remove_file(&conf_path).await;
            }
            return Err(AppError::Internal(format!(
                "nginx -t failed; traffic config reverted: {}",
                test_out.stderr
            )));
        }
    }

    let now = Utc::now().to_rfc3339();
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert("activeSlot".into(), json!(active_slot));
        obj.insert("canaryWeight".into(), json!(canary_weight));
        obj.insert("bluePort".into(), json!(blue_port));
        obj.insert("greenPort".into(), json!(green_port));
        obj.insert("lastSwitchAt".into(), json!(now));
        obj.insert("updatedAt".into(), json!(now));
    }

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'gitops', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&key)
    .bind(cfg.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gitops.traffic_switch",
        "websites",
        Some(format!("{domain} -> {active_slot} (canary {canary_weight}%)")),
        None,
    );

    Ok(ok(
        json!({
            "websiteId": id,
            "domain": domain,
            "activeSlot": active_slot,
            "standbySlot": standby_slot,
            "canaryWeight": canary_weight,
            "bluePort": blue_port,
            "greenPort": green_port,
            "nginxReloaded": nginx_reloaded,
            "upstreamConf": upstream_conf,
            "switchedAt": now,
        }),
        "GitOps traffic routing updated",
    ))
}

pub async fn rollback_gitops_release(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<RollbackReleaseBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    ensure_gitops_releases_table(&ctx.db).await?;

    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT domain, root_directory, git_branch FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir, db_branch) =
        row.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let raw_sha = if let Some(sha) = body.commit_sha.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sha.to_string()
    } else if let Some(rel_id) = body.release_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let found: Option<(String,)> = sqlx::query_as(
            "SELECT commit_sha FROM gitops_releases WHERE id = ?1 AND website_id = ?2",
        )
        .bind(rel_id)
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
        found
            .map(|(s,)| s)
            .ok_or_else(|| AppError::NotFound("Release tidak ditemukan".into()))?
    } else {
        return Err(AppError::BadRequest(
            "Harap tentukan commitSha atau releaseId untuk rollback".into(),
        ));
    };

    let target_sha = validate_commit_sha(&raw_sha)?;

    let key = format!("website_gitops_{id}");
    let cfg: serde_json::Value = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT value FROM settings WHERE key = ?1",
    )
    .bind(&key)
    .fetch_optional(&ctx.db)
    .await?
    .and_then(|(v,)| v)
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({}));

    let _guard = ctx
        .locks
        .try_acquire(&format!("website_deploy:{id}"))
        .map_err(AppError::Conflict)?;

    let started = std::time::Instant::now();
    let prev_sha = read_git_head_sha(&root_dir, true).await;

    let co_out = run_safe_command(
        "git",
        &["-C", &root_dir, "checkout", "--force", &target_sha],
        20_000,
    )
    .await;
    if !co_out.ok {
        return Err(AppError::Internal(format!(
            "git checkout rollback gagal: {}",
            co_out.stderr.trim()
        )));
    }

    let build_cmd = cfg["buildCommand"].as_str().unwrap_or("").trim().to_string();
    let mut build_output = String::new();
    if let Some((prog, args)) = resolve_allowlisted_build(&build_cmd)? {
        let out = tokio::process::Command::new(prog)
            .args(args)
            .current_dir(&root_dir)
            .output()
            .await
            .map_err(|e| AppError::Internal(format!("Build rollback gagal: {e}")))?;
        build_output = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string();
        if !out.status.success() {
            return Err(AppError::Internal(format!(
                "Build saat rollback '{build_cmd}' gagal: {build_output}"
            )));
        }
    }

    let nginx_test = run_safe_command("nginx", &["-t"], 5000).await;
    if nginx_test.ok {
        let _ = panelku_core::distro::service_control("nginx", "reload").await;
    }

    let short_sha = read_git_head_sha(&root_dir, true).await;
    let duration_ms = started.elapsed().as_millis() as i64;
    let branch = cfg["branch"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&db_branch)
        .to_string();
    let mut log_output = format!(
        "$ git checkout --force {target_sha}\n{}\n{}",
        co_out.stdout.trim(),
        co_out.stderr.trim()
    )
    .trim()
    .to_string();
    if !build_cmd.is_empty() {
        log_output.push_str(&format!("\n\n$ {build_cmd}\n{build_output}"));
    }
    log_output.push_str(if nginx_test.ok {
        "\n\n$ nginx -t && reload\nOK (reloaded)"
    } else {
        "\n\n$ nginx -t\nSkipped"
    });

    record_gitops_release(
        &ctx.db,
        &id,
        &short_sha,
        &prev_sha,
        &branch,
        "rollback",
        &user.username,
        &build_cmd,
        &log_output,
        duration_ms,
    )
    .await;

    panelku_core::record_audit(
        &ctx.db,
        user.id,
        user.username,
        "gitops.rollback",
        "websites",
        Some(id.clone()),
        Some(format!("Rollback {domain} from {prev_sha} to {short_sha}")),
    );

    Ok(ok(
        json!({
            "rolledBack": true,
            "websiteId": id,
            "domain": domain,
            "commitSha": short_sha,
            "prevCommitSha": prev_sha,
            "durationMs": duration_ms,
            "logOutput": log_output,
        }),
        "Rollback release berhasil",
    ))
}

pub async fn rotate_gitops_secret(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;

    let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM websites WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    if exists.is_none() {
        return Err(AppError::NotFound("Website not found".into()));
    }

    let key = format!("website_gitops_{id}");
    let mut cfg: serde_json::Value = sqlx::query_as::<_, (Option<String>,)>(
        "SELECT value FROM settings WHERE key = ?1",
    )
    .bind(&key)
    .fetch_optional(&ctx.db)
    .await?
    .and_then(|(v,)| v)
    .and_then(|s| serde_json::from_str(&s).ok())
    .unwrap_or_else(|| json!({ "enabled": false }));

    let plain_secret = format!("gk_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let encrypted = ctx.vault.encrypt(&plain_secret)?;
    let now = Utc::now().to_rfc3339();
    cfg["encryptedSecret"] = json!(encrypted);
    cfg["updatedAt"] = json!(now);

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'gitops', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&key)
    .bind(cfg.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::record_audit(
        &ctx.db,
        user.id,
        user.username,
        "gitops.secret.rotate",
        "websites",
        Some(id.clone()),
        Some("Rotated GitOps webhook secret".into()),
    );

    Ok(ok(
        json!({
            "websiteId": id,
            "webhookSecret": plain_secret,
            "webhookEndpoint": format!("/api/gitops/webhook/{id}"),
            "rotatedAt": now,
        }),
        "Webhook secret baru dibuat. Simpan sekarang karena hanya ditampilkan sekali.",
    ))
}

pub async fn get_website_env(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<EnvRevealQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let reveal = q.reveal.unwrap_or(false);
    if reveal {
        user.require_permission("websites", "manage")?;
    }

    let exists: Option<(String, String)> =
        sqlx::query_as("SELECT domain, root_directory FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir) =
        exists.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let key = format!("website_env_{id}");
    let enc_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(&ctx.db)
            .await?;

    let entries: Vec<EnvEntryItem> = match enc_row.and_then(|(v,)| v) {
        Some(enc) if !enc.is_empty() => {
            let dec = ctx.vault.decrypt(&enc)?;
            serde_json::from_str(&dec).unwrap_or_default()
        }
        _ => Vec::new(),
    };

    let out_entries: Vec<serde_json::Value> = entries
        .into_iter()
        .map(|item| {
            let display_val = if reveal {
                item.value
            } else {
                "••••••••".to_string()
            };
            json!({
                "key": item.key,
                "value": display_val,
                "masked": !reveal,
            })
        })
        .collect();

    Ok(ok(
        json!({
            "websiteId": id,
            "domain": domain,
            "rootDirectory": root_dir,
            "revealed": reveal,
            "entries": out_entries,
        }),
        "Environment variables diambil",
    ))
}

pub async fn save_website_env(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<SaveWebsiteEnvBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;

    let exists: Option<(String, String)> =
        sqlx::query_as("SELECT domain, root_directory FROM websites WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, root_dir) =
        exists.ok_or_else(|| AppError::NotFound("Website not found".into()))?;

    let mut clean_entries: Vec<EnvEntryItem> = Vec::with_capacity(body.entries.len());
    for entry in body.entries {
        let k = entry.key.trim().to_string();
        validate_env_key(&k)?;
        clean_entries.push(EnvEntryItem {
            key: k,
            value: entry.value,
        });
    }

    let plain_json = serde_json::to_string(&clean_entries)
        .map_err(|e| AppError::Internal(format!("Gagal serialize env: {e}")))?;
    let encrypted = ctx.vault.encrypt(&plain_json)?;
    let key = format!("website_env_{id}");
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'secret', 'gitops_env', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&key)
    .bind(&encrypted)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let mut synced_file = false;
    if body.sync_to_file.unwrap_or(false) && !root_dir.trim().is_empty() {
        let dir_path = std::path::Path::new(&root_dir);
        if dir_path.is_dir() {
            let env_path = dir_path.join(".env");
            let mut content = String::new();
            for entry in &clean_entries {
                let escaped = entry
                    .value
                    .replace('\\', "\\\\")
                    .replace('\n', "\\n")
                    .replace('"', "\\\"");
                content.push_str(&format!("{}=\"{}\"\n", entry.key, escaped));
            }
            tokio::fs::write(&env_path, content.as_bytes())
                .await
                .map_err(|e| AppError::Internal(format!("Gagal menulis file .env: {e}")))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&env_path) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o600);
                    let _ = std::fs::set_permissions(&env_path, perms);
                }
            }
            synced_file = true;
        }
    }

    panelku_core::record_audit(
        &ctx.db,
        user.id,
        user.username,
        "gitops.env.save",
        "websites",
        Some(id.clone()),
        Some(format!(
            "Saved {} encrypted env vars for {domain} (syncedToFile={synced_file})",
            clean_entries.len()
        )),
    );

    Ok(ok(
        json!({
            "saved": true,
            "websiteId": id,
            "count": clean_entries.len(),
            "syncedToFile": synced_file,
            "updatedAt": now,
        }),
        "Encrypted environment variables berhasil disimpan",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_commit_sha_accepts_hex_and_rejects_injection() {
        assert_eq!(validate_commit_sha("abc1234").expect("short sha"), "abc1234");
        assert_eq!(
            validate_commit_sha("ABCDEF1234567890abcdef1234567890abcdef12").expect("full sha"),
            "abcdef1234567890abcdef1234567890abcdef12"
        );
        assert!(validate_commit_sha("abc12").is_err());
        assert!(validate_commit_sha("abc1234; rm -rf /").is_err());
        assert!(validate_commit_sha("not-hex-sha").is_err());
    }

    #[test]
    fn validate_env_key_enforces_posix_identifier() {
        assert!(validate_env_key("DATABASE_URL").is_ok());
        assert!(validate_env_key("_PRIVATE_KEY_2").is_ok());
        assert!(validate_env_key("").is_err());
        assert!(validate_env_key("2FAST").is_err());
        assert!(validate_env_key("BAD-KEY").is_err());
        assert!(validate_env_key("KEY=VALUE").is_err());
    }
}
