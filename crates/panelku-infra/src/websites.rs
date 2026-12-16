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
