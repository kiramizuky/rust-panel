use axum::extract::State;
use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::Deserialize;
use serde_json::json;

use crate::router::InfraCtx;

#[derive(Deserialize)]
pub struct ServiceActionRequest {
    pub action: String,
}

#[derive(Deserialize)]
pub struct SaveCaddyfileRequest {
    pub content: String,
}

pub async fn get_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let ver = run_safe_command("caddy", &["version"], 4000).await;
    let which = run_safe_command("which", &["caddy"], 2000).await;
    let (_unit, running, _state) = panelku_core::distro::service_is_active("caddy").await;
    let binary = if which.ok {
        which.stdout.trim().to_string()
    } else {
        String::new()
    };
    let pid_out = run_safe_command("pgrep", &["-xo", "caddy"], 2000).await;
    let pid: Option<u32> = pid_out.stdout.trim().parse().ok();
    let mut listening_ports: Vec<String> = Vec::new();
    let ss_out = run_safe_command("ss", &["-tlnp"], 3000).await;
    if ss_out.ok {
        for line in ss_out.stdout.lines() {
            if line.contains("\"caddy\"") {
                if let Some(addr) = line.split_whitespace().nth(3) {
                    if let Some(port) = addr.rsplit(':').next() {
                        if !listening_ports.iter().any(|p| p == port) {
                            listening_ports.push(port.to_string());
                        }
                    }
                }
            }
        }
    }
    let mut loaded_sites = 0usize;
    if let Ok(mut rd) = tokio::fs::read_dir("/etc/caddy/sites-enabled").await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            if entry.file_name().to_string_lossy().ends_with(".caddy") {
                loaded_sites += 1;
            }
        }
    }
    let admin_api = panelku_core::http::probe_url("GET", "http://127.0.0.1:2019/config/", 2)
        .await
        .is_ok();
    let version = ver.stdout.trim().to_string();
    let installed = ver.ok || !binary.is_empty();
    Ok(ok(
        json!({
            "installed": installed,
            "version": version,
            "running": running,
            "status": {
                "installed": installed,
                "version": version,
                "running": running,
                "binary": binary,
                "pid": pid,
                "listeningPorts": listening_ports,
                "loadedSites": loaded_sites,
                "adminApiAvailable": admin_api,
                "modules": [],
            }
        }),
        "Caddy status retrieved",
    ))
}

pub async fn service_action(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ServiceActionRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "execute")?;
    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "reload") {
        return Err(AppError::BadRequest("Invalid action".into()));
    }
    let _guard = ctx.locks.try_acquire("caddy:service").map_err(AppError::Conflict)?;
    let out = panelku_core::distro::service_control("caddy", &body.action).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({}), format!("Caddy {}ed", body.action)))
}

pub async fn get_caddyfile(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let content = tokio::fs::read_to_string("/etc/caddy/Caddyfile")
        .await
        .unwrap_or_default();
    Ok(ok(
        json!({
            "content": content,
            "caddyfile": {
                "path": "/etc/caddy/Caddyfile",
                "content": content,
            }
        }),
        "Caddyfile retrieved",
    ))
}

pub async fn validate_caddyfile(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let out = run_safe_command("caddy", &["validate", "--config", "/etc/caddy/Caddyfile"], 8000).await;
    Ok(ok(
        json!({ "valid": out.ok, "output": format!("{}\n{}", out.stdout, out.stderr).trim() }),
        if out.ok { "Caddyfile valid" } else { "Caddyfile has errors" },
    ))
}

pub async fn get_site(
    user: AuthUser,
    axum::extract::Path(domain): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    if domain.contains('/') || domain.contains("..") {
        return Err(AppError::BadRequest("Invalid domain".into()));
    }
    let stem = domain.trim_end_matches(".caddy");
    let path = format!("/etc/caddy/sites-enabled/{stem}.caddy");
    let content = tokio::fs::read_to_string(&path).await.unwrap_or_default();
    Ok(ok(
        json!({
            "domain": stem,
            "config": content,
            "site": {
                "name": stem,
                "domain": stem,
                "content": content,
            }
        }),
        "Caddy site retrieved",
    ))
}

pub async fn save_caddyfile(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<SaveCaddyfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "update")?;
    let _guard = ctx.locks.try_acquire("caddy:service").map_err(AppError::Conflict)?;
    let proc = ctx.processes.create(
        "Apply Caddyfile Configuration",
        "Validating syntax and reloading Caddy",
        vec!["Write Caddyfile".into(), "Validate & reload Caddy".into()],
    );
    let prev = tokio::fs::read_to_string("/etc/caddy/Caddyfile").await.ok();
    proc.start_step(0, "Writing /etc/caddy/Caddyfile...");
    tokio::fs::write("/etc/caddy/Caddyfile", body.content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    proc.complete_step(0, "Written");
    proc.start_step(1, "Validating Caddyfile...");
    let val = run_safe_command("caddy", &["validate", "--config", "/etc/caddy/Caddyfile"], 10000).await;
    if val.ok {
        let api_reload = panelku_core::http::post_text(
            "http://127.0.0.1:2019/load",
            "text/caddyfile",
            body.content,
            5,
        )
        .await;
        let used_api = matches!(api_reload, Ok((status, _)) if (200..300).contains(&status));
        if !used_api {
            let _ = panelku_core::distro::service_control("caddy", "reload").await;
        }
        proc.complete_step(
            1,
            if used_api {
                "Live-reloaded via Admin API"
            } else {
                "Reloaded via service"
            },
        );
        proc.finish("Caddyfile applied & reloaded.");
        Ok(ok(
            json!({ "processId": proc.id(), "liveReloadApi": used_api }),
            "Caddyfile saved & reloaded",
        ))
    } else {
        if let Some(old) = prev {
            let _ = tokio::fs::write("/etc/caddy/Caddyfile", old.as_bytes()).await;
        }
        proc.fail(&val.stderr);
        Err(AppError::BadRequest(val.stderr))
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CaddySiteBody {
    pub domain: String,
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub site_type: Option<String>,
    pub upstream: Option<String>,
    pub root_dir: Option<String>,
    pub port: Option<serde_json::Value>,
    pub php_socket: Option<String>,
    pub redirect_target: Option<String>,
    pub redirect_code: Option<serde_json::Value>,
    pub basic_auth_user: Option<String>,
    pub basic_auth_pass: Option<String>,
}

pub async fn install_caddy(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let guard = ctx.locks.try_acquire_owned("caddy:install").map_err(AppError::Conflict)?;
    let install_cmd = panelku_core::distro::pkg_install_cmd("caddy").await;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Caddy Server",
            "bash",
            vec!["-c".into(), install_cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Caddy installation started"))
}

pub async fn uninstall_caddy(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "manage")?;
    let guard = ctx.locks.try_acquire_owned("caddy:install").map_err(AppError::Conflict)?;
    let rm_cmd = panelku_core::distro::pkg_remove_cmd("caddy").await;
    let process_id = ctx
        .processes
        .spawn_command(
            "Uninstall Caddy Server",
            "bash",
            vec![
                "-c".into(),
                format!("systemctl stop caddy 2>/dev/null || rc-service caddy stop 2>/dev/null || true; {rm_cmd}"),
            ],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Caddy uninstall started"))
}

pub async fn format_caddyfile(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<SaveCaddyfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let tmp_dir = ctx.storage_dir.join("tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmp = tmp_dir.join(format!("caddyfile-{}.fmt", uuid::Uuid::new_v4()));
    tokio::fs::write(&tmp, body.content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    let tmp_str = tmp.to_string_lossy().into_owned();
    let out = run_safe_command("caddy", &["fmt", &tmp_str], 5000).await;
    let _ = tokio::fs::remove_file(&tmp).await;
    let formatted = if out.ok { out.stdout } else { body.content };
    Ok(ok(
        json!({ "formatted": formatted, "content": formatted }),
        "Caddyfile formatted",
    ))
}

pub async fn list_sites(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let mut sites = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir("/etc/caddy/sites-enabled").await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            let stem = name.trim_end_matches(".caddy").to_string();
            let content = tokio::fs::read_to_string(entry.path()).await.unwrap_or_default();
            let domain = content
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .and_then(|l| l.strip_suffix('{'))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| stem.clone());
            let mut site_type = "static".to_string();
            let mut proxy_target = String::new();
            let mut root_dir = String::new();
            for line in content.lines().map(str::trim) {
                if let Some(rest) = line.strip_prefix("reverse_proxy ") {
                    site_type = "proxy".to_string();
                    proxy_target = rest.trim().to_string();
                } else if line.starts_with("php_fastcgi ") {
                    site_type = "php".to_string();
                } else if let Some(rest) = line.strip_prefix("redir ") {
                    site_type = "redirect".to_string();
                    proxy_target = rest.trim().to_string();
                } else if let Some(rest) = line.strip_prefix("root ") {
                    let cleaned = rest.trim_start_matches("* ").trim();
                    root_dir = cleaned.to_string();
                } else if line.contains("file_server browse") && site_type == "static" {
                    site_type = "file-server".to_string();
                }
            }
            sites.push(json!({
                "name": stem,
                "domain": domain,
                "type": site_type,
                "proxyTarget": proxy_target,
                "rootDir": root_dir,
                "config": content
            }));
        }
    }
    Ok(ok(json!({ "sites": sites }), "Caddy sites retrieved"))
}

pub async fn add_site(
    user: AuthUser,
    axum::Json(body): axum::Json<CaddySiteBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "create")?;
    let domain = body.domain.trim().to_lowercase();
    let domain_check = domain.strip_prefix("*.").unwrap_or(&domain);
    if domain_check.is_empty()
        || !domain_check
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
    {
        return Err(AppError::BadRequest("Invalid domain".into()));
    }
    let file_stem = body
        .name
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| domain.replace("*.", "wildcard-").replace(':', "-"));
    if file_stem.contains('/') || file_stem.contains("..") {
        return Err(AppError::BadRequest("Invalid site name".into()));
    }

    let site_type = body
        .site_type
        .as_deref()
        .unwrap_or("proxy")
        .trim()
        .to_lowercase();
    let port_val = body.port.as_ref().and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
    });
    let validate_caddy_token = |val: &str, field: &str| -> Result<(), AppError> {
        if val
            .chars()
            .any(|c| matches!(c, '\r' | '\n' | '{' | '}' | ';' | '\0'))
        {
            return Err(AppError::BadRequest(format!(
                "Invalid characters in Caddy field '{field}'"
            )));
        }
        Ok(())
    };
    let root_dir = body
        .root_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("/var/www/html");
    validate_caddy_token(root_dir, "rootDir")?;
    let mut directives = Vec::new();
    match site_type.as_str() {
        "static" => {
            directives.push(format!("    root * {root_dir}"));
            directives.push("    file_server".to_string());
        }
        "file-server" => {
            directives.push(format!("    root * {root_dir}"));
            directives.push("    file_server browse".to_string());
        }
        "php" => {
            let sock = body
                .php_socket
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unix//run/php/php8.2-fpm.sock");
            validate_caddy_token(sock, "phpSocket")?;
            directives.push(format!("    root * {root_dir}"));
            directives.push(format!("    php_fastcgi {sock}"));
            directives.push("    file_server".to_string());
        }
        "redirect" => {
            let target = body
                .redirect_target
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("https://example.com");
            validate_caddy_token(target, "redirectTarget")?;
            let code = body
                .redirect_code
                .as_ref()
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
                })
                .unwrap_or(301);
            directives.push(format!("    redir {target} {code}"));
        }
        _ => {
            let upstream = body
                .upstream
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("127.0.0.1:{}", port_val.unwrap_or(8080)));
            validate_caddy_token(&upstream, "upstream")?;
            directives.push(format!("    reverse_proxy {upstream}"));
        }
    }
    if let (Some(u), Some(p)) = (
        body.basic_auth_user.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        body.basic_auth_pass.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        validate_caddy_token(u, "basicAuthUser")?;
        validate_caddy_token(p, "basicAuthPass")?;
        directives.push(format!("    basicauth /* {{\n        {u} {p}\n    }}"));
    }

    let dir = "/etc/caddy/sites-enabled";
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let conf = format!("{domain} {{\n{}\n}}\n", directives.join("\n"));
    tokio::fs::write(format!("{dir}/{file_stem}.caddy"), conf.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = panelku_core::distro::service_control("caddy", "reload").await;
    Ok(ok(json!({ "name": file_stem, "domain": domain }), "Caddy site added"))
}

pub async fn delete_site(
    user: AuthUser,
    axum::extract::Path(domain): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "delete")?;
    if domain.contains('/') || domain.contains("..") {
        return Err(AppError::BadRequest("Invalid domain".into()));
    }
    let stem = domain.trim_end_matches(".caddy");
    let _ = tokio::fs::remove_file(format!("/etc/caddy/sites-enabled/{stem}.caddy")).await;
    let _ = panelku_core::distro::service_control("caddy", "reload").await;
    Ok(ok(json!({ "domain": stem, "deleted": true }), "Caddy site deleted"))
}

pub async fn list_certificates(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let roots = [
        "/var/lib/caddy/.local/share/caddy/certificates",
        "/root/.local/share/caddy/certificates",
        "/etc/caddy/certificates",
    ];
    let mut certs = Vec::new();
    let mut stack: Vec<std::path::PathBuf> = roots
        .iter()
        .map(std::path::PathBuf::from)
        .filter(|p| p.exists())
        .collect();
    while let Some(dir) = stack.pop() {
        let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
            continue;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
            if ext != "crt" && ext != "pem" {
                continue;
            }
            let path_str = p.to_string_lossy().to_string();
            let out = run_safe_command(
                "openssl",
                &["x509", "-noout", "-subject", "-issuer", "-dates", "-in", &path_str],
                2000,
            )
            .await;
            if !out.ok {
                continue;
            }
            let mut subject = String::new();
            let mut issuer = String::new();
            let mut not_before = String::new();
            let mut not_after = String::new();
            for line in out.stdout.lines() {
                if let Some(v) = line.strip_prefix("subject=") {
                    subject = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("issuer=") {
                    issuer = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("notBefore=") {
                    not_before = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("notAfter=") {
                    not_after = v.trim().to_string();
                }
            }
            let domain = p
                .parent()
                .and_then(|d| d.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_string();
            certs.push(json!({
                "domain": domain,
                "path": path_str,
                "subject": subject,
                "issuer": issuer,
                "validFrom": not_before,
                "validTo": not_after,
            }));
        }
    }
    Ok(ok(json!({ "certificates": certs }), "Caddy certificates retrieved"))
}

#[derive(Deserialize)]
pub struct CaddyLogsQuery {
    #[serde(rename = "type")]
    pub log_type: Option<String>,
    pub lines: Option<usize>,
}

pub async fn get_logs(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<CaddyLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let max_lines = q.lines.unwrap_or(150).clamp(10, 1000);
    let max_lines_str = max_lines.to_string();
    let kind = q.log_type.as_deref().unwrap_or("system");
    let out = if kind == "error" {
        run_safe_command(
            "journalctl",
            &["-u", "caddy", "-p", "err", "-n", &max_lines_str, "--no-pager"],
            5000,
        )
        .await
    } else {
        run_safe_command(
            "journalctl",
            &["-u", "caddy", "-n", &max_lines_str, "--no-pager"],
            5000,
        )
        .await
    };
    let lines: Vec<String> = out.stdout.lines().map(str::to_string).collect();
    Ok(ok(
        json!({
            "logFile": "journalctl -u caddy",
            "lines": lines,
            "logs": out.stdout
        }),
        "Caddy logs retrieved",
    ))
}
