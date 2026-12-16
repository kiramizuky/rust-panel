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
    let svc = run_safe_command("systemctl", &["is-active", "caddy"], 4000).await;
    Ok(ok(
        json!({
            "installed": ver.ok,
            "version": ver.stdout.trim(),
            "running": svc.ok && svc.stdout.trim() == "active",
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
    let out = run_safe_command("systemctl", &[&body.action, "caddy"], 15000).await;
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
    Ok(ok(json!({ "content": content }), "Caddyfile retrieved"))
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
    let path = format!("/etc/caddy/sites-enabled/{domain}.caddy");
    let content = tokio::fs::read_to_string(&path).await.unwrap_or_default();
    Ok(ok(json!({ "domain": domain, "config": content }), "Caddy site retrieved"))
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

#[derive(Deserialize)]
pub struct CaddySiteBody {
    pub domain: String,
    pub upstream: Option<String>,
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
    Ok(ok(
        json!({ "formatted": if out.ok { out.stdout } else { body.content } }),
        "Caddyfile formatted",
    ))
}

pub async fn list_sites(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let mut sites = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir("/etc/caddy/sites-enabled").await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            let content = tokio::fs::read_to_string(entry.path()).await.unwrap_or_default();
            sites.push(json!({ "domain": name.trim_end_matches(".caddy"), "config": content }));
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
    if domain.is_empty() || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err(AppError::BadRequest("Invalid domain".into()));
    }
    let upstream = body.upstream.as_deref().unwrap_or("127.0.0.1:8080");
    let dir = "/etc/caddy/sites-enabled";
    tokio::fs::create_dir_all(dir).await.map_err(|e| AppError::Internal(e.to_string()))?;
    let conf = format!("{domain} {{\n    reverse_proxy {upstream}\n}}\n");
    tokio::fs::write(format!("{dir}/{domain}.caddy"), conf.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = run_safe_command("systemctl", &["reload", "caddy"], 5000).await;
    Ok(ok(json!({ "domain": domain }), "Caddy site added"))
}

pub async fn delete_site(
    user: AuthUser,
    axum::extract::Path(domain): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "delete")?;
    if domain.contains('/') || domain.contains("..") {
        return Err(AppError::BadRequest("Invalid domain".into()));
    }
    let _ = tokio::fs::remove_file(format!("/etc/caddy/sites-enabled/{domain}.caddy")).await;
    let _ = run_safe_command("systemctl", &["reload", "caddy"], 5000).await;
    Ok(ok(json!({ "domain": domain, "deleted": true }), "Caddy site deleted"))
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

pub async fn get_logs(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "read")?;
    let out = run_safe_command("journalctl", &["-u", "caddy", "-n", "150", "--no-pager"], 5000).await;
    Ok(ok(json!({ "logs": out.stdout }), "Caddy logs retrieved"))
}
