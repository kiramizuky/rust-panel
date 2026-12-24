use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::InfraCtx;

#[derive(Deserialize)]
pub struct ApacheActionBody {
    pub action: String,
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;

    let has_apache2 = run_safe_command("which", &["apache2"], 3000).await.ok;
    let has_httpd = run_safe_command("which", &["httpd"], 3000).await.ok;
    let installed = has_apache2 || has_httpd;

    if !installed {
        return Ok(ok(
            json!({
                "installed": false,
                "running": false,
                "status": { "installed": false, "running": false }
            }),
            "Apache tidak terpasang",
        ));
    }

    let (_unit, running, _state) = panelku_core::distro::service_is_active("apache").await;
    let bin = if has_apache2 { "apache2" } else { "httpd" };
    let which = run_safe_command("which", &[bin], 2000).await;
    let binary = if which.ok {
        which.stdout.trim().to_string()
    } else {
        String::new()
    };
    let ver = run_safe_command(bin, &["-v"], 3000).await;
    let version = ver.stdout.lines().next().unwrap_or("").trim().to_string();
    let pid_out = run_safe_command("pgrep", &["-xo", bin], 2000).await;
    let pid: Option<u32> = pid_out.stdout.trim().parse().ok();
    let mut listening_ports: Vec<String> = Vec::new();
    let ss_out = run_safe_command("ss", &["-tlnp"], 3000).await;
    if ss_out.ok {
        for line in ss_out.stdout.lines() {
            if line.contains("\"apache2\"") || line.contains("\"httpd\"") {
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
    let ctl = if run_safe_command("which", &["apachectl"], 1500).await.ok {
        "apachectl"
    } else {
        bin
    };
    let mods_out = run_safe_command(ctl, &["-M"], 3000).await;
    let loaded_modules_count = mods_out
        .stdout
        .lines()
        .filter(|l| l.contains("_module"))
        .count();

    Ok(ok(
        json!({
            "installed": true,
            "running": running,
            "version": version,
            "status": {
                "installed": true,
                "running": running,
                "version": version,
                "binary": binary,
                "service": _unit,
                "pid": pid,
                "listeningPorts": listening_ports,
                "loadedModulesCount": loaded_modules_count,
            }
        }),
        "Status Apache berhasil diambil",
    ))
}

pub async fn service_action(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<ApacheActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;

    if !matches!(body.action.as_str(), "start" | "stop" | "restart" | "reload") {
        return Err(AppError::BadRequest("Aksi Apache tidak valid".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire("apache_service")
        .map_err(AppError::Conflict)?;

    let out = panelku_core::distro::service_control("apache", &body.action).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal {} Apache: {}",
            body.action, out.stderr
        )));
    }

    Ok(ok(
        json!({ "action": body.action, "status": "ok" }),
        format!("Apache berhasil di-{}", body.action),
    ))
}

pub async fn test_config(
    user: AuthUser,
    State(_ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;

    let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
        "apachectl"
    } else {
        "httpd"
    };
    let out = run_safe_command(bin, &["-t"], 10_000).await;
    Ok(ok(
        json!({
            "valid": out.ok,
            "stdout": out.stdout,
            "stderr": out.stderr,
            "output": format!("{}\n{}", out.stdout, out.stderr).trim().to_string(),
        }),
        if out.ok {
            "Konfigurasi Apache valid"
        } else {
            "Konfigurasi Apache memiliki error"
        },
    ))
}

pub async fn install_apache(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let guard = ctx
        .locks
        .try_acquire_owned("apache:install")
        .map_err(AppError::Conflict)?;
    let install_cmd = panelku_core::distro::pkg_install_cmd("apache").await;
    let process_id = ctx
        .processes
        .spawn_command(
            "Install Apache",
            "bash",
            vec!["-c".into(), install_cmd],
            Some(guard),
        )
        .await;
    Ok(ok(json!({ "processId": process_id }), "Apache installation started"))
}

fn sanitize_name(name: &str) -> Result<String, AppError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(AppError::BadRequest("Invalid name".into()));
    }
    Ok(trimmed.to_string())
}

pub async fn list_vhosts(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let mut vhosts = Vec::new();
    let (avail_str, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    let avail_dir = std::path::Path::new(avail_str);
    let enabled_dir = enabled_opt.map(std::path::Path::new);
    if let Ok(mut rd) = tokio::fs::read_dir(avail_dir).await {
        while let Ok(Some(entry)) = rd.next_entry().await {
            let fname = entry.file_name().to_string_lossy().into_owned();
            let is_disabled = fname.ends_with(".conf.disabled");
            if !fname.ends_with(".conf") && !is_disabled {
                continue;
            }
            let display_name = fname.trim_end_matches(".disabled").to_string();
            let enabled = match enabled_dir {
                Some(ed) => ed.join(&display_name).exists(),
                None => !is_disabled,
            };
            let content = tokio::fs::read_to_string(entry.path()).await.unwrap_or_default();
            let server_name = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("ServerName "))
                .unwrap_or(display_name.trim_end_matches(".conf"))
                .trim()
                .to_string();
            let doc_root = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("DocumentRoot "))
                .unwrap_or("/var/www/html")
                .trim()
                .to_string();
            let aliases: Vec<String> = content
                .lines()
                .filter_map(|l| l.trim().strip_prefix("ServerAlias "))
                .flat_map(|rest| rest.split_whitespace().map(str::to_string))
                .collect();
            let is_ssl = content.contains(":443>") || content.contains("SSLEngine on");
            let is_php = content.contains(".php") || content.contains("php-fpm");
            let proxy_target = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("ProxyPass "))
                .and_then(|rest| rest.split_whitespace().nth(1))
                .map(str::to_string)
                .unwrap_or_default();
            vhosts.push(json!({
                "name": display_name,
                "enabled": enabled,
                "serverName": server_name,
                "aliases": aliases,
                "rootDirectory": doc_root,
                "documentRoot": doc_root,
                "ssl": is_ssl,
                "php": is_php,
                "proxyTarget": proxy_target,
                "port": if is_ssl { 443 } else { 80 },
            }));
        }
    }
    Ok(ok(json!({ "vhosts": vhosts }), "Apache vhosts retrieved"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVhostBody {
    pub server_name: String,
    pub aliases: Option<serde_json::Value>,
    #[serde(rename = "type")]
    pub site_type: Option<String>,
    pub root_directory: Option<String>,
    pub port: Option<serde_json::Value>,
    pub php_version: Option<String>,
    pub ssl_cert: Option<String>,
    pub ssl_key: Option<String>,
}

fn resolve_vhost_filename(avail_dir: &str, safe: &str) -> String {
    if safe.ends_with(".conf") {
        return safe.to_string();
    }
    let exact = format!("{avail_dir}/{safe}");
    let exact_dis = format!("{avail_dir}/{safe}.disabled");
    if std::path::Path::new(&exact).exists() || std::path::Path::new(&exact_dis).exists() {
        safe.to_string()
    } else {
        format!("{safe}.conf")
    }
}

pub async fn create_vhost(
    user: AuthUser,
    Json(body): Json<CreateVhostBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let domain = sanitize_name(&body.server_name)?;
    let site_type = body
        .site_type
        .as_deref()
        .unwrap_or("static")
        .trim()
        .to_lowercase();
    let backend_port = body
        .port
        .as_ref()
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
        })
        .unwrap_or(if site_type == "proxy" { 3000 } else { 80 });
    let sanitize_apache_val = |raw: &str, label: &str| -> Result<String, AppError> {
        let s = raw.trim();
        if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0' | '<' | '>')) {
            return Err(AppError::BadRequest(format!(
                "Invalid characters in Apache {label}"
            )));
        }
        Ok(s.to_string())
    };
    let root = sanitize_apache_val(
        body.root_directory
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("/var/www/html"),
        "rootDirectory",
    )?;
    let aliases_vec: Vec<String> = match &body.aliases {
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::trim))
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_apache_val(s, "alias"))
            .collect::<Result<Vec<_>, _>>()?,
        Some(serde_json::Value::String(s)) => s
            .split(|c: char| c == ',' || c.is_whitespace())
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(|p| sanitize_apache_val(p, "alias"))
            .collect::<Result<Vec<_>, _>>()?,
        _ => Vec::new(),
    };
    let alias_line = if aliases_vec.is_empty() {
        String::new()
    } else {
        format!("    ServerAlias {}\n", aliases_vec.join(" "))
    };
    let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    let log_dir_var = if std::path::Path::new("/var/log/apache2").exists() {
        "${APACHE_LOG_DIR}"
    } else {
        "/var/log/httpd"
    };
    let conf = match site_type.as_str() {
        "proxy" => format!(
            "<VirtualHost *:80>\n    ServerName {domain}\n{alias_line}    ProxyPreserveHost On\n    ProxyPass / http://127.0.0.1:{backend_port}/\n    ProxyPassReverse / http://127.0.0.1:{backend_port}/\n    ErrorLog {log_dir_var}/{domain}-error.log\n    CustomLog {log_dir_var}/{domain}-access.log combined\n</VirtualHost>\n"
        ),
        "php" => {
            let php_ver = sanitize_apache_val(
                body.php_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("8.2"),
                "phpVersion",
            )?;
            format!(
                "<VirtualHost *:80>\n    ServerName {domain}\n{alias_line}    DocumentRoot {root}\n    <Directory {root}>\n        AllowOverride All\n        Require all granted\n    </Directory>\n    <FilesMatch \\.php$>\n        SetHandler \"proxy:unix:/run/php/php{php_ver}-fpm.sock|fcgi://localhost\"\n    </FilesMatch>\n    ErrorLog {log_dir_var}/{domain}-error.log\n    CustomLog {log_dir_var}/{domain}-access.log combined\n</VirtualHost>\n"
            )
        }
        "ssl" => {
            let cert = sanitize_apache_val(
                body.ssl_cert
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/etc/ssl/certs/ssl-cert-snakeoil.pem"),
                "sslCert",
            )?;
            let key = sanitize_apache_val(
                body.ssl_key
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("/etc/ssl/private/ssl-cert-snakeoil.key"),
                "sslKey",
            )?;
            format!(
                "<VirtualHost *:443>\n    ServerName {domain}\n{alias_line}    DocumentRoot {root}\n    SSLEngine on\n    SSLCertificateFile {cert}\n    SSLCertificateKeyFile {key}\n    ErrorLog {log_dir_var}/{domain}-error.log\n    CustomLog {log_dir_var}/{domain}-access.log combined\n</VirtualHost>\n"
            )
        }
        _ => format!(
            "<VirtualHost *:{backend_port}>\n    ServerName {domain}\n{alias_line}    DocumentRoot {root}\n    ErrorLog {log_dir_var}/{domain}-error.log\n    CustomLog {log_dir_var}/{domain}-access.log combined\n</VirtualHost>\n"
        ),
    };
    let fname = format!("{domain}.conf");
    let path = format!("{avail_dir}/{fname}");
    tokio::fs::create_dir_all(avail_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to prepare vhost dir: {e}")))?;
    tokio::fs::write(&path, conf)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write vhost: {e}")))?;
    if enabled_opt.is_some() {
        let _ = run_safe_command("a2ensite", &[&fname], 5000).await;
    }
    let test_out = run_safe_command("apachectl", &["-t"], 5000).await;
    if !test_out.ok {
        if enabled_opt.is_some() {
            let _ = run_safe_command("a2dissite", &[&fname], 5000).await;
        }
        let _ = tokio::fs::remove_file(&path).await;
        return Err(AppError::BadRequest(format!(
            "Apache config syntax check failed: {}",
            test_out.stderr.trim()
        )));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": fname }), "Apache vhost created"))
}

pub async fn get_vhost(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let safe_raw = sanitize_name(&name)?;
    let (avail_dir, _, _) = panelku_core::distro::apache_vhost_dir();
    let safe = resolve_vhost_filename(avail_dir, &safe_raw);
    let path = format!("{avail_dir}/{safe}");
    let disabled_path = format!("{avail_dir}/{safe}.disabled");
    let content = match tokio::fs::read_to_string(&path).await {
        Ok(c) => c,
        Err(_) => tokio::fs::read_to_string(&disabled_path)
            .await
            .map_err(|_| AppError::NotFound("Vhost config not found".into()))?,
    };
    Ok(ok(json!({ "vhost": { "name": safe, "content": content } }), "Apache vhost retrieved"))
}

pub async fn delete_vhost(
    user: AuthUser,
    axum::extract::Path(name): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe_raw = sanitize_name(&name)?;
    let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    let safe = resolve_vhost_filename(avail_dir, &safe_raw);
    if enabled_opt.is_some() {
        let _ = run_safe_command("a2dissite", &[&safe], 5000).await;
    }
    let _ = tokio::fs::remove_file(format!("{avail_dir}/{safe}")).await;
    let _ = tokio::fs::remove_file(format!("{avail_dir}/{safe}.disabled")).await;
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "deleted": true }), "Apache vhost deleted"))
}

#[derive(Deserialize)]
pub struct ToggleVhostBody {
    pub name: String,
    pub enable: bool,
}

pub async fn toggle_vhost(
    user: AuthUser,
    Json(body): Json<ToggleVhostBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe_raw = sanitize_name(&body.name)?;
    let (avail_dir, enabled_opt, _) = panelku_core::distro::apache_vhost_dir();
    let safe = resolve_vhost_filename(avail_dir, &safe_raw);
    if enabled_opt.is_some() {
        let cmd = if body.enable { "a2ensite" } else { "a2dissite" };
        let out = run_safe_command(cmd, &[&safe], 5000).await;
        if !out.ok {
            return Err(AppError::Internal(out.stderr));
        }
    } else {
        let active_path = format!("{avail_dir}/{safe}");
        let disabled_path = format!("{avail_dir}/{safe}.disabled");
        let (from, to) = if body.enable {
            (&disabled_path, &active_path)
        } else {
            (&active_path, &disabled_path)
        };
        if std::path::Path::new(from).exists() {
            tokio::fs::rename(from, to)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": safe, "enabled": body.enable }), "Apache vhost toggled"))
}

pub async fn list_modules(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let mut enabled = Vec::new();
    let mut available = Vec::new();
    if std::path::Path::new("/etc/apache2/mods-available").exists() {
        if let Ok(mut rd) = tokio::fs::read_dir("/etc/apache2/mods-enabled").await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(base) = n.strip_suffix(".load") {
                    enabled.push(base.to_string());
                }
            }
        }
        if let Ok(mut rd) = tokio::fs::read_dir("/etc/apache2/mods-available").await {
            while let Ok(Some(e)) = rd.next_entry().await {
                let n = e.file_name().to_string_lossy().into_owned();
                if let Some(base) = n.strip_suffix(".load") {
                    available.push(base.to_string());
                }
            }
        }
    } else {
        let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
            "apachectl"
        } else {
            "httpd"
        };
        let out = run_safe_command(bin, &["-M"], 5000).await;
        for line in out.stdout.lines() {
            if let Some(m) = line.trim().strip_suffix("_module (shared)").or_else(|| line.trim().strip_suffix("_module (static)")) {
                let name = m.trim().to_string();
                enabled.push(name.clone());
                available.push(name);
            }
        }
    }
    enabled.sort();
    available.sort();
    Ok(ok(
        json!({ "modules": { "enabled": enabled, "available": available } }),
        "Apache modules retrieved",
    ))
}

#[derive(Deserialize)]
pub struct ModuleActionBody {
    pub name: String,
}

pub async fn enable_module(
    user: AuthUser,
    Json(body): Json<ModuleActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&body.name)?;
    if !run_safe_command("which", &["a2enmod"], 1500).await.ok {
        return Err(AppError::BadRequest(
            "a2enmod hanya tersedia pada distro berbasis Debian/Ubuntu; edit LoadModule pada httpd.conf.d untuk distro lain.".into(),
        ));
    }
    let out = run_safe_command("a2enmod", &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": safe, "enabled": true }), "Module enabled"))
}

pub async fn disable_module(
    user: AuthUser,
    Json(body): Json<ModuleActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let safe = sanitize_name(&body.name)?;
    if !run_safe_command("which", &["a2dismod"], 1500).await.ok {
        return Err(AppError::BadRequest(
            "a2dismod hanya tersedia pada distro berbasis Debian/Ubuntu; edit LoadModule pada httpd.conf.d untuk distro lain.".into(),
        ));
    }
    let out = run_safe_command("a2dismod", &[&safe], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "name": safe, "enabled": false }), "Module disabled"))
}

pub async fn get_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let (_, _, path) = panelku_core::distro::apache_vhost_dir();
    let content = tokio::fs::read_to_string(path).await.unwrap_or_default();
    Ok(ok(
        json!({ "config": { "path": path, "content": content } }),
        "Apache config retrieved",
    ))
}

#[derive(Deserialize)]
pub struct SaveConfigBody {
    pub content: String,
}

pub async fn save_config(
    user: AuthUser,
    Json(body): Json<SaveConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "manage")?;
    let (_, _, path) = panelku_core::distro::apache_vhost_dir();
    let prev = tokio::fs::read_to_string(path).await.ok();
    if let Some(ref old) = prev {
        let _ = tokio::fs::write(format!("{path}.bak"), old.as_bytes()).await;
    }
    tokio::fs::write(path, &body.content)
        .await
        .map_err(|e| AppError::Internal(format!("Failed to write {path}: {e}")))?;
    let bin = if run_safe_command("which", &["apachectl"], 1500).await.ok {
        "apachectl"
    } else {
        "httpd"
    };
    let test = run_safe_command(bin, &["-t"], 10_000).await;
    if !test.ok {
        if let Some(old) = prev {
            let _ = tokio::fs::write(path, old.as_bytes()).await;
        }
        return Err(AppError::BadRequest(format!(
            "Invalid Apache config (rolled back): {}",
            test.stderr
        )));
    }
    let _ = panelku_core::distro::service_control("apache", "reload").await;
    Ok(ok(json!({ "saved": true }), "Apache config saved and reloaded"))
}

#[derive(Deserialize)]
pub struct ApacheLogsQuery {
    #[serde(rename = "type")]
    pub log_type: Option<String>,
    pub vhost: Option<String>,
    pub lines: Option<usize>,
}

pub async fn get_logs(
    user: AuthUser,
    axum::extract::Query(q): axum::extract::Query<ApacheLogsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("apache", "read")?;
    let max_lines = q.lines.unwrap_or(150).clamp(10, 1000);
    let log_dir = if std::path::Path::new("/var/log/apache2").exists() {
        "/var/log/apache2"
    } else {
        "/var/log/httpd"
    };
    let is_access = q.log_type.as_deref() == Some("access");
    let log_file = if let Some(v) = q.vhost.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let base = v.trim_end_matches(".conf");
        let safe_base = sanitize_name(base)?;
        let suffix = if is_access { "access.log" } else { "error.log" };
        format!("{log_dir}/{safe_base}-{suffix}")
    } else if is_access {
        if std::path::Path::new(&format!("{log_dir}/access.log")).exists() {
            format!("{log_dir}/access.log")
        } else {
            format!("{log_dir}/access_log")
        }
    } else if std::path::Path::new(&format!("{log_dir}/error.log")).exists() {
        format!("{log_dir}/error.log")
    } else {
        format!("{log_dir}/error_log")
    };
    let raw = tokio::fs::read_to_string(&log_file).await.unwrap_or_default();
    let lines: Vec<String> = raw
        .lines()
        .rev()
        .take(max_lines)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| s.to_string())
        .collect();
    Ok(ok(json!({ "logFile": log_file, "lines": lines }), "Apache logs retrieved"))
}
