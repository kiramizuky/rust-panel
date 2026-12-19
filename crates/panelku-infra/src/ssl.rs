use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::InfraCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IssueCertBody {
    pub domain: Option<String>,
    pub website_id: Option<String>,
    pub email: Option<String>,
    pub provider: Option<String>,
    pub certificate: Option<String>,
    pub private_key: Option<String>,
    pub wildcard: Option<bool>,
    pub dns_provider: Option<String>,
    pub hsts_preload: Option<bool>,
}

fn validate_domain(domain: &str) -> Result<(), AppError> {
    if domain.is_empty()
        || domain.len() > 253
        || domain.starts_with('-')
        || !domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Format domain tidak valid".into()));
    }
    Ok(())
}

fn validate_email(email: &str) -> Result<(), AppError> {
    if email.is_empty() || email.len() > 254 {
        return Err(AppError::BadRequest("Format email tidak valid".into()));
    }
    let Some((local, host)) = email.split_once('@') else {
        return Err(AppError::BadRequest("Format email tidak valid".into()));
    };
    if local.is_empty()
        || host.is_empty()
        || !host.contains('.')
        || !local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Format email tidak valid".into()));
    }
    Ok(())
}

pub async fn list_certificates(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "read")?;

    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites ORDER BY domain ASC")
            .fetch_all(&ctx.db)
            .await?;

    let certs: Vec<Value> = rows
        .into_iter()
        .filter_map(|(id, domain, ssl_json)| {
            let ssl: Value = serde_json::from_str(&ssl_json).unwrap_or_else(|_| json!({}));
            let enabled = ssl.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            if !enabled {
                return None;
            }
            Some(json!({
                "id": id,
                "websiteId": id,
                "domain": domain,
                "sslEnabled": true,
                "expiresAt": ssl.get("expiresAt").cloned().unwrap_or_else(|| json!(chrono::Utc::now().to_rfc3339())),
                "provider": ssl.get("provider").cloned().unwrap_or_else(|| json!("letsencrypt")),
            }))
        })
        .collect();

    Ok(ok(certs, "Daftar sertifikat SSL berhasil diambil"))
}

async fn apply_nginx_vhost_for_domain(
    db: &sqlx::SqlitePool,
    domain: &str,
    ssl_cert: Option<&str>,
    ssl_key: Option<&str>,
) -> bool {
    let row: Option<(String, String, String, String, Option<i64>, String, String)> =
        sqlx::query_as(
            "SELECT aliases, type, root_directory, target_host, port, php_version, status FROM websites WHERE domain = ?1",
        )
        .bind(domain)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();
    let Some((aliases_raw, site_type, root_dir, target_host, port, php_version, status)) = row
    else {
        return false;
    };
    let aliases: Vec<String> = serde_json::from_str(&aliases_raw).unwrap_or_default();
    let conf = crate::websites::render_nginx_vhost_config(
        domain,
        &aliases,
        &site_type,
        &root_dir,
        &target_host,
        port,
        &php_version,
        ssl_cert,
        ssl_key,
    );
    let enable = matches!(status.as_str(), "active" | "enabled" | "running");
    crate::websites::write_and_reload_nginx_vhost(domain, &conf, enable)
        .await
        .map(|(_, ok)| ok)
        .unwrap_or(false)
}

async fn save_ssl_state(
    db: &sqlx::SqlitePool,
    domain: &str,
    provider: &str,
    wildcard: bool,
    dns_provider: Option<&str>,
    hsts_preload: bool,
    expires_at: &str,
) {
    let ssl_json = json!({
        "enabled": true,
        "provider": provider,
        "wildcard": wildcard,
        "dnsProvider": dns_provider,
        "hstsPreload": hsts_preload,
        "expiresAt": expires_at,
    })
    .to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query("UPDATE websites SET ssl = ?1, updated_at = ?2 WHERE domain = ?3")
        .bind(&ssl_json)
        .bind(&now)
        .bind(domain)
        .execute(db)
        .await;
}

pub async fn issue_certificate(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Json(body): Json<IssueCertBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;

    let resolved_domain = if let Some(ref d) = body.domain {
        d.trim().to_string()
    } else if let Some(ref wid) = body.website_id {
        let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
            .bind(wid.trim())
            .fetch_optional(&ctx.db)
            .await?;
        row.map(|(d,)| d)
            .ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?
    } else {
        return Err(AppError::BadRequest("Domain atau websiteId diperlukan".into()));
    };

    validate_domain(&resolved_domain)?;

    let email = body
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .unwrap_or("admin@localhost.localdomain");
    validate_email(email)?;

    let lock_key = format!("ssl_issue:{resolved_domain}");
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let domain = resolved_domain.clone();
    let wildcard = body.wildcard.unwrap_or(false);
    let raw_provider = body.provider.unwrap_or_else(|| "letsencrypt".into());
    let provider = if wildcard && raw_provider == "letsencrypt" {
        "dns-01".to_string()
    } else {
        raw_provider
    };
    let hsts_preload = body.hsts_preload.unwrap_or(false);
    let dns_provider_used = body
        .dns_provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("cloudflare")
        .to_lowercase();

    let process_id = if provider == "selfsigned" {
        let _lock_guard = guard;
        let h = ctx.processes.create(
            format!("Issue Self-Signed SSL for {domain}"),
            "Generating local OpenSSL X.509 certificate",
            vec!["Generate RSA 2048 certificate".into(), "Configure & reload Nginx".into()],
        );
        h.start_step(0, "Running openssl req...");
        let ssl_dir = format!("/etc/nginx/ssl/{domain}");
        tokio::fs::create_dir_all(&ssl_dir)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to create SSL directory: {e}")))?;
        let key_path = format!("{ssl_dir}/privkey.pem");
        let cert_path = format!("{ssl_dir}/fullchain.pem");
        let out = panelku_core::guard::run_safe_command(
            "openssl",
            &[
                "req",
                "-x509",
                "-nodes",
                "-days",
                "365",
                "-newkey",
                "rsa:2048",
                "-keyout",
                &key_path,
                "-out",
                &cert_path,
                "-subj",
                &format!("/CN={domain}"),
            ],
            15_000,
        )
        .await;
        if !out.ok {
            h.fail(&out.stderr);
            return Err(AppError::Internal(format!(
                "OpenSSL certificate generation failed: {}",
                out.stderr
            )));
        }
        h.complete_step(0, "Certificate created");
        h.start_step(1, "Applying HTTPS vhost & reloading Nginx...");
        let reloaded =
            apply_nginx_vhost_for_domain(&ctx.db, &domain, Some(&cert_path), Some(&key_path))
                .await;
        h.complete_step(
            1,
            if reloaded {
                "Nginx reloaded with HTTPS"
            } else {
                "Certificate saved (nginx not active)"
            },
        );
        let expires_at = (chrono::Utc::now() + chrono::Duration::days(365)).to_rfc3339();
        save_ssl_state(&ctx.db, &domain, &provider, false, None, hsts_preload, &expires_at).await;
        h.finish("Self-signed SSL installed");
        h.id()
    } else if provider == "custom" {
        drop(guard);
        let cert = body.certificate.as_deref().unwrap_or("").trim();
        let key = body.private_key.as_deref().unwrap_or("").trim();
        if cert.is_empty() || key.is_empty() {
            return Err(AppError::BadRequest("Certificate dan Private Key wajib diisi".into()));
        }
        let ssl_dir = format!("/etc/nginx/ssl/{domain}");
        tokio::fs::create_dir_all(&ssl_dir)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to create SSL directory: {e}")))?;
        let cert_path = format!("{ssl_dir}/fullchain.pem");
        let key_path = format!("{ssl_dir}/privkey.pem");
        tokio::fs::write(&cert_path, cert.as_bytes())
            .await
            .map_err(|e| AppError::Internal(format!("Failed to write certificate: {e}")))?;
        tokio::fs::write(&key_path, key.as_bytes())
            .await
            .map_err(|e| AppError::Internal(format!("Failed to write private key: {e}")))?;
        let end_out = panelku_core::guard::run_safe_command(
            "openssl",
            &["x509", "-noout", "-enddate", "-in", &cert_path],
            4000,
        )
        .await;
        let expires_at = parse_openssl_not_after(&end_out.stdout)
            .map(|(iso, _)| iso)
            .unwrap_or_else(|| (chrono::Utc::now() + chrono::Duration::days(365)).to_rfc3339());
        let h = ctx.processes.create(
            format!("Install Custom SSL for {domain}"),
            "Writing custom PEM files",
            vec!["Save certificate & key".into(), "Configure & reload Nginx".into()],
        );
        h.complete_step(0, "Saved");
        h.start_step(1, "Applying HTTPS vhost & reloading Nginx...");
        let reloaded =
            apply_nginx_vhost_for_domain(&ctx.db, &domain, Some(&cert_path), Some(&key_path))
                .await;
        h.complete_step(
            1,
            if reloaded {
                "Nginx reloaded with HTTPS"
            } else {
                "Certificate saved (nginx not active)"
            },
        );
        save_ssl_state(&ctx.db, &domain, &provider, false, None, hsts_preload, &expires_at).await;
        h.finish("Custom SSL installed");
        h.id()
    } else if provider == "dns-01" || wildcard {
        if !matches!(
            dns_provider_used.as_str(),
            "cloudflare" | "digitalocean" | "route53"
        ) {
            return Err(AppError::BadRequest(
                "DNS provider untuk ACME DNS-01 harus cloudflare, digitalocean, atau route53".into(),
            ));
        }

        let mut cred_file_path: Option<std::path::PathBuf> = None;
        let mut aws_env: Option<(String, String)> = None;

        let setting_key = format!("dns_provider_{dns_provider_used}");
        let row: Option<(Option<String>,)> =
            sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
                .bind(&setting_key)
                .fetch_optional(&ctx.db)
                .await?;
        let token = row
            .and_then(|(v,)| v)
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v.get("encryptedToken").and_then(|t| t.as_str()).map(String::from))
            .map(|enc| ctx.vault.decrypt(&enc))
            .transpose()?
            .ok_or_else(|| {
                AppError::BadRequest(format!(
                    "Kredensial DNS provider '{dns_provider_used}' belum dikonfigurasi di DNS Manager"
                ))
            })?;

        if dns_provider_used == "route53" {
            if let Some((ak, sk)) = token.split_once(':') {
                aws_env = Some((ak.trim().to_string(), sk.trim().to_string()));
            }
        } else {
            let tmp_dir = ctx.storage_dir.join("tmp");
            tokio::fs::create_dir_all(&tmp_dir)
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let path = tmp_dir.join(format!("acme-{}.ini", uuid::Uuid::new_v4()));
            let ini = match dns_provider_used.as_str() {
                "digitalocean" => format!("dns_digitalocean_token = {}\n", token.trim()),
                _ => format!("dns_cloudflare_api_token = {}\n", token.trim()),
            };
            tokio::fs::write(&path, ini.as_bytes())
                .await
                .map_err(|e| AppError::Internal(e.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            cred_file_path = Some(path);
        }

        let h = ctx.processes.create(
            format!("Issue Wildcard ACME DNS-01 ({dns_provider_used}) for {domain}"),
            "Running certbot DNS-01 challenge",
            vec!["Run certbot DNS-01".into(), "Cleanup temporary credentials".into()],
        );
        let proc_id = h.id();
        let h_task = h.clone();
        let email_owned = email.to_string();
        let domain_owned = domain.clone();
        let prov_owned = dns_provider_used.clone();
        let db_task = ctx.db.clone();
        let provider_db = provider.clone();

        tokio::spawn(async move {
            let _lock_guard = guard;
            h_task.start_step(0, "Requesting wildcard certificate via certbot...");
            let mut cmd = tokio::process::Command::new("certbot");
            cmd.arg("certonly");
            match prov_owned.as_str() {
                "route53" => {
                    cmd.arg("--dns-route53");
                    if let Some((ak, sk)) = aws_env {
                        cmd.env("AWS_ACCESS_KEY_ID", ak)
                            .env("AWS_SECRET_ACCESS_KEY", sk);
                    }
                }
                other => {
                    cmd.arg(format!("--dns-{other}"));
                    if let Some(ref p) = cred_file_path {
                        cmd.arg(format!("--dns-{other}-credentials"))
                            .arg(p.to_string_lossy().as_ref());
                    }
                }
            }
            cmd.args([
                "-d",
                &domain_owned,
                "-d",
                &format!("*.{domain_owned}"),
                "--non-interactive",
                "--agree-tos",
                "-m",
                &email_owned,
            ]);

            let res = cmd.output().await;
            h_task.start_step(1, "Removing temporary ACME credentials...");
            if let Some(ref p) = cred_file_path {
                let _ = tokio::fs::remove_file(p).await;
            }
            h_task.complete_step(1, "Credentials cleaned up");

            match res {
                Ok(out) if out.status.success() => {
                    let le_cert = format!("/etc/letsencrypt/live/{domain_owned}/fullchain.pem");
                    let le_key = format!("/etc/letsencrypt/live/{domain_owned}/privkey.pem");
                    let _ = apply_nginx_vhost_for_domain(
                        &db_task,
                        &domain_owned,
                        Some(&le_cert),
                        Some(&le_key),
                    )
                    .await;
                    let expires_at =
                        (chrono::Utc::now() + chrono::Duration::days(90)).to_rfc3339();
                    save_ssl_state(
                        &db_task,
                        &domain_owned,
                        &provider_db,
                        true,
                        Some(&prov_owned),
                        hsts_preload,
                        &expires_at,
                    )
                    .await;
                    h_task.complete_step(0, "Wildcard certificate issued");
                    h_task.finish(format!("ACME DNS-01 certificate issued for {domain_owned} and *.{domain_owned}"));
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                    h_task.fail(&format!("{stdout}\n{stderr}").trim().to_string());
                }
                Err(e) => {
                    h_task.fail(&format!("Failed executing certbot: {e}"));
                }
            }
        });

        proc_id
    } else {
        let h = ctx.processes.create(
            format!("Issue SSL ({provider}) for {domain}"),
            "Running certbot --nginx",
            vec!["Run certbot".into(), "Update SSL status".into()],
        );
        let proc_id = h.id();
        let h_task = h.clone();
        let db_task = ctx.db.clone();
        let domain_owned = domain.clone();
        let email_owned = email.to_string();
        let provider_db = provider.clone();
        tokio::spawn(async move {
            let _lock_guard = guard;
            h_task.start_step(0, "Running certbot --nginx...");
            let res = tokio::process::Command::new("certbot")
                .args([
                    "--nginx",
                    "-d",
                    &domain_owned,
                    "--non-interactive",
                    "--agree-tos",
                    "-m",
                    &email_owned,
                ])
                .output()
                .await;
            match res {
                Ok(out) if out.status.success() => {
                    h_task.complete_step(0, "Certificate issued");
                    h_task.start_step(1, "Saving SSL metadata...");
                    let expires_at =
                        (chrono::Utc::now() + chrono::Duration::days(90)).to_rfc3339();
                    save_ssl_state(
                        &db_task,
                        &domain_owned,
                        &provider_db,
                        false,
                        None,
                        hsts_preload,
                        &expires_at,
                    )
                    .await;
                    let _ = panelku_core::distro::service_control("nginx", "reload").await;
                    h_task.complete_step(1, "Updated");
                    h_task.finish(format!("Let's Encrypt SSL issued for {domain_owned}"));
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                    h_task.fail(&format!("{stdout}\n{stderr}").trim().to_string());
                }
                Err(e) => {
                    h_task.fail(&format!("Failed executing certbot: {e}"));
                }
            }
        });
        proc_id
    };

    Ok(ok(
        json!({
            "processId": process_id,
            "domain": domain,
            "provider": provider,
            "wildcard": wildcard || provider == "dns-01",
            "hstsPreload": hsts_preload,
        }),
        "Proses penerbitan sertifikat SSL dimulai",
    ))
}

pub async fn get_details(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "read")?;
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites WHERE id = ?1")
            .bind(&website_id)
            .fetch_optional(&ctx.db)
            .await?;
    let (id, domain, ssl_json) =
        row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;
    let ssl: Value = serde_json::from_str(&ssl_json).unwrap_or_else(|_| json!({}));
    Ok(ok(json!({ "id": id, "domain": domain, "ssl": ssl }), "Detail SSL berhasil diambil"))
}

pub async fn renew_certificate(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT domain, ssl FROM websites WHERE id = ?1")
            .bind(&website_id)
            .fetch_optional(&ctx.db)
            .await?;
    let (domain, ssl_raw) =
        row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;
    validate_domain(&domain)?;
    let ssl_val: Value = serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
    let ssl_provider = ssl_val
        .get("provider")
        .and_then(|v| v.as_str())
        .unwrap_or("letsencrypt")
        .to_lowercase();
    let hsts_preload = ssl_val
        .get("hstsPreload")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if ssl_provider == "custom" {
        return Err(AppError::BadRequest(
            "Custom certificates must be renewed manually by uploading a new PEM certificate"
                .into(),
        ));
    }

    let guard = ctx
        .locks
        .try_acquire_owned(&format!("ssl_renew:{domain}"))
        .map_err(AppError::Conflict)?;

    let process_id = if ssl_provider == "selfsigned" {
        let _lock_guard = guard;
        let h = ctx.processes.create(
            format!("Renew Self-Signed SSL for {domain}"),
            "Regenerating OpenSSL X.509 certificate",
            vec!["Regenerate RSA 2048 certificate".into(), "Reload Nginx".into()],
        );
        h.start_step(0, "Running openssl req...");
        let ssl_dir = format!("/etc/nginx/ssl/{domain}");
        tokio::fs::create_dir_all(&ssl_dir)
            .await
            .map_err(|e| AppError::Internal(format!("Failed to create SSL directory: {e}")))?;
        let key_path = format!("{ssl_dir}/privkey.pem");
        let cert_path = format!("{ssl_dir}/fullchain.pem");
        let out = panelku_core::guard::run_safe_command(
            "openssl",
            &[
                "req",
                "-x509",
                "-nodes",
                "-days",
                "365",
                "-newkey",
                "rsa:2048",
                "-keyout",
                &key_path,
                "-out",
                &cert_path,
                "-subj",
                &format!("/CN={domain}"),
            ],
            15_000,
        )
        .await;
        if !out.ok {
            h.fail(&out.stderr);
            return Err(AppError::Internal(format!("OpenSSL renewal failed: {}", out.stderr)));
        }
        h.complete_step(0, "Certificate regenerated");
        h.start_step(1, "Reloading Nginx...");
        let _ = apply_nginx_vhost_for_domain(&ctx.db, &domain, Some(&cert_path), Some(&key_path))
            .await;
        let expires_at = (chrono::Utc::now() + chrono::Duration::days(365)).to_rfc3339();
        save_ssl_state(&ctx.db, &domain, "selfsigned", false, None, hsts_preload, &expires_at)
            .await;
        h.complete_step(1, "Reloaded");
        h.finish("Self-signed SSL renewed");
        h.id()
    } else {
        let h = ctx.processes.create(
            format!("Renew SSL for {domain}"),
            "Running certbot renew",
            vec!["Renew certificate".into(), "Reload Nginx".into()],
        );
        let proc_id = h.id();
        let h_task = h.clone();
        let db_task = ctx.db.clone();
        let domain_owned = domain.clone();
        let wildcard = ssl_val
            .get("wildcard")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let dns_prov = ssl_val
            .get("dnsProvider")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        tokio::spawn(async move {
            let _lock_guard = guard;
            h_task.start_step(0, "Running certbot renew...");
            let res = tokio::process::Command::new("certbot")
                .args(["renew", "--cert-name", &domain_owned])
                .output()
                .await;
            match res {
                Ok(out) if out.status.success() => {
                    h_task.complete_step(0, "Certificate renewed");
                    h_task.start_step(1, "Reloading Nginx...");
                    let _ = panelku_core::distro::service_control("nginx", "reload").await;
                    let expires_at =
                        (chrono::Utc::now() + chrono::Duration::days(90)).to_rfc3339();
                    save_ssl_state(
                        &db_task,
                        &domain_owned,
                        &ssl_provider,
                        wildcard,
                        dns_prov.as_deref(),
                        hsts_preload,
                        &expires_at,
                    )
                    .await;
                    h_task.complete_step(1, "Reloaded");
                    h_task.finish(format!("SSL renewed for {domain_owned}"));
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
                    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                    h_task.fail(&format!("{stdout}\n{stderr}").trim().to_string());
                }
                Err(e) => {
                    h_task.fail(&format!("Failed executing certbot: {e}"));
                }
            }
        });
        proc_id
    };

    Ok(ok(json!({ "processId": process_id, "domain": domain }), "Pembaruan SSL dimulai"))
}

pub async fn disable_ssl(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;
    let row: Option<(String,)> = sqlx::query_as("SELECT domain FROM websites WHERE id = ?1")
        .bind(&website_id)
        .fetch_optional(&ctx.db)
        .await?;
    let (domain,) = row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query("UPDATE websites SET ssl = '{\"enabled\":false}', updated_at = ?1 WHERE id = ?2")
        .bind(&now)
        .bind(&website_id)
        .execute(&ctx.db)
        .await?;
    let reloaded = apply_nginx_vhost_for_domain(&ctx.db, &domain, None, None).await;
    Ok(ok(
        json!({ "id": website_id, "domain": domain, "sslEnabled": false, "reloaded": reloaded }),
        "SSL dinonaktifkan dan Nginx dikembalikan ke HTTP",
    ))
}

fn parse_openssl_not_after(stdout: &str) -> Option<(String, i64)> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(raw) = trimmed.strip_prefix("notAfter=") {
            let normalized = raw
                .trim()
                .trim_end_matches("GMT")
                .trim()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            if let Ok(ndt) = chrono::NaiveDateTime::parse_from_str(&normalized, "%b %e %H:%M:%S %Y")
            {
                let dt = chrono::DateTime::<chrono::Utc>::from_naive_utc_and_offset(ndt, chrono::Utc);
                let days = (dt - chrono::Utc::now()).num_days();
                return Some((dt.to_rfc3339(), days));
            }
        }
    }
    None
}

async fn inspect_domain_tls(id: &str, domain: &str, ssl_json: &Value) -> Value {
    let le_cert = format!("/etc/letsencrypt/live/{domain}/fullchain.pem");
    let self_cert = format!("/etc/nginx/ssl/{domain}/fullchain.pem");
    let cert_path = if tokio::fs::try_exists(&le_cert).await.unwrap_or(false) {
        Some(le_cert)
    } else if tokio::fs::try_exists(&self_cert).await.unwrap_or(false) {
        Some(self_cert)
    } else {
        None
    };

    let mut cert_present = false;
    let mut expires_at: Option<String> = ssl_json
        .get("expiresAt")
        .and_then(|v| v.as_str())
        .map(String::from);
    let mut days_remaining: Option<i64> = expires_at
        .as_deref()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| (dt.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_days());
    let mut issuer: Option<String> = None;
    let mut subject: Option<String> = None;
    let mut sig_algo: Option<String> = None;
    let mut key_bits: Option<u32> = None;
    let mut weak_key = false;
    let mut is_wildcard = ssl_json
        .get("wildcard")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Some(ref path) = cert_path {
        let out = panelku_core::guard::run_safe_command(
            "openssl",
            &[
                "x509",
                "-in",
                path,
                "-noout",
                "-enddate",
                "-issuer",
                "-subject",
                "-text",
            ],
            4000,
        )
        .await;
        if out.ok {
            cert_present = true;
            if let Some((iso, days)) = parse_openssl_not_after(&out.stdout) {
                expires_at = Some(iso);
                days_remaining = Some(days);
            }
            let is_ec = out.stdout.contains("Public Key Algorithm: id-ecPublicKey")
                || out.stdout.contains("ED25519");
            for line in out.stdout.lines() {
                let t = line.trim();
                if let Some(val) = t.strip_prefix("issuer=") {
                    issuer = Some(val.trim().to_string());
                } else if let Some(val) = t.strip_prefix("subject=") {
                    subject = Some(val.trim().to_string());
                } else if sig_algo.is_none() && t.starts_with("Signature Algorithm:") {
                    sig_algo = t.split(':').nth(1).map(|s| s.trim().to_string());
                } else if t.contains("Public-Key:") {
                    if let Some(start) = t.find('(') {
                        let digits: String = t[start + 1..]
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect();
                        if let Ok(bits) = digits.parse::<u32>() {
                            key_bits = Some(bits);
                            weak_key = if is_ec { bits < 256 } else { bits < 2048 };
                        }
                    }
                }
            }
            if out.stdout.contains("DNS:*.") {
                is_wildcard = true;
            }
        }
    }

    let mut hsts_enabled = false;
    let mut hsts_preload = ssl_json
        .get("hstsPreload")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut https_reachable = false;
    if let Ok((status, headers)) =
        panelku_core::http::probe_url("HEAD", &format!("https://{domain}"), 4).await
    {
        https_reachable = status < 500;
        if let Some(hsts) = headers.get("strict-transport-security") {
            hsts_enabled = true;
            if hsts.to_ascii_lowercase().contains("preload") {
                hsts_preload = true;
            }
        }
    }

    let expiring_soon = days_remaining.is_some_and(|d| d <= 14);
    let expired = days_remaining.is_some_and(|d| d <= 0);
    let ssl_enabled = ssl_json
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || cert_present;

    let mut recommendations = Vec::new();
    if !ssl_enabled {
        recommendations.push("Aktifkan SSL/TLS (Let's Encrypt atau ACME DNS-01)".to_string());
    }
    if expired {
        recommendations.push("Sertifikat sudah kedaluwarsa — perpanjang segera".to_string());
    } else if expiring_soon {
        recommendations.push(format!(
            "Sertifikat kedaluwarsa dalam {} hari — jadwalkan auto-renew",
            days_remaining.unwrap_or(0)
        ));
    }
    if weak_key {
        recommendations.push("Tingkatkan kunci privat ke minimal RSA 2048-bit atau ECDSA P-256".to_string());
    }
    if ssl_enabled && !hsts_enabled {
        recommendations.push("Tambahkan header Strict-Transport-Security untuk mencapai Grade A".to_string());
    } else if ssl_enabled && !hsts_preload {
        recommendations.push("Aktifkan directive HSTS preload untuk mencapai Grade A+".to_string());
    }

    let grade = if !ssl_enabled || expired {
        "F"
    } else if weak_key {
        "C"
    } else if !hsts_enabled {
        "B"
    } else if !hsts_preload || expiring_soon {
        "A"
    } else {
        "A+"
    };

    json!({
        "websiteId": id,
        "domain": domain,
        "sslEnabled": ssl_enabled,
        "certPresent": cert_present,
        "certPath": cert_path,
        "grade": grade,
        "issuer": issuer,
        "subject": subject,
        "signatureAlgorithm": sig_algo,
        "keyBits": key_bits,
        "weakKey": weak_key,
        "wildcard": is_wildcard,
        "expiresAt": expires_at,
        "daysRemaining": days_remaining,
        "expiringSoon": expiring_soon,
        "hstsEnabled": hsts_enabled,
        "hstsPreload": hsts_preload,
        "httpsReachable": https_reachable,
        "recommendations": recommendations,
    })
}

pub async fn observatory(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "read")?;
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites ORDER BY domain ASC")
            .fetch_all(&ctx.db)
            .await?;

    let mut reports = Vec::with_capacity(rows.len());
    for (id, domain, ssl_raw) in rows {
        let ssl_json: Value = serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
        reports.push(inspect_domain_tls(&id, &domain, &ssl_json).await);
    }

    Ok(ok(
        json!({ "reports": reports, "count": reports.len() }),
        "SSL Observatory scan completed",
    ))
}

pub async fn observatory_by_website(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    Path(website_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "read")?;
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites WHERE id = ?1")
            .bind(&website_id)
            .fetch_optional(&ctx.db)
            .await?;
    let (id, domain, ssl_raw) =
        row.ok_or_else(|| AppError::NotFound("Website tidak ditemukan".into()))?;
    let ssl_json: Value = serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
    let report = inspect_domain_tls(&id, &domain, &ssl_json).await;
    Ok(ok(report, "SSL Observatory report retrieved"))
}

pub async fn auto_renew_check(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("ssl", "manage")?;
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT id, domain, ssl FROM websites ORDER BY domain ASC")
            .fetch_all(&ctx.db)
            .await?;

    let mut expiring = Vec::new();
    let mut checked = 0usize;
    for (id, domain, ssl_raw) in rows {
        let ssl_json: Value = serde_json::from_str(&ssl_raw).unwrap_or_else(|_| json!({}));
        let enabled = ssl_json
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !enabled {
            continue;
        }
        checked += 1;
        let report = inspect_domain_tls(&id, &domain, &ssl_json).await;
        if report
            .get("expiringSoon")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            expiring.push(domain);
        }
    }

    let (renewed, output) = if expiring.is_empty() {
        (false, "Semua sertifikat masih berlaku > 14 hari".to_string())
    } else {
        let out = panelku_core::guard::run_safe_command(
            "certbot",
            &["renew", "--non-interactive"],
            60_000,
        )
        .await;
        let combined = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
        if out.ok {
            let _ = panelku_core::distro::service_control("nginx", "reload").await;
        }
        (out.ok, combined)
    };

    Ok(ok(
        json!({
            "checked": checked,
            "expiring": expiring,
            "renewed": renewed,
            "output": output,
        }),
        "SSL auto-renew check selesai",
    ))
}
