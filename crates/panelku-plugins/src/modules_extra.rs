use axum::{
    extract::{Path, Query, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{
    distro::{pkg_install_cmd, service_control, service_is_active},
    guard::run_safe_command,
    http::{probe_url, request_json},
    response::ok,
    AppError,
};

use crate::router::PluginsCtx;

fn valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn valid_email(e: &str) -> bool {
    let Some((user, dom)) = e.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
        && valid_domain(dom)
}

fn valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

// ============================================================================
// 1. MAIL SERVER (Postfix / Dovecot / Mailq / DKIM-SPF-DMARC / SpamAssassin)
// ============================================================================

#[derive(Deserialize)]
pub struct MailDomainQuery {
    pub domain: Option<String>,
}

pub async fn mail_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let (_, postfix_active, postfix_state) = service_is_active("postfix").await;
    let (_, dovecot_active, dovecot_state) = service_is_active("dovecot").await;
    let installed = run_safe_command("which", &["postfix"], 2000).await.ok;

    let domains_raw = tokio::fs::read_to_string("/etc/postfix/virtual_mailbox_domains")
        .await
        .unwrap_or_default();
    let domains: Vec<String> = domains_raw
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(String::from)
        .collect();

    let accounts_raw = tokio::fs::read_to_string("/etc/dovecot/users")
        .await
        .unwrap_or_default();
    let accounts: Vec<String> = accounts_raw
        .lines()
        .filter_map(|l| l.split(':').next())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(String::from)
        .collect();

    let mailq = run_safe_command("mailq", &[], 3000).await;
    let queue_empty = mailq.stdout.contains("Mail queue is empty");

    Ok(ok(
        json!({
            "installed": installed,
            "postfix": postfix_active,
            "postfixState": postfix_state,
            "dovecot": dovecot_active,
            "dovecotState": dovecot_state,
            "domains": domains,
            "accounts": accounts,
            "queueCount": if queue_empty { 0 } else { mailq.stdout.lines().filter(|l| l.starts_with(char::is_alphanumeric)).count() },
        }),
        "Mail server status retrieved",
    ))
}

pub async fn mail_install(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let cmd = format!(
        "{} && {}",
        pkg_install_cmd("postfix").await,
        pkg_install_cmd("dovecot").await
    );
    let guard = ctx
        .locks
        .try_acquire_owned("pkg:mail_stack")
        .map_err(AppError::Conflict)?;
    let pid = ctx
        .processes
        .spawn_command("Install Postfix & Dovecot", "sh", vec!["-c".into(), cmd], Some(guard))
        .await;
    Ok(ok(
        json!({ "started": true, "processId": pid }),
        "Mail server installation started",
    ))
}

pub async fn mail_control(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let action = body["action"].as_str().unwrap_or("restart");
    let svc = body["service"].as_str().unwrap_or("postfix");
    if !matches!(svc, "postfix" | "dovecot" | "spamassassin" | "rspamd" | "opendkim") {
        return Err(AppError::BadRequest("Unsupported mail service".into()));
    }
    let out = service_control(svc, action).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(
        json!({ "service": svc, "action": action, "success": true }),
        "Mail service action executed",
    ))
}

pub async fn mail_logs(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let out = run_safe_command(
        "journalctl",
        &["-u", "postfix", "-u", "dovecot", "-n", "120", "--no-pager"],
        4000,
    )
    .await;
    let logs = if !out.stdout.trim().is_empty() {
        out.stdout
    } else {
        tokio::fs::read_to_string("/var/log/mail.log")
            .await
            .unwrap_or_default()
            .lines()
            .rev()
            .take(120)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(ok(json!({ "logs": logs }), "Mail logs retrieved"))
}

pub async fn mail_dns_helper(
    user: AuthUser,
    Query(q): Query<MailDomainQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let domain = q
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| valid_domain(d))
        .unwrap_or("example.com");
    let hostname = tokio::fs::read_to_string("/etc/hostname")
        .await
        .unwrap_or_else(|_| format!("mail.{domain}"))
        .trim()
        .to_string();
    let dkim_txt = tokio::fs::read_to_string(format!("/etc/opendkim/keys/{domain}/default.txt"))
        .await
        .unwrap_or_else(|_| "Generate DKIM key with opendkim-genkey -s default -d <domain>".into());
    Ok(ok(
        json!({
            "domain": domain,
            "records": [
                { "type": "MX", "name": domain, "value": format!("10 mail.{domain}."), "ttl": 3600 },
                { "type": "A", "name": format!("mail.{domain}"), "value": hostname, "ttl": 3600 },
                { "type": "TXT", "name": domain, "value": "v=spf1 a mx ip4:auto ~all", "ttl": 3600 },
                { "type": "TXT", "name": format!("_dmarc.{domain}"), "value": format!("v=DMARC1; p=quarantine; rua=mailto:postmaster@{domain}"), "ttl": 3600 },
                { "type": "TXT", "name": format!("default._domainkey.{domain}"), "value": dkim_txt.trim(), "ttl": 3600 }
            ]
        }),
        "Mail DNS recommendations generated",
    ))
}

pub async fn mail_check_deliverability(
    user: AuthUser,
    Query(q): Query<MailDomainQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let domain = q
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|d| valid_domain(d))
        .ok_or_else(|| AppError::BadRequest("Valid domain query parameter is required".into()))?;

    let mx_out = run_safe_command("dig", &["+short", "MX", domain], 3000).await;
    let mx_ok = mx_out.ok && !mx_out.stdout.trim().is_empty();

    let txt_out = run_safe_command("dig", &["+short", "TXT", domain], 3000).await;
    let spf_line = txt_out
        .stdout
        .lines()
        .find(|l| l.to_lowercase().contains("v=spf1"))
        .map(|s| s.trim().to_string());
    let spf_ok = spf_line.is_some();

    let dmarc_host = format!("_dmarc.{domain}");
    let dmarc_out = run_safe_command("dig", &["+short", "TXT", &dmarc_host], 3000).await;
    let dmarc_line = dmarc_out
        .stdout
        .lines()
        .find(|l| l.to_lowercase().contains("v=dmarc1"))
        .map(|s| s.trim().to_string());
    let dmarc_ok = dmarc_line.is_some();

    let dkim_host = format!("default._domainkey.{domain}");
    let dkim_out = run_safe_command("dig", &["+short", "TXT", &dkim_host], 3000).await;
    let dkim_line = dkim_out
        .stdout
        .lines()
        .find(|l| l.to_lowercase().contains("v=dkim1") || l.contains("p="))
        .map(|s| s.trim().to_string());
    let dkim_ok = dkim_line.is_some();

    let mail_a_host = format!("mail.{domain}");
    let a_out = run_safe_command("dig", &["+short", "A", &mail_a_host], 3000).await;
    let mail_ip = a_out.stdout.lines().next().map(str::trim).unwrap_or("").to_string();
    let ptr_val = if !mail_ip.is_empty() {
        let p = run_safe_command("dig", &["+short", "-x", &mail_ip], 3000).await;
        p.stdout.trim().to_string()
    } else {
        String::new()
    };
    let ptr_ok = !ptr_val.is_empty();

    let checks = vec![
        json!({
            "name": "MX Record",
            "status": if mx_ok { "pass" } else { "fail" },
            "found": mx_out.stdout.trim(),
            "recommendation": if mx_ok { "OK".to_string() } else { format!("Add MX 10 mail.{domain}.") }
        }),
        json!({
            "name": "SPF (TXT)",
            "status": if spf_ok { "pass" } else { "fail" },
            "found": spf_line.unwrap_or_default(),
            "recommendation": if spf_ok { "OK" } else { "Add TXT: v=spf1 a mx ~all" }
        }),
        json!({
            "name": "DMARC (TXT)",
            "status": if dmarc_ok { "pass" } else { "fail" },
            "found": dmarc_line.unwrap_or_default(),
            "recommendation": if dmarc_ok { "OK".to_string() } else { format!("Add _dmarc.{domain} TXT: v=DMARC1; p=quarantine;") }
        }),
        json!({
            "name": "DKIM (default._domainkey)",
            "status": if dkim_ok { "pass" } else { "fail" },
            "found": dkim_line.unwrap_or_default(),
            "recommendation": if dkim_ok { "OK" } else { "Generate DKIM key and publish TXT record" }
        }),
        json!({
            "name": "PTR / Reverse DNS",
            "status": if ptr_ok { "pass" } else { "warn" },
            "found": if ptr_ok { format!("{mail_ip} -> {ptr_val}") } else { mail_ip },
            "recommendation": if ptr_ok { "OK" } else { "Set PTR in your VPS/hosting dashboard" }
        }),
    ];

    let score = [mx_ok, spf_ok, dmarc_ok, dkim_ok, ptr_ok]
        .iter()
        .filter(|&&ok| ok)
        .count() as u32
        * 20;
    let grade = match score {
        100 => "A",
        80 => "B",
        60 => "C",
        _ => "D",
    };

    Ok(ok(
        json!({
            "domain": domain,
            "score": score,
            "grade": grade,
            "checks": checks,
        }),
        "Mail deliverability check completed",
    ))
}

pub async fn mail_generate_dkim(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let domain = body["domain"]
        .as_str()
        .map(str::trim)
        .filter(|d| valid_domain(d))
        .ok_or_else(|| AppError::BadRequest("Valid domain is required".into()))?;

    let key_dir = format!("/etc/opendkim/keys/{domain}");
    tokio::fs::create_dir_all(&key_dir)
        .await
        .map_err(|e| AppError::Internal(format!("Failed creating DKIM dir: {e}")))?;

    let out = run_safe_command(
        "opendkim-genkey",
        &["-s", "default", "-d", domain, "-D", &key_dir],
        10000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "opendkim-genkey failed (install opendkim-tools): {}",
            out.stderr.trim()
        )));
    }

    let txt_path = format!("{key_dir}/default.txt");
    let txt_record = tokio::fs::read_to_string(&txt_path)
        .await
        .map_err(|e| AppError::Internal(format!("Failed reading generated DKIM record: {e}")))?;

    Ok(ok(
        json!({
            "domain": domain,
            "selector": "default",
            "recordName": format!("default._domainkey.{domain}"),
            "txtRecord": txt_record.trim(),
        }),
        "DKIM key generated successfully",
    ))
}

pub async fn mail_list_domains(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let raw = tokio::fs::read_to_string("/etc/postfix/virtual_mailbox_domains")
        .await
        .unwrap_or_default();
    let domains: Vec<Value> = raw
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(|d| json!({ "domain": d, "status": "active" }))
        .collect();
    Ok(ok(json!({ "domains": domains }), "Mail domains retrieved"))
}

pub async fn mail_add_domain(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let domain = body["domain"].as_str().unwrap_or("").trim().to_lowercase();
    if !valid_domain(&domain) {
        return Err(AppError::BadRequest("Invalid mail domain".into()));
    }
    let path = "/etc/postfix/virtual_mailbox_domains";
    let mut raw = tokio::fs::read_to_string(path).await.unwrap_or_default();
    if !raw.lines().any(|l| l.split_whitespace().next() == Some(domain.as_str())) {
        if !raw.is_empty() && !raw.ends_with('\n') {
            raw.push('\n');
        }
        raw.push_str(&format!("{domain} OK\n"));
        tokio::fs::create_dir_all("/etc/postfix")
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        tokio::fs::write(path, raw.as_bytes())
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let _ = run_safe_command("postmap", &[path], 4000).await;
        let _ = service_control("postfix", "reload").await;
    }
    Ok(ok(json!({ "domain": domain, "added": true }), "Mail domain added"))
}

pub async fn mail_delete_domain(
    user: AuthUser,
    Query(q): Query<MailDomainQuery>,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let domain = body
        .as_ref()
        .and_then(|b| b.0["domain"].as_str().map(String::from))
        .or(q.domain)
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if !valid_domain(&domain) {
        return Err(AppError::BadRequest("Invalid mail domain".into()));
    }
    let path = "/etc/postfix/virtual_mailbox_domains";
    let raw = tokio::fs::read_to_string(path).await.unwrap_or_default();
    let updated: Vec<&str> = raw
        .lines()
        .filter(|l| l.split_whitespace().next() != Some(domain.as_str()))
        .collect();
    let content = if updated.is_empty() {
        String::new()
    } else {
        updated.join("\n") + "\n"
    };
    tokio::fs::write(path, content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = run_safe_command("postmap", &[path], 4000).await;
    let _ = service_control("postfix", "reload").await;
    Ok(ok(json!({ "domain": domain, "deleted": true }), "Mail domain removed"))
}

pub async fn mail_list_accounts(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let raw = tokio::fs::read_to_string("/etc/dovecot/users")
        .await
        .unwrap_or_default();
    let accounts: Vec<Value> = raw
        .lines()
        .filter_map(|l| {
            let email = l.split(':').next()?.trim();
            if email.is_empty() || email.starts_with('#') {
                return None;
            }
            Some(json!({ "email": email, "domain": email.split('@').nth(1).unwrap_or("") }))
        })
        .collect();
    Ok(ok(json!({ "accounts": accounts }), "Mail accounts retrieved"))
}

async fn hash_mail_password(pw: &str) -> Result<String, AppError> {
    let out = run_safe_command("doveadm", &["pw", "-s", "SHA512-CRYPT", "-p", pw], 3000).await;
    if out.ok && !out.stdout.trim().is_empty() {
        return Ok(out.stdout.trim().to_string());
    }
    let openssl_out = run_safe_command("openssl", &["passwd", "-6", pw], 3000).await;
    if openssl_out.ok && !openssl_out.stdout.trim().is_empty() {
        return Ok(format!("{{SHA512-CRYPT}}{}", openssl_out.stdout.trim()));
    }
    Err(AppError::Internal(
        "doveadm atau openssl diperlukan untuk hash password email".into(),
    ))
}

pub async fn mail_add_account(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let email = body["email"].as_str().unwrap_or("").trim().to_lowercase();
    let pw = body["password"].as_str().unwrap_or("");
    if !valid_email(&email) || pw.len() < 8 {
        return Err(AppError::BadRequest(
            "Email tidak valid atau password minimal 8 karakter".into(),
        ));
    }
    let hash = hash_mail_password(pw).await?;
    let (local, dom) = email.split_once('@').unwrap();

    tokio::fs::create_dir_all("/etc/dovecot")
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let dovecot_path = "/etc/dovecot/users";
    let mut users_raw = tokio::fs::read_to_string(dovecot_path).await.unwrap_or_default();
    let mut lines: Vec<String> = users_raw
        .lines()
        .filter(|l| l.split(':').next() != Some(email.as_str()))
        .map(String::from)
        .collect();
    lines.push(format!("{email}:{hash}::::::"));
    users_raw = lines.join("\n") + "\n";
    tokio::fs::write(dovecot_path, users_raw.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;

    let vmailbox_path = "/etc/postfix/vmailbox";
    let mut vm_raw = tokio::fs::read_to_string(vmailbox_path).await.unwrap_or_default();
    if !vm_raw.lines().any(|l| l.split_whitespace().next() == Some(email.as_str())) {
        if !vm_raw.is_empty() && !vm_raw.ends_with('\n') {
            vm_raw.push('\n');
        }
        vm_raw.push_str(&format!("{email} {dom}/{local}/\n"));
        let _ = tokio::fs::write(vmailbox_path, vm_raw.as_bytes()).await;
        let _ = run_safe_command("postmap", &[vmailbox_path], 3000).await;
    }
    let _ = service_control("dovecot", "reload").await;
    let _ = service_control("postfix", "reload").await;
    Ok(ok(json!({ "email": email, "created": true }), "Mail account created"))
}

pub async fn mail_delete_account(
    user: AuthUser,
    Query(q): Query<std::collections::HashMap<String, String>>,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let email = body
        .as_ref()
        .and_then(|b| b.0["email"].as_str().map(String::from))
        .or_else(|| q.get("email").cloned())
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if !valid_email(&email) {
        return Err(AppError::BadRequest("Invalid email".into()));
    }
    let dovecot_path = "/etc/dovecot/users";
    let users_raw = tokio::fs::read_to_string(dovecot_path).await.unwrap_or_default();
    let lines: Vec<&str> = users_raw
        .lines()
        .filter(|l| l.split(':').next() != Some(email.as_str()))
        .collect();
    tokio::fs::write(
        dovecot_path,
        (if lines.is_empty() { String::new() } else { lines.join("\n") + "\n" }).as_bytes(),
    )
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let vmailbox_path = "/etc/postfix/vmailbox";
    if let Ok(vm_raw) = tokio::fs::read_to_string(vmailbox_path).await {
        let vm_lines: Vec<&str> = vm_raw
            .lines()
            .filter(|l| l.split_whitespace().next() != Some(email.as_str()))
            .collect();
        let _ = tokio::fs::write(
            vmailbox_path,
            (if vm_lines.is_empty() { String::new() } else { vm_lines.join("\n") + "\n" }).as_bytes(),
        )
        .await;
        let _ = run_safe_command("postmap", &[vmailbox_path], 3000).await;
    }
    Ok(ok(json!({ "email": email, "deleted": true }), "Mail account deleted"))
}

pub async fn mail_change_password(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let email = body["email"].as_str().unwrap_or("").trim().to_lowercase();
    let pw = body["password"].as_str().unwrap_or("");
    if !valid_email(&email) || pw.len() < 8 {
        return Err(AppError::BadRequest("Invalid email or short password".into()));
    }
    let hash = hash_mail_password(pw).await?;
    let dovecot_path = "/etc/dovecot/users";
    let raw = tokio::fs::read_to_string(dovecot_path)
        .await
        .map_err(|_| AppError::NotFound("Dovecot users file not found".into()))?;
    let mut found = false;
    let updated: Vec<String> = raw
        .lines()
        .map(|l| {
            if l.split(':').next() == Some(email.as_str()) {
                found = true;
                format!("{email}:{hash}::::::")
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        return Err(AppError::NotFound("Mail account not found".into()));
    }
    tokio::fs::write(dovecot_path, (updated.join("\n") + "\n").as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(ok(json!({ "email": email, "updated": true }), "Mail password updated"))
}

pub async fn mail_get_queue(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let j = run_safe_command("postqueue", &["-j"], 4000).await;
    if j.ok && !j.stdout.trim().is_empty() {
        let items: Vec<Value> = j
            .stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        return Ok(ok(json!({ "queue": items }), "Mail queue retrieved"));
    }
    let q = run_safe_command("mailq", &[], 4000).await;
    Ok(ok(json!({ "queue": [], "raw": q.stdout }), "Mail queue retrieved"))
}

pub async fn mail_delete_queue(
    user: AuthUser,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let qid = body
        .as_ref()
        .and_then(|b| b.0["queueId"].as_str())
        .unwrap_or("ALL")
        .trim();
    if qid != "ALL" && !qid.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::BadRequest("Invalid queue ID".into()));
    }
    let out = run_safe_command("postsuper", &["-d", qid], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "deleted": qid, "output": out.stderr }), "Mail queue purged"))
}

pub async fn mail_flush_queue(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let out = run_safe_command("postqueue", &["-f"], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "flushed": true }), "Mail queue flushed"))
}

pub async fn mail_requeue_queue(
    user: AuthUser,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let qid = body
        .as_ref()
        .and_then(|b| b.0["queueId"].as_str())
        .unwrap_or("ALL")
        .trim();
    if qid != "ALL" && !qid.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(AppError::BadRequest("Invalid queue ID".into()));
    }
    let out = run_safe_command("postsuper", &["-r", qid], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "requeued": qid }), "Mail queue requeued"))
}

pub async fn mail_get_spam(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let (_, sa_active, _) = service_is_active("spamassassin").await;
    let (_, rspamd_active, _) = service_is_active("rspamd").await;
    let conf = tokio::fs::read_to_string("/etc/spamassassin/local.cf")
        .await
        .unwrap_or_default();
    Ok(ok(
        json!({
            "spamassassinActive": sa_active,
            "rspamdActive": rspamd_active,
            "config": conf,
        }),
        "Spam filter configuration retrieved",
    ))
}

pub async fn mail_update_spam(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let conf = body["config"].as_str().unwrap_or("");
    if conf.trim().is_empty() {
        return Err(AppError::BadRequest("Config cannot be empty".into()));
    }
    tokio::fs::create_dir_all("/etc/spamassassin")
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    tokio::fs::write("/etc/spamassassin/local.cf", conf.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = service_control("spamassassin", "reload").await;
    Ok(ok(json!({ "saved": true }), "Spam filter config updated"))
}

// ============================================================================
// 2. CDN & CACHE (Cloudflare API + Varnish VCL + Redis Cache + Nginx FPC)
// ============================================================================

async fn load_cf_token(ctx: &PluginsCtx) -> Result<String, AppError> {
    let raw: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT value FROM settings WHERE key IN ('cloudflare_api_token', 'cf_api_token') LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await?;
    let val = raw
        .and_then(|(v,)| v)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            AppError::BadRequest("Cloudflare API token is not configured in settings".into())
        })?;
    if val.starts_with("enc:") || val.contains(':') {
        if let Ok(dec) = ctx.vault.decrypt(&val) {
            return Ok(dec);
        }
    }
    Ok(val)
}

pub async fn cdn_cf_zones(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let token = match load_cf_token(&ctx).await {
        Ok(t) => t,
        Err(_) => {
            return Ok(ok(
                json!({ "configured": false, "zones": [] }),
                "Cloudflare token not configured",
            ))
        }
    };
    let auth = format!("Bearer {token}");
    let (status, resp_body) = request_json(
        "GET",
        "https://api.cloudflare.com/client/v4/zones?per_page=50",
        &[("Authorization", &auth)],
        None,
        10,
    )
    .await
    .map_err(AppError::Internal)?;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({}));
    if status >= 400 {
        return Err(AppError::Internal(format!("Cloudflare API error {status}: {resp_body}")));
    }
    Ok(ok(
        json!({ "configured": true, "zones": parsed["result"] }),
        "Cloudflare zones retrieved",
    ))
}

pub async fn cdn_cf_create_zone(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let token = load_cf_token(&ctx).await?;
    let name = body["name"].as_str().unwrap_or("").trim();
    if !valid_domain(name) {
        return Err(AppError::BadRequest("Invalid domain name".into()));
    }
    let auth = format!("Bearer {token}");
    let payload = json!({
        "name": name,
        "jump_start": body["jumpStart"].as_bool().unwrap_or(true),
        "type": body["type"].as_str().unwrap_or("full"),
    });
    let (status, resp_body) = request_json(
        "POST",
        "https://api.cloudflare.com/client/v4/zones",
        &[("Authorization", &auth)],
        Some(&payload),
        10,
    )
    .await
    .map_err(AppError::Internal)?;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({}));
    if status >= 400 {
        return Err(AppError::Internal(format!("Cloudflare create zone error: {resp_body}")));
    }
    Ok(ok(parsed["result"].clone(), "Cloudflare zone created"))
}

pub async fn cdn_cf_purge(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let token = load_cf_token(&ctx).await?;
    let zone_id = body["zoneId"].as_str().unwrap_or("").trim();
    if !valid_ident(zone_id) {
        return Err(AppError::BadRequest("Invalid Cloudflare zoneId".into()));
    }
    let auth = format!("Bearer {token}");
    let payload = if let Some(files) = body["files"].as_array() {
        json!({ "files": files })
    } else {
        json!({ "purge_everything": true })
    };
    let url = format!("https://api.cloudflare.com/client/v4/zones/{zone_id}/purge_cache");
    let (status, resp_body) = request_json("POST", &url, &[("Authorization", &auth)], Some(&payload), 10)
        .await
        .map_err(AppError::Internal)?;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({}));
    if status >= 400 {
        return Err(AppError::Internal(format!("Cloudflare purge failed: {resp_body}")));
    }
    Ok(ok(json!({ "purged": true, "result": parsed["result"] }), "Cloudflare cache purged"))
}

pub async fn cdn_cf_analytics(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let token = load_cf_token(&ctx).await?;
    let zone_id = body["zoneId"].as_str().unwrap_or("").trim();
    if !valid_ident(zone_id) {
        return Err(AppError::BadRequest("Invalid Cloudflare zoneId".into()));
    }
    let auth = format!("Bearer {token}");
    let since = body["since"].as_i64().unwrap_or(-1440);
    let url = format!(
        "https://api.cloudflare.com/client/v4/zones/{zone_id}/analytics/dashboard?since={since}"
    );
    let (status, resp_body) = request_json("GET", &url, &[("Authorization", &auth)], None, 10)
        .await
        .map_err(AppError::Internal)?;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or_else(|_| json!({}));
    if status >= 400 {
        return Err(AppError::Internal(format!("Cloudflare analytics error: {resp_body}")));
    }
    Ok(ok(parsed["result"].clone(), "Cloudflare analytics retrieved"))
}

pub async fn cdn_varnish_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let installed = run_safe_command("which", &["varnishd"], 2000).await.ok;
    let (_, active, state) = service_is_active("varnish").await;
    let stats = if active {
        run_safe_command("varnishstat", &["-1", "-f", "MAIN.cache_hit", "-f", "MAIN.cache_miss"], 2000)
            .await
            .stdout
    } else {
        String::new()
    };
    Ok(ok(
        json!({ "installed": installed, "active": active, "state": state, "stats": stats }),
        "Varnish status retrieved",
    ))
}

pub async fn cdn_varnish_control(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let action = body["action"].as_str().unwrap_or("restart");
    let out = service_control("varnish", action).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "action": action, "success": true }), "Varnish service controlled"))
}

pub async fn cdn_varnish_get_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let content = tokio::fs::read_to_string("/etc/varnish/default.vcl")
        .await
        .unwrap_or_default();
    Ok(ok(json!({ "config": content, "path": "/etc/varnish/default.vcl" }), "Varnish config retrieved"))
}

pub async fn cdn_varnish_save_config(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let cfg = body["config"].as_str().unwrap_or("");
    if cfg.trim().is_empty() {
        return Err(AppError::BadRequest("Varnish VCL config is empty".into()));
    }
    tokio::fs::write("/etc/varnish/default.vcl", cfg.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let reload = service_control("varnish", "reload").await;
    Ok(ok(json!({ "saved": true, "reloaded": reload.ok }), "Varnish config saved"))
}

pub async fn cdn_varnish_purge(
    user: AuthUser,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let pattern = body
        .as_ref()
        .and_then(|b| b.0["pattern"].as_str())
        .unwrap_or(".*")
        .trim();
    if pattern.is_empty() || pattern.contains('\n') || pattern.contains('"') {
        return Err(AppError::BadRequest("Invalid ban pattern".into()));
    }
    let expr = format!("req.url ~ \"{pattern}\"");
    let out = run_safe_command("varnishadm", &["ban", &expr], 4000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "purged": true, "pattern": pattern }), "Varnish cache purged"))
}

pub async fn cdn_redis_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let (_, active, _) = service_is_active("redis-server").await;
    let info = run_safe_command("redis-cli", &["INFO", "memory"], 2000).await;
    let dbsize = run_safe_command("redis-cli", &["DBSIZE"], 2000).await;
    Ok(ok(
        json!({ "active": active, "dbsize": dbsize.stdout.trim(), "memoryInfo": info.stdout }),
        "Redis cache status retrieved",
    ))
}

pub async fn cdn_redis_flush(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let out = run_safe_command("redis-cli", &["FLUSHALL"], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "flushed": true, "output": out.stdout.trim() }), "Redis cache flushed"))
}

pub async fn cdn_fpc_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let cache_dir = "/var/cache/nginx";
    let du = run_safe_command("du", &["-sb", cache_dir], 3000).await;
    let size_bytes = du
        .stdout
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    Ok(ok(
        json!({ "path": cache_dir, "exists": std::path::Path::new(cache_dir).exists(), "sizeBytes": size_bytes }),
        "Full page cache status retrieved",
    ))
}

pub async fn cdn_fpc_purge(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let cache_dir = std::path::Path::new("/var/cache/nginx");
    let mut removed = 0u64;
    if cache_dir.exists() {
        if let Ok(mut entries) = tokio::fs::read_dir(cache_dir).await {
            while let Ok(Some(entry)) = entries.next_entry().await {
                let p = entry.path();
                if p.is_dir() {
                    if tokio::fs::remove_dir_all(&p).await.is_ok() {
                        removed += 1;
                    }
                } else if tokio::fs::remove_file(&p).await.is_ok() {
                    removed += 1;
                }
            }
        }
    }
    Ok(ok(json!({ "purged": true, "removedEntries": removed }), "Nginx FastCGI cache purged"))
}

// ============================================================================
// 3. GPU MANAGER (nvidia-smi metrics, compute processes, power limit, reset)
// ============================================================================

pub async fn gpu_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let smi = run_safe_command(
        "nvidia-smi",
        &[
            "--query-gpu=index,name,memory.total,memory.used,memory.free,utilization.gpu,temperature.gpu,power.draw,power.limit",
            "--format=csv,noheader,nounits",
        ],
        3000,
    )
    .await;
    let gpus: Vec<Value> = if smi.ok {
        smi.stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let c: Vec<&str> = l.split(',').map(str::trim).collect();
                json!({
                    "index": c.first().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0),
                    "name": c.get(1).copied().unwrap_or(""),
                    "memoryTotalMb": c.get(2).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                    "memoryUsedMb": c.get(3).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                    "memoryFreeMb": c.get(4).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                    "utilizationPct": c.get(5).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                    "temperatureC": c.get(6).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                    "powerDrawW": c.get(7).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                    "powerLimitW": c.get(8).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                })
            })
            .collect()
    } else {
        vec![]
    };
    Ok(ok(
        json!({ "nvidiaAvailable": smi.ok, "gpus": gpus, "raw": smi.stdout }),
        "GPU status retrieved",
    ))
}

pub async fn gpu_processes(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let smi = run_safe_command(
        "nvidia-smi",
        &["--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader,nounits"],
        3000,
    )
    .await;
    let procs: Vec<Value> = if smi.ok {
        smi.stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let c: Vec<&str> = l.split(',').map(str::trim).collect();
                json!({
                    "pid": c.first().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0),
                    "processName": c.get(1).copied().unwrap_or(""),
                    "usedMemoryMb": c.get(2).and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
                })
            })
            .collect()
    } else {
        vec![]
    };
    Ok(ok(json!({ "processes": procs }), "GPU processes retrieved"))
}

pub async fn gpu_kill(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let pid = body["pid"].as_u64().ok_or_else(|| AppError::BadRequest("Invalid PID".into()))?;
    if pid <= 1 {
        return Err(AppError::BadRequest("Protected PID cannot be killed".into()));
    }
    let pid_s = pid.to_string();
    let out = run_safe_command("kill", &["-TERM", &pid_s], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "killed": true, "pid": pid }), "GPU process terminated"))
}

pub async fn gpu_power_limit(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let index = body["index"].as_u64().unwrap_or(0).to_string();
    let watts = body["watts"]
        .as_u64()
        .ok_or_else(|| AppError::BadRequest("watts is required".into()))?
        .clamp(10, 1000)
        .to_string();
    let out = run_safe_command("nvidia-smi", &["-i", &index, "-pl", &watts], 4000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "index": index, "watts": watts, "updated": true }), "GPU power limit updated"))
}

pub async fn gpu_reset(
    user: AuthUser,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let index = body
        .as_ref()
        .and_then(|b| b.0["index"].as_u64())
        .unwrap_or(0)
        .to_string();
    let out = run_safe_command("nvidia-smi", &["--gpu-reset", "-i", &index], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "reset": true, "index": index }), "GPU reset completed"))
}

// ============================================================================
// 4. POWER MANAGEMENT (profiles, cpufreq governor/frequency, thermal, fans)
// ============================================================================

pub async fn power_get_profiles(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let active = run_safe_command("powerprofilesctl", &["get"], 2000).await;
    let gov = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .await
        .unwrap_or_else(|_| "unknown".into());
    let avail = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors")
        .await
        .unwrap_or_else(|_| "performance powersave".into());
    Ok(ok(
        json!({
            "activeProfile": if active.ok { active.stdout.trim() } else { gov.trim() },
            "governor": gov.trim(),
            "profiles": avail.split_whitespace().collect::<Vec<_>>(),
        }),
        "Power profiles retrieved",
    ))
}

pub async fn power_set_profile(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let profile = body["profile"].as_str().unwrap_or("").trim();
    if !matches!(profile, "performance" | "balanced" | "power-saver" | "powersave" | "ondemand" | "schedutil") {
        return Err(AppError::BadRequest("Invalid power profile".into()));
    }
    let pp = run_safe_command("powerprofilesctl", &["set", profile], 3000).await;
    if pp.ok {
        return Ok(ok(json!({ "profile": profile, "applied": true }), "Power profile applied"));
    }
    let gov = if profile == "power-saver" { "powersave" } else if profile == "balanced" { "schedutil" } else { profile };
    apply_cpu_governor(gov).await?;
    Ok(ok(json!({ "profile": gov, "applied": true }), "CPU governor profile applied"))
}

async fn apply_cpu_governor(gov: &str) -> Result<usize, AppError> {
    let mut updated = 0usize;
    if let Ok(mut entries) = tokio::fs::read_dir("/sys/devices/system/cpu").await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("cpu") && name[3..].chars().all(|c| c.is_ascii_digit()) {
                let p = entry.path().join("cpufreq/scaling_governor");
                if p.exists() && tokio::fs::write(&p, gov.as_bytes()).await.is_ok() {
                    updated += 1;
                }
            }
        }
    }
    if updated == 0 {
        let out = run_safe_command("cpupower", &["frequency-set", "-g", gov], 3000).await;
        if !out.ok {
            return Err(AppError::Internal("Tidak dapat mengubah CPU governor (cpufreq tidak tersedia)".into()));
        }
        updated = 1;
    }
    Ok(updated)
}

pub async fn power_cpu_info(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let gov = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .await
        .unwrap_or_else(|_| "unknown".into());
    let cur_khz = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
        .await
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let min_khz = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq")
        .await
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let max_khz = tokio::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq")
        .await
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Ok(ok(
        json!({
            "governor": gov.trim(),
            "currentMhz": cur_khz / 1000,
            "minMhz": min_khz / 1000,
            "maxMhz": max_khz / 1000,
        }),
        "CPU power state retrieved",
    ))
}

pub async fn power_set_governor(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let gov = body["governor"].as_str().unwrap_or("").trim();
    if !matches!(gov, "performance" | "powersave" | "ondemand" | "conservative" | "schedutil") {
        return Err(AppError::BadRequest("Invalid CPU governor".into()));
    }
    let count = apply_cpu_governor(gov).await?;
    Ok(ok(json!({ "governor": gov, "cpusUpdated": count }), "CPU governor updated"))
}

pub async fn power_set_frequency(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let max_khz = body["maxKhz"]
        .as_u64()
        .or_else(|| body["maxMhz"].as_u64().map(|m| m * 1000))
        .ok_or_else(|| AppError::BadRequest("maxKhz atau maxMhz wajib diisi".into()))?
        .clamp(400_000, 8_000_000)
        .to_string();
    let out = run_safe_command("cpupower", &["frequency-set", "-u", &format!("{max_khz}kHz")], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "maxKhz": max_khz, "updated": true }), "CPU frequency cap updated"))
}

pub async fn power_thermal(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let mut zones = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir("/sys/class/thermal").await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("thermal_zone") {
                let ztype = tokio::fs::read_to_string(p.join("type")).await.unwrap_or_default();
                let temp_milli = tokio::fs::read_to_string(p.join("temp"))
                    .await
                    .ok()
                    .and_then(|s| s.trim().parse::<f64>().ok())
                    .unwrap_or(0.0);
                zones.push(json!({ "zone": name, "type": ztype.trim(), "tempC": (temp_milli / 100.0).round() / 10.0 }));
            }
        }
    }
    Ok(ok(json!({ "zones": zones }), "Thermal sensors retrieved"))
}

pub async fn power_fans(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let mut fans = Vec::new();
    if let Ok(mut hwmon) = tokio::fs::read_dir("/sys/class/hwmon").await {
        while let Ok(Some(entry)) = hwmon.next_entry().await {
            let dir = entry.path();
            if let Ok(mut files) = tokio::fs::read_dir(&dir).await {
                while let Ok(Some(f)) = files.next_entry().await {
                    let fname = f.file_name().to_string_lossy().to_string();
                    if fname.starts_with("fan") && fname.ends_with("_input") {
                        let rpm = tokio::fs::read_to_string(f.path())
                            .await
                            .ok()
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .unwrap_or(0);
                        fans.push(json!({ "sensor": fname, "rpm": rpm }));
                    }
                }
            }
        }
    }
    Ok(ok(json!({ "fans": fans }), "Fan speeds retrieved"))
}

pub async fn power_action(
    user: AuthUser,
    Path(action): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    if !matches!(action.as_str(), "suspend" | "hibernate" | "hybrid-sleep" | "reboot" | "poweroff") {
        return Err(AppError::BadRequest("Unsupported power action".into()));
    }
    let act = action.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let _ = run_safe_command("systemctl", &[&act], 5000).await;
    });
    Ok(ok(json!({ "action": action, "scheduled": true }), "Power action scheduled"))
}

// ============================================================================
// 5. IOT MANAGER (Mosquitto MQTT, HomeAssistant, Node-RED, Local Discovery)
// ============================================================================

pub async fn iot_mqtt_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let installed = run_safe_command("which", &["mosquitto"], 2000).await.ok;
    let (_, active, state) = service_is_active("mosquitto").await;
    Ok(ok(
        json!({ "installed": installed, "active": active, "state": state }),
        "MQTT status retrieved",
    ))
}

pub async fn iot_mqtt_install(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let cmd = pkg_install_cmd("mosquitto").await;
    let guard = ctx
        .locks
        .try_acquire_owned("pkg:mosquitto")
        .map_err(AppError::Conflict)?;
    let pid = ctx
        .processes
        .spawn_command("Install Mosquitto MQTT", "sh", vec!["-c".into(), cmd], Some(guard))
        .await;
    Ok(ok(json!({ "started": true, "processId": pid }), "Mosquitto install started"))
}

pub async fn iot_mqtt_control(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let action = body["action"].as_str().unwrap_or("restart");
    let out = service_control("mosquitto", action).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "action": action, "success": true }), "Mosquitto service controlled"))
}

pub async fn iot_mqtt_get_config(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let path = if std::path::Path::new("/etc/mosquitto/conf.d/panelku.conf").exists() {
        "/etc/mosquitto/conf.d/panelku.conf"
    } else {
        "/etc/mosquitto/mosquitto.conf"
    };
    let config = tokio::fs::read_to_string(path).await.unwrap_or_default();
    Ok(ok(json!({ "path": path, "config": config }), "MQTT config retrieved"))
}

pub async fn iot_mqtt_save_config(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let cfg = body["config"].as_str().unwrap_or("");
    if cfg.trim().is_empty() {
        return Err(AppError::BadRequest("MQTT config is empty".into()));
    }
    tokio::fs::create_dir_all("/etc/mosquitto/conf.d")
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    tokio::fs::write("/etc/mosquitto/conf.d/panelku.conf", cfg.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = service_control("mosquitto", "restart").await;
    Ok(ok(json!({ "saved": true }), "MQTT config saved"))
}

pub async fn iot_mqtt_list_users(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let raw = tokio::fs::read_to_string("/etc/mosquitto/passwd")
        .await
        .unwrap_or_default();
    let users: Vec<Value> = raw
        .lines()
        .filter_map(|l| l.split(':').next())
        .filter(|s| !s.is_empty())
        .map(|u| json!({ "username": u }))
        .collect();
    Ok(ok(json!({ "users": users }), "MQTT users retrieved"))
}

pub async fn iot_mqtt_add_user(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let uname = body["username"].as_str().unwrap_or("").trim();
    let pw = body["password"].as_str().unwrap_or("");
    if !valid_ident(uname) || pw.len() < 6 {
        return Err(AppError::BadRequest("Username tidak valid atau password < 6 karakter".into()));
    }
    let passwd_file = "/etc/mosquitto/passwd";
    if !std::path::Path::new(passwd_file).exists() {
        tokio::fs::create_dir_all("/etc/mosquitto")
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let _ = tokio::fs::write(passwd_file, b"").await;
    }
    let out = run_safe_command("mosquitto_passwd", &["-b", passwd_file, uname, pw], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = service_control("mosquitto", "reload").await;
    Ok(ok(json!({ "username": uname, "added": true }), "MQTT user saved"))
}

pub async fn iot_mqtt_delete_user(
    user: AuthUser,
    Query(q): Query<std::collections::HashMap<String, String>>,
    body: Option<Json<Value>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let uname = body
        .as_ref()
        .and_then(|b| b.0["username"].as_str().map(String::from))
        .or_else(|| q.get("username").cloned())
        .unwrap_or_default();
    let uname = uname.trim();
    if !valid_ident(uname) {
        return Err(AppError::BadRequest("Invalid MQTT username".into()));
    }
    let out = run_safe_command("mosquitto_passwd", &["-D", "/etc/mosquitto/passwd", uname], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let _ = service_control("mosquitto", "reload").await;
    Ok(ok(json!({ "username": uname, "deleted": true }), "MQTT user removed"))
}

pub async fn iot_mqtt_publish(
    user: AuthUser,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let topic = body["topic"].as_str().unwrap_or("").trim();
    let payload = body["payload"]
        .as_str()
        .or_else(|| body["message"].as_str())
        .unwrap_or("");
    if topic.is_empty() || topic.contains('\n') {
        return Err(AppError::BadRequest("MQTT topic required".into()));
    }
    let out = run_safe_command(
        "mosquitto_pub",
        &["-h", "127.0.0.1", "-t", topic, "-m", payload],
        3000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "published": true, "topic": topic }), "MQTT message published"))
}

async fn container_iot_status(name: &str, url: &str) -> Value {
    let ps = run_safe_command(
        "docker",
        &["ps", "-a", "--filter", &format!("name={name}"), "--format", "{{.Names}}|{{.Status}}|{{.Ports}}"],
        3000,
    )
    .await;
    let healthy = probe_url("GET", url, 2).await.is_ok();
    let line = ps.stdout.lines().next().unwrap_or("").trim().to_string();
    json!({
        "installed": !line.is_empty(),
        "running": line.to_lowercase().contains("up") || healthy,
        "healthy": healthy,
        "container": line,
    })
}

pub async fn iot_homeassistant_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let st = container_iot_status("homeassistant", "http://127.0.0.1:8123").await;
    Ok(ok(st, "Home Assistant status retrieved"))
}

pub async fn iot_homeassistant_install(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let guard = ctx
        .locks
        .try_acquire_owned("docker:homeassistant")
        .map_err(AppError::Conflict)?;
    let args = vec![
        "run".into(), "-d".into(), "--name".into(), "homeassistant".into(),
        "--restart".into(), "unless-stopped".into(), "--network".into(), "host".into(),
        "-v".into(), "/opt/homeassistant:/config".into(),
        "ghcr.io/home-assistant/home-assistant:stable".into(),
    ];
    let pid = ctx
        .processes
        .spawn_command("Install Home Assistant container", "docker", args, Some(guard))
        .await;
    Ok(ok(json!({ "started": true, "processId": pid }), "Home Assistant deployment started"))
}

pub async fn iot_nodered_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let st = container_iot_status("nodered", "http://127.0.0.1:1880").await;
    Ok(ok(st, "Node-RED status retrieved"))
}

pub async fn iot_nodered_install(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let guard = ctx
        .locks
        .try_acquire_owned("docker:nodered")
        .map_err(AppError::Conflict)?;
    let args = vec![
        "run".into(), "-d".into(), "--name".into(), "nodered".into(),
        "--restart".into(), "unless-stopped".into(), "-p".into(), "1880:1880".into(),
        "-v".into(), "/opt/nodered:/data".into(),
        "nodered/node-red:latest".into(),
    ];
    let pid = ctx
        .processes
        .spawn_command("Install Node-RED container", "docker", args, Some(guard))
        .await;
    Ok(ok(json!({ "started": true, "processId": pid }), "Node-RED deployment started"))
}

pub async fn iot_discover(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let neigh = run_safe_command("ip", &["neigh", "show"], 3000).await;
    let devices: Vec<Value> = neigh
        .stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let p: Vec<&str> = l.split_whitespace().collect();
            json!({
                "ip": p.first().copied().unwrap_or(""),
                "interface": p.get(2).copied().unwrap_or(""),
                "mac": p.get(4).copied().unwrap_or(""),
                "state": p.last().copied().unwrap_or(""),
            })
        })
        .collect();
    Ok(ok(json!({ "devices": devices }), "Local network devices discovered"))
}

pub async fn iot_metrics(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let ss = run_safe_command("ss", &["-H", "-tn", "sport", "=", ":1883"], 2000).await;
    let connected_clients = ss.stdout.lines().filter(|l| !l.trim().is_empty()).count();
    let (_, mqtt_active, _) = service_is_active("mosquitto").await;
    Ok(ok(
        json!({ "mqttActive": mqtt_active, "mqttConnectedClients": connected_clients }),
        "IoT metrics retrieved",
    ))
}

// ============================================================================
// 6. WHATSAPP GATEWAY SESSIONS
// ============================================================================

pub async fn wa_create_account(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let session_name = body["sessionName"]
        .as_str()
        .or_else(|| body["name"].as_str())
        .unwrap_or("")
        .trim();
    if !valid_ident(session_name) {
        return Err(AppError::BadRequest("Invalid WhatsApp sessionName".into()));
    }
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let webhook_url = body["webhookUrl"].as_str().map(str::trim);
    sqlx::query(
        "INSERT INTO whatsapp_sessions (id, session_name, status, webhook_url, created_at, updated_at)
         VALUES (?1, ?2, 'initializing', ?3, ?4, ?4)",
    )
    .bind(&id)
    .bind(session_name)
    .bind(webhook_url)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(
        json!({ "id": id, "sessionName": session_name, "status": "initializing", "webhookUrl": webhook_url }),
        "WhatsApp session created",
    ))
}

pub async fn wa_get_account(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let row: Option<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, session_name, status, webhook_url FROM whatsapp_sessions WHERE id = ?1 OR session_name = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;
    let (sid, name, status, webhook) =
        row.ok_or_else(|| AppError::NotFound("WhatsApp session not found".into()))?;
    Ok(ok(
        json!({ "id": sid, "sessionName": name, "status": status, "webhookUrl": webhook }),
        "WhatsApp session retrieved",
    ))
}

pub async fn wa_delete_account(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let res = sqlx::query("DELETE FROM whatsapp_sessions WHERE id = ?1 OR session_name = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("WhatsApp session not found".into()));
    }
    Ok(ok(json!({ "deleted": true, "id": id }), "WhatsApp session deleted"))
}

pub async fn wa_update_webhook(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let webhook = body["webhookUrl"].as_str().unwrap_or("").trim();
    if !webhook.is_empty() {
        panelku_core::http::validate_public_url(webhook)
            .await
            .map_err(|e| AppError::BadRequest(format!("Invalid webhookUrl: {e}")))?;
    }
    let now = chrono::Utc::now().to_rfc3339();
    let res = sqlx::query(
        "UPDATE whatsapp_sessions SET webhook_url = ?1, updated_at = ?2 WHERE id = ?3 OR session_name = ?3",
    )
    .bind(if webhook.is_empty() { None } else { Some(webhook) })
    .bind(&now)
    .bind(&id)
    .execute(&ctx.db)
    .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("WhatsApp session not found".into()));
    }
    Ok(ok(json!({ "updated": true, "id": id, "webhookUrl": webhook }), "Webhook updated"))
}

pub async fn wa_send_message(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let row: Option<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, session_name, webhook_url FROM whatsapp_sessions WHERE id = ?1 OR session_name = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;
    let (sid, name, session_hook) =
        row.ok_or_else(|| AppError::NotFound("WhatsApp session not found".into()))?;
    let to = body["to"].as_str().unwrap_or("").trim();
    let message = body["message"]
        .as_str()
        .or_else(|| body["text"].as_str())
        .unwrap_or("")
        .trim();
    if to.is_empty() || message.is_empty() {
        return Err(AppError::BadRequest("to and message are required".into()));
    }
    let gateway_url: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT value FROM settings WHERE key = 'whatsapp_gateway_url' LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await?;
    let target_url = gateway_url
        .and_then(|(v,)| v)
        .filter(|s| !s.trim().is_empty())
        .or(session_hook)
        .ok_or_else(|| {
            AppError::BadRequest(
                "No whatsapp_gateway_url in settings or session webhookUrl configured".into(),
            )
        })?;
    panelku_core::http::validate_public_url(&target_url)
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid target gateway URL: {e}")))?;
    let payload = json!({
        "sessionId": sid,
        "sessionName": name,
        "to": to,
        "message": message,
    });
    let (status, resp) = request_json("POST", &target_url, &[], Some(&payload), 10)
        .await
        .map_err(AppError::Internal)?;
    Ok(ok(
        json!({ "dispatched": status < 400, "httpStatus": status, "response": resp }),
        "WhatsApp message dispatched",
    ))
}
