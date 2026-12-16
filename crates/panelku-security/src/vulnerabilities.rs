use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemediateBody {
    pub finding_id: String,
}

async fn check_nginx_server_tokens_off() -> bool {
    // Cek via `nginx -T` terlebih dahulu agar mencakup seluruh include / conf.d
    let dump = run_safe_command("nginx", &["-T"], 5000).await;
    if dump.ok {
        for line in dump.stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('#') && trimmed.contains("server_tokens") && trimmed.contains("off") {
                return true;
            }
        }
    }
    // Fallback baca langsung /etc/nginx/nginx.conf
    if let Ok(content) = tokio::fs::read_to_string("/etc/nginx/nginx.conf").await {
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('#') && trimmed.contains("server_tokens") && trimmed.contains("off") {
                return true;
            }
        }
    }
    false
}

pub async fn run_scan(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let mut findings: Vec<Value> = Vec::new();
    let mut score: i64 = 100;

    // 1. Nginx Server Tokens check (mengatasi false positive dengan parsing komentar & nginx -T)
    let nginx_installed = run_safe_command("which", &["nginx"], 3000).await.ok;
    if nginx_installed && !check_nginx_server_tokens_off().await {
        score -= 10;
        findings.push(json!({
            "id": "nginx_server_tokens",
            "title": "Nginx Server Header Information Disclosure",
            "severity": "medium",
            "cvss": 5.3,
            "component": "Nginx Web Server",
            "remediable": true,
            "description": "Directive server_tokens off; belum terdeteksi aktif di konfigurasi Nginx.",
        }));
    }

    // 2. SSH Root Login & Password Auth check
    if let Ok(sshd) = tokio::fs::read_to_string("/etc/ssh/sshd_config").await {
        let permit_root_yes = sshd.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.eq_ignore_ascii_case("PermitRootLogin yes")
        });
        if permit_root_yes {
            score -= 20;
            findings.push(json!({
                "id": "ssh_disable_root",
                "title": "SSH PermitRootLogin Enabled",
                "severity": "high",
                "cvss": 7.5,
                "component": "OpenSSH Server",
                "remediable": true,
                "description": "Login root langsung via SSH diizinkan di /etc/ssh/sshd_config.",
            }));
        }
    }

    // 3. Firewall active check (UFW / nftables)
    let ufw = run_safe_command("ufw", &["status"], 3000).await;
    let nft = run_safe_command("nft", &["list", "ruleset"], 3000).await;
    let fw_active = (ufw.ok && ufw.stdout.contains("Status: active"))
        || (nft.ok && !nft.stdout.trim().is_empty());
    if !fw_active {
        score -= 20;
        findings.push(json!({
            "id": "enable_firewall",
            "title": "Host Firewall Inactive",
            "severity": "high",
            "cvss": 7.8,
            "component": "UFW / nftables",
            "remediable": true,
            "description": "Tidak ada aturan firewall aktif (UFW maupun nftables).",
        }));
    }

    let final_score = score.max(0);
    let summary = json!({
        "totalFindings": findings.len(),
        "high": findings.iter().filter(|f| f["severity"] == "high").count(),
        "medium": findings.iter().filter(|f| f["severity"] == "medium").count(),
        "low": findings.iter().filter(|f| f["severity"] == "low").count(),
    });

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO security_scans (id, score, summary, findings, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&id)
    .bind(final_score)
    .bind(summary.to_string())
    .bind(serde_json::to_string(&findings).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({
            "id": id,
            "score": final_score,
            "summary": summary,
            "findings": findings,
            "createdAt": now,
        }),
        "Pemindaian kerentanan selesai",
    ))
}

pub async fn get_history(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let rows: Vec<(String, i64, String, String, String)> = sqlx::query_as(
        "SELECT id, score, summary, findings, created_at FROM security_scans ORDER BY created_at DESC LIMIT 20",
    )
    .fetch_all(&ctx.db)
    .await?;

    let scans: Vec<Value> = rows
        .into_iter()
        .map(|(id, score, summary, findings, created_at)| {
            json!({
                "id": id,
                "score": score,
                "summary": serde_json::from_str::<Value>(&summary).unwrap_or_else(|_| json!({})),
                "findings": serde_json::from_str::<Value>(&findings).unwrap_or_else(|_| json!([])),
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "scans": scans }),
        "Riwayat pemindaian kerentanan berhasil diambil",
    ))
}

pub async fn remediate(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<RemediateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let guard = ctx
        .locks
        .try_acquire_owned("vuln_remediate")
        .map_err(AppError::Conflict)?;

    let (label, script) = match body.finding_id.as_str() {
        "nginx_server_tokens" => (
            "Remediasi Nginx server_tokens off",
            "if ! grep -qE '^[[:space:]]*server_tokens[[:space:]]+off;' /etc/nginx/nginx.conf; then sed -i '/http {/a \\    server_tokens off;' /etc/nginx/nginx.conf; fi && nginx -t && systemctl reload nginx",
        ),
        "ssh_disable_root" => (
            "Remediasi SSH PermitRootLogin",
            "sed -i 's/^PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && sshd -t && (systemctl reload ssh || systemctl reload sshd)",
        ),
        "enable_firewall" => (
            "Aktivasi UFW Firewall",
            "ufw allow 22/tcp && ufw --force enable",
        ),
        _ => return Err(AppError::BadRequest("ID temuan remediasi tidak dikenal".into())),
    };

    let process_id = ctx
        .processes
        .spawn_command(label, "bash", vec!["-c".into(), script.into()], Some(guard))
        .await;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "remediate",
        "vulnerabilities",
        Some(body.finding_id.clone()),
        Some(label.to_string()),
    );

    Ok(ok(
        json!({ "processId": process_id, "findingId": body.finding_id }),
        "Proses remediasi dimulai",
    ))
}

pub async fn remediate_by_path(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    remediate(user, State(ctx), Json(RemediateBody { finding_id: id })).await
}

pub async fn export_report(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let row: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT score, summary, findings, created_at FROM security_scans ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await?;

    let markdown = match row {
        Some((score, _summary, findings, created_at)) => format!(
            "# PanelKu Vulnerability Report\n\n- Date: {created_at}\n- Score: {score}/100\n\n## Findings\n```json\n{findings}\n```\n"
        ),
        None => "# PanelKu Vulnerability Report\n\nNo scans recorded yet.\n".to_string(),
    };

    Ok(ok(json!({ "markdown": markdown }), "Report exported"))
}

pub async fn ask_ai(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let title = body["title"]
        .as_str()
        .or_else(|| body["findingId"].as_str())
        .unwrap_or("Security Finding");
    let description = body["description"].as_str().unwrap_or("");
    let remediation = body["remediation"]
        .as_str()
        .unwrap_or("Review service configuration, apply least privilege, and restrict network exposure.");

    let user_prompt = format!(
        "Vulnerability: {title}\nDescription: {description}\nSuggested remediation: {remediation}\nExplain the risk briefly and provide safe Linux shell verification/remediation steps."
    );

    let advice = match panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are a Linux server security auditor. Provide concise, safe, actionable remediation guidance.",
        &user_prompt,
    )
    .await
    {
        Ok(reply) => reply,
        Err(_) => format!(
            "Analysis for '{title}': {remediation}\n\nVerify configuration syntax (e.g. `nginx -t` / `sshd -t`) before reloading services. (Configure your AI Key in Settings -> Profile for deeper AI analysis.)"
        ),
    };

    Ok(ok(
        json!({ "advice": advice }),
        "AI remediation guidance generated",
    ))
}

pub async fn ignore_finding(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let key = format!("vuln_ignored_{}", id.trim());
    let uid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, 'true', 'boolean', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = 'true', updated_at = excluded.updated_at",
    )
    .bind(&uid)
    .bind(&key)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "id": id, "ignored": true }), "Finding ignored"))
}
