use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct AddWafRuleBody {
    pub r#type: String,
    pub value: String,
    pub action: String,
    pub description: Option<String>,
}

pub async fn list_rules(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, type, value, action, description, created_at FROM waf_rules ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let rules: Vec<Value> = rows
        .into_iter()
        .map(|(id, r#type, value, action, description, created_at)| {
            json!({
                "id": id,
                "type": r#type,
                "value": value,
                "action": action,
                "description": description,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "rules": rules }),
        "Daftar aturan WAF berhasil diambil",
    ))
}

pub async fn add_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddWafRuleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    if !matches!(body.r#type.as_str(), "ip" | "cidr" | "ua" | "path") {
        return Err(AppError::BadRequest("Tipe aturan WAF tidak valid".into()));
    }
    if !matches!(body.action.as_str(), "block" | "allow" | "log") {
        return Err(AppError::BadRequest("Aksi WAF tidak valid".into()));
    }
    if body.value.trim().is_empty() {
        return Err(AppError::BadRequest("Nilai aturan WAF wajib diisi".into()));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    )
    .bind(&id)
    .bind(&body.r#type)
    .bind(body.value.trim())
    .bind(&body.action)
    .bind(&body.description)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "id": id, "type": body.r#type, "value": body.value.trim(), "action": body.action }),
        "Aturan WAF berhasil ditambahkan",
    ))
}

pub async fn delete_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    sqlx::query("DELETE FROM waf_rules WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "deleted": true }),
        "Aturan WAF berhasil dihapus",
    ))
}

pub async fn list_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, user_agent, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await?;

    let hits: Vec<Value> = rows
        .into_iter()
        .map(|(id, ip, path, user_agent, action, created_at)| {
            json!({
                "id": id,
                "ip": ip,
                "path": path,
                "userAgent": user_agent,
                "action": action,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "hits": hits }),
        "Log honeypot berhasil diambil",
    ))
}

pub async fn clear_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    sqlx::query("DELETE FROM honeypot_hits")
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "cleared": true }), "Log honeypot berhasil dibersihkan"))
}

pub async fn fail2ban_logs(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["fail2ban-client"], 2000).await.ok;
    let svc = panelku_core::guard::run_safe_command("systemctl", &["is-active", "fail2ban"], 2500).await;
    let status = if installed {
        panelku_core::guard::run_safe_command("fail2ban-client", &["status"], 3000).await
    } else {
        panelku_core::guard::CommandOutput { ok: false, stdout: String::new(), stderr: String::new(), exit_code: 1 }
    };
    let raw_log = tokio::fs::read_to_string("/var/log/fail2ban.log").await.unwrap_or_default();
    let logs: Vec<String> = raw_log
        .lines()
        .rev()
        .take(100)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| s.to_string())
        .collect();
    Ok(ok(
        json!({
            "installed": installed,
            "active": svc.ok && svc.stdout.trim() == "active",
            "status": status.stdout,
            "logs": logs,
        }),
        "Fail2Ban logs retrieved",
    ))
}

pub async fn crowdsec_status(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    let svc = panelku_core::guard::run_safe_command("systemctl", &["is-active", "crowdsec"], 2500).await;
    Ok(ok(
        json!({
            "installed": installed,
            "active": svc.ok && svc.stdout.trim() == "active",
        }),
        "CrowdSec status retrieved",
    ))
}

pub async fn crowdsec_decisions(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let out = panelku_core::guard::run_safe_command("cscli", &["decisions", "list", "-o", "json"], 5000).await;
    let decisions: Value = if out.ok {
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };
    Ok(ok(json!({ "decisions": decisions }), "CrowdSec decisions retrieved"))
}

#[derive(Deserialize)]
pub struct CrowdsecDecisionBody {
    pub ip: String,
    pub duration: Option<String>,
    pub reason: Option<String>,
}

pub async fn crowdsec_add_decision(
    user: AuthUser,
    Json(body): Json<CrowdsecDecisionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let ip = body.ip.trim();
    if ip.is_empty() || ip.contains(char::is_whitespace) {
        return Err(AppError::BadRequest("Invalid IP address".into()));
    }
    let dur = body.duration.as_deref().unwrap_or("24h");
    let reason = body.reason.as_deref().unwrap_or("PanelKu WAF manual ban");
    let out = panelku_core::guard::run_safe_command(
        "cscli",
        &["decisions", "add", "--ip", ip, "--duration", dur, "--reason", reason],
        5000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "ip": ip, "banned": true }), "CrowdSec decision added"))
}

pub async fn crowdsec_delete_decision(
    user: AuthUser,
    axum::extract::Path(ip): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let clean = ip.trim();
    let out = panelku_core::guard::run_safe_command("cscli", &["decisions", "delete", "--ip", clean], 5000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "ip": clean, "deleted": true }), "CrowdSec decision removed"))
}

pub async fn crowdsec_sync(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let out = panelku_core::guard::run_safe_command("cscli", &["hub", "update"], 15_000).await;
    Ok(ok(json!({ "synced": out.ok, "output": out.stdout }), "CrowdSec hub synced"))
}

#[derive(Clone, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WafCrsConfig {
    pub mode: String,
    pub paranoia_level: u8,
    pub disabled_rule_ids: Vec<u32>,
}

impl Default for WafCrsConfig {
    fn default() -> Self {
        Self {
            mode: "DetectionOnly".into(),
            paranoia_level: 1,
            disabled_rule_ids: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateWafEngineBody {
    pub mode: Option<String>,
    pub paranoia_level: Option<u8>,
    pub disabled_rule_ids: Option<Vec<u32>>,
}

async fn load_crs_config(db: &sqlx::SqlitePool) -> WafCrsConfig {
    let row: Result<Option<(Option<String>,)>, _> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'waf_crs_config'")
            .fetch_optional(db)
            .await;
    row.ok()
        .flatten()
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<WafCrsConfig>(&s).ok())
        .unwrap_or_default()
}

fn render_modsec_overrides(cfg: &WafCrsConfig) -> String {
    let mut out = String::new();
    out.push_str("# Managed by PanelKu Rust WAF Engine\n");
    out.push_str(&format!("SecRuleEngine {}\n", cfg.mode));
    out.push_str(&format!(
        "SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.paranoia_level={}\"\n",
        cfg.paranoia_level.clamp(1, 4)
    ));
    for id in &cfg.disabled_rule_ids {
        out.push_str(&format!("SecRuleRemoveById {id}\n"));
    }
    out
}

async fn save_and_write_crs_config(
    ctx: &SecurityCtx,
    cfg: &WafCrsConfig,
) -> Result<String, AppError> {
    let val_str = serde_json::to_string(cfg).unwrap_or_else(|_| "{}".into());
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, group_name, created_at, updated_at)
         VALUES (?1, 'waf_crs_config', ?2, 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&val_str)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let conf_text = render_modsec_overrides(cfg);
    let primary = std::path::Path::new("/etc/nginx/modsec/panelku-overrides.conf");
    let written_path = if std::path::Path::new("/etc/nginx").exists()
        && tokio::fs::create_dir_all("/etc/nginx/modsec").await.is_ok()
        && tokio::fs::write(primary, conf_text.as_bytes()).await.is_ok()
    {
        primary.to_string_lossy().into_owned()
    } else {
        let fallback_dir = ctx.storage_dir.join("waf");
        tokio::fs::create_dir_all(&fallback_dir)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let fallback = fallback_dir.join("panelku-overrides.conf");
        tokio::fs::write(&fallback, conf_text.as_bytes())
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        fallback.to_string_lossy().into_owned()
    };

    if written_path == "/etc/nginx/modsec/panelku-overrides.conf" {
        let test = panelku_core::guard::run_safe_command("nginx", &["-t"], 5000).await;
        if test.ok {
            let _ = panelku_core::distro::service_control("nginx", "reload").await;
        }
    }

    Ok(written_path)
}

fn crs_catalog() -> &'static [(u32, &'static str, &'static str, &'static str)] {
    &[
        (913, "Scanner Detection", "REQUEST-913-SCANNER-DETECTION", "Deteksi bot scanner, nikto, sqlmap, dan user-agent berbahaya"),
        (920, "Protocol Enforcement", "REQUEST-920-PROTOCOL-ENFORCEMENT", "Validasi HTTP method, header, encoding, dan batas ukuran request"),
        (930, "Local File Inclusion (LFI)", "REQUEST-930-APPLICATION-ATTACK-LFI", "Blokir path traversal (../) dan akses file sistem lokal"),
        (931, "Remote File Inclusion (RFI)", "REQUEST-931-APPLICATION-ATTACK-RFI", "Blokir penyisipan URL eksternal pada parameter"),
        (932, "Remote Code Execution (RCE)", "REQUEST-932-APPLICATION-ATTACK-RCE", "Deteksi command injection Unix/Windows & shell metacharacters"),
        (941, "Cross-Site Scripting (XSS)", "REQUEST-941-APPLICATION-ATTACK-XSS", "Deteksi payload <script>, event handler, dan DOM XSS"),
        (942, "SQL Injection (SQLi)", "REQUEST-942-APPLICATION-ATTACK-SQLI", "Deteksi UNION SELECT, tautologi autentikasi, dan blind SQLi"),
        (943, "Session Fixation", "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION", "Perlindungan terhadap manipulasi cookie sesi & token"),
    ]
}

pub async fn engine_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let cfg = load_crs_config(&ctx.db).await;

    let modsec_dir = tokio::fs::try_exists("/etc/nginx/modsec").await.unwrap_or(false)
        || tokio::fs::try_exists("/etc/modsecurity").await.unwrap_or(false);
    let crs_dir = tokio::fs::try_exists("/usr/share/modsecurity-crs")
        .await
        .unwrap_or(false)
        || tokio::fs::try_exists("/etc/nginx/modsec/coreruleset")
            .await
            .unwrap_or(false);
    let coraza_installed =
        panelku_core::guard::run_safe_command("which", &["coraza"], 1500)
            .await
            .ok
            || tokio::fs::try_exists("/etc/caddy/coraza.conf")
                .await
                .unwrap_or(false);

    Ok(ok(
        json!({
            "modsecurityDetected": modsec_dir,
            "corazaDetected": coraza_installed,
            "owaspCrsInstalled": crs_dir,
            "overridePath": if std::path::Path::new("/etc/nginx/modsec/panelku-overrides.conf").exists() {
                "/etc/nginx/modsec/panelku-overrides.conf".to_string()
            } else {
                ctx.storage_dir.join("waf/panelku-overrides.conf").to_string_lossy().into_owned()
            },
            "config": cfg,
        }),
        "Status engine WAF berhasil diambil",
    ))
}

pub async fn update_engine_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<UpdateWafEngineBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let mut cfg = load_crs_config(&ctx.db).await;

    if let Some(mode) = body.mode {
        let trimmed = mode.trim();
        if !matches!(trimmed, "On" | "DetectionOnly" | "Off") {
            return Err(AppError::BadRequest(
                "Mode WAF harus 'On', 'DetectionOnly', atau 'Off'".into(),
            ));
        }
        cfg.mode = trimmed.to_string();
    }
    if let Some(pl) = body.paranoia_level {
        if !(1..=4).contains(&pl) {
            return Err(AppError::BadRequest("paranoiaLevel harus antara 1 sampai 4".into()));
        }
        cfg.paranoia_level = pl;
    }
    if let Some(ids) = body.disabled_rule_ids {
        cfg.disabled_rule_ids = ids;
        cfg.disabled_rule_ids.sort_unstable();
        cfg.disabled_rule_ids.dedup();
    }

    let path = save_and_write_crs_config(&ctx, &cfg).await?;
    Ok(ok(
        json!({ "config": cfg, "overridePath": path }),
        "Konfigurasi engine WAF & OWASP CRS diperbarui",
    ))
}

pub async fn list_crs_rules(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let cfg = load_crs_config(&ctx.db).await;
    let rules: Vec<Value> = crs_catalog()
        .iter()
        .map(|(id, name, file, desc)| {
            json!({
                "id": id,
                "name": name,
                "ruleFile": file,
                "description": desc,
                "enabled": !cfg.disabled_rule_ids.contains(id),
                "paranoiaLevel": cfg.paranoia_level,
            })
        })
        .collect();
    Ok(ok(
        json!({ "rules": rules, "config": cfg }),
        "Daftar kategori aturan OWASP CRS berhasil diambil",
    ))
}

pub async fn toggle_crs_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(rule_id): Path<u32>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let mut cfg = load_crs_config(&ctx.db).await;
    let enabled = if let Some(pos) = cfg.disabled_rule_ids.iter().position(|&id| id == rule_id) {
        cfg.disabled_rule_ids.remove(pos);
        true
    } else {
        cfg.disabled_rule_ids.push(rule_id);
        cfg.disabled_rule_ids.sort_unstable();
        cfg.disabled_rule_ids.dedup();
        false
    };

    let path = save_and_write_crs_config(&ctx, &cfg).await?;
    Ok(ok(
        json!({
            "ruleId": rule_id,
            "enabled": enabled,
            "disabledRuleIds": cfg.disabled_rule_ids,
            "overridePath": path,
        }),
        if enabled {
            "Aturan CRS diaktifkan"
        } else {
            "Aturan CRS dinonaktifkan (false-positive override)"
        },
    ))
}

pub async fn list_blocked_requests(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let mut events = Vec::new();
    if let Ok(audit) = tokio::fs::read_to_string("/var/log/modsec_audit.log").await {
        for line in audit.lines().rev().take(100) {
            if !line.trim().is_empty() {
                events.push(json!({ "source": "modsecurity", "raw": line }));
            }
        }
    } else if let Ok(err_log) = tokio::fs::read_to_string("/var/log/nginx/error.log").await {
        for line in err_log
            .lines()
            .rev()
            .filter(|l| l.contains("ModSecurity") || l.contains("Coraza") || l.contains("403"))
            .take(100)
        {
            events.push(json!({ "source": "nginx_error", "raw": line }));
        }
    }

    let hits: Vec<(String, String, String, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 50",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let honeypot: Vec<Value> = hits
        .into_iter()
        .map(|(id, ip, path, action, created_at)| {
            json!({ "id": id, "ip": ip, "path": path, "action": action, "createdAt": created_at })
        })
        .collect();

    Ok(ok(
        json!({
            "blockedLogs": events,
            "honeypotSummary": honeypot,
            "totalLogs": events.len(),
        }),
        "Log request terblokir WAF berhasil diambil",
    ))
}

pub async fn sync_to_firewall(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, value FROM waf_rules WHERE action = 'block' AND type IN ('ip', 'cidr')",
    )
    .fetch_all(&ctx.db)
    .await?;

    let mut synced = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::with_capacity(rows.len());

    for (id, value) in rows {
        match crate::firewall::block_ip_in_firewall(&value).await {
            Ok(backend) => {
                synced += 1;
                results.push(json!({ "id": id, "value": value, "ok": true, "backend": backend }));
            }
            Err(err) => {
                failed += 1;
                results.push(json!({ "id": id, "value": value, "ok": false, "error": err }));
            }
        }
    }

    Ok(ok(
        json!({ "synced": synced, "failed": failed, "results": results }),
        "Sinkronisasi aturan blokir WAF ke firewall selesai",
    ))
}
