use std::net::{IpAddr, Ipv4Addr};

use axum::{
    extract::{Path as AxumPath, Request, State},
    http::{header, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;
use crate::xdr::is_private_or_loopback_ip;

type HmacSha256 = Hmac<Sha256>;

// ─────────────────────────────────────────────────────────────────────────────
// Gateway Config (persisted in SQLite `settings` key = 'gateway_ddos_config')
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayConfig {
    #[serde(default)]
    pub under_attack_mode: bool,
    #[serde(default = "def_auto_rps")]
    pub auto_under_attack_rps: u32,
    #[serde(default = "def_api_limit")]
    pub api_rate_limit_per_min: u32,
    #[serde(default = "def_auth_limit")]
    pub auth_rate_limit_per_min: u32,
    #[serde(default = "def_subnet_limit")]
    pub subnet_rate_limit_per_min: u32,
    #[serde(default = "def_pow_diff")]
    pub pow_difficulty: u8,
    #[serde(default = "def_autoban_429")]
    pub auto_ban_429_threshold: u32,
    #[serde(default = "def_tarpit_enabled")]
    pub tarpit_enabled: bool,
    #[serde(default = "def_tarpit_delay_ms")]
    pub tarpit_delay_ms: u64,
}

fn def_auto_rps() -> u32 {
    120
}
fn def_api_limit() -> u32 {
    300
}
fn def_auth_limit() -> u32 {
    15
}
fn def_subnet_limit() -> u32 {
    600
}
fn def_pow_diff() -> u8 {
    4
}
fn def_autoban_429() -> u32 {
    20
}
fn def_tarpit_enabled() -> bool {
    true
}
fn def_tarpit_delay_ms() -> u64 {
    3000
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            under_attack_mode: false,
            auto_under_attack_rps: def_auto_rps(),
            api_rate_limit_per_min: def_api_limit(),
            auth_rate_limit_per_min: def_auth_limit(),
            subnet_rate_limit_per_min: def_subnet_limit(),
            pow_difficulty: def_pow_diff(),
            auto_ban_429_threshold: def_autoban_429(),
            tarpit_enabled: def_tarpit_enabled(),
            tarpit_delay_ms: def_tarpit_delay_ms(),
        }
    }
}

pub async fn load_gateway_config(db: &SqlitePool) -> GatewayConfig {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'gateway_ddos_config'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<GatewayConfig>(&s).ok())
        .unwrap_or_default()
}

pub async fn save_gateway_config(db: &SqlitePool, cfg: &GatewayConfig) -> Result<(), AppError> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let val = serde_json::to_string(cfg).map_err(|e| AppError::Internal(e.to_string()))?;
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'gateway_ddos_config', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&val)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// PoW Challenge & HMAC Clearance Cookie
// ─────────────────────────────────────────────────────────────────────────────

fn hmac_hex(secret: &str, data: &str) -> String {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return String::new();
    };
    mac.update(data.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

fn ct_eq(a: &str, b: &str) -> bool {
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

fn sha256_hex(data: &str) -> String {
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    hex::encode(h.finalize())
}

static CONSUMED_POW_CHALLENGES: std::sync::OnceLock<dashmap::DashMap<String, i64>> =
    std::sync::OnceLock::new();

fn consumed_pow_map() -> &'static dashmap::DashMap<String, i64> {
    CONSUMED_POW_CHALLENGES.get_or_init(dashmap::DashMap::new)
}

pub fn create_pow_challenge(secret: &str, client_ip: &str) -> String {
    let ts = Utc::now().timestamp();
    let nonce_id = Uuid::new_v4().simple().to_string();
    let ip_full = sha256_hex(client_ip);
    let ip_hash = &ip_full[..16];
    let sig = hmac_hex(secret, &format!("pow:{ts}:{nonce_id}:{ip_hash}"));
    format!("{ts}.{nonce_id}.{sig}")
}

pub fn verify_pow_solution(
    secret: &str,
    client_ip: &str,
    challenge: &str,
    nonce: &str,
    difficulty: u8,
) -> bool {
    let parts: Vec<&str> = challenge.splitn(3, '.').collect();
    if parts.len() != 3 {
        return false;
    }
    let (ts_str, nonce_id, sig) = (parts[0], parts[1], parts[2]);
    let Ok(ts) = ts_str.parse::<i64>() else {
        return false;
    };
    let now = Utc::now().timestamp();
    if (now - ts).abs() > 600 {
        return false;
    }
    let ip_full = sha256_hex(client_ip);
    let ip_hash = &ip_full[..16];
    let expected_sig = hmac_hex(secret, &format!("pow:{ts_str}:{nonce_id}:{ip_hash}"));
    if !ct_eq(sig, &expected_sig) {
        return false;
    }
    let zeros = "0".repeat(difficulty.clamp(1, 5) as usize);
    let digest = sha256_hex(&format!("{challenge}:{nonce}"));
    if !digest.starts_with(&zeros) {
        return false;
    }
    let map = consumed_pow_map();
    map.retain(|_, exp| *exp > now - 600);
    map.insert(challenge.to_string(), now).is_none()
}

pub fn sign_clearance(secret: &str, client_ip: &str) -> String {
    let exp = Utc::now().timestamp() + 1800; // 30 min
    let ip_full = sha256_hex(client_ip);
    let ip_hash = &ip_full[..16];
    let payload = format!("{exp}.{ip_hash}");
    let sig = hmac_hex(secret, &format!("clr:{payload}"));
    format!("{payload}.{sig}")
}

pub fn verify_clearance(secret: &str, client_ip: &str, cookie_val: &str) -> bool {
    let parts: Vec<&str> = cookie_val.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    let Ok(exp) = parts[0].parse::<i64>() else {
        return false;
    };
    if Utc::now().timestamp() > exp {
        return false;
    }
    let expected_full = sha256_hex(client_ip);
    let expected_ip_hash = &expected_full[..16];
    if !ct_eq(parts[1], expected_ip_hash) {
        return false;
    }
    let payload = format!("{}.{}", parts[0], parts[1]);
    let expected_sig = hmac_hex(secret, &format!("clr:{payload}"));
    ct_eq(parts[2], &expected_sig)
}

fn html_attr_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn render_pow_challenge_html(challenge: &str, difficulty: u8) -> Response {
    let diff = difficulty.clamp(1, 5);
    let safe_challenge = html_attr_escape(challenge);
    let html = format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PanelKu Shield — Security Verification</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif}}
.card{{max-width:440px;width:90%;padding:32px;border-radius:16px;background:rgba(15,23,42,.92);border:1px solid rgba(56,189,248,.25);text-align:center;box-shadow:0 20px 50px rgba(0,0,0,.5)}}
.spin{{width:36px;height:36px;border:3px solid rgba(56,189,248,.2);border-top-color:#38bdf8;border-radius:50%;margin:0 auto 18px;animation:r 0.9s linear infinite}}
@keyframes r{{to{{transform:rotate(360deg)}}}}
h1{{font-size:19px;margin:0 0 8px}}p{{font-size:13px;color:#94a3b8;line-height:1.6}}code{{color:#38bdf8}}
</style></head><body data-challenge="{safe_challenge}" data-difficulty="{diff}"><div class="card"><div class="spin"></div>
<h1>PanelKu Under-Attack Shield</h1>
<p id="st">Verifying browser integrity (SHA-256 Proof-of-Work, difficulty {diff})...</p>
<p style="font-size:11px;margin-top:18px">Protected by PanelKu Edge Security Gateway</p></div>
<script src="/js/pow-challenge.js"></script></body></html>"#,
    );
    (StatusCode::SERVICE_UNAVAILABLE, Html(html)).into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// L3/L4 Kernel Hardening & nftables Dynamic Set Sync
// ─────────────────────────────────────────────────────────────────────────────

const SYSCTL_ANTIDDOS_PARAMS: &[(&str, &str)] = &[
    ("net.ipv4.tcp_syncookies", "1"),
    ("net.ipv4.tcp_max_syn_backlog", "4096"),
    ("net.ipv4.tcp_synack_retries", "2"),
    ("net.ipv4.tcp_fin_timeout", "15"),
    ("net.ipv4.conf.all.rp_filter", "1"),
    ("net.ipv4.conf.default.rp_filter", "1"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
    ("net.core.somaxconn", "4096"),
];

pub async fn apply_kernel_ddos_hardening() -> Value {
    let mut applied: Vec<Value> = Vec::new();
    let mut conf_lines: Vec<String> = vec![
        "# Managed by PanelKu v5 Edge Security Gateway".to_string(),
    ];
    for (key, val) in SYSCTL_ANTIDDOS_PARAMS {
        let kv = format!("{key}={val}");
        let out = run_safe_command("sysctl", &["-w", &kv], 3000).await;
        applied.push(json!({
            "key": key,
            "value": val,
            "ok": out.ok,
            "error": if out.ok { Value::Null } else { Value::String(out.stderr.trim().to_string()) },
        }));
        conf_lines.push(format!("{key} = {val}"));
    }
    let persisted = tokio::fs::write(
        "/etc/sysctl.d/99-panelku-antiddos.conf",
        conf_lines.join("\n") + "\n",
    )
    .await
    .is_ok();
    json!({ "applied": applied, "persisted": persisted })
}

fn is_valid_ipv4_or_cidr(raw: &str) -> Option<(String, String)> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
        return None;
    }
    let token = s.split([';', '#', ' ', '\t']).next().unwrap_or("").trim();
    if let Some((ip_s, mask_s)) = token.split_once('/') {
        let ip: Ipv4Addr = ip_s.parse().ok()?;
        let prefix: u8 = mask_s.parse().ok()?;
        if prefix == 0 || prefix > 32 || ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        Some(("".into(), format!("{ip}/{prefix}")))
    } else {
        let ip: Ipv4Addr = token.parse().ok()?;
        if ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified() || ip.is_multicast() {
            return None;
        }
        Some((ip.to_string(), "".into()))
    }
}

pub async fn sync_nftables_blocklist(db: &SqlitePool) -> Value {
    let has_nft = run_safe_command("which", &["nft"], 2000).await.ok;
    if !has_nft {
        return json!({
            "available": false,
            "synced": 0,
            "message": "nftables (nft) is not installed on this host",
        });
    }

    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "DELETE FROM gateway_blocked_ips WHERE expires_at IS NOT NULL AND expires_at != '' AND expires_at < ?1",
    )
    .bind(&now)
    .execute(db)
    .await;

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT ip, cidr FROM gateway_blocked_ips ORDER BY created_at DESC LIMIT 10000",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let elems: Vec<String> = rows
        .into_iter()
        .filter_map(|(ip, cidr)| {
            let v = if !cidr.is_empty() { cidr } else { ip };
            if v.is_empty() || is_private_or_loopback_ip(v.split('/').next().unwrap_or("")) {
                None
            } else {
                Some(v)
            }
        })
        .collect();

    let _ = run_safe_command("nft", &["add", "table", "inet", "panelku_shield"], 3000).await;
    let _ = run_safe_command(
        "nft",
        &[
            "add",
            "set",
            "inet",
            "panelku_shield",
            "blocked_v4",
            "{ type ipv4_addr; flags interval; }",
        ],
        3000,
    )
    .await;
    let _ = run_safe_command(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "panelku_shield",
            "input",
            "{ type filter hook input priority -10; policy accept; }",
        ],
        3000,
    )
    .await;
    let existing_rules = run_safe_command(
        "nft",
        &["list", "chain", "inet", "panelku_shield", "input"],
        3000,
    )
    .await;
    if !existing_rules.stdout.contains("@blocked_v4") {
        let _ = run_safe_command(
            "nft",
            &[
                "add",
                "rule",
                "inet",
                "panelku_shield",
                "input",
                "ip",
                "saddr",
                "@blocked_v4",
                "drop",
            ],
            3000,
        )
        .await;
    }

    let _ = run_safe_command(
        "nft",
        &["flush", "set", "inet", "panelku_shield", "blocked_v4"],
        3000,
    )
    .await;

    let mut synced = 0usize;
    for chunk in elems.chunks(200) {
        let set_arg = format!("{{ {} }}", chunk.join(", "));
        let out = run_safe_command(
            "nft",
            &["add", "element", "inet", "panelku_shield", "blocked_v4", &set_arg],
            5000,
        )
        .await;
        if out.ok {
            synced += chunk.len();
        }
    }

    let _ = sqlx::query("UPDATE gateway_blocked_ips SET synced_nft = 1")
        .execute(db)
        .await;

    json!({
        "available": true,
        "synced": synced,
        "totalEntries": elems.len(),
        "table": "inet panelku_shield",
        "set": "blocked_v4",
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Threat Intelligence Feeds
// ─────────────────────────────────────────────────────────────────────────────

async fn seed_default_feeds_if_empty(db: &SqlitePool) {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gateway_threat_feeds")
        .fetch_one(db)
        .await
        .unwrap_or(0);
    if count > 0 {
        return;
    }
    let now = Utc::now().to_rfc3339();
    let defaults = [
        (
            "Spamhaus DROP (CIDR)",
            "https://www.spamhaus.org/drop/drop.txt",
            "cidr_txt",
        ),
        (
            "FireHOL Level 1 (IP/CIDR)",
            "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            "cidr_txt",
        ),
        (
            "Blocklist.de SSH Attackers",
            "https://lists.blocklist.de/lists/ssh.txt",
            "ip_txt",
        ),
    ];
    for (name, url, fmt) in defaults {
        let _ = sqlx::query(
            "INSERT INTO gateway_threat_feeds (id, name, url, format, enabled, entry_count, created_at)
             VALUES (?1, ?2, ?3, ?4, 0, 0, ?5)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(name)
        .bind(url)
        .bind(fmt)
        .bind(&now)
        .execute(db)
        .await;
    }
}

fn validate_feed_url(raw: &str) -> Result<String, AppError> {
    let url = raw.trim();
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| AppError::BadRequest("Feed URL must start with https:// or http://".into()))?;
    let host_port = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("169.254.")
        || host.starts_with("0.")
    {
        return Err(AppError::BadRequest("Blocked private or loopback feed URL host".into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_or_loopback_ip(&ip.to_string()) {
            return Err(AppError::BadRequest("Blocked private or loopback IP feed URL".into()));
        }
    }
    Ok(url.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers (`/api/gateway/*`)
// ─────────────────────────────────────────────────────────────────────────────

pub async fn gateway_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    seed_default_feeds_if_empty(&ctx.db).await;
    let cfg = load_gateway_config(&ctx.db).await;
    let nft_available = run_safe_command("which", &["nft"], 2000).await.ok;
    let blocked_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gateway_blocked_ips")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or(0);
    let synced_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM gateway_blocked_ips WHERE synced_nft = 1")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let active_feeds: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM gateway_threat_feeds WHERE enabled = 1")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let total_feeds: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gateway_threat_feeds")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or(0);
    Ok(ok(
        json!({
            "config": cfg,
            "nftablesAvailable": nft_available,
            "blockedCount": blocked_count,
            "syncedNftCount": synced_count,
            "activeFeeds": active_feeds,
            "totalFeeds": total_feeds,
            "sysctlPersisted": tokio::fs::metadata("/etc/sysctl.d/99-panelku-antiddos.conf").await.is_ok(),
        }),
        "Gateway status retrieved",
    ))
}

pub async fn get_gateway_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let cfg = load_gateway_config(&ctx.db).await;
    Ok(ok(cfg, "Gateway config retrieved"))
}

pub async fn update_gateway_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(mut body): Json<GatewayConfig>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    body.api_rate_limit_per_min = body.api_rate_limit_per_min.clamp(20, 10_000);
    body.auth_rate_limit_per_min = body.auth_rate_limit_per_min.clamp(3, 300);
    body.subnet_rate_limit_per_min = body.subnet_rate_limit_per_min.clamp(40, 20_000);
    body.auto_under_attack_rps = body.auto_under_attack_rps.clamp(20, 50_000);
    body.pow_difficulty = body.pow_difficulty.clamp(2, 6);
    body.auto_ban_429_threshold = body.auto_ban_429_threshold.clamp(5, 500);
    body.tarpit_delay_ms = body.tarpit_delay_ms.clamp(500, 10_000);
    save_gateway_config(&ctx.db, &body).await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gateway.config",
        "gateway",
        Some("gateway_ddos_config".into()),
        Some(format!("under_attack={}", body.under_attack_mode)),
    );
    Ok(ok(body, "Gateway configuration updated"))
}

pub async fn kernel_harden(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let report = apply_kernel_ddos_hardening().await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gateway.kernel_harden",
        "gateway",
        None,
        None,
    );
    Ok(ok(report, "Kernel Anti-DDoS sysctl hardening applied"))
}

pub async fn sync_nftables(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let report = sync_nftables_blocklist(&ctx.db).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gateway.nftables_sync",
        "gateway",
        None,
        None,
    );
    Ok(ok(report, "nftables blocklist synchronized"))
}

pub async fn list_blocklist(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let rows: Vec<(String, String, String, String, Option<String>, Option<String>, i64, String)> =
        sqlx::query_as(
            "SELECT id, ip, cidr, source, reason, expires_at, synced_nft, created_at
             FROM gateway_blocked_ips ORDER BY created_at DESC LIMIT 300",
        )
        .fetch_all(&ctx.db)
        .await?;
    let entries: Vec<Value> = rows
        .into_iter()
        .map(|(id, ip, cidr, source, reason, expires_at, synced, created_at)| {
            json!({
                "id": id,
                "target": if !cidr.is_empty() { cidr.clone() } else { ip.clone() },
                "ip": ip,
                "cidr": cidr,
                "source": source,
                "reason": reason,
                "expiresAt": expires_at,
                "syncedNft": synced != 0,
                "createdAt": created_at,
            })
        })
        .collect();
    Ok(ok(json!({ "entries": entries }), "Gateway blocklist retrieved"))
}

#[derive(Deserialize)]
pub struct AddBlocklistBody {
    pub target: String,
    pub reason: Option<String>,
    pub hours: Option<i64>,
}

pub async fn add_blocklist_entry(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddBlocklistBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let (ip, cidr) = is_valid_ipv4_or_cidr(&body.target).ok_or_else(|| {
        AppError::BadRequest(
            "Target must be a valid public IPv4 address or IPv4 CIDR (private/loopback blocked)".into(),
        )
    })?;
    let now = Utc::now();
    let expires_at = body
        .hours
        .filter(|h| *h > 0 && *h <= 24 * 365)
        .map(|h| (now + ChronoDuration::hours(h)).to_rfc3339());
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Manual gateway block");
    let id = Uuid::new_v4().to_string();
    let now_s = now.to_rfc3339();
    sqlx::query(
        "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
         VALUES (?1, ?2, ?3, 'manual', ?4, ?5, 0, ?6)
         ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason, expires_at = excluded.expires_at, synced_nft = 0",
    )
    .bind(&id)
    .bind(&ip)
    .bind(&cidr)
    .bind(reason)
    .bind(expires_at.as_deref())
    .bind(&now_s)
    .execute(&ctx.db)
    .await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gateway.block_add",
        "gateway",
        Some(body.target.clone()),
        Some(reason.to_string()),
    );
    Ok(ok(
        json!({ "id": id, "ip": ip, "cidr": cidr }),
        "Blocked entry added",
    ))
}

pub async fn delete_blocklist_entry(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("DELETE FROM gateway_blocked_ips WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Blocklist entry not found".into()));
    }
    Ok(ok(json!({ "deleted": true, "id": id }), "Blocklist entry removed"))
}

pub async fn list_feeds(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    seed_default_feeds_if_empty(&ctx.db).await;
    let rows: Vec<(String, String, String, String, i64, i64, Option<String>, Option<String>, String)> =
        sqlx::query_as(
            "SELECT id, name, url, format, enabled, entry_count, last_sync_at, last_status, created_at
             FROM gateway_threat_feeds ORDER BY created_at ASC",
        )
        .fetch_all(&ctx.db)
        .await?;
    let feeds: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, url, fmt, enabled, count, last_sync, last_status, created_at)| {
            json!({
                "id": id,
                "name": name,
                "url": url,
                "format": fmt,
                "enabled": enabled != 0,
                "entryCount": count,
                "lastSyncAt": last_sync,
                "lastStatus": last_status,
                "createdAt": created_at,
            })
        })
        .collect();
    Ok(ok(json!({ "feeds": feeds }), "Threat feeds retrieved"))
}

#[derive(Deserialize)]
pub struct AddFeedBody {
    pub name: String,
    pub url: String,
    pub format: Option<String>,
    pub enabled: Option<bool>,
}

pub async fn add_feed(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddFeedBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(AppError::BadRequest("Invalid feed name".into()));
    }
    let url = validate_feed_url(&body.url)?;
    panelku_core::http::validate_public_url(&url)
        .await
        .map_err(AppError::BadRequest)?;
    let fmt = body
        .format
        .as_deref()
        .filter(|f| matches!(*f, "cidr_txt" | "ip_txt"))
        .unwrap_or("cidr_txt");
    let enabled = if body.enabled.unwrap_or(true) { 1i64 } else { 0i64 };
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO gateway_threat_feeds (id, name, url, format, enabled, entry_count, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
    )
    .bind(&id)
    .bind(name)
    .bind(&url)
    .bind(fmt)
    .bind(enabled)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "id": id, "name": name, "url": url }), "Threat feed added"))
}

pub async fn delete_feed(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = sqlx::query("DELETE FROM gateway_threat_feeds WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::NotFound("Threat feed not found".into()));
    }
    Ok(ok(json!({ "deleted": true, "id": id }), "Threat feed removed"))
}

#[derive(Deserialize, Default)]
pub struct ToggleFeedBody {
    pub enabled: Option<bool>,
}

pub async fn toggle_feed(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<ToggleFeedBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let current: Option<(i64,)> =
        sqlx::query_as("SELECT enabled FROM gateway_threat_feeds WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let Some((cur,)) = current else {
        return Err(AppError::NotFound("Threat feed not found".into()));
    };
    let next = body
        .and_then(|Json(b)| b.enabled)
        .map(|b| if b { 1i64 } else { 0i64 })
        .unwrap_or(if cur == 0 { 1 } else { 0 });
    sqlx::query("UPDATE gateway_threat_feeds SET enabled = ?1 WHERE id = ?2")
        .bind(next)
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(
        json!({ "id": id, "enabled": next != 0 }),
        "Threat feed toggled",
    ))
}

pub async fn sync_feeds(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    seed_default_feeds_if_empty(&ctx.db).await;
    let feeds: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, name, url FROM gateway_threat_feeds WHERE enabled = 1",
    )
    .fetch_all(&ctx.db)
    .await?;

    let now = Utc::now().to_rfc3339();
    let mut results: Vec<Value> = Vec::new();
    let mut total_added = 0usize;

    for (feed_id, name, url) in feeds {
        let Ok(safe_url) = validate_feed_url(&url) else {
            results.push(json!({ "id": feed_id, "name": name, "ok": false, "error": "Blocked URL" }));
            continue;
        };
        if let Err(e) = panelku_core::http::validate_public_url(&safe_url).await {
            results.push(json!({ "id": feed_id, "name": name, "ok": false, "error": e }));
            continue;
        }
        match panelku_core::http::request_json("GET", &safe_url, &[], None, 15).await {
            Ok((status, body)) if (200..300).contains(&status) => {
                let mut added = 0usize;
                for line in body.lines().take(5000) {
                    if let Some((ip, cidr)) = is_valid_ipv4_or_cidr(line) {
                        let r = sqlx::query(
                            "INSERT OR IGNORE INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
                             VALUES (?1, ?2, ?3, ?4, ?5, NULL, 0, ?6)",
                        )
                        .bind(Uuid::new_v4().to_string())
                        .bind(&ip)
                        .bind(&cidr)
                        .bind(format!("feed:{name}"))
                        .bind(format!("Threat intel feed: {name}"))
                        .bind(&now)
                        .execute(&ctx.db)
                        .await;
                        if let Ok(done) = r {
                            if done.rows_affected() > 0 {
                                added += 1;
                            }
                        }
                    }
                }
                total_added += added;
                let _ = sqlx::query(
                    "UPDATE gateway_threat_feeds SET entry_count = ?1, last_sync_at = ?2, last_status = 'ok' WHERE id = ?3",
                )
                .bind(added as i64)
                .bind(&now)
                .bind(&feed_id)
                .execute(&ctx.db)
                .await;
                results.push(json!({ "id": feed_id, "name": name, "ok": true, "added": added }));
            }
            Ok((status, _)) => {
                let err = format!("HTTP {status}");
                let _ = sqlx::query(
                    "UPDATE gateway_threat_feeds SET last_sync_at = ?1, last_status = ?2 WHERE id = ?3",
                )
                .bind(&now)
                .bind(&err)
                .bind(&feed_id)
                .execute(&ctx.db)
                .await;
                results.push(json!({ "id": feed_id, "name": name, "ok": false, "error": err }));
            }
            Err(e) => {
                let _ = sqlx::query(
                    "UPDATE gateway_threat_feeds SET last_sync_at = ?1, last_status = ?2 WHERE id = ?3",
                )
                .bind(&now)
                .bind(&e)
                .bind(&feed_id)
                .execute(&ctx.db)
                .await;
                results.push(json!({ "id": feed_id, "name": name, "ok": false, "error": e }));
            }
        }
    }

    let nft_report = sync_nftables_blocklist(&ctx.db).await;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gateway.feeds_sync",
        "gateway",
        None,
        Some(format!("added={total_added}")),
    );
    Ok(ok(
        json!({ "feeds": results, "totalAdded": total_added, "nftables": nft_report }),
        "Threat intelligence feeds synchronized",
    ))
}

// ─────────────────────────────────────────────────────────────────────────────
// Public PoW Verification Endpoint (`/api/gateway/pow/verify`)
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct PowVerifyBody {
    pub challenge: String,
    pub nonce: String,
}

pub async fn verify_pow_endpoint(
    State(ctx): State<SecurityCtx>,
    req: Request,
) -> Response {
    let client_ip = crate::middleware::extract_client_ip(&req);
    let is_https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || std::env::var("PANELKU_SECURE_COOKIES")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let body_bytes = match axum::body::to_bytes(req.into_body(), 4096).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "success": false, "message": "Invalid PoW payload" })),
            )
                .into_response();
        }
    };
    let Ok(body) = serde_json::from_slice::<PowVerifyBody>(&body_bytes) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "success": false, "message": "Invalid JSON body" })),
        )
            .into_response();
    };
    let cfg = load_gateway_config(&ctx.db).await;
    if !verify_pow_solution(
        &ctx.app_secret,
        &client_ip,
        &body.challenge,
        &body.nonce,
        cfg.pow_difficulty,
    ) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "success": false, "message": "Proof-of-Work verification failed" })),
        )
            .into_response();
    }
    let token = sign_clearance(&ctx.app_secret, &client_ip);
    let cookie = if is_https {
        format!("pk_clearance={token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=1800")
    } else {
        format!("pk_clearance={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=1800")
    };
    let mut res = (
        StatusCode::OK,
        Json(json!({ "success": true, "message": "Challenge verified" })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        res.headers_mut().insert(header::SET_COOKIE, val);
    }
    res
}

// ─────────────────────────────────────────────────────────────────────────────
// AbuseIPDB Outbound Threat-Intelligence Auto-Reporter (Defensive-Only)
// ─────────────────────────────────────────────────────────────────────────────

static ABUSEIPDB_COOLDOWN: std::sync::OnceLock<dashmap::DashMap<String, std::time::Instant>> =
    std::sync::OnceLock::new();

fn abuseipdb_cooldown() -> &'static dashmap::DashMap<String, std::time::Instant> {
    ABUSEIPDB_COOLDOWN.get_or_init(dashmap::DashMap::new)
}

pub fn map_abuseipdb_categories(rule_or_source: &str) -> &'static str {
    let key = rule_or_source.trim().to_ascii_lowercase();
    if key.contains("1001") || key.contains("ssh") || key.contains("brute") {
        "18,22"
    } else if key.contains("1003") || key.contains("waf") {
        "21"
    } else if key.contains("1004") {
        "15,21"
    } else if key.contains("honeypot") || key.contains("scan") {
        "14,21"
    } else {
        "15"
    }
}

async fn load_abuseipdb_raw(db: &SqlitePool) -> Value {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'gateway_abuseipdb_config'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| {
            json!({
                "enabled": false,
                "apiKey": "",
                "autoReportXdr": true,
                "autoReportHoneypot": true,
                "reportedCount": 0,
                "lastReportedAt": null
            })
        })
}

pub async fn report_ip_to_abuseipdb(
    db: &SqlitePool,
    vault: &panelku_core::SecretVault,
    ip: &str,
    rule_or_source: &str,
    comment: &str,
) -> Result<Value, AppError> {
    let clean_ip = ip.trim();
    if clean_ip.parse::<std::net::IpAddr>().is_err()
        || crate::xdr::is_private_or_loopback_ip(clean_ip)
    {
        return Err(AppError::BadRequest(
            "Refusing to report invalid or private/loopback IP".into(),
        ));
    }
    let mut cfg = load_abuseipdb_raw(db).await;
    if cfg["enabled"].as_bool() != Some(true) {
        return Ok(json!({ "reported": false, "reason": "disabled" }));
    }
    let raw_key = cfg["apiKey"].as_str().unwrap_or("").trim();
    if raw_key.is_empty() {
        return Ok(json!({ "reported": false, "reason": "no_api_key" }));
    }
    let api_key = vault
        .decrypt(raw_key)
        .unwrap_or_else(|_| raw_key.to_string());
    if api_key.trim().is_empty() {
        return Ok(json!({ "reported": false, "reason": "empty_api_key" }));
    }

    // 24h cooldown per IP so we never spam duplicate reports
    let cd = abuseipdb_cooldown();
    let now_inst = std::time::Instant::now();
    if let Some(prev) = cd.get(clean_ip) {
        if now_inst.duration_since(*prev) < std::time::Duration::from_secs(24 * 3600) {
            return Ok(json!({ "reported": false, "reason": "cooldown_24h" }));
        }
    }

    let categories = map_abuseipdb_categories(rule_or_source);
    let safe_comment: String = comment.trim().chars().take(500).collect();
    let payload = json!({
        "ip": clean_ip,
        "categories": categories,
        "comment": if safe_comment.is_empty() { "Automated report from PanelKu Edge Security" } else { &safe_comment }
    });
    let headers = [
        ("Key", api_key.trim()),
        ("Accept", "application/json"),
        ("Content-Type", "application/json"),
    ];
    let (status, body) = panelku_core::http::request_json(
        "POST",
        "https://api.abuseipdb.com/api/v2/report",
        &headers,
        Some(&payload.to_string()),
        10,
    )
    .await
    .map_err(|e| AppError::Internal(format!("AbuseIPDB request failed: {e}")))?;

    if !(200..300).contains(&status) {
        return Ok(json!({
            "reported": false,
            "status": status,
            "error": body.chars().take(240).collect::<String>()
        }));
    }

    cd.insert(clean_ip.to_string(), now_inst);
    let prev_count = cfg["reportedCount"].as_u64().unwrap_or(0);
    let now_iso = Utc::now().to_rfc3339();
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert("reportedCount".into(), json!(prev_count + 1));
        obj.insert("lastReportedAt".into(), json!(now_iso));
    }
    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'gateway_abuseipdb_config', ?2, 'json', 'gateway', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(cfg.to_string())
    .bind(&now_iso)
    .execute(db)
    .await;

    Ok(json!({
        "reported": true,
        "ip": clean_ip,
        "categories": categories,
        "status": status
    }))
}

pub async fn get_abuseipdb_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let cfg = load_abuseipdb_raw(&ctx.db).await;
    let has_key = !cfg["apiKey"].as_str().unwrap_or("").trim().is_empty();
    Ok(ok(
        json!({
            "enabled": cfg["enabled"].as_bool().unwrap_or(false),
            "hasApiKey": has_key,
            "autoReportXdr": cfg["autoReportXdr"].as_bool().unwrap_or(true),
            "autoReportHoneypot": cfg["autoReportHoneypot"].as_bool().unwrap_or(true),
            "reportedCount": cfg["reportedCount"].as_u64().unwrap_or(0),
            "lastReportedAt": cfg["lastReportedAt"],
        }),
        "AbuseIPDB configuration loaded",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbuseIpdbConfigBody {
    pub enabled: Option<bool>,
    pub api_key: Option<String>,
    pub auto_report_xdr: Option<bool>,
    pub auto_report_honeypot: Option<bool>,
}

pub async fn save_abuseipdb_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AbuseIpdbConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let mut cfg = load_abuseipdb_raw(&ctx.db).await;
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert("enabled".into(), json!(body.enabled.unwrap_or(false)));
        obj.insert("autoReportXdr".into(), json!(body.auto_report_xdr.unwrap_or(true)));
        obj.insert("autoReportHoneypot".into(), json!(body.auto_report_honeypot.unwrap_or(true)));
        if let Some(raw_key) = body.api_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let enc = ctx.vault.encrypt(raw_key).map_err(|e| AppError::Internal(e.to_string()))?;
            obj.insert("apiKey".into(), json!(enc));
        }
    }
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'gateway_abuseipdb_config', ?2, 'json', 'gateway', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(cfg.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let has_key = !cfg["apiKey"].as_str().unwrap_or("").trim().is_empty();
    Ok(ok(
        json!({
            "enabled": cfg["enabled"].as_bool().unwrap_or(false),
            "hasApiKey": has_key,
            "autoReportXdr": cfg["autoReportXdr"].as_bool().unwrap_or(true),
            "autoReportHoneypot": cfg["autoReportHoneypot"].as_bool().unwrap_or(true),
        }),
        "AbuseIPDB configuration saved",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AbuseIpdbReportBody {
    pub ip: String,
    pub source: Option<String>,
    pub comment: Option<String>,
}

pub async fn manual_report_abuseipdb(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AbuseIpdbReportBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let res = report_ip_to_abuseipdb(
        &ctx.db,
        &ctx.vault,
        &body.ip,
        body.source.as_deref().unwrap_or("manual"),
        body.comment.as_deref().unwrap_or("Reported via PanelKu Security Center"),
    )
    .await?;
    Ok(ok(res, "AbuseIPDB report processed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abuseipdb_category_mapping_covers_xdr_and_honeypot() {
        assert_eq!(map_abuseipdb_categories("XDR-1001"), "18,22");
        assert_eq!(map_abuseipdb_categories("XDR-1003"), "21");
        assert_eq!(map_abuseipdb_categories("XDR-1004"), "15,21");
        assert_eq!(map_abuseipdb_categories("honeypot"), "14,21");
        assert_eq!(map_abuseipdb_categories("other"), "15");
    }
}
