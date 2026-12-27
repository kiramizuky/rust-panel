use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use serde_json::json;
use sqlx::SqlitePool;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::gateway::{
    create_pow_challenge, load_gateway_config, render_pow_challenge_html, verify_clearance,
    GatewayConfig,
};
use crate::xdr::is_private_or_loopback_ip;

#[derive(Clone)]
pub struct SecurityMiddlewareState {
    pub db: SqlitePool,
    pub app_secret: String,
    pub rate_buckets: Arc<DashMap<String, (Instant, u32)>>,
    pub subnet_buckets: Arc<DashMap<String, (Instant, u32)>>,
    pub violation_counts: Arc<DashMap<String, (Instant, u32)>>,
    pub waf_cache: Arc<RwLock<(Instant, Vec<(String, String)>)>>,
    pub gateway_cfg_cache: Arc<RwLock<(Instant, GatewayConfig)>>,
    pub blocked_ip_cache: Arc<RwLock<(Instant, HashSet<String>)>>,
    pub tarpit_slots: Arc<tokio::sync::Semaphore>,
}

impl SecurityMiddlewareState {
    pub fn new(db: SqlitePool, app_secret: String) -> Self {
        let rate_buckets = Arc::new(DashMap::<String, (Instant, u32)>::new());
        let subnet_buckets = Arc::new(DashMap::<String, (Instant, u32)>::new());
        let violation_counts = Arc::new(DashMap::<String, (Instant, u32)>::new());

        let buckets_gc = Arc::clone(&rate_buckets);
        let subnet_gc = Arc::clone(&subnet_buckets);
        let viol_gc = Arc::clone(&violation_counts);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let now = Instant::now();
                buckets_gc.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(60));
                subnet_gc.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(60));
                viol_gc.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(300));
            }
        });

        let expired = Instant::now() - Duration::from_secs(60);
        Self {
            db,
            app_secret,
            rate_buckets,
            subnet_buckets,
            violation_counts,
            waf_cache: Arc::new(RwLock::new((expired, Vec::new()))),
            gateway_cfg_cache: Arc::new(RwLock::new((expired, GatewayConfig::default()))),
            blocked_ip_cache: Arc::new(RwLock::new((expired, HashSet::new()))),
            tarpit_slots: Arc::new(tokio::sync::Semaphore::new(32)),
        }
    }
}

const HONEYPOT_PATHS: &[&str] = &[
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/admin.php",
];

fn is_static_asset(path: &str) -> bool {
    path.starts_with("/public/")
        || path.starts_with("/css/")
        || path.starts_with("/js/")
        || path.starts_with("/images/")
        || path.starts_with("/img/")
        || path.starts_with("/fonts/")
        || path == "/favicon.png"
        || path == "/socket.io/socket.io.js"
}

fn ipv4_subnet24(ip: &str) -> Option<String> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() == 4 {
        Some(format!("{}.{}.{}.0/24", parts[0], parts[1], parts[2]))
    } else {
        None
    }
}

fn extract_cookie<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    let hdr = req.headers().get(header::COOKIE)?.to_str().ok()?;
    for pair in hdr.split(';') {
        if let Some((k, v)) = pair.trim().split_once('=') {
            if k.trim() == name {
                return Some(v.trim());
            }
        }
    }
    None
}

// M1: Only trust proxy headers when the peer socket is loopback (reverse proxy)
pub fn extract_client_ip(req: &Request) -> String {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    let from_trusted_proxy = peer_ip.map(|ip| ip.is_loopback()).unwrap_or(false);
    if from_trusted_proxy {
        if let Some(xff) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let candidates: Vec<&str> = xff
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(ip) = candidates
                .iter()
                .rev()
                .copied()
                .find(|s| {
                    s.parse::<std::net::IpAddr>()
                        .map(|addr| !addr.is_loopback())
                        .unwrap_or(false)
                })
                .or_else(|| candidates.last().copied())
            {
                return ip.to_string();
            }
        }
        if let Some(xri) = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if !xri.trim().is_empty() {
                return xri.trim().to_string();
            }
        }
    }

    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

async fn get_waf_block_rules(state: &SecurityMiddlewareState) -> Vec<(String, String)> {
    {
        let guard = state.waf_cache.read().await;
        if guard.0.elapsed() < Duration::from_secs(5) {
            return guard.1.clone();
        }
    }
    let fresh: Vec<(String, String)> =
        sqlx::query_as("SELECT type, value FROM waf_rules WHERE action = 'block'")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    let mut guard = state.waf_cache.write().await;
    *guard = (Instant::now(), fresh.clone());
    fresh
}

async fn get_gateway_cfg_cached(state: &SecurityMiddlewareState) -> GatewayConfig {
    {
        let guard = state.gateway_cfg_cache.read().await;
        if guard.0.elapsed() < Duration::from_secs(5) {
            return guard.1.clone();
        }
    }
    let fresh = load_gateway_config(&state.db).await;
    let mut guard = state.gateway_cfg_cache.write().await;
    *guard = (Instant::now(), fresh.clone());
    fresh
}

async fn is_ip_gateway_blocked(state: &SecurityMiddlewareState, ip: &str) -> bool {
    {
        let guard = state.blocked_ip_cache.read().await;
        if guard.0.elapsed() < Duration::from_secs(10) {
            return guard.1.contains(ip);
        }
    }
    let now = Utc::now().to_rfc3339();
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT ip FROM gateway_blocked_ips
         WHERE ip != '' AND (expires_at IS NULL OR expires_at = '' OR expires_at >= ?1)
         LIMIT 5000",
    )
    .bind(&now)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let set: HashSet<String> = rows.into_iter().map(|(ip,)| ip).collect();
    let hit = set.contains(ip);
    let mut guard = state.blocked_ip_cache.write().await;
    *guard = (Instant::now(), set);
    hit
}

fn check_rate_limit(
    buckets: &DashMap<String, (Instant, u32)>,
    key: String,
    limit: u32,
) -> Option<Response> {
    let now = Instant::now();
    let mut entry = buckets.entry(key).or_insert((now, 0));
    if now.duration_since(entry.0) > Duration::from_secs(60) {
        *entry = (now, 1);
        return None;
    }
    entry.1 += 1;
    if entry.1 > limit {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "success": false,
                "message": "Rate limit exceeded. Try again later.",
                "timestamp": Utc::now().to_rfc3339(),
            })),
        )
            .into_response();
        resp.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("60"),
        );
        return Some(resp);
    }
    None
}

async fn record_429_violation(state: &SecurityMiddlewareState, ip: &str, threshold: u32) {
    if is_private_or_loopback_ip(ip) {
        return;
    }
    let count = {
        let now = Instant::now();
        let mut entry = state.violation_counts.entry(ip.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) > Duration::from_secs(300) {
            *entry = (now, 1);
        } else {
            entry.1 += 1;
        }
        entry.1
    };
    if count >= threshold {
        let now = Utc::now();
        let exp = (now + ChronoDuration::hours(24)).to_rfc3339();
        let now_s = now.to_rfc3339();
        let _ = sqlx::query(
            "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
             VALUES (?1, ?2, '', 'auto:ddos_429', 'Auto-banned after repeated HTTP 429 rate-limit violations', ?3, 0, ?4)
             ON CONFLICT(ip, cidr) DO UPDATE SET expires_at = excluded.expires_at, synced_nft = 0",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(ip)
        .bind(&exp)
        .bind(&now_s)
        .execute(&state.db)
        .await;
        let mut guard = state.blocked_ip_cache.write().await;
        guard.1.insert(ip.to_string());
    }
}

pub async fn waf_and_rate_limit(
    State(state): State<SecurityMiddlewareState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();

    if is_static_asset(&path) || path == "/health" || path == "/api/health" {
        return next.run(req).await;
    }

    let ip = extract_client_ip(&req);
    let ua = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // 0. Fast O(1) Gateway blocklist check (applies to /socket.io/ and /api/gateway/pow/verify too)
    if !is_private_or_loopback_ip(&ip) && is_ip_gateway_blocked(&state, &ip).await {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "success": false,
                "message": "Blocked by PanelKu Edge Security Gateway",
                "timestamp": Utc::now().to_rfc3339(),
            })),
        )
            .into_response();
    }

    if path == "/api/gateway/pow/verify" {
        if let Some(resp) = check_rate_limit(&state.rate_buckets, format!("pow:{ip}"), 30) {
            return resp;
        }
        return next.run(req).await;
    }
    if path.starts_with("/socket.io/") {
        return next.run(req).await;
    }

    let gw_cfg = get_gateway_cfg_cached(&state).await;

    // 1. Adaptive sliding-window rate limit per IP & per /24 subnet
    if matches!(
        path.as_str(),
        "/api/auth/login"
            | "/api/auth/2fa/verify"
            | "/api/auth/ldap/login"
            | "/api/auth/passkey/auth-verify"
            | "/api/auth/refresh"
    ) {
        if let Some(resp) = check_rate_limit(
            &state.rate_buckets,
            format!("auth:{ip}"),
            gw_cfg.auth_rate_limit_per_min,
        ) {
            record_429_violation(&state, &ip, gw_cfg.auto_ban_429_threshold).await;
            return resp;
        }
    } else if path.starts_with("/api/agent/") {
        if let Some(resp) = check_rate_limit(&state.rate_buckets, format!("agent:{ip}"), 120) {
            return resp;
        }
    } else if path.starts_with("/api/") {
        if let Some(resp) = check_rate_limit(
            &state.rate_buckets,
            ip.clone(),
            gw_cfg.api_rate_limit_per_min,
        ) {
            record_429_violation(&state, &ip, gw_cfg.auto_ban_429_threshold).await;
            return resp;
        }
        if !is_private_or_loopback_ip(&ip) {
            if let Some(subnet) = ipv4_subnet24(&ip) {
                if let Some(resp) = check_rate_limit(
                    &state.subnet_buckets,
                    subnet,
                    gw_cfg.subnet_rate_limit_per_min,
                ) {
                    record_429_violation(&state, &ip, gw_cfg.auto_ban_429_threshold).await;
                    return resp;
                }
            }
        }
    }

    // 2. Under-Attack Mode SHA-256 Proof-of-Work challenge for browser routes
    if gw_cfg.under_attack_mode
        && !path.starts_with("/api/")
        && !matches!(path.as_str(), "/" | "/login/2fa" | "/metrics")
    {
        let valid_clr = extract_cookie(&req, "pk_clearance")
            .map(|c| verify_clearance(&state.app_secret, &ip, c))
            .unwrap_or(false);
        if !valid_clr {
            let challenge = create_pow_challenge(&state.app_secret, &ip);
            return render_pow_challenge_html(&challenge, gw_cfg.pow_difficulty);
        }
    }

    // 3. Honeypot trap & auto-ban
    let lower_path = path.to_lowercase();
    if HONEYPOT_PATHS.iter().any(|hp| lower_path.starts_with(hp)) {
        let now = Utc::now().to_rfc3339();
        let hit_id = Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO honeypot_hits (id, ip, path, user_agent, action, created_at)
             VALUES (?1, ?2, ?3, ?4, 'auto_ban', ?5)",
        )
        .bind(&hit_id)
        .bind(&ip)
        .bind(&path)
        .bind(&ua)
        .bind(&now)
        .execute(&state.db)
        .await;

        if !is_private_or_loopback_ip(&ip) {
            let rule_id = Uuid::new_v4().to_string();
            let _ = sqlx::query(
                "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
                 VALUES (?1, 'ip', ?2, 'block', 'Auto-banned by Honeypot', ?3, ?3)",
            )
            .bind(&rule_id)
            .bind(&ip)
            .bind(&now)
            .execute(&state.db)
            .await;

            let mut guard = state.waf_cache.write().await;
            guard.0 = Instant::now() - Duration::from_secs(60);
            drop(guard);

            // Sync auto-ban into nftables kernel silent drop set in background
            let db_bg = state.db.clone();
            let ip_bg = ip.clone();
            tokio::spawn(async move {
                let now_bg = Utc::now();
                let exp_bg = (now_bg + chrono::Duration::hours(24)).to_rfc3339();
                let now_s = now_bg.to_rfc3339();
                let _ = sqlx::query(
                    "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
                     VALUES (?1, ?2, '', 'honeypot', 'Auto-banned by Honeypot trap', ?3, 0, ?4)
                     ON CONFLICT(ip, cidr) DO UPDATE SET expires_at = excluded.expires_at, synced_nft = 0",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&ip_bg)
                .bind(&exp_bg)
                .bind(&now_s)
                .execute(&db_bg)
                .await;
                let _ = crate::gateway::sync_nftables_blocklist(&db_bg).await;
            });

            // Safe bounded HTTP tarpit (max 32 concurrent slots so server FD/RAM stays protected)
            if gw_cfg.tarpit_enabled {
                if let Ok(_permit) = state.tarpit_slots.clone().try_acquire_owned() {
                    let delay = gw_cfg.tarpit_delay_ms.clamp(500, 10_000);
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
        }

        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "success": false, "message": "Forbidden" })),
        )
            .into_response();
    }

    // 4. Cached WAF block rules check
    let rules = get_waf_block_rules(&state).await;
    for (rtype, rval) in rules {
        let blocked = match rtype.as_str() {
            "ip" => ip == rval,
            "ua" => !rval.is_empty() && ua.to_lowercase().contains(&rval.to_lowercase()),
            "path" => !rval.is_empty() && path.contains(&rval),
            _ => false,
        };
        if blocked {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({
                    "success": false,
                    "message": "Request blocked by PanelKu WAF",
                    "timestamp": Utc::now().to_rfc3339(),
                })),
            )
                .into_response();
        }
    }

    next.run(req).await
}
