use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, Method, StatusCode},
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
    pub blocked_cidr_cache: Arc<RwLock<(Instant, Vec<(u32, u32)>)>>,
    pub rps_window_sec: Arc<AtomicU64>,
    pub rps_count: Arc<AtomicU32>,
    pub auto_shield_until_sec: Arc<AtomicU64>,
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
            blocked_cidr_cache: Arc::new(RwLock::new((expired, Vec::new()))),
            rps_window_sec: Arc::new(AtomicU64::new(0)),
            rps_count: Arc::new(AtomicU32::new(0)),
            auto_shield_until_sec: Arc::new(AtomicU64::new(0)),
            tarpit_slots: Arc::new(tokio::sync::Semaphore::new(32)),
        }
    }
}

const HONEYPOT_PATHS: &[&str] = &[
    "/.env",
    "/.git/config",
    "/.git/",
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/admin.php",
    "/vendor/phpunit",
    "/actuator/",
    "/cgi-bin/",
    "/boaform/",
    "/hnap1",
    "/solr/",
];

fn parse_ipv4_cidr_mask(cidr: &str) -> Option<(u32, u32)> {
    let (ip_s, prefix_s) = cidr.trim().split_once('/')?;
    let addr: Ipv4Addr = ip_s.trim().parse().ok()?;
    let prefix: u32 = prefix_s.trim().parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        (!0u32) << (32 - prefix)
    };
    let network = u32::from(addr) & mask;
    Some((network, mask))
}

fn ipv4_matches_cidr(ip: &str, cidr: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Some((network, mask)) = parse_ipv4_cidr_mask(cidr) else {
        return false;
    };
    (u32::from(addr) & mask) == network
}

fn detect_l7_self_attack(path: &str, query: &str, ua: &str) -> Option<&'static str> {
    let ua_low = ua.to_ascii_lowercase();
    const SCANNER_UAS: &[&str] = &[
        "sqlmap",
        "nikto",
        "nuclei",
        "masscan",
        "zgrab",
        "acunetix",
        "dirbuster",
        "wpscan",
    ];
    if SCANNER_UAS.iter().any(|sig| ua_low.contains(sig)) {
        return Some("scanner_ua");
    }

    let path_low = path.to_ascii_lowercase();
    let skip_payload_check = path_low.starts_with("/api/filemanager/")
        || path_low.starts_with("/api/database/")
        || path_low.starts_with("/api/waf/")
        || path_low.starts_with("/api/soc/")
        || path_low.starts_with("/api/ai");
    if !skip_payload_check {
        let combined = format!("{path_low}?{}", query.to_ascii_lowercase());
        const EXPLOIT_PATTERNS: &[&str] = &[
            "${jndi:",
            "%24%7bjndi:",
            "/proc/self/environ",
            "/etc/shadow",
            "..%2f..%2f..%2f",
            "../../../",
            "/..;/",
            "%ad",
            "%{(#",
            "%25%7b(%23",
            "php://input",
            "php://filter",
            "/cgi-bin/.",
        ];
        if EXPLOIT_PATTERNS.iter().any(|p| combined.contains(p)) {
            return Some("l7_exploit_probe");
        }
    }

    None
}

fn extract_origin_host(origin: &str) -> Option<String> {
    let trimmed = origin.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let host_port = rest.split('/').next()?.trim();
    if host_port.is_empty() {
        return None;
    }
    Some(host_port.to_ascii_lowercase())
}

fn is_csrf_cross_origin(req: &Request, path: &str) -> bool {
    let m = req.method();
    if !matches!(*m, Method::POST | Method::PUT | Method::DELETE | Method::PATCH) {
        return false;
    }
    if path.starts_with("/api/gitops/webhook/") || path.starts_with("/api/agent/") {
        return false;
    }
    if !req.headers().contains_key(header::COOKIE) {
        return false;
    }
    let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(origin_host) = extract_origin_host(origin) else {
        return true;
    };
    let req_host = req
        .headers()
        .get("x-forwarded-host")
        .or_else(|| req.headers().get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_default();
    if req_host.is_empty() {
        return false;
    }
    origin_host != req_host
}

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
        let ip_guard = state.blocked_ip_cache.read().await;
        if ip_guard.0.elapsed() < Duration::from_secs(10) {
            if ip_guard.1.contains(ip) {
                return true;
            }
            drop(ip_guard);
            let cidr_guard = state.blocked_cidr_cache.read().await;
            if let Ok(addr) = ip.parse::<Ipv4Addr>() {
                let ip_u32 = u32::from(addr);
                if cidr_guard.1.iter().any(|(net, mask)| (ip_u32 & *mask) == *net) {
                    return true;
                }
            }
            return false;
        }
    }
    let now = Utc::now().to_rfc3339();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT ip, cidr FROM gateway_blocked_ips
         WHERE (expires_at IS NULL OR expires_at = '' OR expires_at >= ?1)
         LIMIT 5000",
    )
    .bind(&now)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let mut set = HashSet::new();
    let mut cidrs = Vec::new();
    for (row_ip, row_cidr) in rows {
        if !row_ip.is_empty() {
            set.insert(row_ip);
        }
        if !row_cidr.is_empty() {
            if let Some(pair) = parse_ipv4_cidr_mask(&row_cidr) {
                cidrs.push(pair);
            }
        }
    }
    let mut hit = set.contains(ip);
    if !hit {
        if let Ok(addr) = ip.parse::<Ipv4Addr>() {
            let ip_u32 = u32::from(addr);
            hit = cidrs.iter().any(|(net, mask)| (ip_u32 & *mask) == *net);
        }
    }
    let refreshed_at = Instant::now();
    {
        let mut ip_guard = state.blocked_ip_cache.write().await;
        *ip_guard = (refreshed_at, set);
    }
    {
        let mut cidr_guard = state.blocked_cidr_cache.write().await;
        *cidr_guard = (refreshed_at, cidrs);
    }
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

    // 0b. CSRF Cross-Origin Mutation Guard
    if is_csrf_cross_origin(&req, &path) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "success": false,
                "message": "Cross-origin mutation request blocked by CSRF guard",
                "timestamp": Utc::now().to_rfc3339(),
            })),
        )
            .into_response();
    }

    // 0c. Track global RPS for automatic Under-Attack PoW Shield activation
    let now_sec = Utc::now().timestamp().max(0) as u64;
    let prev_sec = state.rps_window_sec.load(Ordering::Relaxed);
    let current_rps = if prev_sec == now_sec {
        state.rps_count.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        state.rps_window_sec.store(now_sec, Ordering::Relaxed);
        state.rps_count.store(1, Ordering::Relaxed);
        1
    };
    if gw_cfg.auto_under_attack_rps > 0 && current_rps >= gw_cfg.auto_under_attack_rps {
        state
            .auto_shield_until_sec
            .store(now_sec + 300, Ordering::Relaxed);
    }
    let auto_shield_active = state.auto_shield_until_sec.load(Ordering::Relaxed) > now_sec;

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

    // 2. Under-Attack Mode SHA-256 Proof-of-Work challenge for browser routes (manual OR auto RPS trigger)
    if (gw_cfg.under_attack_mode || auto_shield_active)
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

    // 3b. Active L7 self-defense against malicious scanner UAs & exploit probes
    let raw_query = req.uri().query().unwrap_or("").to_string();
    if let Some(attack_tag) = detect_l7_self_attack(&path, &raw_query, &ua) {
        let now = Utc::now().to_rfc3339();
        let hit_id = Uuid::new_v4().to_string();
        let action_label = format!("l7_block:{attack_tag}");
        let _ = sqlx::query(
            "INSERT INTO honeypot_hits (id, ip, path, user_agent, action, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&hit_id)
        .bind(&ip)
        .bind(&path)
        .bind(&ua)
        .bind(&action_label)
        .bind(&now)
        .execute(&state.db)
        .await;

        if !is_private_or_loopback_ip(&ip) {
            let db_bg = state.db.clone();
            let ip_bg = ip.clone();
            let reason_bg = format!("Auto-banned by L7 Self-Defense ({attack_tag})");
            tokio::spawn(async move {
                let now_bg = Utc::now();
                let exp_bg = (now_bg + chrono::Duration::hours(24)).to_rfc3339();
                let now_s = now_bg.to_rfc3339();
                let _ = sqlx::query(
                    "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
                     VALUES (?1, ?2, '', 'auto:l7_waf', ?3, ?4, 0, ?5)
                     ON CONFLICT(ip, cidr) DO UPDATE SET expires_at = excluded.expires_at, synced_nft = 0",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&ip_bg)
                .bind(&reason_bg)
                .bind(&exp_bg)
                .bind(&now_s)
                .execute(&db_bg)
                .await;
                let _ = crate::gateway::sync_nftables_blocklist(&db_bg).await;
            });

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
            "cidr" => ipv4_matches_cidr(&ip, &rval),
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
