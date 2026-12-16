use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use dashmap::DashMap;
use serde_json::json;
use sqlx::SqlitePool;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Clone)]
pub struct SecurityMiddlewareState {
    pub db: SqlitePool,
    pub rate_buckets: Arc<DashMap<String, (Instant, u32)>>,
    pub waf_cache: Arc<RwLock<(Instant, Vec<(String, String)>)>>,
}

impl SecurityMiddlewareState {
    pub fn new(db: SqlitePool) -> Self {
        let rate_buckets = Arc::new(DashMap::<String, (Instant, u32)>::new());
        // M3: periodic eviction of expired rate-limit buckets
        let buckets_gc = Arc::clone(&rate_buckets);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            loop {
                interval.tick().await;
                let now = Instant::now();
                buckets_gc.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(60));
            }
        });

        Self {
            db,
            rate_buckets,
            waf_cache: Arc::new(RwLock::new((
                Instant::now() - Duration::from_secs(60),
                Vec::new(),
            ))),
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
        || path == "/favicon.png"
        || path == "/socket.io/socket.io.js"
}

// M1: Only trust proxy headers when the peer socket is loopback (reverse proxy)
fn extract_client_ip(req: &Request) -> String {
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());

    let from_trusted_proxy = peer_ip.map(|ip| ip.is_loopback()).unwrap_or(false);
    if from_trusted_proxy {
        if let Some(xff) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next().map(str::trim).filter(|s| !s.is_empty()) {
                return first.to_string();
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
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("60"),
        );
        return Some(resp);
    }
    None
}

pub async fn waf_and_rate_limit(
    State(state): State<SecurityMiddlewareState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();

    // M2: Skip WAF/DB overhead for static assets
    if is_static_asset(&path) {
        return next.run(req).await;
    }

    let ip = extract_client_ip(&req);
    let ua = req
        .headers()
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // 1. Adaptive sliding-window rate limit per IP
    if matches!(
        path.as_str(),
        "/api/auth/login" | "/api/auth/2fa/verify" | "/api/auth/ldap/login"
    ) {
        if let Some(resp) = check_rate_limit(&state.rate_buckets, format!("auth:{ip}"), 15) {
            return resp;
        }
    } else if path.starts_with("/api/agent/") {
        if let Some(resp) = check_rate_limit(&state.rate_buckets, format!("agent:{ip}"), 120) {
            return resp;
        }
    } else if path.starts_with("/api/") {
        if let Some(resp) = check_rate_limit(&state.rate_buckets, ip.clone(), 300) {
            return resp;
        }
    }

    // 2. Honeypot trap & auto-ban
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

        // Invalidate WAF cache immediately
        let mut guard = state.waf_cache.write().await;
        guard.0 = Instant::now() - Duration::from_secs(60);

        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "success": false, "message": "Forbidden" })),
        )
            .into_response();
    }

    // 3. Cached WAF block rules check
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
