use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use sysinfo::System;

use crate::AppState;

pub static HTTP_REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static HTTP_2XX_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static HTTP_4XX_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static HTTP_5XX_TOTAL: AtomicU64 = AtomicU64::new(0);

pub async fn prometheus_metrics(
    State(state): State<AppState>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Response {
    let has_proxy_headers = headers.contains_key("x-forwarded-for") || headers.contains_key("x-real-ip");
    let mut authorized = peer.ip().is_loopback() && !has_proxy_headers;
    if !authorized {
        if let Some(tok) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Ok(expected) = std::env::var("PANELKU_METRICS_TOKEN") {
                if !expected.trim().is_empty() && tok == expected.trim() {
                    authorized = true;
                }
            }
            if !authorized
                && panelku_auth::rbac::authenticate_jwt_user(
                    &state.db,
                    &state.config.app_secret,
                    tok,
                )
                .await
                .is_ok()
            {
                authorized = true;
            }
        }
    }
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "Unauthorized").into_response();
    }

    let reqs = HTTP_REQUESTS_TOTAL.load(Ordering::Relaxed);
    let r2xx = HTTP_2XX_TOTAL.load(Ordering::Relaxed);
    let r4xx = HTTP_4XX_TOTAL.load(Ordering::Relaxed);
    let r5xx = HTTP_5XX_TOTAL.load(Ordering::Relaxed);

    let (cpu, mem_used, mem_total, uptime, hostname) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(200));
        sys.refresh_cpu_all();
        sys.refresh_memory();
        let host = System::host_name().unwrap_or_else(|| "localhost".into());
        (
            sys.global_cpu_usage(),
            sys.used_memory(),
            sys.total_memory(),
            System::uptime(),
            host,
        )
    })
    .await
    .unwrap_or((0.0, 0, 0, 0, "localhost".into()));

    let safe_host = hostname.replace(['"', '\\', '\n'], "");

    let node_rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT status, COUNT(*) FROM cluster_nodes GROUP BY status")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
    let mut node_counts: HashMap<String, i64> = HashMap::new();
    for (st, cnt) in node_rows {
        node_counts.insert(st, cnt);
    }

    let honeypot_hits: i64 = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM honeypot_hits")
        .fetch_one(&state.db)
        .await
        .map(|(c,)| c)
        .unwrap_or(0);
    let backup_snaps: i64 = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM backup_snapshots")
        .fetch_one(&state.db)
        .await
        .map(|(c,)| c)
        .unwrap_or(0);
    let audit_total: i64 = sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&state.db)
        .await
        .map(|(c,)| c)
        .unwrap_or(0);

    let mut svc_lines = String::from(
        "# HELP panelku_service_up Managed Linux service active status (1=active, 0=inactive)\n\
         # TYPE panelku_service_up gauge\n",
    );
    for svc in ["nginx", "caddy", "apache", "docker", "postgresql", "mysql", "redis"] {
        let (_unit, active, _st) = panelku_core::distro::service_is_active(svc).await;
        let val = if active { 1 } else { 0 };
        svc_lines.push_str(&format!("panelku_service_up{{service=\"{svc}\"}} {val}\n"));
    }

    let online_nodes = *node_counts.get("online").unwrap_or(&0);
    let pending_nodes = *node_counts.get("pending").unwrap_or(&0);
    let offline_nodes = *node_counts.get("offline").unwrap_or(&0);

    let body = format!(
        "# HELP panelku_up PanelKu Rust server availability\n\
         # TYPE panelku_up gauge\n\
         panelku_up{{node=\"{safe_host}\"}} 1\n\
         # HELP panelku_cpu_usage_percent Global CPU usage percentage\n\
         # TYPE panelku_cpu_usage_percent gauge\n\
         panelku_cpu_usage_percent{{node=\"{safe_host}\"}} {cpu:.2}\n\
         # HELP panelku_memory_used_bytes Used physical memory in bytes\n\
         # TYPE panelku_memory_used_bytes gauge\n\
         panelku_memory_used_bytes{{node=\"{safe_host}\"}} {mem_used}\n\
         # HELP panelku_memory_total_bytes Total physical memory in bytes\n\
         # TYPE panelku_memory_total_bytes gauge\n\
         panelku_memory_total_bytes{{node=\"{safe_host}\"}} {mem_total}\n\
         # HELP panelku_uptime_seconds Host uptime in seconds\n\
         # TYPE panelku_uptime_seconds counter\n\
         panelku_uptime_seconds{{node=\"{safe_host}\"}} {uptime}\n\
         # HELP panelku_http_requests_total Total HTTP requests served\n\
         # TYPE panelku_http_requests_total counter\n\
         panelku_http_requests_total {reqs}\n\
         # HELP panelku_http_requests_by_status_total HTTP requests grouped by status class\n\
         # TYPE panelku_http_requests_by_status_total counter\n\
         panelku_http_requests_by_status_total{{status_class=\"2xx\"}} {r2xx}\n\
         panelku_http_requests_by_status_total{{status_class=\"4xx\"}} {r4xx}\n\
         panelku_http_requests_by_status_total{{status_class=\"5xx\"}} {r5xx}\n\
         # HELP panelku_cluster_nodes_total Cluster nodes count by status\n\
         # TYPE panelku_cluster_nodes_total gauge\n\
         panelku_cluster_nodes_total{{status=\"online\"}} {online_nodes}\n\
         panelku_cluster_nodes_total{{status=\"pending\"}} {pending_nodes}\n\
         panelku_cluster_nodes_total{{status=\"offline\"}} {offline_nodes}\n\
         # HELP panelku_honeypot_hits_total Recorded WAF/honeypot hits\n\
         # TYPE panelku_honeypot_hits_total gauge\n\
         panelku_honeypot_hits_total {honeypot_hits}\n\
         # HELP panelku_backup_snapshots_total Recorded backup snapshots\n\
         # TYPE panelku_backup_snapshots_total gauge\n\
         panelku_backup_snapshots_total {backup_snaps}\n\
         # HELP panelku_audit_logs_total Total audit log entries\n\
         # TYPE panelku_audit_logs_total gauge\n\
         panelku_audit_logs_total {audit_total}\n\
         {svc_lines}"
    );

    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}
