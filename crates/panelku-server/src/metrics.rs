use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::atomic::{AtomicU64, Ordering};
use sysinfo::System;

pub static HTTP_REQUESTS_TOTAL: AtomicU64 = AtomicU64::new(0);

pub async fn prometheus_metrics() -> Response {
    let reqs = HTTP_REQUESTS_TOTAL.load(Ordering::Relaxed);
    let (cpu, mem_used, mem_total, uptime) = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        (
            sys.global_cpu_usage(),
            sys.used_memory(),
            sys.total_memory(),
            System::uptime(),
        )
    })
    .await
    .unwrap_or((0.0, 0, 0, 0));

    let body = format!(
        "# HELP panelku_up PanelKu Rust server availability\n\
         # TYPE panelku_up gauge\n\
         panelku_up 1\n\
         # HELP panelku_cpu_usage_percent Global CPU usage percentage\n\
         # TYPE panelku_cpu_usage_percent gauge\n\
         panelku_cpu_usage_percent {cpu:.2}\n\
         # HELP panelku_memory_used_bytes Used physical memory in bytes\n\
         # TYPE panelku_memory_used_bytes gauge\n\
         panelku_memory_used_bytes {mem_used}\n\
         # HELP panelku_memory_total_bytes Total physical memory in bytes\n\
         # TYPE panelku_memory_total_bytes gauge\n\
         panelku_memory_total_bytes {mem_total}\n\
         # HELP panelku_uptime_seconds Host uptime in seconds\n\
         # TYPE panelku_uptime_seconds counter\n\
         panelku_uptime_seconds {uptime}\n\
         # HELP panelku_http_requests_total Total HTTP requests served\n\
         # TYPE panelku_http_requests_total counter\n\
         panelku_http_requests_total {reqs}\n"
    );

    let mut res = (StatusCode::OK, body).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    res
}
