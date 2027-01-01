use axum::extract::{FromRef, Path, Request, State};
use axum::http::{header, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use panelku_auth::router::AuthCtx;
use panelku_auth::{auth_router, AuthUser};
use panelku_data::{data_router, DataCtx};
use panelku_infra::{infra_router, InfraCtx};
use panelku_ops::{ops_router, OpsCtx};
use panelku_plugins::{plugins_router, PluginsCtx};
use panelku_security::{
    security_router, start_edr_watcher, start_fim_watcher, waf_and_rate_limit, SecurityCtx,
    SecurityMiddlewareState,
};
use panelku_ui::{init_socketio, ui_router, CspNonce, UiCtx};
use panelku_core::response::ok;
use panelku_core::{AppConfig, AppError, ProcessRunner, ResourceLocks, SecretVault};
use rand::RngCore;
use serde::Serialize;
use sqlx::SqlitePool;
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

mod jobs;
mod metrics;
mod openapi;
mod slo;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<AppConfig>,
    pub db: SqlitePool,
    pub locks: Arc<ResourceLocks>,
    pub vault: Arc<SecretVault>,
    pub processes: ProcessRunner,
    pub ui: UiCtx,
}

impl FromRef<AppState> for AuthCtx {
    fn from_ref(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            app_secret: state.config.app_secret.clone(),
            vault: state.vault.clone(),
        }
    }
}

impl FromRef<AppState> for OpsCtx {
    fn from_ref(state: &AppState) -> Self {
        let fs_root = if cfg!(windows) {
            state.config.storage_dir.clone()
        } else {
            std::path::PathBuf::from("/")
        };
        Self {
            db: state.db.clone(),
            app_secret: state.config.app_secret.clone(),
            locks: state.locks.clone(),
            processes: state.processes.clone(),
            vault: state.vault.clone(),
            fs_root,
            storage_dir: state.config.storage_dir.clone(),
        }
    }
}

impl FromRef<AppState> for InfraCtx {
    fn from_ref(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            locks: state.locks.clone(),
            processes: state.processes.clone(),
            vault: state.vault.clone(),
            storage_dir: state.config.storage_dir.clone(),
        }
    }
}

impl FromRef<AppState> for DataCtx {
    fn from_ref(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            locks: state.locks.clone(),
            processes: state.processes.clone(),
            vault: state.vault.clone(),
            storage_dir: state.config.storage_dir.clone(),
        }
    }
}

impl FromRef<AppState> for SecurityCtx {
    fn from_ref(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            app_secret: state.config.app_secret.clone(),
            locks: state.locks.clone(),
            processes: state.processes.clone(),
            vault: state.vault.clone(),
            storage_dir: state.config.storage_dir.clone(),
        }
    }
}

impl FromRef<AppState> for PluginsCtx {
    fn from_ref(state: &AppState) -> Self {
        Self {
            db: state.db.clone(),
            locks: state.locks.clone(),
            processes: state.processes.clone(),
            vault: state.vault.clone(),
            plugins_dir: state.config.plugins_dir.clone(),
        }
    }
}

impl FromRef<AppState> for UiCtx {
    fn from_ref(state: &AppState) -> Self {
        state.ui.clone()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthPayload {
    status: &'static str,
    engine: &'static str,
    version: &'static str,
    os: &'static str,
    arch: &'static str,
}

async fn health() -> impl IntoResponse {
    ok(
        HealthPayload {
            status: "ok",
            engine: "rust-axum",
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
        },
        "PanelKu Rust engine is healthy",
    )
}

async fn api_not_found() -> AppError {
    AppError::NotFound("API endpoint not found".into())
}

async fn get_process_status(
    State(state): State<AppState>,
    _user: AuthUser,
    Path(process_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let proc = state
        .processes
        .get(&process_id)
        .ok_or_else(|| AppError::NotFound("Process not found".into()))?;
    Ok(ok(proc, "Process status"))
}

async fn security_headers(mut req: Request, next: Next) -> Response {
    metrics::HTTP_REQUESTS_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut nonce_bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = B64.encode(nonce_bytes);
    req.extensions_mut().insert(CspNonce(nonce.clone()));

    let is_static_asset = req.uri().path().starts_with("/js/") || req.uri().path().starts_with("/css/");
    let is_https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false);

    let mut res = next.run(req).await;
    let code = res.status().as_u16();
    if (200..300).contains(&code) {
        metrics::HTTP_2XX_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else if (400..500).contains(&code) {
        metrics::HTTP_4XX_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else if code >= 500 {
        metrics::HTTP_5XX_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let headers = res.headers_mut();
    if is_static_asset {
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, must-revalidate"),
        );
    }
    let csp = format!(
        "default-src 'self'; script-src 'self' 'nonce-{nonce}'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; frame-ancestors 'none';"
    );
    if let Ok(val) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_https {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "panelku_server=info,tower_http=info".into()),
        )
        .init();

    let config = Arc::new(AppConfig::from_env());
    let db = panelku_core::db::init_pool(&config.db_path).await?;
    panelku_auth::seed_default_admin(&db).await;
    let vault = Arc::new(SecretVault::from_secret(&config.vault_secret));

    let state = AppState {
        config: config.clone(),
        db,
        locks: Arc::new(ResourceLocks::new()),
        vault,
        processes: ProcessRunner::new(),
        ui: UiCtx::new(config.templates_dir.clone(), config.plugins_dir.clone()),
    };

    let socketio_layer = init_socketio(
        state.processes.clone(),
        state.db.clone(),
        config.app_secret.clone(),
        config.storage_dir.clone(),
    );
    let sec_mw_state = SecurityMiddlewareState::new(state.db.clone(), config.app_secret.clone());
    start_fim_watcher(state.db.clone());
    start_edr_watcher(state.db.clone());
    jobs::start_background_jobs(
        state.db.clone(),
        state.config.storage_dir.clone(),
        state.processes.clone(),
        state.vault.clone(),
    );

    let app = Router::new()
        .route("/health", get(health))
        .route("/api/health", get(health))
        .route("/metrics", get(metrics::prometheus_metrics))
        .route("/api/metrics", get(metrics::prometheus_metrics))
        .route("/api/metrics/slo", get(slo::get_slo_status))
        .route(
            "/api/metrics/otel-config",
            get(slo::get_otel_config).post(slo::save_otel_config),
        )
        .route("/api/plugins/process/{process_id}", get(get_process_status))
        .route("/api/api-docs", get(openapi::api_docs))
        .route("/api/api-docs/spec.json", get(openapi::spec_json))
        .merge(auth_router())
        .merge(ops_router())
        .merge(infra_router())
        .merge(data_router())
        .merge(security_router())
        .merge(plugins_router())
        .merge(ui_router())
        .nest_service("/public", ServeDir::new(&config.static_dir))
        .nest_service("/css", ServeDir::new(config.static_dir.join("css")))
        .nest_service("/js", ServeDir::new(config.static_dir.join("js")))
        .nest_service("/images", ServeDir::new(config.static_dir.join("images")))
        .nest_service("/img", ServeDir::new(config.static_dir.join("images")))
        .nest_service("/fonts", ServeDir::new(config.static_dir.join("fonts")))
        .route_service(
            "/favicon.png",
            ServeFile::new(config.static_dir.join("favicon.png")),
        )
        .route("/api/{*rest}", axum::routing::any(api_not_found))
        .fallback_service(ServeDir::new(&config.static_dir))
        .layer(CompressionLayer::new())
        .layer(socketio_layer)
        .layer(middleware::from_fn_with_state(sec_mw_state, waf_and_rate_limit))
        .layer(middleware::from_fn(security_headers))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr: SocketAddr = format!("{}:{}", config.host, config.port).parse()?;
    tracing::info!("PanelKu Rust Server listening on http://{addr}");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
