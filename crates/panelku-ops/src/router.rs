use axum::extract::FromRef;
use axum::routing::{delete, get, patch, post};
use axum::Router;
use panelku_auth::router::AuthCtx;
use panelku_core::{ProcessRunner, ResourceLocks};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::Arc;

use crate::{cron, filemanager, monitor, system, terminal};

#[derive(Clone)]
pub struct OpsCtx {
    pub db: SqlitePool,
    pub app_secret: String,
    pub locks: Arc<ResourceLocks>,
    pub processes: ProcessRunner,
    pub fs_root: PathBuf,
}

pub fn ops_router<S>() -> Router<S>
where
    OpsCtx: FromRef<S>,
    AuthCtx: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        // FileManager (download-token is self-authenticating via HMAC)
        .route("/api/filemanager/download-token/{token}", get(filemanager::download_by_token))
        .route("/api/filemanager/generate-download-token", post(filemanager::generate_download_token))
        .route("/api/filemanager/list", get(filemanager::list_dir))
        .route("/api/filemanager/info", get(filemanager::get_info))
        .route("/api/filemanager/download", get(filemanager::download_direct))
        .route("/api/filemanager/search", get(filemanager::search_files))
        .route("/api/filemanager/read", get(filemanager::read_file))
        .route("/api/filemanager/write", post(filemanager::write_file))
        .route("/api/filemanager/mkdir", post(filemanager::mkdir))
        .route("/api/filemanager/rename", post(filemanager::rename))
        .route("/api/filemanager/move", post(filemanager::move_path))
        .route("/api/filemanager/copy", post(filemanager::copy_path))
        .route("/api/filemanager/zip", post(filemanager::zip_paths))
        .route("/api/filemanager/unzip", post(filemanager::unzip_archive))
        .route("/api/filemanager/delete", delete(filemanager::delete_path))
        .route("/api/filemanager/upload", post(filemanager::upload))
        // Dashboard & Monitor
        .route("/api/dashboard", get(monitor::get_dashboard))
        .route("/api/dashboard/info", get(monitor::get_dashboard))
        .route("/api/dashboard/metrics", get(monitor::get_stats))
        .route("/api/monitor", get(monitor::get_stats))
        .route("/api/monitor/current", get(monitor::get_stats))
        .route("/api/monitor/metrics", get(monitor::get_stats))
        .route("/api/monitor/sysinfo", get(monitor::get_stats))
        .route("/api/monitor/stats", get(monitor::get_stats))
        .route("/api/monitor/system", get(monitor::get_stats))
        .route("/api/monitor/disk", get(monitor::get_stats))
        .route("/api/monitor/network", get(monitor::get_stats))
        .route("/api/monitor/history", get(monitor::get_history))
        .route("/api/monitor/processes", get(monitor::get_processes))
        // System Services
        .route("/api/system/services", get(system::get_services_status).post(system::manage_service))
        .route("/api/system/services/status", get(system::get_services_status))
        .route("/api/system/services/manage", post(system::manage_service))
        .route("/api/system/services/{service}/logs", get(system::get_service_logs))
        .route("/api/system/sysctl", get(system::get_sysctl))
        .route("/api/system/panel/version", get(system::get_panel_version))
        .route("/api/system/panel/check-update", get(system::check_panel_update))
        .route("/api/system/check-install", get(system::check_install))
        .route("/api/system/locale", get(system::get_locale))
        // Terminal PTY
        .route(
            "/api/terminal/sessions",
            get(terminal::list_sessions).post(terminal::create_session),
        )
        .route("/api/terminal/sessions/{id}", delete(terminal::delete_session))
        .route("/api/terminal/stats", get(terminal::get_stats))
        .route("/api/terminal/recordings", get(terminal::list_recordings))
        .route("/api/terminal/recordings/{id}", get(terminal::get_recording))
        .route("/api/terminal/copilot/generate", post(terminal::copilot_stub))
        .route("/api/terminal/copilot/explain", post(terminal::copilot_stub))
        .route("/api/terminal/ws", get(terminal::terminal_ws))
        // Cron
        .route("/api/cron", get(cron::list_crons).post(cron::create_cron))
        .route("/api/cron/{id}", delete(cron::delete_cron))
        .route("/api/cron/{id}/toggle", patch(cron::toggle_cron))
}
