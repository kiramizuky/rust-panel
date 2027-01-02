use axum::extract::FromRef;
use axum::routing::{delete, get, patch, post};
use axum::Router;
use panelku_auth::router::AuthCtx;
use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};
use sqlx::SqlitePool;
use std::path::PathBuf;
use std::sync::Arc;

use crate::{cron, filemanager, monitor, observability, system, terminal};

#[derive(Clone)]
pub struct OpsCtx {
    pub db: SqlitePool,
    pub app_secret: String,
    pub locks: Arc<ResourceLocks>,
    pub processes: ProcessRunner,
    pub vault: Arc<SecretVault>,
    pub fs_root: PathBuf,
    pub storage_dir: PathBuf,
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
        .route("/api/filemanager/chmod", post(filemanager::chmod_path))
        .route("/api/filemanager/chown", post(filemanager::chown_path))
        .route("/api/filemanager/grep", get(filemanager::grep_files))
        .route("/api/filemanager/trash", get(filemanager::list_trash))
        .route("/api/filemanager/trash/restore", post(filemanager::restore_trash))
        .route("/api/filemanager/trash/empty", post(filemanager::empty_trash))
        .route("/api/filemanager/trash/{id}", delete(filemanager::delete_trash_item))
        .route(
            "/api/filemanager/bookmarks",
            get(filemanager::list_bookmarks)
                .post(filemanager::add_bookmark)
                .delete(filemanager::delete_bookmark),
        )
        .route("/api/filemanager/backups", get(filemanager::list_file_backups))
        .route("/api/filemanager/backups/restore", post(filemanager::restore_file_backup))
        .route("/api/filemanager/disk-usage", get(filemanager::disk_usage))
        .route("/api/filemanager/fetch-url", post(filemanager::fetch_url))
        .route("/api/filemanager/archive-list", get(filemanager::archive_list))
        .route("/api/filemanager/share", post(filemanager::create_share_link))
        .route("/api/filemanager/shares", get(filemanager::list_share_links))
        .route("/api/filemanager/share/{id}", delete(filemanager::revoke_share_link))
        .route("/api/filemanager/shared/{token}", get(filemanager::download_shared))
        .route("/api/filemanager/tail", get(filemanager::tail_file))
        .route("/api/filemanager/diff", post(filemanager::diff_files))
        .route("/api/filemanager/git/status", get(filemanager::git_status))
        .route("/api/filemanager/git/diff", get(filemanager::git_diff))
        .route("/api/filemanager/git/pull", post(filemanager::git_pull))
        .route("/api/filemanager/checksum", get(filemanager::file_checksum))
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
        .route("/api/monitor/rollup", get(observability::get_telemetry_rollup))
        .route("/api/monitor/uptime-ssl", get(observability::get_uptime_ssl_watchlist))
        .route("/api/system/config-drift", get(observability::get_config_drift))
        .route("/api/system/config-drift/baseline", post(observability::save_config_baseline))
        .route("/api/monitor/processes", get(monitor::get_processes))
        .route("/api/monitor/processes/{pid}/kill", post(monitor::kill_process))
        .route("/api/monitor/cleanup/preview", get(monitor::cleanup_preview))
        .route("/api/monitor/cleanup/run", post(monitor::run_cleanup))
        // System Services
        .route("/api/system/topology", get(system::get_topology))
        .route("/api/system/privd/status", get(system::privd_status))
        .route("/api/mobile/overview", get(system::mobile_overview))
        .route("/api/system/memory/clean", post(system::clean_memory))
        .route("/api/system/power/reboot", post(system::power_reboot))
        .route("/api/system/services", get(system::get_services_status).post(system::manage_service))
        .route("/api/system/services/status", get(system::get_services_status))
        .route("/api/system/services/manage", post(system::manage_service))
        .route("/api/system/services/{service}/logs", get(system::get_service_logs))
        .route("/api/system/sysctl", get(system::get_sysctl))
        .route("/api/system/panel/version", get(system::get_panel_version))
        .route("/api/system/panel/check-update", get(system::check_panel_update))
        .route(
            "/api/system/auto-update",
            get(system::get_auto_update).post(system::set_auto_update),
        )
        .route(
            "/api/system/php-config",
            get(system::get_php_config).post(system::save_php_config),
        )
        .route(
            "/api/system/panel/auto-update",
            get(system::panel_auto_update).post(system::panel_auto_update),
        )
        .route("/api/system/panel/restart", post(system::panel_restart))
        .route("/api/system/panel/update", post(system::panel_restart))
        .route("/api/system/check-install", get(system::check_install))
        .route("/api/system/install", post(system::install_package))
        .route("/api/system/package-manager/info", get(system::package_manager_info))
        .route("/api/system/package-manager/{action}", post(system::package_manager_action))
        .route(
            "/api/system/ssh/keys",
            get(system::list_ssh_keys).post(system::add_ssh_key),
        )
        .route("/api/system/ssh/keys/delete", post(system::delete_ssh_key))
        .route(
            "/api/system/ssh/config",
            get(system::get_ssh_config).post(system::save_ssh_config),
        )
        .route("/api/system/reboot", post(system::system_reboot))
        .route("/api/system/cloudflare", get(system::cloudflare_status))
        .route("/api/system/cloudflare/start", post(system::cloudflare_start))
        .route("/api/system/cloudflare/stop", post(system::cloudflare_stop))
        .route("/api/system/n8n", get(system::n8n_status))
        .route("/api/system/n8n/start", post(system::n8n_start))
        .route("/api/system/n8n/stop", post(system::n8n_stop))
        .route("/api/system/n8n/uninstall", post(system::n8n_uninstall))
        .route("/api/system/tailscale/status", get(system::tailscale_status))
        .route("/api/system/tailscale/install", post(system::tailscale_install))
        .route("/api/system/tailscale/up", post(system::tailscale_up))
        .route("/api/system/tailscale/down", post(system::tailscale_down))
        .route(
            "/api/system/vault/secrets",
            get(system::list_vault_secrets).post(system::save_vault_secret),
        )
        .route(
            "/api/system/vault/secrets/{name}",
            delete(system::delete_vault_secret),
        )
        .route("/api/system/locale", get(system::get_locale))
        // Enterprise Multi-Tenant Quotas & Blue/Green Deployments
        .route(
            "/api/system/tenants/quotas",
            get(system::list_tenant_quotas).post(system::upsert_tenant_quota),
        )
        .route(
            "/api/system/tenants/quotas/{user_id}",
            delete(system::delete_tenant_quota),
        )
        .route(
            "/api/deploy/bluegreen/config",
            get(system::get_bluegreen_config).post(system::save_bluegreen_config),
        )
        .route("/api/deploy/bluegreen/switch", post(system::switch_bluegreen_slot))
        .route("/api/deploy/bluegreen/rollback", post(system::rollback_bluegreen_slot))
        // Terminal PTY
        .route(
            "/api/terminal/sessions",
            get(terminal::list_sessions).post(terminal::create_session),
        )
        .route("/api/terminal/sessions/{id}", delete(terminal::delete_session))
        .route("/api/terminal/stats", get(terminal::get_stats))
        .route("/api/terminal/recordings", get(terminal::list_recordings))
        .route("/api/terminal/recordings/{id}", get(terminal::get_recording))
        .route("/api/terminal/copilot/generate", post(terminal::copilot_assist))
        .route("/api/terminal/copilot/explain", post(terminal::copilot_assist))
        .route("/api/terminal/ws-ticket", post(terminal::issue_ws_ticket))
        .route("/api/terminal/ws", get(terminal::terminal_ws))
        // Cron
        .route("/api/cron", get(cron::list_crons).post(cron::create_cron))
        .route("/api/cron/{id}", delete(cron::delete_cron))
        .route("/api/cron/{id}/toggle", patch(cron::toggle_cron))
}
