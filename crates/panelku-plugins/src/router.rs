use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{get, post},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{advanced, alerts, loader, notifications, plugins, settings};

#[derive(Clone)]
pub struct PluginsCtx {
    pub db: SqlitePool,
    pub locks: Arc<ResourceLocks>,
    pub processes: ProcessRunner,
    pub vault: Arc<SecretVault>,
    pub plugins_dir: PathBuf,
}

pub fn plugins_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    PluginsCtx: axum::extract::FromRef<S>,
    panelku_auth::router::AuthCtx: axum::extract::FromRef<S>,
{
    Router::new()
        // Plugins & Marketplace & Dynamic Loader
        .route("/api/plugins", get(plugins::list_plugins))
        .route("/api/plugins/marketplace", get(plugins::list_marketplace))
        .route("/api/plugins/loaded", get(loader::list_loaded_plugins))
        .route("/api/plugins/install", post(plugins::install_plugin_body))
        .route("/api/plugins/proxy", post(plugins::update_plugin_proxy))
        .route("/api/plugins/uninstall", post(plugins::uninstall_plugin_body))
        .route("/api/plugins/update", post(plugins::update_plugin_body))
        .route("/api/plugins/update-all", post(plugins::update_all_plugins))
        .route("/api/plugins/updates", get(plugins::check_plugin_updates))
        .route(
            "/api/plugins/check-updates",
            get(plugins::check_plugin_updates).post(plugins::check_plugin_updates),
        )
        .route(
            "/api/plugins/policy",
            get(plugins::get_policy).post(plugins::save_policy),
        )
        .route("/api/plugins/auto-update", post(plugins::set_auto_update))
        .route("/api/plugins/{id}/detail", get(plugins::get_plugin_detail))
        .route("/api/plugins/{id}/action", post(plugins::plugin_action))
        .route("/api/plugins/{id}/toggle", post(loader::toggle_plugin))
        .route(
            "/api/plugins/{id}/install",
            post(plugins::install_or_update_plugin),
        )
        .route(
            "/api/plugins/{id}/update",
            post(plugins::install_or_update_plugin),
        )
        .route("/api/plugins/{id}/uninstall", post(plugins::uninstall_plugin))
        // Notifications
        .route("/api/notifications", get(notifications::list_notifications))
        .route(
            "/api/notifications/{id}/read",
            post(notifications::mark_read),
        )
        .route(
            "/api/notifications/read-all",
            post(notifications::mark_all_read),
        )
        // Alerts
        .route(
            "/api/alerts/config",
            get(alerts::get_config).post(alerts::update_config),
        )
        .route("/api/alerts/test", post(alerts::test_alert))
        .route("/api/alerts/webpush/vapid-public-key", get(alerts::get_vapid_public_key))
        .route("/api/alerts/webpush/subscribe", post(alerts::webpush_subscribe))
        .route("/api/alerts/webpush/unsubscribe", post(alerts::webpush_unsubscribe))
        // Settings & Changelog
        .route(
            "/api/settings",
            get(settings::get_settings).post(settings::update_setting),
        )
        .route("/api/settings/changelog", get(settings::get_changelog))
        // Analytics, Tasks, AI, AI-Repair, API Docs
        .route("/api/analytics/overview", get(advanced::analytics_overview))
        .route("/api/analytics/services", get(advanced::analytics_services))
        .route("/api/analytics/metrics/history", get(advanced::analytics_overview))
        .route("/api/analytics/metrics/realtime", get(advanced::analytics_overview))
        .route("/api/analytics/metrics/export", get(advanced::analytics_metrics_export))
        .route("/api/analytics/logs/system", get(advanced::analytics_logs_system))
        .route("/api/analytics/logs/web", get(advanced::analytics_logs_web))
        .route("/api/analytics/processes", get(advanced::analytics_processes))
        .route("/api/analytics/network", get(advanced::analytics_network))
        .route("/api/tasks", get(advanced::list_tasks))
        .route("/api/tasks/metrics", get(advanced::tasks_metrics))
        .route("/api/tasks/{id}", get(advanced::get_task))
        .route("/api/tasks/{id}/{job_id}/cancel", post(advanced::cancel_task))
        .route("/api/ai/status", get(advanced::ai_status))
        .route("/api/ai/chat", post(advanced::ai_chat))
        .route("/api/ai/exec", post(advanced::ai_chat))
        .route("/api/ai/approvals", get(advanced::list_ai_approvals))
        .route("/api/ai/approvals/request", post(advanced::request_ai_approval))
        .route("/api/ai/approvals/{id}/approve", post(advanced::approve_ai_request))
        .route("/api/ai/approvals/{id}/reject", post(advanced::reject_ai_request))
        .route("/api/ai-repair/anomalies", get(advanced::ai_repair_anomalies))
        .route("/api/ai-repair/health-score", get(advanced::ai_repair_health_score))
        .route("/api/ai-repair/diagnostic", get(advanced::ai_repair_diagnostic))
        .route("/api/ai-repair/trends", get(advanced::ai_repair_trends))
        .route(
            "/api/ai-repair/config",
            get(advanced::ai_repair_get_config).post(advanced::ai_repair_save_config),
        )
        .route("/api/ai-repair/fix-patterns", get(advanced::ai_repair_fix_patterns))
        .route("/api/ai-repair/analyze", post(advanced::ai_repair_analyze))
        .route("/api/ai-repair/suggest-fix", post(advanced::ai_repair_suggest_fix))
        .route("/api/ai-repair/apply-fix", post(advanced::ai_repair_apply_fix))
        .route("/api/api-docs", get(advanced::api_docs_spec))
        // Plugin-moved module endpoints
        .route("/api/mail/status", get(advanced::mail_status))
        .route("/api/mail/install", post(advanced::mail_status))
        .route("/api/mail/control", post(advanced::mail_status))
        .route("/api/mail/logs", get(advanced::mail_status))
        .route("/api/mail/dns-helper", get(advanced::mail_status))
        .route("/api/mail/domains", get(advanced::mail_status).post(advanced::mail_status).delete(advanced::mail_status))
        .route("/api/mail/accounts", get(advanced::mail_status).post(advanced::mail_status).delete(advanced::mail_status))
        .route("/api/mail/accounts/password", post(advanced::mail_status))
        .route("/api/mail/queue", get(advanced::mail_status).delete(advanced::mail_status))
        .route("/api/mail/queue/flush", post(advanced::mail_status))
        .route("/api/mail/queue/requeue", post(advanced::mail_status))
        .route("/api/mail/spam", get(advanced::mail_status).post(advanced::mail_status))
        .route("/api/cdn/cloudflare/zones", get(advanced::cdn_status).post(advanced::cdn_status))
        .route("/api/cdn/cloudflare/purge", post(advanced::cdn_status))
        .route("/api/cdn/cloudflare/analytics", post(advanced::cdn_status))
        .route("/api/cdn/varnish/status", get(advanced::cdn_status))
        .route("/api/cdn/varnish/control", post(advanced::cdn_status))
        .route("/api/cdn/varnish/config", get(advanced::cdn_status).post(advanced::cdn_status))
        .route("/api/cdn/varnish/purge", post(advanced::cdn_status))
        .route("/api/cdn/redis", get(advanced::cdn_status))
        .route("/api/cdn/redis/flush", post(advanced::cdn_status))
        .route("/api/cdn/fpc", get(advanced::cdn_status))
        .route("/api/cdn/fpc/flush", post(advanced::cdn_status))
        .route("/api/gpu/status", get(advanced::gpu_status))
        .route("/api/gpu/processes", get(advanced::gpu_status))
        .route("/api/gpu/kill", post(advanced::gpu_status))
        .route("/api/gpu/power-limit", post(advanced::gpu_status))
        .route("/api/gpu/reset", post(advanced::gpu_status))
        .route("/api/power/profiles", get(advanced::power_status).post(advanced::power_status))
        .route("/api/power/cpu", get(advanced::power_status))
        .route("/api/power/cpu/governor", post(advanced::power_status))
        .route("/api/power/cpu/frequency", post(advanced::power_status))
        .route("/api/power/thermal", get(advanced::power_status))
        .route("/api/power/fans", get(advanced::power_status))
        .route("/api/power/{action}", post(advanced::power_status))
        .route("/api/iot/mqtt/status", get(advanced::iot_status))
        .route("/api/iot/mqtt/install", post(advanced::iot_status))
        .route("/api/iot/mqtt/control", post(advanced::iot_status))
        .route("/api/iot/mqtt/config", get(advanced::iot_status).post(advanced::iot_status))
        .route("/api/iot/mqtt/users", get(advanced::iot_status).post(advanced::iot_status).delete(advanced::iot_status))
        .route("/api/iot/mqtt/publish", post(advanced::iot_status))
        .route("/api/iot/homeassistant", get(advanced::iot_status))
        .route("/api/iot/homeassistant/install", post(advanced::iot_status))
        .route("/api/iot/nodered", get(advanced::iot_status))
        .route("/api/iot/nodered/install", post(advanced::iot_status))
        .route("/api/iot/discover", post(advanced::iot_status))
        .route("/api/iot/metrics", get(advanced::iot_status))
        .route("/api/whatsapp/sessions", get(advanced::whatsapp_sessions))
        .route("/api/whatsapp/accounts", get(advanced::whatsapp_sessions).post(advanced::whatsapp_sessions))
        .route("/api/whatsapp/accounts/{id}", get(advanced::whatsapp_sessions).delete(advanced::whatsapp_sessions))
        .route("/api/whatsapp/accounts/{id}/webhook", post(advanced::whatsapp_sessions))
        .route("/api/whatsapp/accounts/{id}/send", post(advanced::whatsapp_sessions))
}
