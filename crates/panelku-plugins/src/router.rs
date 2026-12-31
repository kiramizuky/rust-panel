use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{get, post},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{advanced, alerts, loader, modules_extra, notifications, playbooks, plugin_ops, plugins, settings};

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
        .route(
            "/api/plugins/signing-policy",
            get(plugins::get_signing_policy).post(plugins::save_signing_policy),
        )
        .route(
            "/api/plugins/verify-signature",
            post(plugins::verify_artifact_signature),
        )
        .route("/api/plugins/auto-update", post(plugins::set_auto_update))
        .route("/api/plugins/{id}/detail", get(plugins::get_plugin_detail))
        .route("/api/plugins/ports", get(plugins::list_plugin_ports))
        .route(
            "/api/plugins/{id}/publish-domain",
            post(plugins::publish_plugin_domain).delete(plugins::unpublish_plugin_domain),
        )
        .route("/api/plugins/{id}/workspace", get(plugin_ops::get_plugin_workspace))
        .route("/api/plugins/{id}/config", post(plugin_ops::save_plugin_config))
        .route("/api/plugins/{id}/op", post(plugin_ops::run_plugin_op))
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
        .route("/api/ai/exec", post(advanced::ai_exec))
        .route("/api/ai/approvals", get(advanced::list_ai_approvals))
        .route("/api/ai/approvals/request", post(advanced::request_ai_approval))
        .route("/api/ai/approvals/{id}/approve", post(advanced::approve_ai_request))
        .route("/api/ai/approvals/{id}/reject", post(advanced::reject_ai_request))
        .route("/api/ai-repair/anomalies", get(advanced::ai_repair_anomalies))
        .route("/api/ai-repair/health-score", get(advanced::ai_repair_health_score))
        .route("/api/ai-repair/diagnostic", get(advanced::ai_repair_diagnostic))
        .route("/api/ai-repair/nginx-test", get(advanced::ai_repair_nginx_test))
        .route("/api/ai-repair/trends", get(advanced::ai_repair_trends))
        .route(
            "/api/ai-repair/config",
            get(advanced::ai_repair_get_config).post(advanced::ai_repair_save_config),
        )
        .route("/api/ai-repair/fix-patterns", get(advanced::ai_repair_fix_patterns))
        .route("/api/ai-repair/analyze", post(advanced::ai_repair_analyze))
        .route("/api/ai-repair/suggest-fix", post(advanced::ai_repair_suggest_fix))
        .route("/api/ai-repair/apply-fix", post(advanced::ai_repair_apply_fix))
        // Deterministic AI-Ops Playbooks (Fase v8-5)
        .route("/api/ai-repair/playbooks", get(playbooks::list_playbooks))
        .route(
            "/api/ai-repair/playbooks/policy",
            get(playbooks::get_playbook_policy).post(playbooks::save_playbook_policy),
        )
        .route("/api/ai-repair/playbooks/{id}/dry-run", post(playbooks::dry_run_playbook))
        .route("/api/ai-repair/playbooks/{id}/execute", post(playbooks::execute_playbook))
        .route(
            "/api/ai-repair/playbooks/runs/{run_id}/rollback",
            post(playbooks::rollback_playbook_run),
        )
        // Plugin-moved module endpoints
        .route("/api/mail/status", get(modules_extra::mail_status))
        .route("/api/mail/install", post(modules_extra::mail_install))
        .route("/api/mail/control", post(modules_extra::mail_control))
        .route("/api/mail/logs", get(modules_extra::mail_logs))
        .route("/api/mail/dns-helper", get(modules_extra::mail_dns_helper))
        .route("/api/mail/deliverability", get(modules_extra::mail_check_deliverability))
        .route("/api/mail/dkim/generate", post(modules_extra::mail_generate_dkim))
        .route(
            "/api/mail/domains",
            get(modules_extra::mail_list_domains)
                .post(modules_extra::mail_add_domain)
                .delete(modules_extra::mail_delete_domain),
        )
        .route(
            "/api/mail/accounts",
            get(modules_extra::mail_list_accounts)
                .post(modules_extra::mail_add_account)
                .delete(modules_extra::mail_delete_account),
        )
        .route("/api/mail/accounts/password", post(modules_extra::mail_change_password))
        .route(
            "/api/mail/queue",
            get(modules_extra::mail_get_queue).delete(modules_extra::mail_delete_queue),
        )
        .route("/api/mail/queue/flush", post(modules_extra::mail_flush_queue))
        .route("/api/mail/queue/requeue", post(modules_extra::mail_requeue_queue))
        .route(
            "/api/mail/spam",
            get(modules_extra::mail_get_spam).post(modules_extra::mail_update_spam),
        )
        .route(
            "/api/cdn/cloudflare/zones",
            get(modules_extra::cdn_cf_zones).post(modules_extra::cdn_cf_create_zone),
        )
        .route("/api/cdn/cloudflare/purge", post(modules_extra::cdn_cf_purge))
        .route("/api/cdn/cloudflare/analytics", post(modules_extra::cdn_cf_analytics))
        .route("/api/cdn/varnish/status", get(modules_extra::cdn_varnish_status))
        .route("/api/cdn/varnish/control", post(modules_extra::cdn_varnish_control))
        .route(
            "/api/cdn/varnish/config",
            get(modules_extra::cdn_varnish_get_config).post(modules_extra::cdn_varnish_save_config),
        )
        .route("/api/cdn/varnish/purge", post(modules_extra::cdn_varnish_purge))
        .route("/api/cdn/redis", get(modules_extra::cdn_redis_status))
        .route("/api/cdn/redis/flush", post(modules_extra::cdn_redis_flush))
        .route("/api/cdn/fpc", get(modules_extra::cdn_fpc_status))
        .route("/api/cdn/fpc/flush", post(modules_extra::cdn_fpc_purge))
        .route("/api/gpu/status", get(modules_extra::gpu_status))
        .route("/api/gpu/processes", get(modules_extra::gpu_processes))
        .route("/api/gpu/kill", post(modules_extra::gpu_kill))
        .route("/api/gpu/power-limit", post(modules_extra::gpu_power_limit))
        .route("/api/gpu/reset", post(modules_extra::gpu_reset))
        .route(
            "/api/power/profiles",
            get(modules_extra::power_get_profiles).post(modules_extra::power_set_profile),
        )
        .route("/api/power/cpu", get(modules_extra::power_cpu_info))
        .route("/api/power/cpu/governor", post(modules_extra::power_set_governor))
        .route("/api/power/cpu/frequency", post(modules_extra::power_set_frequency))
        .route("/api/power/thermal", get(modules_extra::power_thermal))
        .route("/api/power/fans", get(modules_extra::power_fans))
        .route("/api/power/{action}", post(modules_extra::power_action))
        .route("/api/iot/mqtt/status", get(modules_extra::iot_mqtt_status))
        .route("/api/iot/mqtt/install", post(modules_extra::iot_mqtt_install))
        .route("/api/iot/mqtt/control", post(modules_extra::iot_mqtt_control))
        .route(
            "/api/iot/mqtt/config",
            get(modules_extra::iot_mqtt_get_config).post(modules_extra::iot_mqtt_save_config),
        )
        .route(
            "/api/iot/mqtt/users",
            get(modules_extra::iot_mqtt_list_users)
                .post(modules_extra::iot_mqtt_add_user)
                .delete(modules_extra::iot_mqtt_delete_user),
        )
        .route("/api/iot/mqtt/publish", post(modules_extra::iot_mqtt_publish))
        .route("/api/iot/homeassistant", get(modules_extra::iot_homeassistant_status))
        .route("/api/iot/homeassistant/install", post(modules_extra::iot_homeassistant_install))
        .route("/api/iot/nodered", get(modules_extra::iot_nodered_status))
        .route("/api/iot/nodered/install", post(modules_extra::iot_nodered_install))
        .route("/api/iot/discover", post(modules_extra::iot_discover))
        .route("/api/iot/metrics", get(modules_extra::iot_metrics))
        .route("/api/whatsapp/sessions", get(advanced::whatsapp_sessions))
        .route(
            "/api/whatsapp/accounts",
            get(advanced::whatsapp_sessions).post(modules_extra::wa_create_account),
        )
        .route(
            "/api/whatsapp/accounts/{id}",
            get(modules_extra::wa_get_account).delete(modules_extra::wa_delete_account),
        )
        .route("/api/whatsapp/accounts/{id}/webhook", post(modules_extra::wa_update_webhook))
        .route("/api/whatsapp/accounts/{id}/send", post(modules_extra::wa_send_message))
}
