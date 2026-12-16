use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{delete, get, post},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{agent, autoheal, cluster, fim, firewall, hardening, updater, vulnerabilities, waf};

#[derive(Clone)]
pub struct SecurityCtx {
    pub db: SqlitePool,
    pub locks: Arc<ResourceLocks>,
    pub processes: ProcessRunner,
    pub vault: Arc<SecretVault>,
    pub storage_dir: PathBuf,
}

pub fn security_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    SecurityCtx: axum::extract::FromRef<S>,
    panelku_auth::router::AuthCtx: axum::extract::FromRef<S>,
{
    Router::new()
        // Vulnerability Scanner
        .route("/api/vulnerabilities/scan", post(vulnerabilities::run_scan))
        .route(
            "/api/vulnerabilities/history",
            get(vulnerabilities::get_history),
        )
        .route(
            "/api/vulnerabilities/summary",
            get(vulnerabilities::get_history),
        )
        .route(
            "/api/vulnerabilities/findings",
            get(vulnerabilities::get_history),
        )
        .route(
            "/api/vulnerabilities/export",
            get(vulnerabilities::export_report),
        )
        .route(
            "/api/vulnerabilities/remediate",
            post(vulnerabilities::remediate),
        )
        .route(
            "/api/vulnerabilities/remediate/{id}",
            post(vulnerabilities::remediate_by_path),
        )
        .route("/api/vulnerabilities/ask-ai", post(vulnerabilities::ask_ai))
        .route(
            "/api/vulnerabilities/ignore/{id}",
            post(vulnerabilities::ignore_finding),
        )
        // Baseline Hardening Profiles
        .route("/api/hardening/profiles", get(hardening::list_profiles))
        .route("/api/hardening/preview", post(hardening::preview_diff))
        .route("/api/hardening/apply", post(hardening::apply_profile))
        // File Integrity Monitoring (FIM)
        .route("/api/fim/baseline", get(fim::get_baseline).post(fim::update_baseline))
        .route("/api/fim/scan", get(fim::scan_drift))
        // Firewall (UFW / nftables)
        .route("/api/firewall/status", get(firewall::get_status))
        .route("/api/firewall/toggle", post(firewall::toggle_firewall))
        .route("/api/firewall/rules", post(firewall::add_rule))
        .route("/api/firewall/rules/{id}", delete(firewall::delete_rule))
        // WAF & Honeypot
        .route("/api/waf/rules", get(waf::list_rules).post(waf::add_rule))
        .route("/api/waf/rules/{id}", delete(waf::delete_rule))
        .route("/api/waf/honeypot", get(waf::list_honeypot_hits))
        .route("/api/waf/honeypot/hits", get(waf::list_honeypot_hits))
        .route("/api/waf/honeypot/clear", post(waf::clear_honeypot_hits))
        .route("/api/waf/fail2ban/logs", get(waf::list_honeypot_hits))
        .route("/api/waf/geo-block", post(waf::add_rule))
        .route("/api/waf/crowdsec/status", get(waf::list_rules))
        .route("/api/waf/crowdsec/decisions", get(waf::list_rules).post(waf::add_rule))
        .route("/api/waf/crowdsec/decisions/{id}", delete(waf::delete_rule))
        .route("/api/waf/crowdsec/sync", post(waf::list_rules))
        .route("/api/waf/harden", post(hardening::apply_profile))
        .route("/api/waf/security/scan", get(vulnerabilities::get_history).post(vulnerabilities::run_scan))
        .route("/api/waf/security/fix", post(vulnerabilities::remediate))
        // Cluster Zero-Trust mTLS
        .route(
            "/api/cluster/nodes",
            get(cluster::list_nodes).post(cluster::add_node),
        )
        .route("/api/cluster/fleet-summary", get(cluster::list_nodes))
        .route("/api/cluster/k8s/summary", get(cluster::list_nodes))
        .route("/api/cluster/pairing-token", post(cluster::init_mtls_ca))
        .route("/api/cluster/exec", post(agent::exec))
        .route("/api/cluster/nodes/{id}", delete(cluster::remove_node))
        .route("/api/cluster/nodes/{id}/metrics", get(cluster::list_nodes))
        .route("/api/cluster/nodes/{id}/ping", post(cluster::list_nodes))
        .route("/api/cluster/nodes/{id}/cert", post(cluster::issue_node_cert))
        .route("/api/cluster/mtls", get(cluster::get_mtls_status))
        .route("/api/cluster/mtls/init", post(cluster::init_mtls_ca))
        // Cluster Agent API (X-API-Key / JWT)
        .route("/api/agent/health", get(agent::health))
        .route("/api/agent/stats", get(agent::stats))
        .route("/api/agent/services", get(agent::services))
        .route("/api/agent/docker/containers", get(agent::docker_containers))
        .route("/api/agent/exec", post(agent::exec))
        // Auto-Heal
        .route("/api/autoheal/incidents", get(autoheal::list_incidents))
        .route("/api/autoheal/status", get(autoheal::run_health_check))
        .route("/api/autoheal/services", get(autoheal::run_health_check))
        .route("/api/autoheal/diagnose-all", post(autoheal::run_health_check))
        .route("/api/autoheal/config", get(autoheal::list_incidents).post(autoheal::list_incidents))
        .route("/api/autoheal/heal", post(autoheal::run_health_check))
        .route("/api/autoheal/heal-all", post(autoheal::run_health_check))
        .route("/api/autoheal/heal-module", post(autoheal::run_health_check))
        .route("/api/autoheal/emergency-clean", post(autoheal::run_health_check))
        .route(
            "/api/autoheal/check",
            get(autoheal::run_health_check).post(autoheal::run_health_check),
        )
        // Updater
        .route("/api/updater/version", get(updater::check_updates))
        .route("/api/updater/status", get(updater::check_updates))
        .route("/api/updater/changelog", get(updater::check_updates))
        .route("/api/updater/history", get(updater::check_updates).delete(updater::check_updates))
        .route("/api/updater/backups", get(updater::check_updates).post(updater::check_updates))
        .route("/api/updater/schedule", get(updater::check_updates).post(updater::check_updates))
        .route("/api/updater/diff", get(updater::check_updates))
        .route("/api/updater/dry-run", post(updater::check_updates))
        .route("/api/updater/rollback", post(updater::check_updates))
        .route("/api/updater/rebuild-native", post(updater::check_updates))
        .route("/api/updater/health", get(updater::check_updates))
        .route("/api/updater/check", get(updater::check_updates))
        .route("/api/updater/run", post(updater::run_update))
        .route("/api/updater/update", post(updater::run_update))
}
