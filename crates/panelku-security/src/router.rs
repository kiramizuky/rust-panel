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
            "/api/vulnerabilities/remediate",
            post(vulnerabilities::remediate),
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
        .route("/api/firewall/rules", post(firewall::add_rule))
        // WAF & Honeypot
        .route("/api/waf/rules", get(waf::list_rules).post(waf::add_rule))
        .route("/api/waf/rules/{id}", delete(waf::delete_rule))
        .route("/api/waf/honeypot", get(waf::list_honeypot_hits))
        // Cluster Zero-Trust mTLS
        .route(
            "/api/cluster/nodes",
            get(cluster::list_nodes).post(cluster::add_node),
        )
        .route("/api/cluster/nodes/{id}", delete(cluster::remove_node))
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
        .route(
            "/api/autoheal/check",
            get(autoheal::run_health_check).post(autoheal::run_health_check),
        )
        // Updater
        .route("/api/updater/version", get(updater::check_updates))
        .route("/api/updater/check", get(updater::check_updates))
        .route("/api/updater/run", post(updater::run_update))
        .route("/api/updater/update", post(updater::run_update))
}
