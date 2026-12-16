use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{delete, get, post, put},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{agent, autoheal, cluster, fim, firewall, hardening, secops, updater, vulnerabilities, waf};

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
            get(vulnerabilities::get_summary),
        )
        .route(
            "/api/vulnerabilities/findings",
            get(vulnerabilities::get_findings),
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
        .route("/api/fim/events", get(fim::get_events))
        // Blue Team SecOps (Telemetry, SIEM/Sigma, Malware/SBOM, Containment, Forensics)
        .route("/api/secops/telemetry/auditd", get(secops::auditd_events))
        .route(
            "/api/secops/telemetry/falco",
            get(secops::falco_events).post(secops::ingest_falco_event),
        )
        .route("/api/secops/siem/search", get(secops::siem_search))
        .route("/api/secops/siem/ingest", post(secops::siem_ingest))
        .route("/api/secops/sigma/rules", get(secops::list_sigma_rules))
        .route("/api/secops/sigma/evaluate", post(secops::evaluate_sigma))
        .route("/api/secops/scanners/status", get(secops::scanners_status))
        .route("/api/secops/scan/malware", post(secops::scan_malware))
        .route("/api/secops/scan/rootkit", post(secops::scan_rootkit))
        .route("/api/secops/scan/sbom", post(secops::scan_sbom))
        .route("/api/secops/contain", post(secops::execute_containment))
        .route("/api/secops/forensics/bundle", post(secops::create_forensic_bundle))
        .route("/api/secops/forensics/bundles", get(secops::list_forensic_bundles))
        .route(
            "/api/secops/forensics/bundles/{name}/download",
            get(secops::download_forensic_bundle),
        )
        .route("/api/secops/compliance/cis", get(secops::cis_benchmark_report))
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
        .route("/api/waf/fail2ban/logs", get(waf::fail2ban_logs))
        .route("/api/waf/geo-block", post(waf::add_rule))
        .route("/api/waf/crowdsec/status", get(waf::crowdsec_status))
        .route("/api/waf/crowdsec/decisions", get(waf::crowdsec_decisions).post(waf::crowdsec_add_decision))
        .route("/api/waf/crowdsec/decisions/{id}", delete(waf::crowdsec_delete_decision))
        .route("/api/waf/crowdsec/sync", post(waf::crowdsec_sync))
        .route("/api/waf/harden", post(hardening::apply_profile))
        .route("/api/waf/security/scan", get(vulnerabilities::get_findings).post(vulnerabilities::run_scan))
        .route("/api/waf/security/fix", post(vulnerabilities::remediate))
        .route("/api/waf/engine/status", get(waf::engine_status))
        .route("/api/waf/engine/config", post(waf::update_engine_config))
        .route("/api/waf/crs/rules", get(waf::list_crs_rules))
        .route("/api/waf/crs/rules/{rule_id}/toggle", post(waf::toggle_crs_rule))
        .route("/api/waf/blocked", get(waf::list_blocked_requests))
        .route("/api/waf/sync-firewall", post(waf::sync_to_firewall))
        // Cluster Zero-Trust mTLS
        .route(
            "/api/cluster/nodes",
            get(cluster::list_nodes).post(cluster::add_node),
        )
        .route("/api/cluster/fleet-summary", get(cluster::fleet_summary))
        .route("/api/cluster/k8s/summary", get(cluster::k8s_summary))
        .route("/api/cluster/pairing-token", post(cluster::create_pairing_token))
        .route("/api/cluster/exec", post(cluster::exec_cluster))
        .route("/api/cluster/rolling-exec", post(cluster::rolling_exec))
        .route("/api/cluster/nodes/{id}", delete(cluster::remove_node))
        .route("/api/cluster/nodes/{id}/tags", put(cluster::update_node_tags))
        .route("/api/cluster/nodes/{id}/heartbeat", post(cluster::node_heartbeat))
        .route("/api/cluster/nodes/{id}/metrics", get(cluster::get_node_metrics))
        .route("/api/cluster/nodes/{id}/ping", post(cluster::ping_node))
        .route("/api/cluster/nodes/{id}/cert", post(cluster::issue_node_cert))
        .route("/api/cluster/nodes/{id}/cert/rotate", post(cluster::rotate_node_cert))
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
        .route("/api/autoheal/config", get(autoheal::get_config).post(autoheal::save_config))
        .route("/api/autoheal/heal", post(autoheal::heal_service))
        .route("/api/autoheal/heal-all", post(autoheal::heal_all))
        .route("/api/autoheal/heal-module", post(autoheal::heal_module))
        .route("/api/autoheal/emergency-clean", post(autoheal::emergency_clean))
        .route(
            "/api/autoheal/check",
            get(autoheal::run_health_check).post(autoheal::run_health_check),
        )
        // Updater
        .route("/api/updater/version", get(updater::get_version))
        .route("/api/updater/check", get(updater::check_updates))
        .route("/api/updater/status", get(updater::get_status))
        .route("/api/updater/update", post(updater::run_update))
        .route("/api/updater/changelog", get(updater::get_changelog))
        .route("/api/updater/health", get(updater::get_health))
        .route("/api/updater/history", get(updater::get_history).delete(updater::clear_history))
        .route("/api/updater/backups", get(updater::list_backups).post(updater::create_backup))
        .route("/api/updater/schedule", get(updater::get_schedule).post(updater::save_schedule))
        .route("/api/updater/diff", get(updater::get_diff))
        .route("/api/updater/dry-run", post(updater::dry_run_update))
        .route("/api/updater/rollback", post(updater::rollback_update))
        .route("/api/updater/rebuild-native", post(updater::rebuild_native))
        .route("/api/updater/run", post(updater::run_update))
}
