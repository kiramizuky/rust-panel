use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{delete, get, post, put},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{agent, autoheal, cluster, fim, firewall, gateway, hardening, hijack, interop, kev, mesh_xdp, ransomware, secops, siem_jit, soar, soc_live, updater, vulnerabilities, waf, xdr};

#[derive(Clone)]
pub struct SecurityCtx {
    pub db: SqlitePool,
    pub app_secret: String,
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
        // CISA KEV & Future-CVE Intelligence
        .route("/api/vulnerabilities/kev/status", get(kev::get_kev_status))
        .route("/api/vulnerabilities/kev/catalog", get(kev::search_kev_catalog))
        .route("/api/vulnerabilities/kev/sync", post(kev::sync_kev_feed))
        .route("/api/vulnerabilities/kev/live-scan", post(kev::live_cve_scan))
        .route("/api/vulnerabilities/kev/custom", post(kev::add_custom_cve))
        .route(
            "/api/vulnerabilities/kev/custom/{cve_id}",
            delete(kev::delete_custom_cve),
        )
        .route(
            "/api/vulnerabilities/kev/virtual-patch",
            post(kev::apply_virtual_patch),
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
        .route("/api/waf/geo-block", post(waf::geo_block))
        .route("/api/waf/threat-map", get(waf::threat_map))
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
        .route("/api/cluster/k8s/rollout-restart", post(cluster::k8s_rollout_restart))
        .route("/api/cluster/pairing-token", post(cluster::create_pairing_token))
        .route("/api/cluster/enroll", post(cluster::enroll_node))
        .route("/api/cluster/sync-blocklist", post(cluster::sync_blocklist_to_fleet))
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
        .route("/api/autoheal/diagnose-all", post(autoheal::diagnose_all))
        .route("/api/autoheal/config", get(autoheal::get_config).post(autoheal::save_config))
        .route("/api/autoheal/heal", post(autoheal::heal_service))
        .route("/api/autoheal/heal-all", post(autoheal::heal_all))
        .route("/api/autoheal/heal-module", post(autoheal::heal_module))
        .route("/api/autoheal/emergency-clean", post(autoheal::emergency_clean))
        .route("/api/autoheal/integrity-check", post(autoheal::integrity_check))
        .route("/api/autoheal/ai-decide", post(autoheal::ai_decide))
        .route("/api/autoheal/ai-decisions", get(autoheal::list_ai_decisions))
        .route("/api/autoheal/ai-decisions/{id}/decide", post(autoheal::resolve_ai_decision))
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
        // V1: Unified XDR & Stateful SIEM
        .route("/api/xdr/overview", get(xdr::xdr_overview))
        .route("/api/xdr/events", get(xdr::list_events))
        .route("/api/xdr/ingest", post(xdr::ingest_events))
        .route("/api/xdr/collect", post(xdr::collect_host_logs))
        .route("/api/xdr/alerts", get(xdr::list_alerts))
        .route("/api/xdr/alerts/{id}/status", post(xdr::update_alert_status))
        .route("/api/xdr/rules", get(xdr::list_rules))
        .route("/api/xdr/mitre", get(xdr::mitre_matrix))
        // V2: Anti-DDoS & Edge Security Gateway
        .route("/api/gateway/status", get(gateway::gateway_status))
        .route(
            "/api/gateway/config",
            get(gateway::get_gateway_config).post(gateway::update_gateway_config),
        )
        .route("/api/gateway/kernel-harden", post(gateway::kernel_harden))
        .route("/api/gateway/nftables/sync", post(gateway::sync_nftables))
        .route(
            "/api/gateway/blocklist",
            get(gateway::list_blocklist).post(gateway::add_blocklist_entry),
        )
        .route("/api/gateway/blocklist/{id}", delete(gateway::delete_blocklist_entry))
        .route(
            "/api/gateway/feeds",
            get(gateway::list_feeds).post(gateway::add_feed),
        )
        .route("/api/gateway/feeds/{id}", delete(gateway::delete_feed))
        .route("/api/gateway/feeds/{id}/toggle", post(gateway::toggle_feed))
        .route("/api/gateway/feeds/sync", post(gateway::sync_feeds))
        .route("/api/gateway/pow/verify", post(gateway::verify_pow_endpoint))
        .route(
            "/api/gateway/abuseipdb",
            get(gateway::get_abuseipdb_config).post(gateway::save_abuseipdb_config),
        )
        .route(
            "/api/gateway/abuseipdb/report",
            post(gateway::manual_report_abuseipdb),
        )
        // V3: Anti-Ransomware & Real-Time EDR
        .route("/api/edr/overview", get(ransomware::edr_overview))
        .route(
            "/api/edr/canaries",
            get(ransomware::list_canaries).post(ransomware::arm_canary),
        )
        .route("/api/edr/canaries/check", post(ransomware::check_canaries_now))
        .route("/api/edr/canaries/{id}", delete(ransomware::disarm_canary))
        .route("/api/edr/entropy-scan", post(ransomware::run_entropy_scan))
        .route("/api/edr/incidents", get(ransomware::list_incidents))
        .route(
            "/api/edr/incidents/{id}/resolve",
            post(ransomware::resolve_incident),
        )
        .route("/api/edr/worm/lock", post(ransomware::worm_lock_endpoint))
        // V4: Anti-Hijacking & Zero-Trust Access
        .route("/api/hijack/overview", get(hijack::hijack_overview))
        .route("/api/hijack/ssh-ca", get(hijack::ssh_ca_status))
        .route("/api/hijack/ssh-ca/init", post(hijack::init_ssh_ca))
        .route("/api/hijack/ssh-ca/sign", post(hijack::sign_ssh_cert))
        .route(
            "/api/hijack/ssh-ca/revoke/{id}",
            post(hijack::revoke_ssh_cert),
        )
        .route("/api/hijack/egress", get(hijack::egress_scan))
        .route("/api/hijack/egress/contain", post(hijack::contain_egress))
        .route("/api/hijack/persistence", get(hijack::persistence_audit))
        .route(
            "/api/hijack/monitors",
            get(hijack::list_monitors).post(hijack::add_monitor),
        )
        .route("/api/hijack/monitors/check", post(hijack::check_monitors_now))
        .route("/api/hijack/monitors/{id}", delete(hijack::delete_monitor))
        .route(
            "/api/hijack/session-policy",
            get(hijack::get_session_policy).post(hijack::save_session_policy),
        )
        .route(
            "/api/hijack/sessions/revoke-all",
            post(hijack::revoke_all_sessions),
        )
        // V5: SOAR Playbooks, Incident Cases & Panic Lockdown
        .route("/api/soar/overview", get(soar::soar_overview))
        .route(
            "/api/soar/playbooks",
            get(soar::list_playbooks).post(soar::create_playbook),
        )
        .route("/api/soar/playbooks/{id}", delete(soar::delete_playbook))
        .route("/api/soar/playbooks/{id}/toggle", post(soar::toggle_playbook))
        .route("/api/soar/playbooks/{id}/run", post(soar::run_playbook))
        .route(
            "/api/soar/cases",
            get(soar::list_cases).post(soar::create_case),
        )
        .route("/api/soar/cases/{id}/status", post(soar::update_case_status))
        .route("/api/soar/cases/{id}/notes", post(soar::add_case_note))
        .route("/api/soar/cases/{id}/stix", get(soar::export_case_stix))
        .route("/api/soar/panic-lockdown", post(soar::panic_lockdown))
        // V6: Fleet Mesh Defense, Enterprise Interop & AI Co-Pilot
        .route("/api/fleet/mesh-bans", get(interop::list_mesh_bans))
        .route("/api/fleet/mesh-ban", post(interop::create_mesh_ban))
        .route("/api/fleet/gossip/status", get(mesh_xdp::gossip_status))
        .route("/api/fleet/gossip/broadcast", post(mesh_xdp::gossip_broadcast))
        .route("/api/fleet/gossip/ingest", post(mesh_xdp::gossip_ingest))
        .route("/api/gateway/xdp/status", get(mesh_xdp::xdp_status))
        .route(
            "/api/gateway/xdp/config",
            post(mesh_xdp::save_xdp_config),
        )
        .route(
            "/api/fleet/agent/telemetry",
            post(interop::agent_telemetry_sync),
        )
        .route("/api/interop/export", get(interop::export_siem_format))
        .route(
            "/api/interop/sinks",
            get(interop::list_sinks).post(interop::add_sink),
        )
        .route("/api/interop/sinks/{id}", delete(interop::delete_sink))
        .route("/api/interop/sinks/{id}/test", post(interop::test_sink))
        .route("/api/interop/ai-copilot", post(interop::ai_copilot))
        // Fase 3: SOC Live Experience (Bastion Replay, Visual Sigma/SOAR Builder, Unified Timeline)
        .route("/api/soc/recordings", get(soc_live::list_recordings))
        .route(
            "/api/soc/recordings/{id}/cast",
            get(soc_live::get_recording_cast),
        )
        .route(
            "/api/soc/recordings/{id}",
            delete(soc_live::delete_recording),
        )
        .route(
            "/api/soc/sigma/custom",
            get(soc_live::list_custom_sigma_rules).post(soc_live::create_custom_sigma_rule),
        )
        .route(
            "/api/soc/sigma/custom/{id}",
            delete(soc_live::delete_custom_sigma_rule),
        )
        .route(
            "/api/soc/sigma/custom/{id}/toggle",
            post(soc_live::toggle_custom_sigma_rule),
        )
        .route("/api/soc/sigma/dry-run", post(soc_live::dry_run_sigma_rule))
        .route("/api/soc/soar/dry-run", post(soc_live::dry_run_soar_playbook))
        .route("/api/soc/timeline", get(soc_live::unified_timeline))
        .route("/api/soc/timeline/export", get(soc_live::export_timeline))
        .route(
            "/api/soc/reports/schedule",
            get(soc_live::get_report_schedule).post(soc_live::save_report_schedule),
        )
        .route(
            "/api/soc/reports/send-now",
            post(soc_live::generate_compliance_summary),
        )
        // Fase v11-1: SIEM, Signed Audit Export, Container Security Audit & JIT Approvals
        .route(
            "/api/soc/siem/config",
            get(siem_jit::get_siem_config).post(siem_jit::save_siem_config),
        )
        .route("/api/soc/siem/test", post(siem_jit::test_siem_forwarder))
        .route(
            "/api/soc/audit/signed-export",
            get(siem_jit::signed_audit_export),
        )
        .route("/api/soc/containers/audit", get(siem_jit::audit_containers))
        .route(
            "/api/soc/approvals",
            get(siem_jit::list_approvals).post(siem_jit::create_approval),
        )
        .route(
            "/api/soc/approvals/{id}/decision",
            post(siem_jit::decide_approval),
        )
}
