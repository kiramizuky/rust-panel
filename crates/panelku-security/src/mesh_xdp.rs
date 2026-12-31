//! Fleet Threat-Intel Gossip Mesh & Optional eBPF/XDP Fast-Drop (Fase v8-6).
//!
//! - Deduplicates standalone attacker IPv4 addresses into `/24` subnets when
//!   a threshold is reached so fleet blocklists remain compact.
//! - Signs and verifies gossip ban packets via HMAC-SHA256.
//! - Exposes eBPF/XDP fast-drop readiness and validated interface configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use axum::{extract::State, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

const XDP_SETTINGS_KEY: &str = "gateway_xdp_config";
const GOSSIP_LOG_KEY: &str = "fleet_gossip_log";
const MAX_GOSSIP_LOG: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GossipBanPacket {
    pub packet_id: String,
    pub origin_node: String,
    pub cidrs: Vec<String>,
    pub reason: String,
    pub severity: String,
    pub ttl_secs: u64,
    pub issued_at: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XdpConfig {
    pub enabled: bool,
    pub interface: String,
    pub mode: String, // "xdpgeneric" | "xdpdrv" | "nft_ingress"
    pub auto_dedup_slash24: bool,
    pub dedup_threshold: usize,
}

impl Default for XdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "eth0".into(),
            mode: "xdpgeneric".into(),
            auto_dedup_slash24: true,
            dedup_threshold: 3,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GossipBroadcastBody {
    pub ips: Vec<String>,
    pub reason: Option<String>,
    pub severity: Option<String>,
    pub ttl_secs: Option<u64>,
    pub dedup_threshold: Option<usize>,
}

fn is_private_or_loopback_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified()
}

/// Deduplicate IPs and collapse repeated public IPv4 addresses into `/24` CIDRs
/// when at least `threshold` unique addresses share the same `/24` prefix.
pub fn deduplicate_to_slash24(ips: &[String], threshold: usize) -> Vec<String> {
    let min_group = threshold.max(2);
    let mut by_slash24: BTreeMap<[u8; 3], BTreeSet<Ipv4Addr>> = BTreeMap::new();
    let mut output: BTreeSet<String> = BTreeSet::new();

    for raw in ips {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if s.contains('/') {
            if let Some((ip_part, prefix_part)) = s.split_once('/') {
                if let (Ok(addr), Ok(prefix)) = (ip_part.parse::<IpAddr>(), prefix_part.parse::<u8>()) {
                    let max_p = if addr.is_ipv4() { 32 } else { 128 };
                    if prefix <= max_p {
                        if let IpAddr::V4(v4) = addr {
                            if is_private_or_loopback_v4(v4) {
                                continue;
                            }
                        }
                        output.insert(s.to_string());
                    }
                }
            }
            continue;
        }
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => {
                if is_private_or_loopback_v4(v4) {
                    continue;
                }
                let oct = v4.octets();
                by_slash24.entry([oct[0], oct[1], oct[2]]).or_default().insert(v4);
            }
            Ok(IpAddr::V6(v6)) => {
                if v6.is_loopback() || v6.is_unspecified() {
                    continue;
                }
                output.insert(v6.to_string());
            }
            Err(_) => {}
        }
    }

    for (prefix, addrs) in by_slash24 {
        if addrs.len() >= min_group {
            output.insert(format!("{}.{}.{}.0/24", prefix[0], prefix[1], prefix[2]));
        } else {
            for addr in addrs {
                output.insert(addr.to_string());
            }
        }
    }

    output.into_iter().collect()
}

fn gossip_canonical_payload(pkt: &GossipBanPacket) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        pkt.packet_id,
        pkt.origin_node,
        pkt.cidrs.join(","),
        pkt.ttl_secs,
        pkt.issued_at
    )
}

pub fn sign_gossip_packet(secret: &str, pkt: &GossipBanPacket) -> String {
    let canonical = gossip_canonical_payload(pkt);
    panelku_core::audit::hmac_sha256_hex(secret, canonical.as_bytes())
}

pub fn verify_gossip_packet(secret: &str, pkt: &GossipBanPacket) -> bool {
    let canonical = gossip_canonical_payload(pkt);
    panelku_core::audit::verify_hmac_sha256_hex(secret, canonical.as_bytes(), &pkt.signature)
}

pub fn validate_interface_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.starts_with('-') {
        return Err("Interface name must be 1..=32 chars and not start with '-'".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err("Interface name contains disallowed characters".into());
    }
    Ok(trimmed)
}

async fn load_xdp_config(db: &sqlx::SqlitePool) -> XdpConfig {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(XDP_SETTINGS_KEY)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn save_xdp_config_db(db: &sqlx::SqlitePool, cfg: &XdpConfig) -> Result<(), AppError> {
    let payload = serde_json::to_string(cfg)
        .map_err(|e| AppError::Internal(format!("Serialize XDP config failed: {e}")))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'security', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(XDP_SETTINGS_KEY)
    .bind(&payload)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

async fn load_gossip_log(db: &sqlx::SqlitePool) -> Vec<GossipBanPacket> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(GOSSIP_LOG_KEY)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

async fn append_gossip_log(db: &sqlx::SqlitePool, pkt: GossipBanPacket) {
    let mut log = load_gossip_log(db).await;
    log.insert(0, pkt);
    log.truncate(MAX_GOSSIP_LOG);
    if let Ok(payload) = serde_json::to_string(&log) {
        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().to_rfc3339();
        let _ = sqlx::query(
            "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'json', 'security', ?4, ?4)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(&id)
        .bind(GOSSIP_LOG_KEY)
        .bind(&payload)
        .bind(&now)
        .execute(db)
        .await;
    }
}

async fn insert_blocklist_cidrs(db: &sqlx::SqlitePool, cidrs: &[String], reason: &str) {
    let now = chrono::Utc::now().to_rfc3339();
    for entry in cidrs {
        let (ip_col, cidr_col) = if entry.contains('/') {
            ("", entry.as_str())
        } else {
            (entry.as_str(), "")
        };
        let id = uuid::Uuid::new_v4().to_string();
        let _ = sqlx::query(
            "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
             VALUES (?1, ?2, ?3, 'fleet_gossip', ?4, NULL, 0, ?5)
             ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason, synced_nft = 0",
        )
        .bind(&id)
        .bind(ip_col)
        .bind(cidr_col)
        .bind(reason)
        .bind(&now)
        .execute(db)
        .await;
    }
}

pub async fn gossip_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "read")?;
    let peer_count: i64 =
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM cluster_nodes WHERE status = 'online'")
            .fetch_one(&ctx.db)
            .await
            .unwrap_or(0);
    let log = load_gossip_log(&ctx.db).await;
    let xdp = load_xdp_config(&ctx.db).await;
    Ok(ok(
        json!({
            "onlinePeers": peer_count,
            "recentPackets": log,
            "xdpConfig": xdp,
        }),
        "Fleet gossip status retrieved",
    ))
}

pub async fn gossip_broadcast(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<GossipBroadcastBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;
    let threshold = body.dedup_threshold.unwrap_or(3);
    let cidrs = deduplicate_to_slash24(&body.ips, threshold);
    if cidrs.is_empty() {
        return Err(AppError::BadRequest(
            "No valid public IP/CIDR addresses provided".into(),
        ));
    }

    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Fleet gossip threat-intel ban")
        .to_string();
    let severity = body
        .severity
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("high")
        .to_string();

    let origin = std::env::var("PANELKU_NODE_NAME").unwrap_or_else(|_| "primary".into());
    let mut pkt = GossipBanPacket {
        packet_id: uuid::Uuid::new_v4().to_string(),
        origin_node: origin,
        cidrs: cidrs.clone(),
        reason: reason.clone(),
        severity,
        ttl_secs: body.ttl_secs.unwrap_or(3600).clamp(60, 86_400 * 30),
        issued_at: chrono::Utc::now().to_rfc3339(),
        signature: String::new(),
    };
    pkt.signature = sign_gossip_packet(&ctx.app_secret, &pkt);

    insert_blocklist_cidrs(&ctx.db, &cidrs, &reason).await;
    append_gossip_log(&ctx.db, pkt.clone()).await;

    let peers: Vec<(String, i64)> = sqlx::query_as(
        "SELECT ip_address, port FROM cluster_nodes WHERE status = 'online'",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let mut delivered = 0usize;
    let payload_val = serde_json::to_value(&pkt).unwrap_or_default();
    for (host, port) in &peers {
        let url = format!("http://{host}:{port}/api/fleet/gossip/ingest");
        if let Ok((code, _)) =
            panelku_core::http::request_json("POST", &url, &[], Some(&payload_val), 3).await
        {
            if (200..300).contains(&code) {
                delivered += 1;
            }
        }
    }

    Ok(ok(
        json!({
            "packet": pkt,
            "dedupedCidrs": cidrs,
            "peersAttempted": peers.len(),
            "peersDelivered": delivered,
        }),
        "Fleet gossip ban broadcasted",
    ))
}

pub async fn gossip_ingest(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(pkt): Json<GossipBanPacket>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("cluster", "manage")?;
    if !verify_gossip_packet(&ctx.app_secret, &pkt) {
        return Err(AppError::Forbidden("Invalid gossip packet HMAC signature".into()));
    }
    let cidrs = deduplicate_to_slash24(&pkt.cidrs, 3);
    insert_blocklist_cidrs(&ctx.db, &cidrs, &pkt.reason).await;
    append_gossip_log(&ctx.db, pkt.clone()).await;
    Ok(ok(
        json!({ "accepted": true, "packetId": pkt.packet_id, "appliedCidrs": cidrs }),
        "Fleet gossip packet ingested",
    ))
}

pub async fn xdp_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "read")?;
    let cfg = load_xdp_config(&ctx.db).await;
    let bpftool = run_safe_command("bpftool", &["version"], 3000).await;
    let nft = run_safe_command("nft", &["--version"], 3000).await;
    let ip_links = run_safe_command("ip", &["-br", "link"], 3000).await;
    let interfaces: Vec<String> = ip_links
        .stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .collect();
    Ok(ok(
        json!({
            "config": cfg,
            "bpftoolAvailable": bpftool.ok,
            "nftAvailable": nft.ok,
            "interfaces": interfaces,
            "supportedModes": ["xdpgeneric", "xdpdrv", "nft_ingress"],
        }),
        "XDP fast-drop status retrieved",
    ))
}

pub async fn save_xdp_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<XdpConfig>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "manage")?;
    let iface = validate_interface_name(&body.interface)
        .map_err(AppError::BadRequest)?
        .to_string();
    let mode = body.mode.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "xdpgeneric" | "xdpdrv" | "nft_ingress") {
        return Err(AppError::BadRequest(
            "mode must be 'xdpgeneric', 'xdpdrv', or 'nft_ingress'".into(),
        ));
    }
    let cfg = XdpConfig {
        enabled: body.enabled,
        interface: iface,
        mode,
        auto_dedup_slash24: body.auto_dedup_slash24,
        dedup_threshold: body.dedup_threshold.clamp(2, 64),
    };
    save_xdp_config_db(&ctx.db, &cfg).await?;
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "gateway.xdp.config",
        "firewall",
        None,
        Some(serde_json::to_string(&cfg).unwrap_or_default()),
    );
    Ok(ok(cfg, "XDP fast-drop configuration saved"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_collapses_slash24_and_skips_private() {
        let ips = vec![
            "198.51.100.1".into(),
            "198.51.100.2".into(),
            "198.51.100.3".into(),
            "203.0.113.9".into(),
            "192.168.1.50".into(),
            "127.0.0.1".into(),
        ];
        let out = deduplicate_to_slash24(&ips, 3);
        assert_eq!(out, vec!["198.51.100.0/24", "203.0.113.9"]);
    }

    #[test]
    fn gossip_hmac_sign_and_verify_roundtrip() {
        let mut pkt = GossipBanPacket {
            packet_id: "p1".into(),
            origin_node: "node-a".into(),
            cidrs: vec!["198.51.100.0/24".into()],
            reason: "flood".into(),
            severity: "critical".into(),
            ttl_secs: 3600,
            issued_at: "2026-12-31T00:00:00Z".into(),
            signature: String::new(),
        };
        pkt.signature = sign_gossip_packet("shared-secret", &pkt);
        assert!(verify_gossip_packet("shared-secret", &pkt));
        assert!(!verify_gossip_packet("wrong-secret", &pkt));
    }

    #[test]
    fn interface_name_validation() {
        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("ens3").is_ok());
        assert!(validate_interface_name("-bad").is_err());
        assert!(validate_interface_name("eth0;id").is_err());
    }
}
