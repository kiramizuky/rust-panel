use std::collections::{HashMap, HashSet};

use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::loader::load_plugin_manifests;
use crate::router::PluginsCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUpdateBody {
    pub enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginInstallBody {
    pub id: String,
    pub proxy_url: Option<String>,
    pub signature: Option<String>,
    pub artifact_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PluginSigningPolicy {
    pub require_signed_artifacts: bool,
    pub trusted_public_keys: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifySignatureBody {
    pub payload: String,
    pub signature: String,
    pub public_key: Option<String>,
}

#[derive(Deserialize)]
pub struct PluginIdBody {
    pub id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyUpdateBody {
    pub plugin_id: Option<String>,
    pub auto_update: Option<bool>,
    pub interval_hours: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginActionBody {
    pub action: String,
    pub port: Option<u16>,
    pub auto_port: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublishDomainBody {
    pub domain: String,
    pub port: Option<u16>,
    pub web_server: Option<String>,
    pub ssl: Option<bool>,
    pub websocket: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct PluginRuntimeState {
    pub installed: Option<bool>,
    pub proxy_url: String,
    pub auto_update: bool,
    pub version: Option<String>,
    pub downloads: u64,
    pub port: Option<u16>,
    pub domain: String,
    pub web_server: String,
    pub ssl_enabled: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PluginsPolicy {
    pub interval_hours: u32,
    pub last_checked_at: Option<String>,
}

struct PluginMeta {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    description: &'static str,
    author: &'static str,
    icon: &'static str,
    color: &'static str,
    binary: &'static str,
    service_name: &'static str,
    container_name: &'static str,
    docker_image: &'static str,
    default_port: u16,
    container_port: u16,
    logical_pkg: &'static str,
    native_route: &'static str,
    downloads: u64,
}

const CATALOG: &[PluginMeta] = &[
    PluginMeta {
        id: "adguard-manager",
        name: "AdGuard Home",
        category: "network",
        description: "Network-wide DNS server for blocking ads & tracking",
        author: "PanelKu Team",
        icon: "bi-shield-fill-check",
        color: "#10b981",
        binary: "docker",
        service_name: "",
        container_name: "adguard-app",
        docker_image: "adguard/adguardhome:latest",
        default_port: 3000,
        container_port: 3000,
        logical_pkg: "",
        native_route: "",
        downloads: 1840,
    },
    PluginMeta {
        id: "cdn-manager",
        name: "CDN & Cache",
        category: "network",
        description: "Cloudflare & Varnish cache purging and edge optimization",
        author: "PanelKu Team",
        icon: "bi-cloud-lightning",
        color: "#f59e0b",
        binary: "varnishd",
        service_name: "varnish",
        container_name: "",
        docker_image: "",
        default_port: 80,
        container_port: 80,
        logical_pkg: "varnish",
        native_route: "/cdn",
        downloads: 1120,
    },
    PluginMeta {
        id: "db-admin-manager",
        name: "DB Web Admin",
        category: "database",
        description: "Web-based Adminer / phpMyAdmin database interface",
        author: "PanelKu Team",
        icon: "bi-database-gear",
        color: "#3b82f6",
        binary: "docker",
        service_name: "",
        container_name: "adminer-app",
        docker_image: "adminer:latest",
        default_port: 8082,
        container_port: 8080,
        logical_pkg: "",
        native_route: "",
        downloads: 1590,
    },
    PluginMeta {
        id: "fail2ban-manager",
        name: "Fail2ban Admin",
        category: "security",
        description: "Intrusion prevention log monitor & jail unbanning",
        author: "PanelKu Team",
        icon: "bi-shield-lock",
        color: "#ef4444",
        binary: "fail2ban-client",
        service_name: "fail2ban",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "fail2ban",
        native_route: "",
        downloads: 2150,
    },
    PluginMeta {
        id: "git-deployer",
        name: "Git Auto-Deploy",
        category: "runtime",
        description: "Automated Git pull & webhook deployment manager",
        author: "PanelKu Team",
        icon: "bi-git",
        color: "#f97316",
        binary: "git",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "git",
        native_route: "",
        downloads: 1410,
    },
    PluginMeta {
        id: "gpu-manager",
        name: "GPU Manager",
        category: "monitoring",
        description: "Monitor NVIDIA/AMD GPU utilization, VRAM, and thermals",
        author: "PanelKu Team",
        icon: "bi-gpu-card",
        color: "#22c55e",
        binary: "nvidia-smi",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "",
        native_route: "/gpu",
        downloads: 940,
    },
    PluginMeta {
        id: "home-assistant-manager",
        name: "Smart Home Manager",
        category: "smarthome",
        description: "Home Assistant automation and smart device controller",
        author: "PanelKu Team",
        icon: "bi-house-heart",
        color: "#06b6d4",
        binary: "docker",
        service_name: "",
        container_name: "homeassistant",
        docker_image: "ghcr.io/home-assistant/home-assistant:stable",
        default_port: 8123,
        container_port: 8123,
        logical_pkg: "",
        native_route: "",
        downloads: 1270,
    },
    PluginMeta {
        id: "iot-manager",
        name: "IoT Manager",
        category: "smarthome",
        description: "MQTT broker & IoT telemetry device registry",
        author: "PanelKu Team",
        icon: "bi-cpu",
        color: "#8b5cf6",
        binary: "mosquitto",
        service_name: "mosquitto",
        container_name: "",
        docker_image: "",
        default_port: 1883,
        container_port: 1883,
        logical_pkg: "mosquitto",
        native_route: "/iot",
        downloads: 830,
    },
    PluginMeta {
        id: "log-analyzer-manager",
        name: "Log Analyzer",
        category: "monitoring",
        description: "Inspect systemd journal, kernel, and auth log streams",
        author: "PanelKu Team",
        icon: "bi-file-text",
        color: "#38bdf8",
        binary: "journalctl",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "",
        native_route: "",
        downloads: 1320,
    },
    PluginMeta {
        id: "lvm-manager",
        name: "LVM Manager",
        category: "storage",
        description: "Logical Volume Manager & block storage inspector",
        author: "PanelKu Team",
        icon: "bi-hdd-stack",
        color: "#6366f1",
        binary: "lvs",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "lvm2",
        native_route: "",
        downloads: 760,
    },
    PluginMeta {
        id: "mail-manager",
        name: "Mail Server",
        category: "network",
        description: "Postfix & Dovecot mail relay, domains, and queue manager",
        author: "PanelKu Team",
        icon: "bi-envelope-at",
        color: "#ec4899",
        binary: "postfix",
        service_name: "postfix",
        container_name: "",
        docker_image: "",
        default_port: 25,
        container_port: 25,
        logical_pkg: "postfix",
        native_route: "/mail",
        downloads: 990,
    },
    PluginMeta {
        id: "media-cloud-manager",
        name: "Media & Cloud Services",
        category: "storage",
        description: "Jellyfin / Plex self-hosted media streaming orchestrator",
        author: "PanelKu Team",
        icon: "bi-film",
        color: "#a855f7",
        binary: "docker",
        service_name: "",
        container_name: "jellyfin",
        docker_image: "jellyfin/jellyfin:latest",
        default_port: 8096,
        container_port: 8096,
        logical_pkg: "",
        native_route: "",
        downloads: 1180,
    },
    PluginMeta {
        id: "minio-manager",
        name: "MinIO Server",
        category: "storage",
        description: "S3-compatible high-performance object storage server",
        author: "PanelKu Team",
        icon: "bi-bucket",
        color: "#ef4444",
        binary: "docker",
        service_name: "",
        container_name: "minio-app",
        docker_image: "quay.io/minio/minio:latest",
        default_port: 9001,
        container_port: 9001,
        logical_pkg: "",
        native_route: "",
        downloads: 1450,
    },
    PluginMeta {
        id: "nextcloud-manager",
        name: "Nextcloud Manager",
        category: "storage",
        description: "Self-hosted private cloud drive & collaboration suite",
        author: "PanelKu Team",
        icon: "bi-cloud-check",
        color: "#0ea5e9",
        binary: "docker",
        service_name: "",
        container_name: "nextcloud-app",
        docker_image: "nextcloud:latest",
        default_port: 8088,
        container_port: 80,
        logical_pkg: "",
        native_route: "",
        downloads: 1680,
    },
    PluginMeta {
        id: "openclaw-manager",
        name: "OpenClaw AI",
        category: "runtime",
        description: "Local AI agent orchestration & assistant gateway",
        author: "PanelKu Team",
        icon: "bi-robot",
        color: "#14b8a6",
        binary: "openclaw",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "",
        native_route: "",
        downloads: 640,
    },
    PluginMeta {
        id: "php-manager",
        name: "PHP Manager",
        category: "runtime",
        description: "Manage PHP-FPM versions, extensions, and php.ini settings",
        author: "PanelKu Team",
        icon: "bi-filetype-php",
        color: "#818cf8",
        binary: "php",
        service_name: "php-fpm",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "php",
        native_route: "",
        downloads: 1920,
    },
    PluginMeta {
        id: "pm2-manager",
        name: "PM2 Process Manager",
        category: "runtime",
        description: "Node.js production process daemon monitor & restart UI",
        author: "PanelKu Team",
        icon: "bi-activity",
        color: "#10b981",
        binary: "pm2",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "",
        native_route: "",
        downloads: 1540,
    },
    PluginMeta {
        id: "power-manager",
        name: "Power Manager",
        category: "monitoring",
        description: "CPU governor profiles, UPS status, and server power actions",
        author: "PanelKu Team",
        icon: "bi-lightning-charge",
        color: "#eab308",
        binary: "upower",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "",
        native_route: "/power",
        downloads: 870,
    },
    PluginMeta {
        id: "rclone-backuper",
        name: "S3/Rclone Backups",
        category: "backup",
        description: "Encrypted cloud snapshot sync via Rclone remotes",
        author: "PanelKu Team",
        icon: "bi-cloud-upload",
        color: "#38bdf8",
        binary: "rclone",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "rclone",
        native_route: "",
        downloads: 1380,
    },
    PluginMeta {
        id: "rclone-manager",
        name: "Rclone Manager",
        category: "backup",
        description: "Browse & mount cloud storage remotes (Drive, S3, B2)",
        author: "PanelKu Team",
        icon: "bi-hdd-network",
        color: "#0284c7",
        binary: "rclone",
        service_name: "",
        container_name: "",
        docker_image: "",
        default_port: 0,
        container_port: 0,
        logical_pkg: "rclone",
        native_route: "",
        downloads: 1210,
    },
    PluginMeta {
        id: "uptime-kuma-manager",
        name: "Uptime Kuma",
        category: "monitoring",
        description: "Self-hosted HTTP/TCP uptime & status page monitor",
        author: "PanelKu Team",
        icon: "bi-heart-pulse",
        color: "#22c55e",
        binary: "docker",
        service_name: "",
        container_name: "uptime-kuma",
        docker_image: "louislam/uptime-kuma:1",
        default_port: 3001,
        container_port: 3001,
        logical_pkg: "",
        native_route: "",
        downloads: 2040,
    },
    PluginMeta {
        id: "whatsapp-manager",
        name: "WhatsApp API",
        category: "network",
        description: "WhatsApp gateway integration for system alert notifications",
        author: "PanelKu Team",
        icon: "bi-whatsapp",
        color: "#25d366",
        binary: "docker",
        service_name: "",
        container_name: "whatsapp-api",
        docker_image: "",
        default_port: 3005,
        container_port: 3000,
        logical_pkg: "",
        native_route: "/whatsapp",
        downloads: 1090,
    },
    PluginMeta {
        id: "wireguard-manager",
        name: "WireGuard VPN",
        category: "security",
        description: "Fast modern kernel VPN tunnel & peer config manager",
        author: "PanelKu Team",
        icon: "bi-shield-shaded",
        color: "#ef4444",
        binary: "wg",
        service_name: "wg-quick@wg0",
        container_name: "",
        docker_image: "",
        default_port: 51820,
        container_port: 51820,
        logical_pkg: "wireguard-tools",
        native_route: "",
        downloads: 1730,
    },
];

fn find_meta(id: &str) -> Option<&'static PluginMeta> {
    CATALOG.iter().find(|p| p.id == id)
}

fn validate_plugin_id(id: &str) -> Result<String, AppError> {
    let clean = id.trim();
    if clean.is_empty()
        || clean.len() > 80
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::BadRequest("ID plugin tidak valid".into()));
    }
    Ok(clean.to_string())
}

async fn load_plugins_state(db: &sqlx::SqlitePool) -> HashMap<String, PluginRuntimeState> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'plugins_state'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<HashMap<String, PluginRuntimeState>>(&s).ok())
        .unwrap_or_default()
}

async fn save_plugins_state(
    db: &sqlx::SqlitePool,
    state: &HashMap<String, PluginRuntimeState>,
) -> Result<(), AppError> {
    let val = serde_json::to_string(state).unwrap_or_else(|_| "{}".into());
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'plugins_state', ?2, 'json', 'plugins', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(val)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

async fn load_plugins_policy(db: &sqlx::SqlitePool) -> PluginsPolicy {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'plugins_policy'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<PluginsPolicy>(&s).ok())
        .unwrap_or_default()
}

async fn save_plugins_policy(db: &sqlx::SqlitePool, policy: &PluginsPolicy) -> Result<(), AppError> {
    let val = serde_json::to_string(policy).unwrap_or_else(|_| "{}".into());
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'plugins_policy', ?2, 'json', 'plugins', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(val)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

fn valid_domain_name(domain: &str) -> Result<String, AppError> {
    let clean = domain.trim().to_ascii_lowercase();
    if clean.len() < 3
        || clean.len() > 253
        || !clean.contains('.')
        || clean.contains("..")
        || clean.starts_with('.')
        || clean.ends_with('.')
        || !clean
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'))
    {
        return Err(AppError::BadRequest(
            "Nama domain tidak valid (contoh: app.example.com)".into(),
        ));
    }
    Ok(clean)
}

fn parse_port_from_addr(addr: &str) -> Option<u16> {
    let trimmed = addr.trim();
    let (_, port_s) = trimmed.rsplit_once(':')?;
    port_s.parse::<u16>().ok().filter(|p| *p > 0)
}

async fn get_used_host_ports() -> HashSet<u16> {
    let mut used = HashSet::new();
    let ss_out = run_safe_command("ss", &["-tuln"], 3000).await;
    if ss_out.ok {
        for line in ss_out.stdout.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 {
                if let Some(port) = parse_port_from_addr(cols[4]) {
                    used.insert(port);
                }
            }
        }
    }
    let dk_out = run_safe_command("docker", &["ps", "--format", "{{.Ports}}"], 3000).await;
    if dk_out.ok {
        for line in dk_out.stdout.lines() {
            for seg in line.split(',') {
                if let Some((host_part, _)) = seg.split_once("->") {
                    if let Some(port) = parse_port_from_addr(host_part) {
                        used.insert(port);
                    }
                }
            }
        }
    }
    used
}

async fn get_container_host_port(container_name: &str) -> Option<u16> {
    if container_name.is_empty() {
        return None;
    }
    let out = run_safe_command("docker", &["port", container_name], 3000).await;
    if !out.ok {
        return None;
    }
    for line in out.stdout.lines() {
        if let Some((_, host_part)) = line.split_once("->") {
            if let Some(port) = parse_port_from_addr(host_part) {
                return Some(port);
            }
        }
    }
    None
}

fn find_next_free_port(preferred: u16, used: &HashSet<u16>) -> u16 {
    let start = preferred.max(1024);
    for port in start..=65000 {
        if !used.contains(&port) {
            return port;
        }
    }
    preferred
}

async fn list_running_docker_containers() -> HashMap<String, (String, String)> {
    let out = run_safe_command("docker", &["ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Status}}"], 3000).await;
    let mut map = HashMap::new();
    if out.ok {
        for line in out.stdout.lines() {
            let mut cols = line.splitn(3, '\t');
            if let (Some(name), Some(state), Some(status)) = (cols.next(), cols.next(), cols.next()) {
                map.insert(
                    name.trim().trim_start_matches('/').to_string(),
                    (state.trim().to_string(), status.trim().to_string()),
                );
            }
        }
    }
    map
}

async fn build_plugin_catalog_items(ctx: &PluginsCtx) -> Vec<Value> {
    let manifests = load_plugin_manifests(&ctx.plugins_dir);
    let state_map = load_plugins_state(&ctx.db).await;
    let docker_map = list_running_docker_containers().await;

    let mut manifest_by_id = HashMap::new();
    for m in manifests {
        manifest_by_id.insert(m.id.clone(), m);
    }

    let mut seen_ids = HashSet::new();
    let mut items = Vec::new();

    for meta in CATALOG {
        seen_ids.insert(meta.id.to_string());
        let manifest = manifest_by_id.get(meta.id);
        let st = state_map.get(meta.id).cloned().unwrap_or_default();

        let disk_present = manifest.is_some();
        let container_info = if !meta.container_name.is_empty() {
            docker_map.get(meta.container_name).cloned()
        } else {
            None
        };
        let bin_ok = if !meta.binary.is_empty() && meta.binary != "docker" {
            run_safe_command("which", &[meta.binary], 1000).await.ok
        } else {
            false
        };

        let installed = st
            .installed
            .unwrap_or_else(|| disk_present || container_info.is_some() || bin_ok);
        let version = st
            .version
            .clone()
            .or_else(|| manifest.map(|m| m.version.clone()).filter(|v| !v.is_empty()))
            .unwrap_or_else(|| "1.0.0".into());

        let path = if !meta.native_route.is_empty() {
            meta.native_route.to_string()
        } else if !st.proxy_url.is_empty() {
            st.proxy_url.clone()
        } else {
            manifest
                .map(|m| m.path.clone())
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| format!("/plugins/{}", meta.id))
        };

        let runtime_status = if let Some((c_state, _)) = &container_info {
            c_state.clone()
        } else if !meta.service_name.is_empty() {
            let (_u, active, _s) = panelku_core::distro::service_is_active(meta.service_name).await;
            if active {
                "running".into()
            } else if bin_ok {
                "stopped".into()
            } else {
                "not_deployed".into()
            }
        } else if bin_ok {
            "ready".into()
        } else if disk_present {
            "installed".into()
        } else {
            "available".into()
        };

        items.push(json!({
            "id": meta.id,
            "name": manifest.map(|m| m.name.as_str()).filter(|s| !s.is_empty()).unwrap_or(meta.name),
            "version": version,
            "latestVersion": "1.0.0",
            "updateAvailable": false,
            "description": manifest.map(|m| m.description.as_str()).filter(|s| !s.is_empty()).unwrap_or(meta.description),
            "category": meta.category,
            "author": meta.author,
            "icon": manifest.map(|m| m.icon.as_str()).filter(|s| !s.is_empty()).unwrap_or(meta.icon),
            "color": manifest.map(|m| m.color.as_str()).filter(|s| !s.is_empty()).unwrap_or(meta.color),
            "path": path,
            "detailPath": format!("/plugins/{}", meta.id),
            "nativeRoute": if meta.native_route.is_empty() { Value::Null } else { json!(meta.native_route) },
            "proxyUrl": st.proxy_url,
            "installed": installed,
            "autoUpdate": st.auto_update,
            "downloads": meta.downloads + st.downloads,
            "runtimeStatus": runtime_status,
            "dockerImage": if meta.docker_image.is_empty() { Value::Null } else { json!(meta.docker_image) },
            "containerName": if meta.container_name.is_empty() { Value::Null } else { json!(meta.container_name) },
            "defaultPort": if meta.default_port == 0 { Value::Null } else { json!(meta.default_port) },
            "containerPort": if meta.container_port == 0 { Value::Null } else { json!(meta.container_port) },
            "activePort": st.port.or(if meta.default_port == 0 { None } else { Some(meta.default_port) }),
            "domain": st.domain,
            "webServer": st.web_server,
            "sslEnabled": st.ssl_enabled,
        }));
    }

    // Include any custom plugin folder present on disk outside CATALOG
    for (id, m) in manifest_by_id {
        if seen_ids.contains(&id) {
            continue;
        }
        let st = state_map.get(&id).cloned().unwrap_or_default();
        let installed = st.installed.unwrap_or(true);
        let path = if !st.proxy_url.is_empty() {
            st.proxy_url.clone()
        } else {
            m.path.clone()
        };
        items.push(json!({
            "id": id,
            "name": m.name,
            "version": st.version.unwrap_or_else(|| if m.version.is_empty() { "1.0.0".into() } else { m.version }),
            "latestVersion": "1.0.0",
            "updateAvailable": false,
            "description": m.description,
            "category": "runtime",
            "author": "Custom",
            "icon": m.icon,
            "color": m.color,
            "path": path,
            "detailPath": format!("/plugins/{id}"),
            "nativeRoute": Value::Null,
            "proxyUrl": st.proxy_url,
            "installed": installed,
            "autoUpdate": st.auto_update,
            "downloads": st.downloads,
            "runtimeStatus": "installed",
        }));
    }

    items
}

pub async fn list_plugins(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let items = build_plugin_catalog_items(&ctx).await;
    let policy = load_plugins_policy(&ctx.db).await;

    Ok(ok(
        json!({ "plugins": items, "policy": policy }),
        "Daftar plugin berhasil diambil",
    ))
}

pub async fn list_marketplace(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let items = build_plugin_catalog_items(&ctx).await;
    Ok(ok(items, "Katalog marketplace plugin berhasil diambil"))
}

async fn apply_install_state(
    ctx: &PluginsCtx,
    raw_id: &str,
    proxy_url: Option<&str>,
) -> Result<Value, AppError> {
    let id = validate_plugin_id(raw_id)?;
    let manifests = load_plugin_manifests(&ctx.plugins_dir);
    let known = find_meta(&id).is_some() || manifests.iter().any(|m| m.id == id);
    if !known {
        return Err(AppError::NotFound(
            "Plugin tidak ditemukan dalam katalog".into(),
        ));
    }

    let clean_proxy = proxy_url.map(str::trim).unwrap_or("").to_string();
    if !clean_proxy.is_empty()
        && !clean_proxy.starts_with("http://")
        && !clean_proxy.starts_with("https://")
    {
        return Err(AppError::BadRequest(
            "Proxy Target URL harus diawali http:// atau https://".into(),
        ));
    }

    let mut state_map = load_plugins_state(&ctx.db).await;
    let entry = state_map.entry(id.clone()).or_default();
    entry.installed = Some(true);
    entry.proxy_url = clean_proxy.clone();
    entry.downloads = entry.downloads.saturating_add(1);
    save_plugins_state(&ctx.db, &state_map).await?;

    let display_name = find_meta(&id).map(|m| m.name).unwrap_or(id.as_str());
    Ok(json!({
        "pluginId": id,
        "installed": true,
        "proxyUrl": clean_proxy,
        "name": display_name,
    }))
}

async fn load_signing_policy(db: &sqlx::SqlitePool) -> PluginSigningPolicy {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'plugin_signing_policy'")
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub async fn get_signing_policy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let policy = load_signing_policy(&ctx.db).await;
    Ok(ok(policy, "Plugin signing policy retrieved"))
}

pub async fn save_signing_policy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PluginSigningPolicy>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let clean_keys: Vec<String> = body
        .trusted_public_keys
        .into_iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    let policy = PluginSigningPolicy {
        require_signed_artifacts: body.require_signed_artifacts,
        trusted_public_keys: clean_keys,
    };
    let payload = serde_json::to_string(&policy)
        .map_err(|e| AppError::Internal(format!("Failed to serialize signing policy: {e}")))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'plugin_signing_policy', ?2, 'json', 'plugins', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(policy, "Plugin signing policy saved"))
}

pub async fn verify_artifact_signature(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<VerifySignatureBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let sig = body.signature.trim();
    if sig.is_empty() {
        return Err(AppError::BadRequest("signature wajib diisi".into()));
    }
    if let Some(pk) = body.public_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        panelku_core::signing::verify_bytes(pk, body.payload.as_bytes(), sig)?;
        let fp = panelku_core::signing::sha256_hex(pk.as_bytes());
        return Ok(ok(
            json!({ "verified": true, "keyFingerprint": fp }),
            "Ed25519 signature verified",
        ));
    }
    let policy = load_signing_policy(&ctx.db).await;
    let fp = panelku_core::signing::verify_with_any_key(
        &policy.trusted_public_keys,
        body.payload.as_bytes(),
        sig,
    )?;
    Ok(ok(
        json!({ "verified": true, "keyFingerprint": fp }),
        "Ed25519 signature verified against trusted key",
    ))
}

pub async fn install_plugin_body(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PluginInstallBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let signing_policy = load_signing_policy(&ctx.db).await;
    if signing_policy.require_signed_artifacts {
        let sig = body
            .signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AppError::Forbidden(
                    "Plugin signing policy requires a valid Ed25519 artifact signature".into(),
                )
            })?;
        let hash = body.artifact_hash.as_deref().map(str::trim).unwrap_or("");
        let msg = format!("{}:{hash}", body.id.trim());
        panelku_core::signing::verify_with_any_key(
            &signing_policy.trusted_public_keys,
            msg.as_bytes(),
            sig,
        )?;
    }
    let data = apply_install_state(&ctx, &body.id, body.proxy_url.as_deref()).await?;
    Ok(ok(data, "Plugin berhasil dipasang & diaktifkan"))
}

pub async fn install_or_update_plugin(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let data = apply_install_state(&ctx, &id, None).await?;
    Ok(ok(data, "Plugin berhasil dipasang/diperbarui"))
}

pub async fn update_plugin_proxy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PluginInstallBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = validate_plugin_id(&body.id)?;
    let clean_proxy = body.proxy_url.as_deref().map(str::trim).unwrap_or("").to_string();
    if !clean_proxy.is_empty()
        && !clean_proxy.starts_with("http://")
        && !clean_proxy.starts_with("https://")
    {
        return Err(AppError::BadRequest(
            "Proxy Target URL harus diawali http:// atau https://".into(),
        ));
    }

    let mut state_map = load_plugins_state(&ctx.db).await;
    let entry = state_map.entry(id.clone()).or_default();
    entry.installed = Some(true);
    entry.proxy_url = clean_proxy.clone();
    save_plugins_state(&ctx.db, &state_map).await?;

    Ok(ok(
        json!({ "pluginId": id, "proxyUrl": clean_proxy, "saved": true }),
        "Konfigurasi proxy plugin berhasil disimpan",
    ))
}

async fn apply_uninstall_state(ctx: &PluginsCtx, raw_id: &str) -> Result<Value, AppError> {
    let id = validate_plugin_id(raw_id)?;
    let mut state_map = load_plugins_state(&ctx.db).await;
    let entry = state_map.entry(id.clone()).or_default();
    entry.installed = Some(false);
    entry.proxy_url.clear();
    save_plugins_state(&ctx.db, &state_map).await?;

    if let Some(meta) = find_meta(&id) {
        if !meta.container_name.is_empty() {
            let _ = run_safe_command("docker", &["stop", meta.container_name], 8000).await;
        }
    }

    Ok(json!({ "pluginId": id, "installed": false, "uninstalled": true }))
}

pub async fn uninstall_plugin(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let data = apply_uninstall_state(&ctx, &id).await?;
    Ok(ok(data, "Plugin berhasil dinonaktifkan"))
}

pub async fn uninstall_plugin_body(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PluginIdBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let data = apply_uninstall_state(&ctx, &body.id).await?;
    Ok(ok(data, "Plugin berhasil dinonaktifkan"))
}

pub async fn update_plugin_body(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PluginIdBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = validate_plugin_id(&body.id)?;
    let mut state_map = load_plugins_state(&ctx.db).await;
    let entry = state_map.entry(id.clone()).or_default();
    entry.installed = Some(true);
    entry.version = Some("1.0.0".into());
    save_plugins_state(&ctx.db, &state_map).await?;
    Ok(ok(json!({ "pluginId": id, "updated": true }), "Plugin diperbarui ke versi terbaru"))
}

pub async fn update_all_plugins(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let items = build_plugin_catalog_items(&ctx).await;
    let mut count = 0usize;
    let mut state_map = load_plugins_state(&ctx.db).await;
    for item in items {
        if item["installed"].as_bool() == Some(true) {
            if let Some(id) = item["id"].as_str() {
                let entry = state_map.entry(id.to_string()).or_default();
                entry.version = Some("1.0.0".into());
                count += 1;
            }
        }
    }
    save_plugins_state(&ctx.db, &state_map).await?;
    Ok(ok(
        json!({ "updatedCount": count }),
        "Semua plugin terpasang sudah versi terbaru",
    ))
}

pub async fn check_plugin_updates(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;

    let mut policy = load_plugins_policy(&ctx.db).await;
    let now = chrono::Utc::now().to_rfc3339();
    policy.last_checked_at = Some(now.clone());
    let _ = save_plugins_policy(&ctx.db, &policy).await;

    let auto_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'plugins_auto_update'")
            .fetch_optional(&ctx.db)
            .await?;

    let auto_update = auto_row
        .and_then(|(v,)| v)
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    Ok(ok(
        json!({
            "autoUpdate": auto_update,
            "checkedAt": now,
            "policy": policy,
            "updatesAvailable": [],
        }),
        "Pemeriksaan pembaruan plugin selesai",
    ))
}

pub async fn get_policy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let policy = load_plugins_policy(&ctx.db).await;
    Ok(ok(json!({ "policy": policy }), "Kebijakan update plugin diambil"))
}

pub async fn save_policy(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PolicyUpdateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;

    if let (Some(pid), Some(auto_upd)) = (body.plugin_id.as_deref(), body.auto_update) {
        let id = validate_plugin_id(pid)?;
        let mut state_map = load_plugins_state(&ctx.db).await;
        let entry = state_map.entry(id.clone()).or_default();
        entry.auto_update = auto_upd;
        save_plugins_state(&ctx.db, &state_map).await?;
        return Ok(ok(
            json!({ "pluginId": id, "autoUpdate": auto_upd }),
            "Pengaturan auto-update plugin disimpan",
        ));
    }

    let mut policy = load_plugins_policy(&ctx.db).await;
    if let Some(hours) = body.interval_hours {
        policy.interval_hours = hours.min(168);
    }
    save_plugins_policy(&ctx.db, &policy).await?;

    Ok(ok(
        json!({ "policy": policy }),
        "Interval pemeriksaan update plugin disimpan",
    ))
}

pub async fn set_auto_update(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<AutoUpdateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let val = if body.enabled { "true" } else { "false" };

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'plugins_auto_update', ?2, 'boolean', 'plugins', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(val)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "autoUpdate": body.enabled }),
        "Pengaturan auto-update plugin berhasil disimpan",
    ))
}

pub async fn list_plugin_ports(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let used = get_used_host_ports().await;
    let mut used_vec: Vec<u16> = used.iter().copied().collect();
    used_vec.sort();
    let state_map = load_plugins_state(&ctx.db).await;
    let mut allocated = Vec::new();
    for meta in CATALOG {
        if meta.default_port == 0 {
            continue;
        }
        let st = state_map.get(meta.id);
        let active_port = st.and_then(|s| s.port).unwrap_or(meta.default_port);
        let own_port = get_container_host_port(meta.container_name).await;
        let in_use = used.contains(&active_port) && own_port != Some(active_port);
        allocated.push(json!({
            "id": meta.id,
            "name": meta.name,
            "defaultPort": meta.default_port,
            "activePort": active_port,
            "containerPort": meta.container_port,
            "ownContainerPort": own_port,
            "conflict": in_use,
            "suggestedPort": if in_use { Some(find_next_free_port(active_port + 1, &used)) } else { None },
        }));
    }
    Ok(ok(
        json!({ "usedPorts": used_vec, "allocated": allocated }),
        "Status alokasi port plugin diambil",
    ))
}

pub async fn get_plugin_detail(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let id = validate_plugin_id(&raw_id)?;

    let items = build_plugin_catalog_items(&ctx).await;
    let item = items
        .into_iter()
        .find(|p| p["id"].as_str() == Some(id.as_str()))
        .ok_or_else(|| AppError::NotFound("Plugin tidak ditemukan".into()))?;

    let mut logs = String::new();
    let mut port_status = Value::Null;
    if let Some(meta) = find_meta(&id) {
        if !meta.container_name.is_empty() {
            let out = run_safe_command(
                "docker",
                &["logs", "--tail", "80", meta.container_name],
                4000,
            )
            .await;
            logs = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
        } else if !meta.service_name.is_empty() {
            let out = run_safe_command(
                "journalctl",
                &["-u", meta.service_name, "-n", "80", "--no-pager"],
                4000,
            )
            .await;
            logs = out.stdout;
        }
        if meta.default_port > 0 {
            let used = get_used_host_ports().await;
            let state_map = load_plugins_state(&ctx.db).await;
            let saved_port = state_map.get(&id).and_then(|s| s.port);
            let desired = saved_port.unwrap_or(meta.default_port);
            let own_port = get_container_host_port(meta.container_name).await;
            let in_use = used.contains(&desired) && own_port != Some(desired);
            let suggested = if in_use {
                find_next_free_port(desired + 1, &used)
            } else {
                desired
            };
            port_status = json!({
                "desiredPort": desired,
                "ownPort": own_port,
                "inUse": in_use,
                "suggestedPort": suggested,
            });
        }
    }

    Ok(ok(
        json!({
            "plugin": item,
            "logs": logs,
            "portStatus": port_status,
        }),
        "Detail runtime plugin berhasil diambil",
    ))
}

pub async fn plugin_action(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
    Json(body): Json<PluginActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = validate_plugin_id(&raw_id)?;
    let meta = find_meta(&id)
        .ok_or_else(|| AppError::NotFound("Plugin tidak memiliki runtime handler bawaan".into()))?;

    let action = body.action.trim().to_lowercase();
    if !matches!(
        action.as_str(),
        "start" | "stop" | "restart" | "deploy" | "install" | "logs"
    ) {
        return Err(AppError::BadRequest("Aksi plugin tidak valid".into()));
    }

    if !meta.container_name.is_empty() {
        let out = match action.as_str() {
            "start" | "stop" | "restart" => {
                run_safe_command("docker", &[&action, meta.container_name], 15_000).await
            }
            "logs" => {
                run_safe_command(
                    "docker",
                    &["logs", "--tail", "120", meta.container_name],
                    5000,
                )
                .await
            }
            "deploy" | "install" => {
                if meta.docker_image.is_empty() {
                    let _ = apply_install_state(&ctx, &id, None).await?;
                    return Ok(ok(
                        json!({ "pluginId": id, "deployed": true }),
                        "Plugin diaktifkan",
                    ));
                }

                let state_map = load_plugins_state(&ctx.db).await;
                let saved_port = state_map.get(&id).and_then(|s| s.port);
                let mut host_port = body
                    .port
                    .or(saved_port)
                    .unwrap_or(meta.default_port)
                    .max(1);
                let used = get_used_host_ports().await;
                let own_port = get_container_host_port(meta.container_name).await;

                if used.contains(&host_port) && own_port != Some(host_port) {
                    let suggested = find_next_free_port(host_port.saturating_add(1), &used);
                    if body.auto_port == Some(true) {
                        host_port = suggested;
                    } else {
                        return Err(AppError::BadRequest(format!(
                            "Port {host_port} sudah dipakai service lain. Gunakan port {suggested} atau aktifkan Auto-pick free port."
                        )));
                    }
                }

                let c_port = if meta.container_port > 0 {
                    meta.container_port
                } else {
                    meta.default_port
                };
                let mut args: Vec<String> = vec![
                    "run".into(),
                    "-d".into(),
                    "--name".into(),
                    meta.container_name.into(),
                    "--restart".into(),
                    "unless-stopped".into(),
                ];
                let mut extra_cmd: Vec<String> = Vec::new();
                let mut port_note = String::new();

                match meta.id {
                    "adguard-manager" => {
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/adguard/work").await;
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/adguard/conf").await;
                        args.extend(["-v".into(), "/opt/panelku-plugins/adguard/work:/opt/adguardhome/work".into()]);
                        args.extend(["-v".into(), "/opt/panelku-plugins/adguard/conf:/opt/adguardhome/conf".into()]);
                        args.extend(["-p".into(), format!("{host_port}:3000")]);
                        if !used.contains(&53) || own_port.is_some() {
                            args.extend(["-p".into(), "53:53/tcp".into(), "-p".into(), "53:53/udp".into()]);
                        } else {
                            port_note = " (port 53 DNS sedang terpakai, hanya Web UI dipetakan)".into();
                        }
                    }
                    "minio-manager" => {
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/minio").await;
                        let api_port = if !used.contains(&9000) || own_port.is_some() {
                            9000
                        } else {
                            find_next_free_port(9002, &used)
                        };
                        let minio_pass = format!("pk_{}", uuid::Uuid::new_v4().simple());
                        if let Ok(enc) = ctx.vault.encrypt(&minio_pass) {
                            let cfg_val = json!({
                                "rootUser": "admin",
                                "encryptedRootPassword": enc,
                                "apiPort": api_port,
                                "consolePort": host_port,
                            });
                            let _ = sqlx::query(
                                "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
                                 VALUES (?1, 'plugin_cfg_minio-manager', ?2, 'json', 'plugins', ?3, ?3)
                                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                            )
                            .bind(uuid::Uuid::new_v4().to_string())
                            .bind(cfg_val.to_string())
                            .bind(chrono::Utc::now().to_rfc3339())
                            .execute(&ctx.db)
                            .await;
                        }
                        let env_path = std::env::temp_dir()
                            .join(format!("panelku-minio-{}.env", uuid::Uuid::new_v4()));
                        tokio::fs::write(&env_path, format!("MINIO_ROOT_PASSWORD={minio_pass}\n"))
                            .await
                            .map_err(|e| AppError::Internal(format!("Failed to write temp env: {e}")))?;
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let _ = std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600));
                        }
                        let env_str = env_path.to_string_lossy().into_owned();
                        args.extend(["-v".into(), "/opt/panelku-plugins/minio:/data".into()]);
                        args.extend(["-p".into(), format!("{api_port}:9000")]);
                        args.extend(["-p".into(), format!("{host_port}:9001")]);
                        args.extend(["-e".into(), "MINIO_ROOT_USER=admin".into()]);
                        args.extend(["--env-file".into(), env_str.clone()]);
                        extra_cmd.extend(["server".into(), "/data".into(), "--console-address".into(), ":9001".into()]);
                        port_note = format!(" (S3 API port: {api_port}; user: admin; generated password disimpan terenkripsi di vault)");
                        // Clean up after docker run below by tracking temp env file
                        let _ = &env_str;
                    }
                    "home-assistant-manager" => {
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/homeassistant").await;
                        args.extend(["-v".into(), "/opt/panelku-plugins/homeassistant:/config".into()]);
                        args.extend(["-p".into(), format!("{host_port}:8123")]);
                    }
                    "media-cloud-manager" => {
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/jellyfin/config").await;
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/jellyfin/cache").await;
                        args.extend(["-v".into(), "/opt/panelku-plugins/jellyfin/config:/config".into()]);
                        args.extend(["-v".into(), "/opt/panelku-plugins/jellyfin/cache:/cache".into()]);
                        args.extend(["-p".into(), format!("{host_port}:8096")]);
                    }
                    "nextcloud-manager" => {
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/nextcloud").await;
                        args.extend(["-v".into(), "/opt/panelku-plugins/nextcloud:/var/www/html".into()]);
                        args.extend(["-p".into(), format!("{host_port}:80")]);
                    }
                    "uptime-kuma-manager" => {
                        let _ = tokio::fs::create_dir_all("/opt/panelku-plugins/uptime-kuma").await;
                        args.extend(["-v".into(), "/opt/panelku-plugins/uptime-kuma:/app/data".into()]);
                        args.extend(["-p".into(), format!("{host_port}:3001")]);
                    }
                    "db-admin-manager" => {
                        args.extend(["-p".into(), format!("{host_port}:8080")]);
                    }
                    _ => {
                        args.extend(["-p".into(), format!("{host_port}:{c_port}")]);
                    }
                }
                args.push(meta.docker_image.into());
                args.extend(extra_cmd);

                let _ = run_safe_command("docker", &["rm", "-f", meta.container_name], 5000).await;
                let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let res = run_safe_command("docker", &arg_refs, 60_000).await;
                for pair in args.windows(2) {
                    if pair[0] == "--env-file" {
                        let _ = tokio::fs::remove_file(&pair[1]).await;
                    }
                }
                if res.ok {
                    let mut st_map = load_plugins_state(&ctx.db).await;
                    let entry = st_map.entry(id.clone()).or_default();
                    entry.installed = Some(true);
                    entry.port = Some(host_port);
                    entry.downloads = entry.downloads.saturating_add(1);
                    let _ = save_plugins_state(&ctx.db, &st_map).await;
                    return Ok(ok(
                        json!({
                            "pluginId": id,
                            "action": action,
                            "ok": true,
                            "hostPort": host_port,
                            "containerPort": c_port,
                            "output": format!("{}\n{}{port_note}", res.stdout, res.stderr).trim().to_string(),
                        }),
                        format!("{} berhasil di-deploy pada port {host_port}{port_note}", meta.name),
                    ));
                }
                res
            }
            _ => unreachable!(),
        };

        if !out.ok && action != "logs" {
            let msg = if out.stderr.trim().is_empty() {
                out.stdout.trim()
            } else {
                out.stderr.trim()
            };
            return Err(AppError::Internal(format!(
                "Docker {action} {} gagal: {msg}",
                meta.container_name
            )));
        }

        return Ok(ok(
            json!({
                "pluginId": id,
                "action": action,
                "ok": out.ok,
                "output": format!("{}\n{}", out.stdout, out.stderr).trim().to_string(),
            }),
            format!("Aksi '{action}' pada {} selesai", meta.name),
        ));
    }

    if !meta.service_name.is_empty() {
        let out = match action.as_str() {
            "start" | "stop" | "restart" => {
                panelku_core::distro::service_control(meta.service_name, &action).await
            }
            "logs" => {
                run_safe_command(
                    "journalctl",
                    &["-u", meta.service_name, "-n", "120", "--no-pager"],
                    5000,
                )
                .await
            }
            "deploy" | "install" => {
                let _ = apply_install_state(&ctx, &id, None).await?;
                if !meta.logical_pkg.is_empty() {
                    let cmd = panelku_core::distro::pkg_install_cmd(meta.logical_pkg).await;
                    let lock = ctx
                        .locks
                        .try_acquire_owned(&format!("plugin_op:{id}"))
                        .map_err(AppError::Conflict)?;
                    let pid = ctx
                        .processes
                        .spawn_command(
                            format!("Install {}", meta.name),
                            "bash",
                            vec!["-c".into(), cmd],
                            Some(lock),
                        )
                        .await;
                    return Ok(ok(
                        json!({ "pluginId": id, "processId": pid }),
                        format!("Instalasi paket sistem {} dimulai", meta.name),
                    ));
                }
                return Ok(ok(
                    json!({ "pluginId": id, "deployed": true }),
                    "Plugin diaktifkan",
                ));
            }
            _ => unreachable!(),
        };

        return Ok(ok(
            json!({
                "pluginId": id,
                "action": action,
                "ok": out.ok,
                "output": format!("{}\n{}", out.stdout, out.stderr).trim().to_string(),
            }),
            format!("Aksi '{action}' pada service {} selesai", meta.service_name),
        ));
    }

    if matches!(action.as_str(), "deploy" | "install") {
        let data = apply_install_state(&ctx, &id, None).await?;
        return Ok(ok(data, "Plugin diaktifkan"));
    }

    Ok(ok(
        json!({ "pluginId": id, "action": action, "output": "Plugin aktif dan siap digunakan" }),
        "Aksi plugin selesai",
    ))
}

// ── Reverse Proxy + DNS Check + SSL Domain Publishing ────────────────────

pub async fn publish_plugin_domain(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
    Json(body): Json<PublishDomainBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = validate_plugin_id(&raw_id)?;
    let meta = find_meta(&id)
        .ok_or_else(|| AppError::NotFound("Plugin tidak ditemukan".into()))?;
    let domain = valid_domain_name(&body.domain)?;

    let state_map = load_plugins_state(&ctx.db).await;
    let saved_port = state_map.get(&id).and_then(|s| s.port);
    let target_port = body
        .port
        .or(saved_port)
        .unwrap_or(meta.default_port);
    if target_port == 0 {
        return Err(AppError::BadRequest(
            "Port target plugin belum ditentukan".into(),
        ));
    }

    // DNS check using getent ahosts
    let dns_out = run_safe_command("getent", &["ahosts", &domain], 4000).await;
    let mut resolved_ips: Vec<String> = Vec::new();
    if dns_out.ok {
        for line in dns_out.stdout.lines() {
            if let Some(ip) = line.split_whitespace().next() {
                let ip_s = ip.to_string();
                if !resolved_ips.contains(&ip_s) {
                    resolved_ips.push(ip_s);
                }
            }
        }
    }
    let dns_resolved = !resolved_ips.is_empty();

    let requested_ws = body
        .web_server
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "auto".into());
    let web_server = match requested_ws.as_str() {
        "nginx" => "nginx".to_string(),
        "caddy" => "caddy".to_string(),
        _ => {
            let (_u, nginx_active, _) = panelku_core::distro::service_is_active("nginx").await;
            if nginx_active || run_safe_command("which", &["nginx"], 1500).await.ok {
                "nginx".to_string()
            } else {
                "caddy".to_string()
            }
        }
    };

    let want_ssl = body.ssl.unwrap_or(true);
    let want_ws = body.websocket.unwrap_or(true);
    let mut ssl_effective = false;
    let mut ssl_note = String::new();

    if web_server == "nginx" {
        let avail_dir = std::path::Path::new("/etc/nginx/sites-available");
        let enab_dir = std::path::Path::new("/etc/nginx/sites-enabled");
        let _ = tokio::fs::create_dir_all(avail_dir).await;
        let _ = tokio::fs::create_dir_all(enab_dir).await;
        let avail_file = avail_dir.join(format!("plugin-{id}.conf"));
        let enab_file = enab_dir.join(format!("plugin-{id}.conf"));

        let ws_headers = if want_ws {
            "        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n"
        } else {
            ""
        };
        let conf = format!(
            "server {{\n    listen 80;\n    server_name {domain};\n\n    location / {{\n        proxy_pass http://127.0.0.1:{target_port};\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n{ws_headers}        proxy_read_timeout 300;\n    }}\n}}\n"
        );
        tokio::fs::write(&avail_file, conf.as_bytes())
            .await
            .map_err(|e| AppError::Internal(format!("Gagal menulis konfigurasi Nginx: {e}")))?;

        let _ = tokio::fs::remove_file(&enab_file).await;
        #[cfg(unix)]
        {
            if let Err(e) = std::os::unix::fs::symlink(&avail_file, &enab_file) {
                let _ = tokio::fs::remove_file(&avail_file).await;
                return Err(AppError::Internal(format!("Gagal membuat symlink Nginx: {e}")));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::fs::copy(&avail_file, &enab_file).await;
        }

        let test_out = run_safe_command("nginx", &["-t"], 6000).await;
        if !test_out.ok {
            let _ = tokio::fs::remove_file(&enab_file).await;
            let _ = tokio::fs::remove_file(&avail_file).await;
            let msg = if test_out.stderr.trim().is_empty() {
                test_out.stdout.trim().to_string()
            } else {
                test_out.stderr.trim().to_string()
            };
            return Err(AppError::Internal(format!("Validasi nginx -t gagal: {msg}")));
        }

        let _ = panelku_core::distro::service_control("nginx", "reload").await;
        if want_ssl {
            if run_safe_command("which", &["certbot"], 1500).await.ok {
                let cb = run_safe_command(
                    "certbot",
                    &[
                        "--nginx",
                        "-d",
                        &domain,
                        "--non-interactive",
                        "--agree-tos",
                        "--register-unsafely-without-email",
                        "--redirect",
                    ],
                    60_000,
                )
                .await;
                if cb.ok {
                    ssl_effective = true;
                    ssl_note = "SSL Let's Encrypt berhasil diterbitkan.".into();
                } else {
                    ssl_note = format!(
                        "HTTP aktif, namun certbot gagal: {}",
                        cb.stderr.trim().chars().take(180).collect::<String>()
                    );
                }
            } else {
                ssl_note = "HTTP aktif, certbot tidak terpasang di server.".into();
            }
        }
    } else {
        let caddy_dir = std::path::Path::new("/etc/caddy/conf.d");
        let _ = tokio::fs::create_dir_all(caddy_dir).await;
        let caddy_file = caddy_dir.join(format!("plugin-{id}.caddy"));
        let site_header = if want_ssl {
            domain.clone()
        } else {
            format!("http://{domain}")
        };
        let conf = format!(
            "{site_header} {{\n    reverse_proxy 127.0.0.1:{target_port}\n}}\n"
        );
        tokio::fs::write(&caddy_file, conf.as_bytes())
            .await
            .map_err(|e| AppError::Internal(format!("Gagal menulis konfigurasi Caddy: {e}")))?;
        let reload_out = panelku_core::distro::service_control("caddy", "reload").await;
        ssl_effective = want_ssl && reload_out.ok;
        ssl_note = if want_ssl {
            if reload_out.ok {
                "Caddy Auto-HTTPS diaktifkan.".into()
            } else {
                "Config Caddy tersimpan, namun reload Caddy gagal.".into()
            }
        } else {
            "Caddy HTTP proxy diaktifkan.".into()
        };
    }

    let scheme = if ssl_effective { "https" } else { "http" };
    let proxy_url = format!("{scheme}://{domain}");

    let mut st_map = load_plugins_state(&ctx.db).await;
    let entry = st_map.entry(id.clone()).or_default();
    entry.installed = Some(true);
    entry.port = Some(target_port);
    entry.domain = domain.clone();
    entry.web_server = web_server.clone();
    entry.ssl_enabled = ssl_effective;
    entry.proxy_url = proxy_url.clone();
    save_plugins_state(&ctx.db, &st_map).await?;

    Ok(ok(
        json!({
            "pluginId": id,
            "domain": domain,
            "webServer": web_server,
            "port": target_port,
            "proxyUrl": proxy_url,
            "dnsResolved": dns_resolved,
            "resolvedIps": resolved_ips,
            "sslEnabled": ssl_effective,
            "sslNote": ssl_note,
        }),
        format!("Domain {domain} berhasil dipublikasikan via {web_server}"),
    ))
}

pub async fn unpublish_plugin_domain(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = validate_plugin_id(&raw_id)?;

    let nginx_enab = std::path::PathBuf::from(format!("/etc/nginx/sites-enabled/plugin-{id}.conf"));
    let nginx_avail = std::path::PathBuf::from(format!("/etc/nginx/sites-available/plugin-{id}.conf"));
    let caddy_file = std::path::PathBuf::from(format!("/etc/caddy/conf.d/plugin-{id}.caddy"));

    let touched_nginx = nginx_enab.exists() || nginx_avail.exists();
    let touched_caddy = caddy_file.exists();

    let _ = tokio::fs::remove_file(&nginx_enab).await;
    let _ = tokio::fs::remove_file(&nginx_avail).await;
    let _ = tokio::fs::remove_file(&caddy_file).await;

    if touched_nginx {
        let (_u, active, _) = panelku_core::distro::service_is_active("nginx").await;
        if active {
            let _ = panelku_core::distro::service_control("nginx", "reload").await;
        }
    }
    if touched_caddy {
        let (_u, active, _) = panelku_core::distro::service_is_active("caddy").await;
        if active {
            let _ = panelku_core::distro::service_control("caddy", "reload").await;
        }
    }

    let mut st_map = load_plugins_state(&ctx.db).await;
    let entry = st_map.entry(id.clone()).or_default();
    entry.domain.clear();
    entry.web_server.clear();
    entry.ssl_enabled = false;
    entry.proxy_url.clear();
    save_plugins_state(&ctx.db, &st_map).await?;

    Ok(ok(
        json!({ "pluginId": id, "removed": true }),
        "Konfigurasi domain reverse proxy dihapus",
    ))
}
