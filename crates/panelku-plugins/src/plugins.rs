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
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct PluginRuntimeState {
    pub installed: Option<bool>,
    pub proxy_url: String,
    pub auto_update: bool,
    pub version: Option<String>,
    pub downloads: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PluginsPolicy {
    pub interval_hours: u32,
    pub last_checked_at: Option<String>,
}

impl Default for PluginsPolicy {
    fn default() -> Self {
        Self {
            interval_hours: 0,
            last_checked_at: None,
        }
    }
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

pub async fn install_plugin_body(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<PluginInstallBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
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
    }

    Ok(ok(
        json!({
            "plugin": item,
            "logs": logs,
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
                let port = body.port.unwrap_or(meta.default_port).max(1);
                let port_map = format!("{port}:{}", meta.default_port);
                let _ = run_safe_command("docker", &["rm", "-f", meta.container_name], 5000).await;
                let res = run_safe_command(
                    "docker",
                    &[
                        "run",
                        "-d",
                        "--name",
                        meta.container_name,
                        "--restart",
                        "unless-stopped",
                        "-p",
                        &port_map,
                        meta.docker_image,
                    ],
                    60_000,
                )
                .await;
                if res.ok {
                    let _ = apply_install_state(&ctx, &id, None).await;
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
