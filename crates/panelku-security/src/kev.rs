use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use axum::{
    extract::{Path as AxumPath, Query, State},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::SqlitePool;
use tokio::sync::RwLock;
use uuid::Uuid;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, http, response::ok, AppError};

use crate::router::SecurityCtx;

const DEFAULT_KEV_FEED_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

const SERVER_KEYWORDS: &[&str] = &[
    "linux", "kernel", "ubuntu", "debian", "red hat", "redhat", "apache", "nginx",
    "openssl", "openssh", "sudo", "glibc", "gnu", "bash", "docker", "containerd",
    "runc", "kubernetes", "postgresql", "postgres", "mysql", "mariadb", "redis",
    "mongodb", "php", "python", "node", "git", "exim", "postfix", "dovecot",
    "roundcube", "nextcloud", "owncloud", "grafana", "prometheus", "minio",
    "traefik", "caddy", "haproxy", "varnish", "bind", "systemd", "polkit",
    "xz", "log4j", "spring", "gitlab", "zabbix", "nagios", "wordpress", "drupal",
];

const CRITICAL_PACKAGES: &[&str] = &[
    "openssl", "openssh-server", "openssh", "nginx", "apache2", "httpd", "caddy",
    "docker-ce", "docker.io", "docker", "containerd", "containerd.io", "runc",
    "postgresql", "mariadb-server", "mysql-server", "redis-server", "redis",
    "php", "python3", "nodejs", "sudo", "libc6", "glibc", "systemd", "git",
    "postfix", "dovecot", "exim4", "roundcube", "nextcloud", "bind9", "haproxy",
    "varnish", "curl",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevCatalog {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub catalog_version: String,
    #[serde(default)]
    pub date_released: String,
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub vulnerabilities: Vec<KevEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KevEntry {
    #[serde(rename = "cveID", alias = "cveId")]
    pub cve_id: String,
    #[serde(default)]
    pub vendor_project: String,
    #[serde(default)]
    pub product: String,
    #[serde(default)]
    pub vulnerability_name: String,
    #[serde(default)]
    pub date_added: String,
    #[serde(default)]
    pub short_description: String,
    #[serde(default)]
    pub required_action: String,
    #[serde(default)]
    pub due_date: String,
    #[serde(default)]
    pub known_ransomware_campaign_use: String,
    #[serde(default)]
    pub forensic_triage: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub cwes: Vec<String>,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub waf_pattern: Option<String>,
}

#[derive(Clone)]
struct LoadedKevStore {
    catalog_version: String,
    date_released: String,
    source_path: String,
    entries: Vec<KevEntry>,
    by_id: HashMap<String, KevEntry>,
}

static KEV_CACHE: OnceLock<RwLock<Option<LoadedKevStore>>> = OnceLock::new();

fn kev_cache() -> &'static RwLock<Option<LoadedKevStore>> {
    KEV_CACHE.get_or_init(|| RwLock::new(None))
}

fn live_kev_path(storage_dir: &Path) -> PathBuf {
    storage_dir.join("threat_intel").join("kev_live.json")
}

fn is_server_relevant(e: &KevEntry) -> bool {
    if e.is_custom {
        return true;
    }
    let hay = format!(
        "{} {} {} {}",
        e.vendor_project, e.product, e.vulnerability_name, e.short_description
    )
    .to_ascii_lowercase();
    SERVER_KEYWORDS.iter().any(|kw| hay.contains(kw))
}

fn is_valid_cve_id(s: &str) -> bool {
    let up = s.trim().to_ascii_uppercase();
    let Some(rest) = up.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.chars().all(|c| c.is_ascii_digit())
        && num.len() >= 4
        && num.len() <= 8
        && num.chars().all(|c| c.is_ascii_digit())
}

async fn load_custom_entries(db: &SqlitePool) -> Vec<KevEntry> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'kev_custom_advisories'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Vec<KevEntry>>(&s).ok())
        .unwrap_or_default()
}

async fn save_custom_entries(db: &SqlitePool, entries: &[KevEntry]) -> Result<(), AppError> {
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let raw = serde_json::to_string(entries).map_err(|e| AppError::Internal(e.to_string()))?;
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'kev_custom_advisories', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&raw)
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

async fn load_store_from_disk(db: &SqlitePool, storage_dir: &Path) -> LoadedKevStore {
    let candidates = vec![
        live_kev_path(storage_dir),
        PathBuf::from("docs/known_exploited_vulnerabilities.json"),
        PathBuf::from("/opt/panelku-rust/docs/known_exploited_vulnerabilities.json"),
    ];

    let mut catalog = KevCatalog {
        title: "CISA Catalog of Known Exploited Vulnerabilities".into(),
        catalog_version: "unavailable".into(),
        date_released: String::new(),
        count: 0,
        vulnerabilities: Vec::new(),
    };
    let mut source_path = String::new();

    for path in candidates {
        if let Ok(raw) = tokio::fs::read_to_string(&path).await {
            if let Ok(parsed) = serde_json::from_str::<KevCatalog>(&raw) {
                if !parsed.vulnerabilities.is_empty() {
                    catalog = parsed;
                    source_path = path.to_string_lossy().to_string();
                    break;
                }
            }
        }
    }

    let custom = load_custom_entries(db).await;
    let mut entries = Vec::with_capacity(custom.len() + catalog.vulnerabilities.len());
    let mut by_id = HashMap::with_capacity(custom.len() + catalog.vulnerabilities.len());

    for mut c in custom {
        c.is_custom = true;
        let id = c.cve_id.trim().to_ascii_uppercase();
        c.cve_id = id.clone();
        by_id.insert(id, c.clone());
        entries.push(c);
    }

    for mut v in catalog.vulnerabilities {
        let id = v.cve_id.trim().to_ascii_uppercase();
        v.cve_id = id.clone();
        by_id.entry(id).or_insert_with(|| v.clone());
        entries.push(v);
    }

    LoadedKevStore {
        catalog_version: catalog.catalog_version,
        date_released: catalog.date_released,
        source_path,
        entries,
        by_id,
    }
}

async fn get_kev_store(db: &SqlitePool, storage_dir: &Path) -> LoadedKevStore {
    {
        let guard = kev_cache().read().await;
        if let Some(ref store) = *guard {
            return store.clone();
        }
    }
    let loaded = load_store_from_disk(db, storage_dir).await;
    let mut guard = kev_cache().write().await;
    *guard = Some(loaded.clone());
    loaded
}

async fn refresh_kev_cache(db: &SqlitePool, storage_dir: &Path) -> LoadedKevStore {
    let loaded = load_store_from_disk(db, storage_dir).await;
    let mut guard = kev_cache().write().await;
    *guard = Some(loaded.clone());
    loaded
}

async fn load_feed_url(db: &SqlitePool) -> String {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'kev_feed_config'")
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v["feedUrl"].as_str().map(str::to_string))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_KEV_FEED_URL.to_string())
}

pub async fn sync_kev_feed_core(
    db: &SqlitePool,
    storage_dir: &Path,
    override_url: Option<&str>,
) -> Result<Value, AppError> {
    let url = override_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(load_feed_url(db).await);

    http::validate_public_url(&url)
        .await
        .map_err(|e| AppError::BadRequest(format!("Invalid KEV feed URL: {e}")))?;

    let prev = get_kev_store(db, storage_dir).await;
    let prev_ids: HashSet<String> = prev.by_id.keys().cloned().collect();

    let (status, body) = http::request_json(
        "GET",
        &url,
        &[("Accept", "application/json")],
        None,
        25,
    )
    .await
    .map_err(|e| AppError::Internal(format!("Failed downloading KEV feed: {e}")))?;

    if !(200..300).contains(&status) {
        return Err(AppError::Internal(format!(
            "Upstream KEV feed returned HTTP {status}"
        )));
    }

    let parsed: KevCatalog = serde_json::from_str(&body)
        .map_err(|e| AppError::Internal(format!("Invalid KEV JSON catalog: {e}")))?;
    if parsed.vulnerabilities.is_empty() {
        return Err(AppError::Internal("Downloaded KEV catalog is empty".into()));
    }

    let new_cves: Vec<String> = parsed
        .vulnerabilities
        .iter()
        .map(|v| v.cve_id.trim().to_ascii_uppercase())
        .filter(|id| !prev_ids.contains(id))
        .take(50)
        .collect();

    let dst = live_kev_path(storage_dir);
    if let Some(parent) = dst.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| AppError::Internal(format!("Failed creating threat_intel dir: {e}")))?;
    }
    let tmp = dst.with_extension("json.tmp");
    tokio::fs::write(&tmp, body.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("Failed writing KEV catalog: {e}")))?;
    tokio::fs::rename(&tmp, &dst)
        .await
        .map_err(|e| AppError::Internal(format!("Failed finalizing KEV catalog: {e}")))?;

    let now = Utc::now().to_rfc3339();
    let meta = json!({
        "lastSyncedAt": now,
        "feedUrl": url,
        "catalogVersion": parsed.catalog_version,
        "totalCount": parsed.vulnerabilities.len(),
        "newCvesCount": new_cves.len(),
    });
    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'kev_feed_sync_meta', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(meta.to_string())
    .bind(&now)
    .execute(db)
    .await;

    let _ = sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'kev_feed_config', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(json!({ "feedUrl": url }).to_string())
    .bind(&now)
    .execute(db)
    .await;

    let store = refresh_kev_cache(db, storage_dir).await;
    Ok(json!({
        "catalogVersion": store.catalog_version,
        "dateReleased": store.date_released,
        "totalCount": store.entries.len(),
        "newCvesCount": new_cves.len(),
        "newCves": new_cves,
        "lastSyncedAt": now,
        "feedUrl": url,
    }))
}

async fn detect_osv_ecosystem() -> Option<String> {
    let raw = tokio::fs::read_to_string("/etc/os-release").await.ok()?;
    let mut id = String::new();
    let mut version_id = String::new();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_ascii_lowercase();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            version_id = v.trim_matches('"').to_string();
        }
    }
    match id.as_str() {
        "ubuntu" => Some("Ubuntu".into()),
        "debian" => Some("Debian".into()),
        "alpine" => Some(format!("Alpine:v{version_id}")),
        "rocky" => Some("Rocky Linux".into()),
        "almalinux" => Some("AlmaLinux".into()),
        _ => None,
    }
}

async fn collect_installed_server_packages() -> Vec<(String, String)> {
    let dpkg = run_safe_command(
        "dpkg-query",
        &["-W", "-f=${Package}\t${Version}\n"],
        4000,
    )
    .await;
    let raw = if dpkg.ok && !dpkg.stdout.is_empty() {
        dpkg.stdout
    } else {
        let rpm = run_safe_command(
            "rpm",
            &["-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
            4000,
        )
        .await;
        if rpm.ok {
            rpm.stdout
        } else {
            String::new()
        }
    };

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in raw.lines() {
        let Some((name, ver)) = line.split_once('\t') else {
            continue;
        };
        let clean_name = name.trim().to_ascii_lowercase();
        let clean_ver = ver.trim().to_string();
        if clean_name.is_empty() || clean_ver.is_empty() || seen.contains(&clean_name) {
            continue;
        }
        let is_critical = CRITICAL_PACKAGES.iter().any(|p| clean_name == *p)
            || clean_name.starts_with("php8.")
            || clean_name.starts_with("linux-image-");
        if is_critical {
            seen.insert(clean_name.clone());
            out.push((clean_name, clean_ver));
            if out.len() >= 35 {
                break;
            }
        }
    }
    out
}

fn extract_cves_from_text(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let up = text.to_ascii_uppercase();
    let bytes = up.as_bytes();
    let mut i = 0;
    while i + 13 <= bytes.len() {
        if &bytes[i..i + 4] == b"CVE-" {
            let mut j = i + 4;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'-') {
                j += 1;
            }
            let cand = &up[i..j];
            if is_valid_cve_id(cand) {
                found.push(cand.to_string());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    found
}

fn derive_waf_patch_signature(cve_id: &str, entry: Option<&KevEntry>) -> Option<(&'static str, &'static str)> {
    let id_up = cve_id.to_ascii_uppercase();
    if id_up == "CVE-2024-4577" {
        return Some(("path", "%ad"));
    }
    if id_up == "CVE-2021-41773" || id_up == "CVE-2021-42013" {
        return Some(("path", "/cgi-bin/."));
    }
    if id_up == "CVE-2021-44228" {
        return Some(("path", "${jndi:"));
    }
    if let Some(e) = entry {
        if let Some(ref pat) = e.waf_pattern {
            if !pat.trim().is_empty() {
                return None; // Caller handles dynamic custom pattern directly
            }
        }
        let hay = format!("{} {} {}", e.product, e.vulnerability_name, e.short_description)
            .to_ascii_lowercase();
        if hay.contains("xmlrpc") {
            return Some(("path", "/xmlrpc.php"));
        }
        if hay.contains("tomcat") {
            return Some(("path", "/..;/"));
        }
        if hay.contains("struts") {
            return Some(("path", "%{(#"));
        }
        if hay.contains("actuator") {
            return Some(("path", "/actuator/"));
        }
        if hay.contains("phpmyadmin") {
            return Some(("path", "/phpmyadmin"));
        }
        if hay.contains("phpunit") {
            return Some(("path", "/vendor/phpunit"));
        }
        if hay.contains("wordpress") && hay.contains("login") {
            return Some(("path", "/wp-login.php"));
        }
    }
    None
}

pub async fn scan_host_kev_findings(db: &SqlitePool, storage_dir: &Path) -> Vec<Value> {
    let store = get_kev_store(db, storage_dir).await;
    let packages = collect_installed_server_packages().await;
    let ecosystem = detect_osv_ecosystem().await;
    let upgrade_cmd = panelku_core::distro::pkg_upgrade_cmd().await;

    // Map CVE -> affected component label
    let mut detected: HashMap<String, String> = HashMap::new();

    // 1. Check distro security advisories (e.g. dnf updateinfo list cves on RHEL/Rocky)
    let dnf_cves = run_safe_command("dnf", &["updateinfo", "list", "cves"], 5000).await;
    if dnf_cves.ok && !dnf_cves.stdout.is_empty() {
        for line in dnf_cves.stdout.lines() {
            for cve in extract_cves_from_text(line) {
                detected.entry(cve).or_insert_with(|| "OS Security Advisory (dnf)".into());
            }
        }
    }

    // 2. Live OSV.dev batch correlation for installed package versions (catches future CVEs immediately)
    if let Some(eco) = ecosystem {
        if !packages.is_empty() {
            let queries: Vec<Value> = packages
                .iter()
                .map(|(name, ver)| {
                    json!({
                        "version": ver,
                        "package": {
                            "name": name,
                            "ecosystem": eco,
                        }
                    })
                })
                .collect();
            let payload = json!({ "queries": queries });
            if let Ok((200..=299, resp_text)) = http::request_json(
                "POST",
                "https://api.osv.dev/v1/querybatch",
                &[("Content-Type", "application/json")],
                Some(&payload),
                10,
            )
            .await
            {
                if let Ok(parsed) = serde_json::from_str::<Value>(&resp_text) {
                    if let Some(results) = parsed["results"].as_array() {
                        for (idx, res_item) in results.iter().enumerate() {
                            let pkg_label = packages
                                .get(idx)
                                .map(|(n, v)| format!("{n} ({v})"))
                                .unwrap_or_else(|| "System Package".into());
                            if let Some(vulns) = res_item["vulns"].as_array() {
                                for vuln in vulns {
                                    let vid = vuln["id"].as_str().unwrap_or("");
                                    for cve in extract_cves_from_text(vid) {
                                        detected.entry(cve).or_insert_with(|| pkg_label.clone());
                                    }
                                    if let Some(aliases) = vuln["aliases"].as_array() {
                                        for a in aliases {
                                            if let Some(s) = a.as_str() {
                                                for cve in extract_cves_from_text(s) {
                                                    detected.entry(cve).or_insert_with(|| pkg_label.clone());
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Always include user-registered Custom / 0-Day advisories so admins see them immediately
    for entry in store.entries.iter().filter(|e| e.is_custom) {
        detected
            .entry(entry.cve_id.clone())
            .or_insert_with(|| format!("Custom / 0-Day Advisory: {}", entry.product));
    }

    let mut findings: Vec<Value> = Vec::new();
    let mut non_kev_count = 0usize;

    for (cve_id, component) in detected {
        if let Some(kev) = store.by_id.get(&cve_id) {
            let ransomware = if kev.known_ransomware_campaign_use.is_empty() {
                "Unknown"
            } else {
                kev.known_ransomware_campaign_use.as_str()
            };
            findings.push(json!({
                "id": format!("kev_{}", cve_id.to_lowercase().replace('-', "_")),
                "cve_id": cve_id,
                "title": if kev.vulnerability_name.is_empty() {
                    format!("{cve_id} — Known Exploited Vulnerability")
                } else {
                    kev.vulnerability_name.clone()
                },
                "severity": "critical",
                "cvss": 9.8,
                "category": "kev",
                "component": component,
                "description": kev.short_description,
                "impact": format!(
                    "Actively exploited in the wild (CISA KEV). Ransomware: {ransomware}. Due date: {}.",
                    if kev.due_date.is_empty() { "Immediate" } else { &kev.due_date }
                ),
                "remediation": kev.required_action,
                "manual_steps": format!("# Upgrade affected package immediately:\nsudo {upgrade_cmd}"),
                "auto_fix_command": upgrade_cmd,
                "auto_fix_safe": true,
                "remediable": true,
                "is_kev": true,
                "ransomware_use": ransomware,
                "due_date": kev.due_date,
                "cwes": kev.cwes,
                "status": "open",
            }));
        } else if non_kev_count < 25 {
            non_kev_count += 1;
            findings.push(json!({
                "id": format!("cve_{}", cve_id.to_lowercase().replace('-', "_")),
                "cve_id": cve_id,
                "title": format!("{cve_id} detected in {component}"),
                "severity": "high",
                "cvss": 7.8,
                "category": "kev",
                "component": component,
                "description": format!("OSV.dev / Distro advisory matched {cve_id} against installed package {component}. Not yet listed in CISA KEV."),
                "impact": "Newly disclosed vulnerability affecting an installed server package.",
                "remediation": format!("Apply upstream security update via `{upgrade_cmd}`."),
                "manual_steps": format!("sudo {upgrade_cmd}"),
                "auto_fix_command": upgrade_cmd,
                "auto_fix_safe": true,
                "remediable": true,
                "is_kev": false,
                "ransomware_use": "Unknown",
                "due_date": "",
                "status": "open",
            }));
        }
    }

    findings.sort_by_key(|f| {
        let is_k = f["is_kev"].as_bool().unwrap_or(false);
        let is_rw = f["ransomware_use"].as_str() == Some("Known");
        (!is_k, !is_rw)
    });
    findings
}

pub async fn scheduled_kev_sync_and_scan(db: &SqlitePool, storage_dir: &Path) -> Option<String> {
    let _ = sync_kev_feed_core(db, storage_dir, None).await;
    let findings = scan_host_kev_findings(db, storage_dir).await;
    let kev_hits: Vec<&Value> = findings
        .iter()
        .filter(|f| f["is_kev"].as_bool() == Some(true))
        .collect();
    if kev_hits.is_empty() {
        return None;
    }
    let summary_ids: Vec<&str> = kev_hits
        .iter()
        .filter_map(|f| f["cve_id"].as_str())
        .take(5)
        .collect();
    let msg = format!(
        "[PanelKu KEV Alert] {} active Known Exploited Vulnerability(ies) detected on host: {}",
        kev_hits.len(),
        summary_ids.join(", ")
    );
    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO incident_reports (id, title, incident_type, severity, summary, root_cause, remediation_action, status, created_at, updated_at)
         VALUES (?1, 'CISA KEV Host Detection', 'kev_alert', 'critical', ?2, 'Scheduled KEV/OSV correlation', 'Upgrade affected packages or apply WAF Virtual Patch', 'open', ?3, ?3)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&msg)
    .bind(&now)
    .execute(db)
    .await;
    Some(msg)
}

// ─────────────────────────────────────────────────────────────────────────────
// HTTP Handlers
// ─────────────────────────────────────────────────────────────────────────────

pub async fn get_kev_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let store = get_kev_store(&ctx.db, &ctx.storage_dir).await;
    let server_count = store.entries.iter().filter(|e| is_server_relevant(e)).count();
    let ransomware_count = store
        .entries
        .iter()
        .filter(|e| e.known_ransomware_campaign_use.eq_ignore_ascii_case("known"))
        .count();
    let custom_count = store.entries.iter().filter(|e| e.is_custom).count();

    let vpatch_count: i64 = sqlx::query_as::<_, (i64,)>(
        "SELECT COUNT(*) FROM waf_rules WHERE description LIKE 'Virtual Patch:%'",
    )
    .fetch_one(&ctx.db)
    .await
    .map(|(c,)| c)
    .unwrap_or(0);

    let sync_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'kev_feed_sync_meta'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let sync_meta: Value = sync_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let mut prod_counts: HashMap<String, usize> = HashMap::new();
    for e in store.entries.iter().filter(|e| is_server_relevant(e)) {
        let key = format!("{} / {}", e.vendor_project, e.product);
        *prod_counts.entry(key).or_insert(0) += 1;
    }
    let mut top_vec: Vec<(String, usize)> = prod_counts.into_iter().collect();
    top_vec.sort_by_key(|item| std::cmp::Reverse(item.1));
    let top_products: Vec<Value> = top_vec
        .into_iter()
        .take(10)
        .map(|(name, count)| json!({ "name": name, "count": count }))
        .collect();

    Ok(ok(
        json!({
            "catalogVersion": store.catalog_version,
            "dateReleased": store.date_released,
            "sourcePath": store.source_path,
            "totalCount": store.entries.len(),
            "serverRelevantCount": server_count,
            "ransomwareCount": ransomware_count,
            "customCount": custom_count,
            "virtualPatchesCount": vpatch_count,
            "lastSyncedAt": sync_meta["lastSyncedAt"].as_str().unwrap_or(""),
            "feedUrl": load_feed_url(&ctx.db).await,
            "topProducts": top_products,
        }),
        "CISA KEV status retrieved",
    ))
}

#[derive(Deserialize)]
pub struct KevCatalogQuery {
    pub q: Option<String>,
    pub server_only: Option<bool>,
    #[serde(rename = "serverOnly")]
    pub server_only_camel: Option<bool>,
    pub ransomware: Option<bool>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

pub async fn search_kev_catalog(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Query(q): Query<KevCatalogQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let store = get_kev_store(&ctx.db, &ctx.storage_dir).await;
    let needle = q.q.unwrap_or_default().trim().to_ascii_lowercase();
    let server_only = q.server_only_camel.or(q.server_only).unwrap_or(true);
    let ransomware_only = q.ransomware.unwrap_or(false);
    let limit = q.limit.unwrap_or(25).clamp(1, 100);
    let offset = q.offset.unwrap_or(0);

    let filtered: Vec<&KevEntry> = store
        .entries
        .iter()
        .filter(|e| {
            if server_only && !is_server_relevant(e) {
                return false;
            }
            if ransomware_only && !e.known_ransomware_campaign_use.eq_ignore_ascii_case("known") {
                return false;
            }
            if !needle.is_empty() {
                let hay = format!(
                    "{} {} {} {} {}",
                    e.cve_id, e.vendor_project, e.product, e.vulnerability_name, e.short_description
                )
                .to_ascii_lowercase();
                if !hay.contains(&needle) {
                    return false;
                }
            }
            true
        })
        .collect();

    let total = filtered.len();
    let items: Vec<Value> = filtered
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|e| {
            let can_vpatch = derive_waf_patch_signature(&e.cve_id, Some(e)).is_some()
                || e.waf_pattern.as_deref().map(|s| !s.is_empty()).unwrap_or(false);
            json!({
                "cveID": e.cve_id,
                "vendorProject": e.vendor_project,
                "product": e.product,
                "vulnerabilityName": e.vulnerability_name,
                "dateAdded": e.date_added,
                "dueDate": e.due_date,
                "knownRansomwareCampaignUse": e.known_ransomware_campaign_use,
                "forensicTriage": e.forensic_triage,
                "shortDescription": e.short_description,
                "requiredAction": e.required_action,
                "cwes": e.cwes,
                "isCustom": e.is_custom,
                "wafPattern": e.waf_pattern,
                "canVirtualPatch": can_vpatch,
            })
        })
        .collect();

    Ok(ok(
        json!({
            "items": items,
            "total": total,
            "limit": limit,
            "offset": offset,
            "catalogVersion": store.catalog_version,
        }),
        "KEV catalog retrieved",
    ))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SyncKevBody {
    pub feed_url: Option<String>,
}

pub async fn sync_kev_feed(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let body: SyncKevBody = if raw_body.is_empty() {
        SyncKevBody::default()
    } else {
        serde_json::from_slice(&raw_body).unwrap_or_default()
    };
    let result = sync_kev_feed_core(&ctx.db, &ctx.storage_dir, body.feed_url.as_deref()).await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "vulnerabilities.kev.sync",
        "vulnerabilities",
        None,
        Some(result.to_string()),
    );
    Ok(ok(result, "CISA KEV feed synchronized"))
}

pub async fn live_cve_scan(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let findings = scan_host_kev_findings(&ctx.db, &ctx.storage_dir).await;
    let kev_matches = findings
        .iter()
        .filter(|f| f["is_kev"].as_bool() == Some(true))
        .count();
    Ok(ok(
        json!({
            "findings": findings,
            "total": findings.len(),
            "kevMatches": kev_matches,
        }),
        "Live host CVE & KEV correlation completed",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddCustomCveBody {
    pub cve_id: String,
    pub vendor: Option<String>,
    pub product: String,
    pub title: String,
    pub description: Option<String>,
    pub required_action: Option<String>,
    pub ransomware: Option<bool>,
    pub waf_pattern: Option<String>,
    pub apply_virtual_patch: Option<bool>,
}

pub async fn add_custom_cve(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddCustomCveBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let cve_id = body.cve_id.trim().to_ascii_uppercase();
    if !is_valid_cve_id(&cve_id) {
        return Err(AppError::BadRequest(
            "Format CVE tidak valid (contoh: CVE-2026-12345)".into(),
        ));
    }
    let product = body.product.trim();
    let title = body.title.trim();
    if product.is_empty() || title.is_empty() {
        return Err(AppError::BadRequest("Product dan Title wajib diisi".into()));
    }

    let now_date = Utc::now().format("%Y-%m-%d").to_string();
    let waf_pat = body
        .waf_pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let entry = KevEntry {
        cve_id: cve_id.clone(),
        vendor_project: body
            .vendor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Custom")
            .to_string(),
        product: product.to_string(),
        vulnerability_name: title.to_string(),
        date_added: now_date.clone(),
        short_description: body
            .description
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        required_action: body
            .required_action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Apply vendor patch or mitigate via Edge WAF Virtual Patch.")
            .to_string(),
        due_date: now_date,
        known_ransomware_campaign_use: if body.ransomware.unwrap_or(false) {
            "Known".into()
        } else {
            "Unknown".into()
        },
        forensic_triage: "No".into(),
        notes: "Added manually via PanelKu Custom / 0-Day Registry".into(),
        cwes: Vec::new(),
        is_custom: true,
        waf_pattern: waf_pat.clone(),
    };

    let mut list = load_custom_entries(&ctx.db).await;
    list.retain(|e| !e.cve_id.eq_ignore_ascii_case(&cve_id));
    list.insert(0, entry.clone());
    save_custom_entries(&ctx.db, &list).await?;
    let _ = refresh_kev_cache(&ctx.db, &ctx.storage_dir).await;

    let mut patched = false;
    if body.apply_virtual_patch.unwrap_or(false) {
        if let Some(pat) = waf_pat {
            let desc = format!("Virtual Patch: {cve_id}");
            let exists: Option<(String,)> = sqlx::query_as(
                "SELECT id FROM waf_rules WHERE type = 'path' AND value = ?1 LIMIT 1",
            )
            .bind(&pat)
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
            if exists.is_none() {
                let now = Utc::now().to_rfc3339();
                let _ = sqlx::query(
                    "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
                     VALUES (?1, 'path', ?2, 'block', ?3, ?4, ?4)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(&pat)
                .bind(&desc)
                .bind(&now)
                .execute(&ctx.db)
                .await;
                patched = true;
            }
        }
    }

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "vulnerabilities.kev.custom_add",
        "vulnerabilities",
        Some(cve_id.clone()),
        Some(json!({ "product": product, "virtualPatched": patched }).to_string()),
    );

    Ok(ok(
        json!({ "entry": entry, "virtualPatched": patched }),
        "Custom / 0-Day CVE added",
    ))
}

pub async fn delete_custom_cve(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    AxumPath(raw_cve): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let cve_id = raw_cve.trim().to_ascii_uppercase();
    let mut list = load_custom_entries(&ctx.db).await;
    let before = list.len();
    list.retain(|e| !e.cve_id.eq_ignore_ascii_case(&cve_id));
    if list.len() == before {
        return Err(AppError::NotFound("Custom CVE not found".into()));
    }
    save_custom_entries(&ctx.db, &list).await?;
    let _ = refresh_kev_cache(&ctx.db, &ctx.storage_dir).await;
    Ok(ok(json!({ "deleted": cve_id }), "Custom CVE removed"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirtualPatchBody {
    pub cve_id: String,
    pub rule_type: Option<String>,
    pub pattern: Option<String>,
}

pub async fn apply_virtual_patch(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<VirtualPatchBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")
        .or_else(|_| user.require_permission("vulnerabilities", "manage"))?;

    let cve_id = body.cve_id.trim().to_ascii_uppercase();
    if !is_valid_cve_id(&cve_id) {
        return Err(AppError::BadRequest("Invalid CVE ID".into()));
    }

    let store = get_kev_store(&ctx.db, &ctx.storage_dir).await;
    let entry = store.by_id.get(&cve_id);

    let (rule_type, pattern) = if let Some(pat) = body
        .pattern
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let rt = match body.rule_type.as_deref().unwrap_or("path") {
            "ua" | "user_agent" => "ua",
            "ip" => "ip",
            _ => "path",
        };
        (rt.to_string(), pat.to_string())
    } else if let Some(pat) = entry.and_then(|e| e.waf_pattern.as_deref()).filter(|s| !s.trim().is_empty()) {
        ("path".to_string(), pat.trim().to_string())
    } else if let Some((rt, pat)) = derive_waf_patch_signature(&cve_id, entry) {
        (rt.to_string(), pat.to_string())
    } else {
        return Err(AppError::BadRequest(format!(
            "No automatic HTTP signature for {cve_id}. Please provide a specific URL path or User-Agent pattern."
        )));
    };

    let existing: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM waf_rules WHERE type = ?1 AND value = ?2 AND action = 'block' LIMIT 1",
    )
    .bind(&rule_type)
    .bind(&pattern)
    .fetch_optional(&ctx.db)
    .await
    .ok()
    .flatten();

    if let Some((eid,)) = existing {
        return Ok(ok(
            json!({ "id": eid, "cveId": cve_id, "ruleType": rule_type, "pattern": pattern, "alreadyExists": true }),
            format!("Virtual patch rule for {cve_id} is already active"),
        ));
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let desc = format!("Virtual Patch: {cve_id}");
    sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'block', ?4, ?5, ?5)",
    )
    .bind(&id)
    .bind(&rule_type)
    .bind(&pattern)
    .bind(&desc)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "vulnerabilities.kev.virtual_patch",
        "waf",
        Some(cve_id.clone()),
        Some(json!({ "ruleType": rule_type, "pattern": pattern }).to_string()),
    );

    Ok(ok(
        json!({ "id": id, "cveId": cve_id, "ruleType": rule_type, "pattern": pattern, "alreadyExists": false }),
        format!("Edge WAF virtual patch enabled for {cve_id}"),
    ))
}
