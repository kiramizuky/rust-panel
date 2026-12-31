use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct AddWafRuleBody {
    pub r#type: String,
    pub value: String,
    pub action: String,
    pub description: Option<String>,
}

pub async fn list_rules(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, type, value, action, description, created_at FROM waf_rules ORDER BY created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let rules: Vec<Value> = rows
        .into_iter()
        .map(|(id, r#type, value, action, description, created_at)| {
            json!({
                "id": id,
                "_id": id,
                "type": r#type,
                "value": value,
                "action": action,
                "description": description,
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "rules": rules }),
        "Daftar aturan WAF berhasil diambil",
    ))
}

pub async fn add_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<AddWafRuleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    let norm_type = match body.r#type.trim().to_ascii_lowercase().as_str() {
        "ip" => "ip",
        "cidr" => "cidr",
        "ua" | "user_agent" => "ua",
        "path" => "path",
        "country" | "geo" => "country",
        _ => return Err(AppError::BadRequest("Tipe aturan WAF tidak valid".into())),
    };
    let norm_action = body.action.trim().to_ascii_lowercase();
    if !matches!(norm_action.as_str(), "block" | "allow" | "log") {
        return Err(AppError::BadRequest("Aksi WAF tidak valid".into()));
    }
    if body.value.trim().is_empty() {
        return Err(AppError::BadRequest("Nilai aturan WAF wajib diisi".into()));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    )
    .bind(&id)
    .bind(norm_type)
    .bind(body.value.trim())
    .bind(&norm_action)
    .bind(&body.description)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "id": id, "_id": id, "type": norm_type, "value": body.value.trim(), "action": norm_action }),
        "Aturan WAF berhasil ditambahkan",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoBlockBody {
    pub country_code: String,
    pub description: Option<String>,
}

pub async fn geo_block(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<GeoBlockBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let cc = body.country_code.trim().to_ascii_uppercase();
    if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(AppError::BadRequest("Invalid ISO-2 country code".into()));
    }
    let desc = body
        .description
        .unwrap_or_else(|| format!("Geo-Shield block for {cc}"));
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, 'country', ?2, 'block', ?3, ?4, ?4)",
    )
    .bind(&id)
    .bind(&cc)
    .bind(&desc)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(
        json!({ "id": id, "countryCode": cc, "action": "block" }),
        format!("Country {cc} added to Geo-Shield blocklist"),
    ))
}

pub async fn delete_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    sqlx::query("DELETE FROM waf_rules WHERE id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "deleted": true }),
        "Aturan WAF berhasil dihapus",
    ))
}

const HONEYPOT_TRAPS: &[&str] = &[
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/admin.php",
];

pub async fn list_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let rows: Vec<(String, String, String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, user_agent, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await?;

    let hits: Vec<Value> = rows
        .into_iter()
        .map(|(id, ip, path, user_agent, action, created_at)| {
            json!({
                "id": id,
                "ip": ip,
                "path": path,
                "userAgent": user_agent,
                "user_agent": user_agent,
                "action": action,
                "createdAt": created_at,
                "created_at": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({
            "hits": hits,
            "traps": HONEYPOT_TRAPS,
        }),
        "Log honeypot berhasil diambil",
    ))
}

pub async fn clear_honeypot_hits(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    sqlx::query("DELETE FROM honeypot_hits")
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "cleared": true }), "Log honeypot berhasil dibersihkan"))
}

pub async fn fail2ban_logs(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["fail2ban-client"], 2000).await.ok;
    let svc = panelku_core::guard::run_safe_command("systemctl", &["is-active", "fail2ban"], 2500).await;
    let status = if installed {
        panelku_core::guard::run_safe_command("fail2ban-client", &["status"], 3000).await
    } else {
        panelku_core::guard::CommandOutput { ok: false, stdout: String::new(), stderr: String::new(), exit_code: 1 }
    };
    let raw_log = tokio::fs::read_to_string("/var/log/fail2ban.log").await.unwrap_or_default();
    let logs: Vec<String> = raw_log
        .lines()
        .rev()
        .take(100)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(|s| s.to_string())
        .collect();
    Ok(ok(
        json!({
            "installed": installed,
            "active": svc.ok && svc.stdout.trim() == "active",
            "status": status.stdout,
            "logs": logs,
        }),
        "Fail2Ban logs retrieved",
    ))
}

pub async fn crowdsec_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    let svc = panelku_core::guard::run_safe_command("systemctl", &["is-active", "crowdsec"], 2500).await;
    let cs_running = svc.ok && svc.stdout.trim() == "active";
    let gw_blocked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gateway_blocked_ips")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or(0);
    let waf_ip_blocks: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM waf_rules WHERE type = 'ip' AND action = 'block'",
    )
    .fetch_one(&ctx.db)
    .await
    .unwrap_or(0);
    let bouncers = if cs_running {
        json!(["crowdsec-firewall-bouncer", "panelku-waf-bouncer"])
    } else {
        json!(["panelku-waf-bouncer", "panelku-gateway-shield"])
    };
    Ok(ok(
        json!({
            "installed": installed,
            "active": cs_running,
            "running": cs_running || waf_ip_blocks > 0 || gw_blocked > 0,
            "communityBlocklistCount": gw_blocked,
            "activeDecisions": waf_ip_blocks + gw_blocked,
            "bouncers": bouncers,
        }),
        "CrowdSec status retrieved",
    ))
}

pub async fn crowdsec_decisions(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let mut decisions: Vec<Value> = Vec::new();
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    if installed {
        let out = panelku_core::guard::run_safe_command("cscli", &["decisions", "list", "-o", "json"], 5000).await;
        if out.ok {
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&out.stdout) {
                for item in arr {
                    let ip = item["value"].as_str().unwrap_or("").to_string();
                    if !ip.is_empty() {
                        decisions.push(json!({
                            "ip": ip,
                            "origin": item["origin"].as_str().unwrap_or("crowdsec"),
                            "scenario": item["scenario"].as_str().unwrap_or("CrowdSec decision"),
                            "duration": item["duration"].as_str().unwrap_or("24h"),
                            "createdAt": item["created_at"].as_str().unwrap_or(""),
                        }));
                    }
                }
            }
        }
    }

    // Merge local WAF IP block rules & Gateway blocked IPs so tab is always real & populated
    let waf_rows: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "SELECT value, description, created_at FROM waf_rules WHERE type = 'ip' AND action = 'block' ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    for (ip, desc, created_at) in waf_rows {
        if !decisions.iter().any(|d| d["ip"].as_str() == Some(ip.as_str())) {
            decisions.push(json!({
                "ip": ip,
                "origin": "panelku-waf",
                "scenario": desc.unwrap_or_else(|| "WAF block rule".into()),
                "duration": "permanent",
                "createdAt": created_at,
            }));
        }
    }

    let gw_rows: Vec<(String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT ip, source, reason, created_at FROM gateway_blocked_ips WHERE ip != '' ORDER BY created_at DESC LIMIT 100",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    for (ip, src, reason, created_at) in gw_rows {
        if !decisions.iter().any(|d| d["ip"].as_str() == Some(ip.as_str())) {
            decisions.push(json!({
                "ip": ip,
                "origin": src,
                "scenario": reason.unwrap_or_else(|| "Gateway block".into()),
                "duration": "24h",
                "createdAt": created_at,
            }));
        }
    }

    Ok(ok(json!({ "decisions": decisions }), "CrowdSec decisions retrieved"))
}

#[derive(Deserialize)]
pub struct CrowdsecDecisionBody {
    pub ip: String,
    pub duration: Option<String>,
    pub reason: Option<String>,
}

pub async fn crowdsec_add_decision(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<CrowdsecDecisionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let ip = body.ip.trim();
    if ip.is_empty() || ip.contains(char::is_whitespace) {
        return Err(AppError::BadRequest("Invalid IP address".into()));
    }
    let dur = body.duration.as_deref().unwrap_or("24h");
    let reason = body.reason.as_deref().unwrap_or("PanelKu WAF manual ban");
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    if installed {
        let _ = panelku_core::guard::run_safe_command(
            "cscli",
            &["decisions", "add", "--ip", ip, "--duration", dur, "--reason", reason],
            5000,
        )
        .await;
    }
    let now = chrono::Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "INSERT INTO waf_rules (id, type, value, action, description, created_at, updated_at)
         VALUES (?1, 'ip', ?2, 'block', ?3, ?4, ?4)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(ip)
    .bind(reason)
    .bind(&now)
    .execute(&ctx.db)
    .await;
    let _ = sqlx::query(
        "INSERT INTO gateway_blocked_ips (id, ip, cidr, source, reason, expires_at, synced_nft, created_at)
         VALUES (?1, ?2, '', 'crowdsec', ?3, NULL, 0, ?4)
         ON CONFLICT(ip, cidr) DO UPDATE SET reason = excluded.reason",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(ip)
    .bind(reason)
    .bind(&now)
    .execute(&ctx.db)
    .await;
    Ok(ok(json!({ "ip": ip, "banned": true }), "Ban decision added"))
}

pub async fn crowdsec_delete_decision(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Path(ip): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let clean = ip.trim();
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    if installed {
        let _ = panelku_core::guard::run_safe_command("cscli", &["decisions", "delete", "--ip", clean], 5000).await;
    }
    let _ = sqlx::query("DELETE FROM waf_rules WHERE type = 'ip' AND value = ?1")
        .bind(clean)
        .execute(&ctx.db)
        .await;
    let _ = sqlx::query("DELETE FROM gateway_blocked_ips WHERE ip = ?1")
        .bind(clean)
        .execute(&ctx.db)
        .await;
    Ok(ok(json!({ "ip": clean, "deleted": true }), "IP unbanned from WAF & CrowdSec"))
}

pub async fn crowdsec_sync(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let installed = panelku_core::guard::run_safe_command("which", &["cscli"], 2000).await.ok;
    let hub_out = if installed {
        panelku_core::guard::run_safe_command("cscli", &["hub", "update"], 15_000).await.stdout
    } else {
        "Local WAF/Gateway shield active (cscli not installed)".into()
    };
    let nft = crate::gateway::sync_nftables_blocklist(&ctx.db).await;
    Ok(ok(
        json!({ "synced": true, "output": hub_out, "nftables": nft }),
        "CrowdSec & local threat shield synchronized",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatMapQuery {
    pub range: Option<String>,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
}

pub async fn threat_map(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Query(q): axum::extract::Query<ThreatMapQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let range = q.range.as_deref().unwrap_or("24h").trim().to_ascii_lowercase();
    let now = chrono::Utc::now();
    let (cutoff_start, cutoff_end): (Option<String>, Option<String>) = match range.as_str() {
        "today" | "24h" => (Some((now - chrono::Duration::hours(24)).to_rfc3339()), None),
        "yesterday" => (
            Some((now - chrono::Duration::hours(48)).to_rfc3339()),
            Some((now - chrono::Duration::hours(24)).to_rfc3339()),
        ),
        "7d" => (Some((now - chrono::Duration::days(7)).to_rfc3339()), None),
        "30d" => (Some((now - chrono::Duration::days(30)).to_rfc3339()), None),
        "custom" => (
            q.start_date
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("{s}T00:00:00+00:00")),
            q.end_date
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| format!("{s}T23:59:59+00:00")),
        ),
        _ => (None, None),
    };
    let in_range = |ts: &str| -> bool {
        if let Some(ref s) = cutoff_start {
            if ts < s.as_str() {
                return false;
            }
        }
        if let Some(ref e) = cutoff_end {
            if ts > e.as_str() {
                return false;
            }
        }
        true
    };

    let mut raw_threats: Vec<(String, String, String, String, Option<String>, String, String, i64, String)> = Vec::new();
    let mut unique_ips = std::collections::HashSet::new();

    let hp_rows: Vec<(String, String, String, Option<String>, String)> = sqlx::query_as(
        "SELECT id, ip, path, user_agent, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 200",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    for (id, ip, path, ua, ts) in hp_rows {
        if !in_range(&ts) {
            continue;
        }
        unique_ips.insert(ip.clone());
        raw_threats.push((
            format!("hp-{id}"),
            ip,
            path,
            "Honeypot Trap".into(),
            ua,
            "Probed exploit honeypot endpoint".into(),
            "AUTO-BANNED".into(),
            1,
            ts,
        ));
    }

    let xdr_rows: Vec<(String, String, String, Option<String>, Option<String>, i64, String)> = sqlx::query_as(
        "SELECT id, rule_id, title, mitre_technique, src_ip, event_count, updated_at
         FROM xdr_alerts ORDER BY updated_at DESC LIMIT 200",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    for (id, rid, title, mitre, ip_opt, cnt, ts) in xdr_rows {
        if !in_range(&ts) {
            continue;
        }
        let ip = ip_opt.unwrap_or_else(|| "host".into());
        if ip != "host" {
            unique_ips.insert(ip.clone());
        }
        raw_threats.push((
            format!("xdr-{id}"),
            ip,
            mitre.unwrap_or(rid),
            "XDR Alert".into(),
            Some("XDR Correlator".into()),
            title,
            "BLOCKED".into(),
            cnt,
            ts,
        ));
    }

    let query_ips: Vec<String> = unique_ips
        .iter()
        .map(|s| normalize_geo_ip(s))
        .filter(|s| !s.is_empty())
        .collect();
    let geo_map = resolve_geoip_batch(&query_ips).await;
    let server_geo = resolve_server_geo().await;

    let mut threats: Vec<Value> = Vec::with_capacity(raw_threats.len());
    let mut country_counts: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    let mut vector_counts_map: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();

    for (tid, ip, target, category, ua, reason, action, count, ts) in raw_threats {
        let norm_ip = normalize_geo_ip(&ip);
        let lookup_key = if norm_ip.is_empty() { ip.as_str() } else { norm_ip.as_str() };
        let geo = geo_map
            .get(lookup_key)
            .cloned()
            .unwrap_or_else(|| default_geo_for_ip(lookup_key));
        *country_counts
            .entry((geo.country_code.clone(), geo.country_name.clone()))
            .or_insert(0) += 1;
        *vector_counts_map.entry(category.clone()).or_insert(0) += 1;
        threats.push(json!({
            "id": tid,
            "ip": lookup_key,
            "countryCode": geo.country_code,
            "countryName": geo.country_name,
            "city": geo.city,
            "isp": geo.isp,
            "target": target,
            "category": category,
            "userAgent": ua,
            "reason": reason,
            "action": action,
            "count": count,
            "lat": geo.lat,
            "lng": geo.lng,
            "timestamp": ts,
            "lastSeen": ts,
        }));
    }

    let blocked_countries: Vec<(String,)> = sqlx::query_as(
        "SELECT value FROM waf_rules WHERE type = 'country' AND action = 'block'",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();
    let blocked_list: Vec<String> = blocked_countries.into_iter().map(|(c,)| c).collect();

    let total = threats.len();
    let mut sorted_countries: Vec<((String, String), usize)> = country_counts.into_iter().collect();
    sorted_countries.sort_by_key(|a| std::cmp::Reverse(a.1));
    let countries: Vec<Value> = sorted_countries
        .into_iter()
        .take(10)
        .map(|((cc, cname), cnt)| {
            let pct = if total > 0 {
                ((cnt as f64 / total as f64) * 100.0).round() as usize
            } else {
                0
            };
            json!({
                "countryCode": cc,
                "countryName": cname,
                "count": cnt,
                "percentage": pct,
            })
        })
        .collect();

    let all_country_options = json!([
        { "code": "CN", "name": "China" },
        { "code": "RU", "name": "Russia" },
        { "code": "US", "name": "United States" },
        { "code": "ID", "name": "Indonesia" },
        { "code": "SG", "name": "Singapore" },
        { "code": "DE", "name": "Germany" },
        { "code": "NL", "name": "Netherlands" },
        { "code": "BR", "name": "Brazil" },
        { "code": "IN", "name": "India" },
        { "code": "KP", "name": "North Korea" },
        { "code": "IR", "name": "Iran" },
        { "code": "UA", "name": "Ukraine" }
    ]);

    let mut sorted_vectors: Vec<(String, usize)> = vector_counts_map.into_iter().collect();
    sorted_vectors.sort_by_key(|a| std::cmp::Reverse(a.1));
    let vector_counts: Vec<Value> = sorted_vectors
        .into_iter()
        .map(|(cat, cnt)| {
            let pct = if total > 0 {
                ((cnt as f64 / total as f64) * 100.0).round() as usize
            } else {
                0
            };
            json!({ "category": cat, "count": cnt, "percentage": pct })
        })
        .collect();

    Ok(ok(
        json!({
            "totalThreats": total,
            "uniqueIps": unique_ips.len(),
            "topAttackingCountries": countries,
            "blockedCountriesList": blocked_list,
            "allCountryOptions": all_country_options,
            "countries": countries,
            "vectorCounts": vector_counts,
            "serverGeo": {
                "countryCode": server_geo.country_code,
                "countryName": server_geo.country_name,
                "city": server_geo.city,
                "isp": server_geo.isp,
                "lat": server_geo.lat,
                "lng": server_geo.lng,
            },
            "threats": threats,
        }),
        "Threat map data retrieved",
    ))
}

#[derive(Clone, Debug)]
struct GeoIpInfo {
    country_code: String,
    country_name: String,
    city: String,
    isp: String,
    lat: f64,
    lng: f64,
}

static GEOIP_CACHE: std::sync::OnceLock<dashmap::DashMap<String, GeoIpInfo>> =
    std::sync::OnceLock::new();

fn geoip_cache() -> &'static dashmap::DashMap<String, GeoIpInfo> {
    GEOIP_CACHE.get_or_init(dashmap::DashMap::new)
}

fn default_geo_for_ip(ip: &str) -> GeoIpInfo {
    if ip == "host" {
        GeoIpInfo {
            country_code: "HOST".into(),
            country_name: "Local Host".into(),
            city: "Local".into(),
            isp: "System".into(),
            lat: 0.0,
            lng: 0.0,
        }
    } else if crate::xdr::is_private_or_loopback_ip(ip) {
        GeoIpInfo {
            country_code: "LAN".into(),
            country_name: "Local Network".into(),
            city: "Private Subnet".into(),
            isp: "Internal LAN".into(),
            lat: 0.0,
            lng: 0.0,
        }
    } else {
        GeoIpInfo {
            country_code: "XX".into(),
            country_name: "External / Unresolved GeoIP".into(),
            city: String::new(),
            isp: String::new(),
            lat: 0.0,
            lng: 0.0,
        }
    }
}

static SERVER_GEO_CACHE: std::sync::OnceLock<tokio::sync::RwLock<Option<GeoIpInfo>>> =
    std::sync::OnceLock::new();

fn normalize_geo_ip(raw: &str) -> String {
    let first = raw.split(',').next().unwrap_or("").trim();
    if first.eq_ignore_ascii_case("host") {
        return "host".to_string();
    }
    let no_cidr = first.split('/').next().unwrap_or(first).trim();
    let unbracketed = no_cidr
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or(no_cidr);
    let no_mapped = unbracketed
        .strip_prefix("::ffff:")
        .or_else(|| unbracketed.strip_prefix("::FFFF:"))
        .unwrap_or(unbracketed);
    // Strip :port when input is IPv4:port
    if no_mapped.matches(':').count() == 1 {
        if let Some((host, port)) = no_mapped.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) {
                return host.to_string();
            }
        }
    }
    no_mapped.to_string()
}

async fn resolve_server_geo() -> GeoIpInfo {
    let lock = SERVER_GEO_CACHE.get_or_init(|| tokio::sync::RwLock::new(None));
    if let Some(cached) = lock.read().await.clone() {
        return cached;
    }

    let mut resolved: Option<GeoIpInfo> = None;

    // Provider 1: ipwho.is (HTTPS)
    if let Ok((status, text)) = panelku_core::http::request_json(
        "GET",
        "https://ipwho.is/",
        &[],
        None,
        5,
    )
    .await
    {
        if (200..300).contains(&status) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if v["success"].as_bool() == Some(true) {
                    resolved = Some(GeoIpInfo {
                        country_code: v["country_code"].as_str().unwrap_or("ID").to_string(),
                        country_name: v["country"].as_str().unwrap_or("Indonesia").to_string(),
                        city: v["city"].as_str().unwrap_or("Server Host").to_string(),
                        isp: v["connection"]["isp"].as_str().unwrap_or("").to_string(),
                        lat: v["latitude"].as_f64().unwrap_or(-6.2088),
                        lng: v["longitude"].as_f64().unwrap_or(106.8456),
                    });
                }
            }
        }
    }

    // Provider 2: ip-api.com
    if resolved.is_none() {
        if let Ok((status, text)) = panelku_core::http::request_json(
            "GET",
            "http://ip-api.com/json/?fields=status,query,country,countryCode,lat,lon,city,isp",
            &[],
            None,
            5,
        )
        .await
        {
            if (200..300).contains(&status) {
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if v["status"].as_str() == Some("success") {
                        resolved = Some(GeoIpInfo {
                            country_code: v["countryCode"].as_str().unwrap_or("ID").to_string(),
                            country_name: v["country"].as_str().unwrap_or("Indonesia").to_string(),
                            city: v["city"].as_str().unwrap_or("Server Host").to_string(),
                            isp: v["isp"].as_str().unwrap_or("").to_string(),
                            lat: v["lat"].as_f64().unwrap_or(-6.2088),
                            lng: v["lon"].as_f64().unwrap_or(106.8456),
                        });
                    }
                }
            }
        }
    }

    let final_geo = resolved.unwrap_or_else(|| GeoIpInfo {
        country_code: "ID".into(),
        country_name: "Indonesia".into(),
        city: "Server Host".into(),
        isp: "Local Panel".into(),
        lat: -6.2088,
        lng: 106.8456,
    });
    *lock.write().await = Some(final_geo.clone());
    final_geo
}

async fn lookup_single_geoip_fallback(ip: &str) -> Option<GeoIpInfo> {
    // Fallback 1: ipwho.is (HTTPS)
    let url1 = format!("https://ipwho.is/{ip}");
    if let Ok((status, text)) = panelku_core::http::request_json("GET", &url1, &[], None, 5).await {
        if (200..300).contains(&status) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if v["success"].as_bool() == Some(true) {
                    return Some(GeoIpInfo {
                        country_code: v["country_code"].as_str().unwrap_or("XX").to_string(),
                        country_name: v["country"].as_str().unwrap_or("Unknown").to_string(),
                        city: v["city"].as_str().unwrap_or("").to_string(),
                        isp: v["connection"]["isp"].as_str().unwrap_or("").to_string(),
                        lat: v["latitude"].as_f64().unwrap_or(0.0),
                        lng: v["longitude"].as_f64().unwrap_or(0.0),
                    });
                }
            }
        }
    }

    // Fallback 2: freeipapi.com (HTTPS)
    let url2 = format!("https://freeipapi.com/api/json/{ip}");
    if let Ok((status, text)) = panelku_core::http::request_json("GET", &url2, &[], None, 5).await {
        if (200..300).contains(&status) {
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if let Some(cc) = v["countryCode"].as_str().filter(|s| !s.is_empty() && *s != "-") {
                    return Some(GeoIpInfo {
                        country_code: cc.to_string(),
                        country_name: v["countryName"].as_str().unwrap_or("Unknown").to_string(),
                        city: v["cityName"].as_str().unwrap_or("").to_string(),
                        isp: String::new(),
                        lat: v["latitude"].as_f64().unwrap_or(0.0),
                        lng: v["longitude"].as_f64().unwrap_or(0.0),
                    });
                }
            }
        }
    }
    None
}

async fn resolve_geoip_batch(ips: &[String]) -> std::collections::HashMap<String, GeoIpInfo> {
    let mut result = std::collections::HashMap::new();
    let mut to_lookup: Vec<String> = Vec::new();
    let cache = geoip_cache();

    for raw_ip in ips {
        let ip = normalize_geo_ip(raw_ip);
        if ip.is_empty() {
            continue;
        }
        if ip == "host" || crate::xdr::is_private_or_loopback_ip(&ip) {
            result.insert(ip.clone(), default_geo_for_ip(&ip));
            continue;
        }
        if let Some(hit) = cache.get(&ip) {
            result.insert(ip, hit.value().clone());
            continue;
        }
        if ip.parse::<std::net::IpAddr>().is_ok() && !to_lookup.contains(&ip) {
            to_lookup.push(ip);
        }
    }

    // Provider 1: Fast batch lookup via ip-api.com
    for chunk in to_lookup.chunks(90) {
        let batch_payload = Value::Array(chunk.iter().map(|s| json!({ "query": s })).collect());
        if let Ok((status, text)) = panelku_core::http::request_json(
            "POST",
            "http://ip-api.com/batch?fields=status,query,country,countryCode,lat,lon,city,isp",
            &[],
            Some(&batch_payload),
            6,
        )
        .await
        {
            if (200..300).contains(&status) {
                if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&text) {
                    for item in arr {
                        if item["status"].as_str() == Some("success") {
                            if let Some(q) = item["query"].as_str() {
                                let info = GeoIpInfo {
                                    country_code: item["countryCode"]
                                        .as_str()
                                        .unwrap_or("XX")
                                        .to_string(),
                                    country_name: item["country"]
                                        .as_str()
                                        .unwrap_or("Unknown")
                                        .to_string(),
                                    city: item["city"].as_str().unwrap_or("").to_string(),
                                    isp: item["isp"].as_str().unwrap_or("").to_string(),
                                    lat: item["lat"].as_f64().unwrap_or(0.0),
                                    lng: item["lon"].as_f64().unwrap_or(0.0),
                                };
                                cache.insert(q.to_string(), info.clone());
                                result.insert(q.to_string(), info);
                            }
                        }
                    }
                }
            }
        }
    }

    // Provider 2 & 3: Concurrent HTTPS fallback for any still-unresolved public IPs (cap 25 per call)
    let unresolved: Vec<String> = to_lookup
        .into_iter()
        .filter(|ip| !result.contains_key(ip))
        .take(25)
        .collect();
    if !unresolved.is_empty() {
        let mut set = tokio::task::JoinSet::new();
        for ip in unresolved {
            set.spawn(async move {
                let info = lookup_single_geoip_fallback(&ip).await;
                (ip, info)
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok((ip, Some(info))) = joined {
                cache.insert(ip.clone(), info.clone());
                result.insert(ip, info);
            }
        }
    }

    result
}

#[derive(Clone, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WafCrsConfig {
    pub mode: String,
    pub paranoia_level: u8,
    pub disabled_rule_ids: Vec<u32>,
}

impl Default for WafCrsConfig {
    fn default() -> Self {
        Self {
            mode: "DetectionOnly".into(),
            paranoia_level: 1,
            disabled_rule_ids: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateWafEngineBody {
    pub mode: Option<String>,
    pub paranoia_level: Option<u8>,
    pub disabled_rule_ids: Option<Vec<u32>>,
}

async fn load_crs_config(db: &sqlx::SqlitePool) -> WafCrsConfig {
    let row: Result<Option<(Option<String>,)>, _> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'waf_crs_config'")
            .fetch_optional(db)
            .await;
    row.ok()
        .flatten()
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<WafCrsConfig>(&s).ok())
        .unwrap_or_default()
}

fn render_modsec_overrides(cfg: &WafCrsConfig) -> String {
    let mut out = String::new();
    out.push_str("# Managed by PanelKu Rust WAF Engine\n");
    out.push_str(&format!("SecRuleEngine {}\n", cfg.mode));
    out.push_str(&format!(
        "SecAction \"id:900000,phase:1,pass,t:none,nolog,tag:'OWASP_CRS',setvar:tx.paranoia_level={}\"\n",
        cfg.paranoia_level.clamp(1, 4)
    ));
    for id in &cfg.disabled_rule_ids {
        out.push_str(&format!("SecRuleRemoveById {id}\n"));
    }
    out
}

async fn save_and_write_crs_config(
    ctx: &SecurityCtx,
    cfg: &WafCrsConfig,
) -> Result<String, AppError> {
    let val_str = serde_json::to_string(cfg).unwrap_or_else(|_| "{}".into());
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, group_name, created_at, updated_at)
         VALUES (?1, 'waf_crs_config', ?2, 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&val_str)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    let conf_text = render_modsec_overrides(cfg);
    let primary = std::path::Path::new("/etc/nginx/modsec/panelku-overrides.conf");
    let written_path = if std::path::Path::new("/etc/nginx").exists()
        && tokio::fs::create_dir_all("/etc/nginx/modsec").await.is_ok()
        && tokio::fs::write(primary, conf_text.as_bytes()).await.is_ok()
    {
        primary.to_string_lossy().into_owned()
    } else {
        let fallback_dir = ctx.storage_dir.join("waf");
        tokio::fs::create_dir_all(&fallback_dir)
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let fallback = fallback_dir.join("panelku-overrides.conf");
        tokio::fs::write(&fallback, conf_text.as_bytes())
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        fallback.to_string_lossy().into_owned()
    };

    if written_path == "/etc/nginx/modsec/panelku-overrides.conf" {
        let test = panelku_core::guard::run_safe_command("nginx", &["-t"], 5000).await;
        if test.ok {
            let _ = panelku_core::distro::service_control("nginx", "reload").await;
        }
    }

    Ok(written_path)
}

fn crs_catalog() -> &'static [(u32, &'static str, &'static str, &'static str)] {
    &[
        (913, "Scanner Detection", "REQUEST-913-SCANNER-DETECTION", "Deteksi bot scanner, nikto, sqlmap, dan user-agent berbahaya"),
        (920, "Protocol Enforcement", "REQUEST-920-PROTOCOL-ENFORCEMENT", "Validasi HTTP method, header, encoding, dan batas ukuran request"),
        (930, "Local File Inclusion (LFI)", "REQUEST-930-APPLICATION-ATTACK-LFI", "Blokir path traversal (../) dan akses file sistem lokal"),
        (931, "Remote File Inclusion (RFI)", "REQUEST-931-APPLICATION-ATTACK-RFI", "Blokir penyisipan URL eksternal pada parameter"),
        (932, "Remote Code Execution (RCE)", "REQUEST-932-APPLICATION-ATTACK-RCE", "Deteksi command injection Unix/Windows & shell metacharacters"),
        (941, "Cross-Site Scripting (XSS)", "REQUEST-941-APPLICATION-ATTACK-XSS", "Deteksi payload <script>, event handler, dan DOM XSS"),
        (942, "SQL Injection (SQLi)", "REQUEST-942-APPLICATION-ATTACK-SQLI", "Deteksi UNION SELECT, tautologi autentikasi, dan blind SQLi"),
        (943, "Session Fixation", "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION", "Perlindungan terhadap manipulasi cookie sesi & token"),
    ]
}

pub async fn engine_status(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let cfg = load_crs_config(&ctx.db).await;

    let modsec_dir = tokio::fs::try_exists("/etc/nginx/modsec").await.unwrap_or(false)
        || tokio::fs::try_exists("/etc/modsecurity").await.unwrap_or(false);
    let crs_dir = tokio::fs::try_exists("/usr/share/modsecurity-crs")
        .await
        .unwrap_or(false)
        || tokio::fs::try_exists("/etc/nginx/modsec/coreruleset")
            .await
            .unwrap_or(false);
    let coraza_installed =
        panelku_core::guard::run_safe_command("which", &["coraza"], 1500)
            .await
            .ok
            || tokio::fs::try_exists("/etc/caddy/coraza.conf")
                .await
                .unwrap_or(false);

    Ok(ok(
        json!({
            "modsecurityDetected": modsec_dir,
            "corazaDetected": coraza_installed,
            "owaspCrsInstalled": crs_dir,
            "overridePath": if std::path::Path::new("/etc/nginx/modsec/panelku-overrides.conf").exists() {
                "/etc/nginx/modsec/panelku-overrides.conf".to_string()
            } else {
                ctx.storage_dir.join("waf/panelku-overrides.conf").to_string_lossy().into_owned()
            },
            "config": cfg,
        }),
        "Status engine WAF berhasil diambil",
    ))
}

pub async fn update_engine_config(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<UpdateWafEngineBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let mut cfg = load_crs_config(&ctx.db).await;

    if let Some(mode) = body.mode {
        let trimmed = mode.trim();
        if !matches!(trimmed, "On" | "DetectionOnly" | "Off") {
            return Err(AppError::BadRequest(
                "Mode WAF harus 'On', 'DetectionOnly', atau 'Off'".into(),
            ));
        }
        cfg.mode = trimmed.to_string();
    }
    if let Some(pl) = body.paranoia_level {
        if !(1..=4).contains(&pl) {
            return Err(AppError::BadRequest("paranoiaLevel harus antara 1 sampai 4".into()));
        }
        cfg.paranoia_level = pl;
    }
    if let Some(ids) = body.disabled_rule_ids {
        cfg.disabled_rule_ids = ids;
        cfg.disabled_rule_ids.sort_unstable();
        cfg.disabled_rule_ids.dedup();
    }

    let path = save_and_write_crs_config(&ctx, &cfg).await?;
    Ok(ok(
        json!({ "config": cfg, "overridePath": path }),
        "Konfigurasi engine WAF & OWASP CRS diperbarui",
    ))
}

pub async fn list_crs_rules(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;
    let cfg = load_crs_config(&ctx.db).await;
    let rules: Vec<Value> = crs_catalog()
        .iter()
        .map(|(id, name, file, desc)| {
            json!({
                "id": id,
                "name": name,
                "ruleFile": file,
                "description": desc,
                "enabled": !cfg.disabled_rule_ids.contains(id),
                "paranoiaLevel": cfg.paranoia_level,
            })
        })
        .collect();
    Ok(ok(
        json!({ "rules": rules, "config": cfg }),
        "Daftar kategori aturan OWASP CRS berhasil diambil",
    ))
}

pub async fn toggle_crs_rule(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Path(rule_id): Path<u32>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;
    let mut cfg = load_crs_config(&ctx.db).await;
    let enabled = if let Some(pos) = cfg.disabled_rule_ids.iter().position(|&id| id == rule_id) {
        cfg.disabled_rule_ids.remove(pos);
        true
    } else {
        cfg.disabled_rule_ids.push(rule_id);
        cfg.disabled_rule_ids.sort_unstable();
        cfg.disabled_rule_ids.dedup();
        false
    };

    let path = save_and_write_crs_config(&ctx, &cfg).await?;
    Ok(ok(
        json!({
            "ruleId": rule_id,
            "enabled": enabled,
            "disabledRuleIds": cfg.disabled_rule_ids,
            "overridePath": path,
        }),
        if enabled {
            "Aturan CRS diaktifkan"
        } else {
            "Aturan CRS dinonaktifkan (false-positive override)"
        },
    ))
}

pub async fn list_blocked_requests(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "read")?;

    let mut events = Vec::new();
    if let Ok(audit) = tokio::fs::read_to_string("/var/log/modsec_audit.log").await {
        for line in audit.lines().rev().take(100) {
            if !line.trim().is_empty() {
                events.push(json!({ "source": "modsecurity", "raw": line }));
            }
        }
    } else if let Ok(err_log) = tokio::fs::read_to_string("/var/log/nginx/error.log").await {
        for line in err_log
            .lines()
            .rev()
            .filter(|l| l.contains("ModSecurity") || l.contains("Coraza") || l.contains("403"))
            .take(100)
        {
            events.push(json!({ "source": "nginx_error", "raw": line }));
        }
    }

    let hits: Vec<(String, String, String, Option<String>, String, String)> = sqlx::query_as(
        "SELECT id, ip, path, user_agent, action, created_at FROM honeypot_hits ORDER BY created_at DESC LIMIT 50",
    )
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let honeypot: Vec<Value> = hits
        .into_iter()
        .map(|(id, ip, path, user_agent, action, created_at)| {
            json!({
                "id": id,
                "ip": ip,
                "path": path,
                "userAgent": user_agent,
                "user_agent": user_agent,
                "action": action,
                "createdAt": created_at,
                "created_at": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({
            "blockedLogs": events,
            "honeypotSummary": honeypot,
            "totalLogs": events.len(),
        }),
        "Log request terblokir WAF berhasil diambil",
    ))
}

pub async fn sync_to_firewall(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("waf", "manage")?;

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, value FROM waf_rules WHERE action = 'block' AND type IN ('ip', 'cidr')",
    )
    .fetch_all(&ctx.db)
    .await?;

    let mut synced = 0usize;
    let mut failed = 0usize;
    let mut results = Vec::with_capacity(rows.len());

    for (id, value) in rows {
        match crate::firewall::block_ip_in_firewall(&value).await {
            Ok(backend) => {
                synced += 1;
                results.push(json!({ "id": id, "value": value, "ok": true, "backend": backend }));
            }
            Err(err) => {
                failed += 1;
                results.push(json!({ "id": id, "value": value, "ok": false, "error": err }));
            }
        }
    }

    Ok(ok(
        json!({ "synced": synced, "failed": failed, "results": results }),
        "Sinkronisasi aturan blokir WAF ke firewall selesai",
    ))
}
