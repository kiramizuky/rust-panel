//! Fase v11-2: Historical Telemetry Rollup (24h / 7d / 30d), Disk-Full ETA forecasting,
//! and Synthetic HTTP Uptime + SSL Certificate Expiry Watchlist.

use axum::{
    extract::{Query, State},
    response::IntoResponse,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sysinfo::Disks;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, http, response::ok, AppError};

use crate::router::OpsCtx;

#[derive(Deserialize, Default)]
pub struct RollupQuery {
    pub range: Option<String>,
}

fn extract_metric_pct(val: &Value, keys: &[&str]) -> Option<f64> {
    for k in keys {
        if let Some(v) = val.get(*k) {
            if let Some(n) = v.as_f64() {
                return Some(n.clamp(0.0, 100.0));
            }
            if let Some(n) = v.get("usagePercent").and_then(|x| x.as_f64()) {
                return Some(n.clamp(0.0, 100.0));
            }
            if let Some(n) = v.get("usedPercent").and_then(|x| x.as_f64()) {
                return Some(n.clamp(0.0, 100.0));
            }
            if let Some(n) = v.get("percent").and_then(|x| x.as_f64()) {
                return Some(n.clamp(0.0, 100.0));
            }
        }
    }
    None
}

pub fn compute_disk_eta_days(used_pct_now: f64, first_pct: f64, span_hours: f64) -> (f64, Option<f64>) {
    if span_hours < 0.25 {
        return (0.0, None);
    }
    let delta_pct = used_pct_now - first_pct;
    let growth_per_day = (delta_pct / span_hours) * 24.0;
    if growth_per_day <= 0.05 {
        return ((growth_per_day * 100.0).round() / 100.0, None);
    }
    let remaining_pct = (100.0 - used_pct_now).max(0.0);
    let eta = remaining_pct / growth_per_day;
    let rounded_growth = (growth_per_day * 100.0).round() / 100.0;
    let rounded_eta = (eta * 10.0).round() / 10.0;
    (rounded_growth, Some(rounded_eta))
}

pub async fn get_telemetry_rollup(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
    Query(q): Query<RollupQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let (range_key, hours) = match q.range.as_deref().unwrap_or("24h").to_ascii_lowercase().as_str() {
        "7d" => ("7d", 168i64),
        "30d" => ("30d", 720i64),
        _ => ("24h", 24i64),
    };
    let since = (Utc::now() - ChronoDuration::hours(hours)).to_rfc3339();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT timestamp, metrics FROM monitor_history
         WHERE timestamp >= ?1 ORDER BY timestamp ASC LIMIT 2000",
    )
    .bind(&since)
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let mut samples: Vec<(DateTime<Utc>, f64, f64, f64)> = Vec::with_capacity(rows.len());
    for (ts, raw) in rows {
        let parsed_ts = DateTime::parse_from_rfc3339(&ts)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
        let cpu = extract_metric_pct(&val, &["cpu", "cpuUsage", "cpuPercent"]).unwrap_or(0.0);
        let ram = extract_metric_pct(&val, &["memory", "ram", "mem", "ramPercent"]).unwrap_or(0.0);
        let disk = extract_metric_pct(&val, &["disk", "storage", "diskPercent"]).unwrap_or(0.0);
        samples.push((parsed_ts, cpu, ram, disk));
    }

    // Downsample into up to 48 even buckets
    let max_buckets = 48usize;
    let mut points = Vec::new();
    if !samples.is_empty() {
        let chunk_size = (samples.len() + max_buckets - 1) / max_buckets;
        for chunk in samples.chunks(chunk_size.max(1)) {
            let n = chunk.len() as f64;
            let avg_cpu = (chunk.iter().map(|s| s.1).sum::<f64>() / n * 100.0).round() / 100.0;
            let avg_ram = (chunk.iter().map(|s| s.2).sum::<f64>() / n * 100.0).round() / 100.0;
            let avg_disk = (chunk.iter().map(|s| s.3).sum::<f64>() / n * 100.0).round() / 100.0;
            let ts = chunk.last().map(|s| s.0.to_rfc3339()).unwrap_or_default();
            points.push(json!({
                "timestamp": ts,
                "cpu": avg_cpu,
                "ram": avg_ram,
                "disk": avg_disk,
            }));
        }
    }

    // Live root disk snapshot + linear growth forecast
    let disks = Disks::new_with_refreshed_list();
    let mut total_bytes: u64 = 0;
    let mut avail_bytes: u64 = 0;
    for d in disks.list() {
        let mp = d.mount_point().to_string_lossy();
        if mp == "/" || (total_bytes == 0 && d.total_space() > 0) {
            total_bytes = d.total_space();
            avail_bytes = d.available_space();
            if mp == "/" {
                break;
            }
        }
    }
    let used_bytes = total_bytes.saturating_sub(avail_bytes);
    let used_pct = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    let (growth_per_day, eta_days) = if let (Some(first), Some(last)) = (samples.first(), samples.last()) {
        let span_hours = (last.0 - first.0).num_minutes().max(0) as f64 / 60.0;
        let first_disk = if first.3 > 0.0 { first.3 } else { used_pct };
        compute_disk_eta_days(used_pct, first_disk, span_hours)
    } else {
        (0.0, None)
    };
    let forecast_status = if used_pct >= 90.0 || eta_days.map(|d| d <= 7.0).unwrap_or(false) {
        "critical"
    } else if used_pct >= 80.0 || eta_days.map(|d| d <= 30.0).unwrap_or(false) {
        "warning"
    } else {
        "healthy"
    };

    Ok(ok(
        json!({
            "range": range_key,
            "sampleCount": samples.len(),
            "points": points,
            "forecast": {
                "usedPct": used_pct,
                "usedBytes": used_bytes,
                "freeBytes": avail_bytes,
                "totalBytes": total_bytes,
                "growthPerDayPct": growth_per_day,
                "diskFullEtaDays": eta_days,
                "status": forecast_status,
            }
        }),
        "Telemetry rollup retrieved",
    ))
}

fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && !domain.starts_with('-')
        && !domain.ends_with('-')
}

async fn check_ssl_days_left(domain: &str) -> Option<i64> {
    let connect = format!("{domain}:443");
    let out = run_safe_command(
        "sh",
        &[
            "-c",
            "echo | openssl s_client -servername \"$1\" -connect \"$2\" 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null",
            "--",
            domain,
            &connect,
        ],
        5000,
    )
    .await;
    if !out.ok {
        return None;
    }
    let line = out.stdout.lines().find(|l| l.starts_with("notAfter="))?;
    let date_str = line.trim_start_matches("notAfter=").trim();
    let parsed = chrono::NaiveDateTime::parse_from_str(date_str, "%b %e %H:%M:%S %Y GMT")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(date_str, "%b %d %H:%M:%S %Y GMT"))
        .ok()?;
    let expiry = DateTime::<Utc>::from_naive_utc_and_offset(parsed, Utc);
    Some((expiry - Utc::now()).num_days())
}

pub async fn get_uptime_ssl_watchlist(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let rows: Vec<(String, Option<i64>)> =
        sqlx::query_as("SELECT domain, ssl_enabled FROM websites ORDER BY domain ASC LIMIT 15")
            .fetch_all(&ctx.db)
            .await
            .unwrap_or_default();

    let mut items = Vec::with_capacity(rows.len());
    let mut online_count = 0usize;
    let mut expiring_soon_count = 0usize;

    for (raw_domain, ssl_flag) in rows {
        let domain = raw_domain.trim().to_ascii_lowercase();
        if !is_valid_domain(&domain) {
            continue;
        }
        let ssl_enabled = ssl_flag.unwrap_or(0) != 0;
        let url = format!("{}://{domain}", if ssl_enabled { "https" } else { "http" });
        let t0 = std::time::Instant::now();
        let probe = http::request_json("GET", &url, &[], None, 4).await;
        let latency_ms = t0.elapsed().as_millis() as u64;
        let (online, http_status) = match probe {
            Ok((code, _)) => (code < 500, Some(code)),
            Err(_) => (false, None),
        };
        if online {
            online_count += 1;
        }
        let ssl_days_left = if ssl_enabled {
            check_ssl_days_left(&domain).await
        } else {
            None
        };
        if ssl_days_left.map(|d| d <= 14).unwrap_or(false) {
            expiring_soon_count += 1;
        }
        items.push(json!({
            "domain": domain,
            "url": url,
            "online": online,
            "httpStatus": http_status,
            "latencyMs": latency_ms,
            "sslEnabled": ssl_enabled,
            "sslDaysLeft": ssl_days_left,
        }));
    }

    Ok(ok(
        json!({
            "checkedAt": Utc::now().to_rfc3339(),
            "total": items.len(),
            "onlineCount": online_count,
            "expiringSoonCount": expiring_soon_count,
            "items": items,
        }),
        "Uptime & SSL watchlist retrieved",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_eta_forecast_calculates_growth_and_remaining_days() {
        let (growth, eta) = compute_disk_eta_days(60.0, 58.0, 24.0);
        assert!((growth - 2.0).abs() < 0.01);
        assert_eq!(eta, Some(20.0));

        let (flat_growth, flat_eta) = compute_disk_eta_days(50.0, 50.0, 24.0);
        assert_eq!(flat_growth, 0.0);
        assert_eq!(flat_eta, None);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Fase v11-3: Fleet Golden Config Drift Detection
// ─────────────────────────────────────────────────────────────────────────────

const DRIFT_FILES: &[&str] = &[
    "/etc/nginx/nginx.conf",
    "/etc/ssh/sshd_config",
    "/etc/sysctl.conf",
    "/etc/nftables.conf",
    "/etc/ufw/ufw.conf",
];

async fn hash_config_files() -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    for path in DRIFT_FILES {
        if let Ok(bytes) = tokio::fs::read(path).await {
            let digest = panelku_core::signing::sha256_hex(&bytes);
            map.insert((*path).to_string(), json!(digest));
        }
    }
    map
}

pub async fn get_config_drift(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let current = hash_config_files().await;
    let raw: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'golden_config_hashes'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let baseline: serde_json::Map<String, Value> = raw
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    let mut items = Vec::new();
    let mut drifted_count = 0usize;
    for path in DRIFT_FILES {
        let cur = current.get(*path).and_then(|v| v.as_str()).unwrap_or("");
        let base = baseline.get(*path).and_then(|v| v.as_str()).unwrap_or("");
        let status = if cur.is_empty() {
            "missing"
        } else if base.is_empty() {
            "untracked"
        } else if cur == base {
            "clean"
        } else {
            drifted_count += 1;
            "drifted"
        };
        items.push(json!({
            "path": path,
            "status": status,
            "currentSha256": if cur.len() >= 12 { &cur[..12] } else { cur },
            "baselineSha256": if base.len() >= 12 { &base[..12] } else { base },
        }));
    }

    Ok(ok(
        json!({
            "checkedAt": Utc::now().to_rfc3339(),
            "hasBaseline": !baseline.is_empty(),
            "driftedCount": drifted_count,
            "items": items,
        }),
        "Config drift check completed",
    ))
}

pub async fn save_config_baseline(
    State(ctx): State<OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "execute")?;
    let current = hash_config_files().await;
    let now = Utc::now().to_rfc3339();
    let val = Value::Object(current.clone());
    sqlx::query(
        "INSERT INTO settings (key, value, updated_at) VALUES ('golden_config_hashes', ?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(val.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(
        json!({ "savedAt": now, "trackedFiles": current.len() }),
        "Golden config baseline saved",
    ))
}
