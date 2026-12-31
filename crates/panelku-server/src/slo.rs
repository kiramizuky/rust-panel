//! OpenTelemetry OTLP configuration & SLO Burn-Rate observability (Fase v8-6).

use std::sync::atomic::Ordering;

use axum::{extract::State, response::IntoResponse, Json};
use serde::{Deserialize, Serialize};
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::{metrics, AppState};

const OTEL_SLO_KEY: &str = "otel_slo_config";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OtelSloConfig {
    pub otel_enabled: bool,
    pub otlp_endpoint: String,
    pub service_name: String,
    pub sample_ratio: f64,
    pub target_slo_pct: f64,
    pub burn_rate_warning: f64,
    pub burn_rate_critical: f64,
    pub escalation_chain: Vec<String>,
}

impl Default for OtelSloConfig {
    fn default() -> Self {
        Self {
            otel_enabled: false,
            otlp_endpoint: String::new(),
            service_name: "panelku-server".into(),
            sample_ratio: 0.1,
            target_slo_pct: 99.9,
            burn_rate_warning: 2.0,
            burn_rate_critical: 6.0,
            escalation_chain: vec![
                "telegram".into(),
                "whatsapp".into(),
                "webhook".into(),
                "email".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SloSnapshot {
    pub total_requests: u64,
    pub total_2xx: u64,
    pub total_4xx: u64,
    pub total_5xx: u64,
    pub target_slo_pct: f64,
    pub availability_pct: f64,
    pub error_rate_pct: f64,
    pub burn_rate: f64,
    pub budget_remaining_pct: f64,
    pub status: &'static str,
}

pub fn compute_slo_snapshot(
    total_reqs: u64,
    total_2xx: u64,
    total_4xx: u64,
    total_5xx: u64,
    target_slo_pct: f64,
    warn_br: f64,
    crit_br: f64,
) -> SloSnapshot {
    let target = target_slo_pct.clamp(90.0, 99.999);
    let error_budget = (100.0 - target) / 100.0;
    let error_rate = if total_reqs > 0 {
        (total_5xx as f64) / (total_reqs as f64)
    } else {
        0.0
    };
    let availability_pct = ((1.0 - error_rate) * 100.0).clamp(0.0, 100.0);
    let burn_rate = if error_budget > 0.0 {
        error_rate / error_budget
    } else {
        0.0
    };
    let budget_remaining_pct = ((1.0 - burn_rate) * 100.0).clamp(0.0, 100.0);
    let status = if burn_rate >= crit_br {
        "critical"
    } else if burn_rate >= warn_br {
        "warning"
    } else {
        "healthy"
    };

    SloSnapshot {
        total_requests: total_reqs,
        total_2xx,
        total_4xx,
        total_5xx,
        target_slo_pct: target,
        availability_pct,
        error_rate_pct: error_rate * 100.0,
        burn_rate,
        budget_remaining_pct,
        status,
    }
}

async fn load_otel_slo_config(db: &sqlx::SqlitePool) -> OtelSloConfig {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(OTEL_SLO_KEY)
            .fetch_optional(db)
            .await
            .unwrap_or(None);
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub async fn get_slo_status(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let cfg = load_otel_slo_config(&state.db).await;
    let snap = compute_slo_snapshot(
        metrics::HTTP_REQUESTS_TOTAL.load(Ordering::Relaxed),
        metrics::HTTP_2XX_TOTAL.load(Ordering::Relaxed),
        metrics::HTTP_4XX_TOTAL.load(Ordering::Relaxed),
        metrics::HTTP_5XX_TOTAL.load(Ordering::Relaxed),
        cfg.target_slo_pct,
        cfg.burn_rate_warning,
        cfg.burn_rate_critical,
    );
    Ok(ok(
        json!({
            "slo": snap,
            "escalationChain": cfg.escalation_chain,
            "otelEnabled": cfg.otel_enabled,
        }),
        "SLO burn-rate snapshot retrieved",
    ))
}

pub async fn get_otel_config(
    user: AuthUser,
    State(state): State<AppState>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let cfg = load_otel_slo_config(&state.db).await;
    Ok(ok(cfg, "OpenTelemetry & SLO configuration retrieved"))
}

pub async fn save_otel_config(
    user: AuthUser,
    State(state): State<AppState>,
    Json(body): Json<OtelSloConfig>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "manage")?;
    let endpoint = body.otlp_endpoint.trim().to_string();
    if !endpoint.is_empty()
        && !endpoint.starts_with("http://")
        && !endpoint.starts_with("https://")
    {
        return Err(AppError::BadRequest(
            "otlpEndpoint must start with http:// or https://".into(),
        ));
    }
    if !(0.0..=1.0).contains(&body.sample_ratio) {
        return Err(AppError::BadRequest(
            "sampleRatio must be between 0.0 and 1.0".into(),
        ));
    }

    let cfg = OtelSloConfig {
        otel_enabled: body.otel_enabled,
        otlp_endpoint: endpoint,
        service_name: body.service_name.trim().to_string(),
        sample_ratio: body.sample_ratio,
        target_slo_pct: body.target_slo_pct.clamp(90.0, 99.999),
        burn_rate_warning: body.burn_rate_warning.max(0.1),
        burn_rate_critical: body.burn_rate_critical.max(body.burn_rate_warning.max(0.1)),
        escalation_chain: body
            .escalation_chain
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
    };

    let payload = serde_json::to_string(&cfg)
        .map_err(|e| AppError::Internal(format!("Serialize failed: {e}")))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'observability', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(OTEL_SLO_KEY)
    .bind(&payload)
    .bind(&now)
    .execute(&state.db)
    .await?;

    Ok(ok(cfg, "OpenTelemetry & SLO configuration saved"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slo_snapshot_zero_errors_is_healthy() {
        let s = compute_slo_snapshot(1000, 990, 10, 0, 99.9, 2.0, 6.0);
        assert_eq!(s.status, "healthy");
        assert!((s.availability_pct - 100.0).abs() < 1e-6);
        assert_eq!(s.burn_rate, 0.0);
    }

    #[test]
    fn slo_snapshot_high_5xx_triggers_burn_rate_alert() {
        let s = compute_slo_snapshot(1000, 990, 0, 10, 99.9, 2.0, 6.0);
        assert_eq!(s.status, "critical");
        assert!(s.burn_rate > 6.0);
    }
}
