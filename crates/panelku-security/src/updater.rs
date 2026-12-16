use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct RunUpdateBody {
    pub target: Option<String>,
}

pub async fn check_updates(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "read")?;

    let apt_check = run_safe_command("apt", &["list", "--upgradable"], 8000).await;
    let upgradable_count = if apt_check.ok {
        apt_check
            .stdout
            .lines()
            .filter(|l| l.contains("[upgradable"))
            .count()
    } else {
        0
    };

    Ok(ok(
        json!({
            "panelVersion": env!("CARGO_PKG_VERSION"),
            "engine": "rust-axum",
            "osUpgradableCount": upgradable_count,
        }),
        "Pemeriksaan pembaruan selesai",
    ))
}

pub async fn run_update(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<RunUpdateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("updater", "manage")?;

    let guard = ctx
        .locks
        .try_acquire_owned("system_updater")
        .map_err(AppError::Conflict)?;

    let target = body.target.unwrap_or_else(|| "os".into());
    if target != "os" {
        return Err(AppError::BadRequest(
            "Target pembaruan saat ini hanya mendukung 'os'".into(),
        ));
    }

    let process_id = ctx
        .processes
        .spawn_command(
            "OS Security Upgrade",
            "bash",
            vec![
                "-c".into(),
                "DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y".into(),
            ],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({ "processId": process_id, "target": target }),
        "Proses pembaruan sistem dimulai",
    ))
}
