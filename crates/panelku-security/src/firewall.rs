use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
pub struct FirewallRuleBody {
    pub backend: Option<String>,
    pub action: String,
    pub direction: Option<String>,
    pub port: u16,
    pub protocol: Option<String>,
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "read")?;

    let ufw = run_safe_command("ufw", &["status", "numbered"], 5000).await;
    let nft = run_safe_command("nft", &["list", "ruleset"], 5000).await;

    Ok(ok(
        json!({
            "ufw": {
                "installed": ufw.ok || !ufw.stdout.is_empty(),
                "active": ufw.stdout.contains("Status: active"),
                "output": ufw.stdout,
            },
            "nftables": {
                "installed": nft.ok,
                "ruleset": nft.stdout,
            }
        }),
        "Status firewall berhasil diambil",
    ))
}

pub async fn add_rule(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
    Json(body): Json<FirewallRuleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "manage")?;

    let backend = body.backend.as_deref().unwrap_or("ufw");
    let action = body.action.to_lowercase();
    let direction = body.direction.as_deref().unwrap_or("in").to_lowercase();
    let proto = body.protocol.as_deref().unwrap_or("tcp").to_lowercase();

    if !matches!(action.as_str(), "allow" | "deny" | "reject") {
        return Err(AppError::BadRequest("Aksi firewall tidak valid".into()));
    }
    if !matches!(direction.as_str(), "in" | "out") {
        return Err(AppError::BadRequest("Arah aturan firewall harus in/out".into()));
    }
    if !matches!(proto.as_str(), "tcp" | "udp") {
        return Err(AppError::BadRequest("Protokol harus tcp atau udp".into()));
    }
    if body.port == 0 {
        return Err(AppError::BadRequest("Nomor port tidak valid".into()));
    }

    let out = if backend == "nftables" {
        let chain = if direction == "out" { "output" } else { "input" };
        let verdict = if action == "allow" { "accept" } else { "drop" };
        let port_str = body.port.to_string();
        run_safe_command(
            "nft",
            &["add", "rule", "inet", "filter", chain, &proto, "dport", &port_str, verdict],
            5000,
        )
        .await
    } else {
        let port_proto = format!("{}/{}", body.port, proto);
        run_safe_command("ufw", &[&action, &direction, &port_proto], 5000).await
    };

    if !out.ok {
        return Err(AppError::Internal(format!(
            "Gagal menambahkan aturan firewall: {}",
            out.stderr
        )));
    }

    Ok(ok(
        json!({
            "backend": backend,
            "action": action,
            "direction": direction,
            "port": body.port,
            "protocol": proto,
        }),
        "Aturan firewall berhasil ditambahkan",
    ))
}
