use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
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
    pub port: Value,
    pub protocol: Option<String>,
}

fn parse_port(val: &Value) -> Result<u16, AppError> {
    if let Some(n) = val.as_u64() {
        if (1..=65535).contains(&n) {
            return Ok(n as u16);
        }
    } else if let Some(s) = val.as_str() {
        if let Ok(n) = s.trim().parse::<u16>() {
            if n > 0 {
                return Ok(n);
            }
        }
    }
    Err(AppError::BadRequest("Nomor port tidak valid".into()))
}

async fn detect_backend() -> &'static str {
    let has_ufw = run_safe_command("which", &["ufw"], 1500).await.ok;
    let has_fwcmd = run_safe_command("which", &["firewall-cmd"], 1500).await.ok;
    let has_nft = run_safe_command("which", &["nft"], 1500).await.ok;

    if has_fwcmd {
        let state = run_safe_command("firewall-cmd", &["--state"], 2000).await;
        if state.ok || !has_ufw {
            return "firewalld";
        }
    }
    if has_ufw {
        return "ufw";
    }
    if has_nft {
        return "nftables";
    }
    "ufw"
}

fn parse_ufw_rules(stdout: &str) -> Vec<Value> {
    let mut rules = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('[') {
            continue;
        }
        let Some(close_idx) = trimmed.find(']') else {
            continue;
        };
        let id = trimmed[1..close_idx].trim().to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let rest = trimmed[close_idx + 1..].trim();
        let tokens: Vec<&str> = rest.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let to = tokens[0].to_string();
        let mut action = "ALLOW".to_string();
        let mut direction = "IN".to_string();
        let mut action_idx = None;
        for (idx, tok) in tokens.iter().enumerate() {
            let up = tok.to_uppercase();
            if matches!(up.as_str(), "ALLOW" | "DENY" | "REJECT" | "LIMIT") {
                action = up;
                action_idx = Some(idx);
                if let Some(next_tok) = tokens.get(idx + 1) {
                    let next_up = next_tok.to_uppercase();
                    if matches!(next_up.as_str(), "IN" | "OUT" | "FWD") {
                        direction = next_up;
                    }
                }
                break;
            }
        }
        let from = match action_idx {
            Some(idx) => {
                let start = if tokens
                    .get(idx + 1)
                    .is_some_and(|t| matches!(t.to_uppercase().as_str(), "IN" | "OUT" | "FWD"))
                {
                    idx + 2
                } else {
                    idx + 1
                };
                if start < tokens.len() {
                    tokens[start..].join(" ")
                } else {
                    "Anywhere".into()
                }
            }
            None => "Anywhere".into(),
        };
        rules.push(json!({
            "id": id,
            "to": to,
            "action": action,
            "direction": direction,
            "from": from,
        }));
    }
    rules
}

fn parse_firewalld_rules(ports_out: &str, services_out: &str, rich_out: &str) -> Vec<Value> {
    let mut rules = Vec::new();
    for p in ports_out.split_whitespace() {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        rules.push(json!({
            "id": p.replace('/', "-"),
            "to": p,
            "action": "ALLOW",
            "direction": "IN",
            "from": "Anywhere",
        }));
    }
    for svc in services_out.split_whitespace() {
        let svc = svc.trim();
        if svc.is_empty() {
            continue;
        }
        rules.push(json!({
            "id": format!("svc-{svc}"),
            "to": format!("service:{svc}"),
            "action": "ALLOW",
            "direction": "IN",
            "from": "Anywhere",
        }));
    }
    for (idx, line) in rich_out.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let action = if trimmed.contains("drop") || trimmed.contains("reject") {
            "DENY"
        } else {
            "ALLOW"
        };
        rules.push(json!({
            "id": format!("rich-{}", idx + 1),
            "to": trimmed,
            "action": action,
            "direction": "IN",
            "from": "Anywhere",
        }));
    }
    rules
}

fn parse_nft_rules(stdout: &str) -> Vec<Value> {
    let mut rules = Vec::new();
    let mut current_chain = "IN".to_string();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("chain ") {
            let lower = trimmed.to_lowercase();
            current_chain = if lower.contains("output") {
                "OUT".into()
            } else {
                "IN".into()
            };
            continue;
        }
        if let Some((_, handle_part)) = trimmed.rsplit_once("# handle ") {
            let handle = handle_part.trim();
            if handle.is_empty() || !handle.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if !trimmed.contains("dport") && !trimmed.contains("accept") && !trimmed.contains("drop") && !trimmed.contains("reject") {
                continue;
            }
            let action = if trimmed.contains("drop") || trimmed.contains("reject") {
                "DENY"
            } else {
                "ALLOW"
            };
            let to = trimmed
                .split("# handle")
                .next()
                .unwrap_or(trimmed)
                .trim()
                .to_string();
            rules.push(json!({
                "id": format!("nft-{handle}"),
                "to": to,
                "action": action,
                "direction": current_chain,
                "from": "Anywhere",
            }));
        }
    }
    rules
}

pub async fn get_status(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "read")?;

    let ufw = run_safe_command("ufw", &["status", "numbered"], 5000).await;
    let fw_state = run_safe_command("firewall-cmd", &["--state"], 3000).await;
    let nft = run_safe_command("nft", &["-a", "list", "ruleset"], 5000).await;

    let fw_installed = run_safe_command("which", &["firewall-cmd"], 1500).await.ok;
    let fw_active = fw_state.ok && fw_state.stdout.trim() == "running";
    let ufw_installed = ufw.ok || !ufw.stdout.is_empty();
    let ufw_active = ufw.stdout.contains("Status: active");

    let backend = detect_backend().await;
    let (is_active, rules) = match backend {
        "firewalld" => {
            let ports = run_safe_command("firewall-cmd", &["--list-ports"], 3000).await;
            let services = run_safe_command("firewall-cmd", &["--list-services"], 3000).await;
            let rich = run_safe_command("firewall-cmd", &["--list-rich-rules"], 3000).await;
            (
                fw_active,
                parse_firewalld_rules(&ports.stdout, &services.stdout, &rich.stdout),
            )
        }
        "nftables" => {
            let (_, nft_svc_active, _) =
                panelku_core::distro::service_is_active("nftables").await;
            let has_rules = !nft.stdout.trim().is_empty();
            (nft_svc_active || has_rules, parse_nft_rules(&nft.stdout))
        }
        _ => (ufw_active, parse_ufw_rules(&ufw.stdout)),
    };

    Ok(ok(
        json!({
            "backend": backend,
            "isActive": is_active,
            "rules": rules,
            "ufw": {
                "installed": ufw_installed,
                "active": ufw_active,
                "output": ufw.stdout,
            },
            "firewalld": {
                "installed": fw_installed,
                "active": fw_active,
                "state": fw_state.stdout.trim(),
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

    let port = parse_port(&body.port)?;
    let detected = detect_backend().await;
    let backend = body
        .backend
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(detected);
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

    let out = match backend {
        "firewalld" => {
            let perm_res = if action == "allow" {
                let port_proto = format!("{port}/{proto}");
                run_safe_command(
                    "firewall-cmd",
                    &["--permanent", &format!("--add-port={port_proto}")],
                    5000,
                )
                .await
            } else {
                let verdict = if action == "reject" { "reject" } else { "drop" };
                let rich = format!(
                    "rule family=\"ipv4\" port port=\"{port}\" protocol=\"{proto}\" {verdict}"
                );
                run_safe_command(
                    "firewall-cmd",
                    &["--permanent", &format!("--add-rich-rule={rich}")],
                    5000,
                )
                .await
            };
            if perm_res.ok {
                let _ = run_safe_command("firewall-cmd", &["--reload"], 5000).await;
            }
            perm_res
        }
        "nftables" => {
            let _ = run_safe_command("nft", &["add", "table", "inet", "filter"], 3000).await;
            let _ = run_safe_command(
                "nft",
                &[
                    "add",
                    "chain",
                    "inet",
                    "filter",
                    "input",
                    "{ type filter hook input priority 0 ; policy accept ; }",
                ],
                3000,
            )
            .await;
            let _ = run_safe_command(
                "nft",
                &[
                    "add",
                    "chain",
                    "inet",
                    "filter",
                    "output",
                    "{ type filter hook output priority 0 ; policy accept ; }",
                ],
                3000,
            )
            .await;
            let chain = if direction == "out" { "output" } else { "input" };
            let verdict = if action == "allow" { "accept" } else { "drop" };
            let port_str = port.to_string();
            run_safe_command(
                "nft",
                &["add", "rule", "inet", "filter", chain, &proto, "dport", &port_str, verdict],
                5000,
            )
            .await
        }
        _ => {
            let port_proto = format!("{port}/{proto}");
            run_safe_command("ufw", &[&action, &direction, &port_proto], 5000).await
        }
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
            "port": port,
            "protocol": proto,
        }),
        "Aturan firewall berhasil ditambahkan",
    ))
}

#[derive(Deserialize)]
pub struct ToggleFirewallBody {
    pub enable: Option<bool>,
    pub backend: Option<String>,
}

pub async fn toggle_firewall(
    user: AuthUser,
    Json(body): Json<ToggleFirewallBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "manage")?;
    let enable = body.enable.unwrap_or(true);
    let detected = detect_backend().await;
    let backend = body
        .backend
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(detected);

    let out = match backend {
        "firewalld" => {
            panelku_core::distro::service_control(
                "firewalld",
                if enable { "start" } else { "stop" },
            )
            .await
        }
        "nftables" => {
            panelku_core::distro::service_control(
                "nftables",
                if enable { "start" } else { "stop" },
            )
            .await
        }
        _ => {
            if enable {
                run_safe_command("ufw", &["--force", "enable"], 5000).await
            } else {
                run_safe_command("ufw", &["disable"], 5000).await
            }
        }
    };
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(
        json!({ "enabled": enable, "backend": backend }),
        "Status firewall diperbarui",
    ))
}

pub async fn delete_rule(
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("firewall", "manage")?;
    let raw = id.trim();
    if raw.is_empty() {
        return Err(AppError::BadRequest("Invalid rule identifier".into()));
    }

    let out = if let Some(handle) = raw.strip_prefix("nft-") {
        if !handle.chars().all(|c| c.is_ascii_digit()) {
            return Err(AppError::BadRequest("Invalid nftables handle".into()));
        }
        let mut res = run_safe_command(
            "nft",
            &["delete", "rule", "inet", "filter", "input", "handle", handle],
            5000,
        )
        .await;
        if !res.ok {
            res = run_safe_command(
                "nft",
                &["delete", "rule", "inet", "filter", "output", "handle", handle],
                5000,
            )
            .await;
        }
        res
    } else if let Some(svc) = raw.strip_prefix("svc-") {
        if !svc
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(AppError::BadRequest("Invalid service rule".into()));
        }
        let res = run_safe_command(
            "firewall-cmd",
            &["--permanent", &format!("--remove-service={svc}")],
            5000,
        )
        .await;
        if res.ok {
            let _ = run_safe_command("firewall-cmd", &["--reload"], 5000).await;
        }
        res
    } else if raw.contains('-') && (raw.ends_with("-tcp") || raw.ends_with("-udp")) {
        let port_proto = raw.replacen('-', "/", 1);
        let res = run_safe_command(
            "firewall-cmd",
            &["--permanent", &format!("--remove-port={port_proto}")],
            5000,
        )
        .await;
        if res.ok {
            let _ = run_safe_command("firewall-cmd", &["--reload"], 5000).await;
        }
        res
    } else if detect_backend().await == "nftables" && raw.chars().all(|c| c.is_ascii_digit()) {
        run_safe_command(
            "nft",
            &["delete", "rule", "inet", "filter", "input", "handle", raw],
            5000,
        )
        .await
    } else {
        let num: u32 = raw
            .parse()
            .map_err(|_| AppError::BadRequest("Invalid rule number".into()))?;
        run_safe_command("ufw", &["--force", "delete", &num.to_string()], 5000).await
    };

    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "deleted": raw }), "Aturan firewall dihapus"))
}

pub(crate) async fn block_ip_in_firewall(ip: &str) -> Result<String, String> {
    let clean = ip.trim();
    if clean.is_empty() || clean.contains(char::is_whitespace) {
        return Err("Alamat IP/CIDR tidak valid".into());
    }
    let is_ipv6 = if let Some((host, prefix)) = clean.split_once('/') {
        let addr: std::net::IpAddr = host
            .parse()
            .map_err(|_| format!("Alamat IP tidak valid: {clean}"))?;
        let bits: u8 = prefix
            .parse()
            .map_err(|_| format!("Prefix CIDR tidak valid: {clean}"))?;
        let max_bits = if addr.is_ipv6() { 128 } else { 32 };
        if bits > max_bits {
            return Err(format!("Prefix CIDR di luar jangkauan: {clean}"));
        }
        addr.is_ipv6()
    } else {
        let addr: std::net::IpAddr = clean
            .parse()
            .map_err(|_| format!("Alamat IP tidak valid: {clean}"))?;
        addr.is_ipv6()
    };

    let backend = detect_backend().await;
    let out = match backend {
        "firewalld" => {
            let family = if is_ipv6 { "ipv6" } else { "ipv4" };
            let rich = format!("rule family='{family}' source address='{clean}' drop");
            let res = run_safe_command(
                "firewall-cmd",
                &["--permanent", &format!("--add-rich-rule={rich}")],
                5000,
            )
            .await;
            if res.ok {
                let _ = run_safe_command("firewall-cmd", &["--reload"], 5000).await;
            }
            res
        }
        "nftables" => {
            let proto = if is_ipv6 { "ip6" } else { "ip" };
            let _ = run_safe_command("nft", &["add", "table", "inet", "filter"], 3000).await;
            run_safe_command(
                "nft",
                &[
                    "insert",
                    "rule",
                    "inet",
                    "filter",
                    "input",
                    proto,
                    "saddr",
                    clean,
                    "drop",
                ],
                5000,
            )
            .await
        }
        _ => {
            run_safe_command(
                "ufw",
                &["insert", "1", "deny", "from", clean, "to", "any"],
                5000,
            )
            .await
        }
    };

    if out.ok {
        Ok(backend.to_string())
    } else {
        let msg = if out.stderr.trim().is_empty() {
            out.stdout.trim().to_string()
        } else {
            out.stderr.trim().to_string()
        };
        Err(msg)
    }
}
