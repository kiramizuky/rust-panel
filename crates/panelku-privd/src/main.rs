//! PanelKu Privilege Separation Daemon (`panelku-privd`, Fase v8-4).
//!
//! Runs as `root` with a minimal attack surface: listens on a `0660` Unix
//! Domain Socket (`/run/panelku/privd.sock`), accepts only strongly-typed
//! `PrivdCommand` JSON-lines (no shell strings), validates every argument,
//! and executes allowlisted system binaries directly.

use std::path::Path;

use panelku_core::guard::run_safe_command;
use panelku_core::privd::{
    validate_config_filename, validate_ip_or_cidr, validate_nft_identifier,
    validate_service_name, validate_sysctl_key, PrivdCommand, PrivdRequest, PrivdResponse,
};

const MAX_CONFIG_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const MAX_LINE_BYTES: usize = 512 * 1024;

fn err_response(id: String, msg: impl Into<String>) -> PrivdResponse {
    let m = msg.into();
    PrivdResponse {
        id,
        ok: false,
        stdout: String::new(),
        stderr: m.clone(),
        exit_code: 1,
        error: Some(m),
    }
}

fn from_cmd_output(id: String, out: panelku_core::guard::CommandOutput) -> PrivdResponse {
    let error = if out.ok {
        None
    } else if !out.stderr.trim().is_empty() {
        Some(out.stderr.trim().to_string())
    } else {
        Some(format!("Command exited with code {}", out.exit_code))
    };
    PrivdResponse {
        id,
        ok: out.ok,
        stdout: out.stdout,
        stderr: out.stderr,
        exit_code: out.exit_code,
        error,
    }
}

pub async fn execute_command(req: PrivdRequest) -> PrivdResponse {
    let id = req.id;
    match req.command {
        PrivdCommand::Ping => PrivdResponse {
            id,
            ok: true,
            stdout: "pong".to_string(),
            stderr: String::new(),
            exit_code: 0,
            error: None,
        },
        PrivdCommand::Systemctl { action, service } => {
            let svc = match validate_service_name(&service) {
                Ok(s) => s,
                Err(e) => return err_response(id, e),
            };
            let out = run_safe_command("systemctl", &[action.as_str(), svc], 15_000).await;
            from_cmd_output(id, out)
        }
        PrivdCommand::NginxTest => {
            let out = run_safe_command("nginx", &["-t"], 10_000).await;
            from_cmd_output(id, out)
        }
        PrivdCommand::NginxReload => {
            let out = run_safe_command("systemctl", &["reload", "nginx"], 10_000).await;
            from_cmd_output(id, out)
        }
        PrivdCommand::NftablesAddIp { table, set, ip } => {
            let tbl = match validate_nft_identifier(&table) {
                Ok(v) => v,
                Err(e) => return err_response(id, e),
            };
            let set_name = match validate_nft_identifier(&set) {
                Ok(v) => v,
                Err(e) => return err_response(id, e),
            };
            let addr = match validate_ip_or_cidr(&ip) {
                Ok(v) => v,
                Err(e) => return err_response(id, e),
            };
            let elem = format!("{{ {addr} }}");
            let out =
                run_safe_command("nft", &["add", "element", "inet", tbl, set_name, &elem], 5_000)
                    .await;
            from_cmd_output(id, out)
        }
        PrivdCommand::NftablesDeleteIp { table, set, ip } => {
            let tbl = match validate_nft_identifier(&table) {
                Ok(v) => v,
                Err(e) => return err_response(id, e),
            };
            let set_name = match validate_nft_identifier(&set) {
                Ok(v) => v,
                Err(e) => return err_response(id, e),
            };
            let addr = match validate_ip_or_cidr(&ip) {
                Ok(v) => v,
                Err(e) => return err_response(id, e),
            };
            let elem = format!("{{ {addr} }}");
            let out = run_safe_command(
                "nft",
                &["delete", "element", "inet", tbl, set_name, &elem],
                5_000,
            )
            .await;
            from_cmd_output(id, out)
        }
        PrivdCommand::SysctlSet { key, value } => {
            let valid_key = match validate_sysctl_key(&key) {
                Ok(k) => k,
                Err(e) => return err_response(id, e),
            };
            let val = value.trim();
            if val.is_empty() || val.len() > 64 || val.contains('\n') || val.contains('\0') {
                return err_response(id, "Invalid sysctl value");
            }
            let assignment = format!("{valid_key}={val}");
            let out = run_safe_command("sysctl", &["-w", &assignment], 5_000).await;
            from_cmd_output(id, out)
        }
        PrivdCommand::CertbotRenew => {
            let out =
                run_safe_command("certbot", &["renew", "--non-interactive", "--quiet"], 60_000)
                    .await;
            from_cmd_output(id, out)
        }
        PrivdCommand::WriteManagedConfig {
            target,
            filename,
            content,
        } => {
            let safe_name = match validate_config_filename(&filename) {
                Ok(n) => n,
                Err(e) => return err_response(id, e),
            };
            if content.len() > MAX_CONFIG_BYTES {
                return err_response(id, "Config content exceeds 256 KB limit");
            }
            let base = Path::new(target.base_dir());
            if let Err(e) = tokio::fs::create_dir_all(base).await {
                return err_response(id, format!("Failed creating target dir: {e}"));
            }
            let dest = base.join(safe_name);
            let tmp = base.join(format!(".{safe_name}.panelku.tmp"));
            if let Err(e) = tokio::fs::write(&tmp, content.as_bytes()).await {
                return err_response(id, format!("Failed writing temp config: {e}"));
            }
            if let Err(e) = tokio::fs::rename(&tmp, &dest).await {
                let _ = tokio::fs::remove_file(&tmp).await;
                return err_response(id, format!("Failed finalizing config: {e}"));
            }
            PrivdResponse {
                id,
                ok: true,
                stdout: dest.to_string_lossy().into_owned(),
                stderr: String::new(),
                exit_code: 0,
                error: None,
            }
        }
    }
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "panelku_privd=info".into()),
        )
        .init();

    let socket_path = std::env::var("PANELKU_PRIVD_SOCKET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| panelku_core::privd::DEFAULT_PRIVD_SOCKET.to_string());
    let group_name = std::env::var("PANELKU_PRIVD_GROUP")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "panelku".to_string());

    let sock = Path::new(&socket_path);
    if let Some(parent) = sock.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    if sock.exists() {
        let _ = tokio::fs::remove_file(sock).await;
    }

    let listener = UnixListener::bind(sock)?;
    std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o660))?;
    if group_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        let _ = run_safe_command("chgrp", &[&group_name, &socket_path], 3000).await;
    }

    tracing::info!("panelku-privd listening on {socket_path} (group: {group_name}, mode: 0660)");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _addr)) => {
                        tokio::spawn(async move {
                            let (reader, mut writer) = stream.into_split();
                            let mut lines = BufReader::new(reader).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if line.len() > MAX_LINE_BYTES {
                                    let resp = err_response("oversize".into(), "Request line exceeds limit");
                                    if let Ok(mut out) = serde_json::to_string(&resp) {
                                        out.push('\n');
                                        let _ = writer.write_all(out.as_bytes()).await;
                                    }
                                    continue;
                                }
                                let resp = match serde_json::from_str::<PrivdRequest>(&line) {
                                    Ok(req) => {
                                        tracing::info!(id = %req.id, "Executing privd command");
                                        execute_command(req).await
                                    }
                                    Err(e) => err_response("invalid".into(), format!("Invalid JSON request: {e}")),
                                };
                                if let Ok(mut out) = serde_json::to_string(&resp) {
                                    out.push('\n');
                                    if writer.write_all(out.as_bytes()).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!("privd accept error: {e}");
                    }
                }
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("panelku-privd shutting down");
                break;
            }
        }
    }

    let _ = tokio::fs::remove_file(sock).await;
    Ok(())
}

#[cfg(not(unix))]
fn main() {
    eprintln!("panelku-privd requires Unix Domain Sockets (Linux/Unix).");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use panelku_core::privd::{ManagedConfigTarget, ServiceAction};

    #[tokio::test]
    async fn ping_succeeds() {
        let resp = execute_command(PrivdRequest {
            id: "1".into(),
            command: PrivdCommand::Ping,
        })
        .await;
        assert!(resp.ok);
        assert_eq!(resp.stdout, "pong");
    }

    #[tokio::test]
    async fn rejects_injection_in_systemctl() {
        let resp = execute_command(PrivdRequest {
            id: "2".into(),
            command: PrivdCommand::Systemctl {
                action: ServiceAction::Restart,
                service: "nginx;rm -rf /".into(),
            },
        })
        .await;
        assert!(!resp.ok);
    }

    #[tokio::test]
    async fn rejects_path_traversal_in_config_write() {
        let resp = execute_command(PrivdRequest {
            id: "3".into(),
            command: PrivdCommand::WriteManagedConfig {
                target: ManagedConfigTarget::NginxSite,
                filename: "../evil.conf".into(),
                content: "server {}".into(),
            },
        })
        .await;
        assert!(!resp.ok);
    }

    #[tokio::test]
    async fn rejects_disallowed_sysctl_key() {
        let resp = execute_command(PrivdRequest {
            id: "4".into(),
            command: PrivdCommand::SysctlSet {
                key: "kernel.core_pattern".into(),
                value: "|/bin/sh".into(),
            },
        })
        .await;
        assert!(!resp.ok);
    }
}
