//! Privilege Separation Daemon (`panelku-privd`) typed RPC protocol & client (Fase v8-4).
//!
//! `panelku-server` can run as an unprivileged `panelku` user inside a strict
//! systemd sandbox while delegating root-only operations (systemctl, nftables,
//! nginx reload, sysctl, certbot, managed config writes) to `panelku-privd`
//! over a `0660 root:panelku` Unix Domain Socket using JSON-lines.
//!
//! Zero free-form shell strings are allowed across this boundary.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::AppError;

pub const DEFAULT_PRIVD_SOCKET: &str = "/run/panelku/privd.sock";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
    IsActive,
}

impl ServiceAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::IsActive => "is-active",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManagedConfigTarget {
    NginxSite,
    CaddySite,
    Fail2banJail,
    SysctlConf,
}

impl ManagedConfigTarget {
    pub fn base_dir(&self) -> &'static str {
        match self {
            Self::NginxSite => "/etc/nginx/sites-available",
            Self::CaddySite => "/etc/caddy/sites-enabled",
            Self::Fail2banJail => "/etc/fail2ban/jail.d",
            Self::SysctlConf => "/etc/sysctl.d",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PrivdCommand {
    Ping,
    Systemctl {
        action: ServiceAction,
        service: String,
    },
    NginxTest,
    NginxReload,
    NftablesAddIp {
        table: String,
        set: String,
        ip: String,
    },
    NftablesDeleteIp {
        table: String,
        set: String,
        ip: String,
    },
    SysctlSet {
        key: String,
        value: String,
    },
    CertbotRenew,
    WriteManagedConfig {
        target: ManagedConfigTarget,
        filename: String,
        content: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivdRequest {
    pub id: String,
    pub command: PrivdCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivdResponse {
    pub id: String,
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Validate a systemd unit name (no flags, no shell metacharacters, no path separators).
pub fn validate_service_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err("Service name must be 1..=96 characters".into());
    }
    if trimmed.starts_with('-') {
        return Err("Service name must not start with '-'".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
    {
        return Err("Service name contains disallowed characters".into());
    }
    Ok(trimmed)
}

/// Validate an nftables table or set identifier.
pub fn validate_nft_identifier(ident: &str) -> Result<&str, String> {
    let trimmed = ident.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("nftables identifier must be 1..=64 characters".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err("nftables identifier must be ASCII alphanumeric or '_'".into());
    }
    Ok(trimmed)
}

/// Validate an IPv4/IPv6 address or CIDR block.
pub fn validate_ip_or_cidr(raw: &str) -> Result<&str, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Invalid IP/CIDR length".into());
    }
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let addr: IpAddr = ip_part.parse().map_err(|_| "Invalid IP address".to_string())?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| "Invalid CIDR prefix".to_string())?;
        let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(format!("CIDR prefix must be <= {max_prefix}"));
        }
        return Ok(trimmed);
    }
    trimmed
        .parse::<IpAddr>()
        .map_err(|_| "Invalid IP address".to_string())?;
    Ok(trimmed)
}

/// Validate a sysctl key against an explicit allowlist of safe prefixes/keys.
pub fn validate_sysctl_key(key: &str) -> Result<&str, String> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 96 {
        return Err("Invalid sysctl key length".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("sysctl key contains disallowed characters".into());
    }
    let allowed = trimmed.starts_with("net.ipv4.")
        || trimmed.starts_with("net.ipv6.")
        || trimmed.starts_with("net.core.")
        || trimmed.starts_with("vm.")
        || trimmed.starts_with("fs.")
        || trimmed == "kernel.kptr_restrict"
        || trimmed == "kernel.dmesg_restrict";
    if !allowed {
        return Err(format!("sysctl key '{trimmed}' is not in privd allowlist"));
    }
    Ok(trimmed)
}

/// Validate a managed config filename (prevents path traversal and hidden files).
pub fn validate_config_filename(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Config filename must be 1..=128 characters".into());
    }
    if trimmed.starts_with('.') || trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err("Config filename must not contain path traversal or start with '.'".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err("Config filename contains disallowed characters".into());
    }
    Ok(trimmed)
}

/// Client used by `panelku-server` to send typed commands to `panelku-privd`.
#[derive(Debug, Clone)]
pub struct PrivdClient {
    socket_path: PathBuf,
}

impl PrivdClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    pub fn from_env() -> Self {
        let path = std::env::var("PANELKU_PRIVD_SOCKET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_PRIVD_SOCKET.to_string());
        Self::new(path)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn is_available(&self) -> bool {
        self.socket_path.exists()
    }

    #[cfg(unix)]
    pub async fn send(
        &self,
        command: PrivdCommand,
        timeout_ms: u64,
    ) -> Result<PrivdResponse, AppError> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::UnixStream;

        let req = PrivdRequest {
            id: uuid::Uuid::new_v4().to_string(),
            command,
        };
        let mut line = serde_json::to_string(&req)
            .map_err(|e| AppError::Internal(format!("privd encode error: {e}")))?;
        line.push('\n');

        let socket_path = self.socket_path.clone();
        let fut = async move {
            let stream = UnixStream::connect(&socket_path)
                .await
                .map_err(|e| AppError::Internal(format!("privd connect failed: {e}")))?;
            let (reader, mut writer) = stream.into_split();
            writer
                .write_all(line.as_bytes())
                .await
                .map_err(|e| AppError::Internal(format!("privd write failed: {e}")))?;
            writer
                .flush()
                .await
                .map_err(|e| AppError::Internal(format!("privd flush failed: {e}")))?;

            let mut buf_reader = BufReader::new(reader);
            let mut resp_line = String::new();
            let n = buf_reader
                .read_line(&mut resp_line)
                .await
                .map_err(|e| AppError::Internal(format!("privd read failed: {e}")))?;
            if n == 0 {
                return Err(AppError::Internal("privd closed connection unexpectedly".into()));
            }
            serde_json::from_str::<PrivdResponse>(&resp_line)
                .map_err(|e| AppError::Internal(format!("privd decode error: {e}")))
        };

        tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), fut)
            .await
            .map_err(|_| AppError::Internal(format!("privd request timed out after {timeout_ms}ms")))?
    }

    #[cfg(not(unix))]
    pub async fn send(
        &self,
        _command: PrivdCommand,
        _timeout_ms: u64,
    ) -> Result<PrivdResponse, AppError> {
        Err(AppError::BadRequest(
            "panelku-privd Unix domain socket is only supported on Unix/Linux hosts".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_validation() {
        assert!(validate_service_name("nginx").is_ok());
        assert!(validate_service_name("php8.3-fpm.service").is_ok());
        assert!(validate_service_name("postgresql@16-main").is_ok());
        assert!(validate_service_name("-rf").is_err());
        assert!(validate_service_name("nginx;id").is_err());
        assert!(validate_service_name("../nginx").is_err());
        assert!(validate_service_name("").is_err());
    }

    #[test]
    fn nft_identifier_validation() {
        assert!(validate_nft_identifier("panelku_waf").is_ok());
        assert!(validate_nft_identifier("blocked_v4").is_ok());
        assert!(validate_nft_identifier("bad-name").is_err());
        assert!(validate_nft_identifier("a;b").is_err());
    }

    #[test]
    fn ip_and_cidr_validation() {
        assert!(validate_ip_or_cidr("203.0.113.10").is_ok());
        assert!(validate_ip_or_cidr("203.0.113.0/24").is_ok());
        assert!(validate_ip_or_cidr("2001:db8::1").is_ok());
        assert!(validate_ip_or_cidr("2001:db8::/32").is_ok());
        assert!(validate_ip_or_cidr("203.0.113.0/33").is_err());
        assert!(validate_ip_or_cidr("not-an-ip").is_err());
    }

    #[test]
    fn sysctl_key_validation() {
        assert!(validate_sysctl_key("net.ipv4.tcp_syncookies").is_ok());
        assert!(validate_sysctl_key("net.core.somaxconn").is_ok());
        assert!(validate_sysctl_key("kernel.kptr_restrict").is_ok());
        assert!(validate_sysctl_key("kernel.core_pattern").is_err());
        assert!(validate_sysctl_key("net.ipv4.ip_forward;id").is_err());
    }

    #[test]
    fn config_filename_validation() {
        assert!(validate_config_filename("example.com.conf").is_ok());
        assert!(validate_config_filename("99-panelku.conf").is_ok());
        assert!(validate_config_filename(".hidden").is_err());
        assert!(validate_config_filename("../passwd").is_err());
        assert!(validate_config_filename("sub/file.conf").is_err());
    }
}
