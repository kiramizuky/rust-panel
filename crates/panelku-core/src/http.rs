use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;

use reqwest::{Certificate, Client, Identity, Method};
use serde_json::Value;

static DEFAULT_CLIENT: OnceLock<Client> = OnceLock::new();

pub fn default_client() -> Result<&'static Client, String> {
    if let Some(c) = DEFAULT_CLIENT.get() {
        return Ok(c);
    }
    let client = Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;
    Ok(DEFAULT_CLIENT.get_or_init(|| client))
}

pub fn is_private_or_reserved_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
                || oct[0] == 0
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_reserved_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
        }
    }
}

pub async fn validate_public_url(url: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Invalid URL".into());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| "Malformed URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Only http:// and https:// URLs are allowed".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL must contain a valid host".to_string())?;
    let host_lower = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "metadata.google.internal"
        || host_lower == "metadata.goog"
    {
        return Err("Target host is blocked for security reasons".into());
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host_lower.as_str(), port))
        .await
        .map_err(|e| format!("DNS resolution failed for '{host_lower}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("Host did not resolve to any IP address".into());
    }
    for addr in &addrs {
        if is_private_or_reserved_ip(addr.ip()) {
            return Err(format!(
                "Target IP {} is private or reserved and blocked for security reasons",
                addr.ip()
            ));
        }
    }
    Ok(addrs)
}

fn parse_method(method: &str) -> Result<Method, String> {
    Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|e| format!("Invalid HTTP method '{method}': {e}"))
}

async fn send_with_client(
    client: &Client,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    payload: Option<&Value>,
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    let m = parse_method(method)?;
    let mut req = client
        .request(m, url)
        .timeout(Duration::from_secs(timeout_secs.max(1)));
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(body) = payload {
        req = req.json(body);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("HTTP request failed: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading HTTP response body: {e}"))?;
    Ok((status, text))
}

pub async fn request_json(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    payload: Option<&Value>,
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    let client = default_client()?;
    send_with_client(client, method, url, headers, payload, timeout_secs).await
}

pub async fn post_json(url: &str, payload: &Value, timeout_secs: u64) -> Result<(), String> {
    let (status, body) = request_json("POST", url, &[], Some(payload), timeout_secs).await?;
    if !(200..300).contains(&status) {
        let preview: String = body.chars().take(240).collect();
        return Err(format!("HTTP {status}: {preview}"));
    }
    Ok(())
}

pub async fn post_text(
    url: &str,
    content_type: &str,
    body: String,
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    let client = default_client()?;
    let resp = client
        .post(url)
        .header("Content-Type", content_type)
        .body(body)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .send()
        .await
        .map_err(|e| format!("HTTP request failed: {e}"))?;
    let status = resp.status().as_u16();
    let text = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading HTTP response body: {e}"))?;
    Ok((status, text))
}

pub async fn probe_url(
    method: &str,
    url: &str,
    timeout_secs: u64,
) -> Result<(u16, std::collections::HashMap<String, String>), String> {
    let client = default_client()?;
    let m = parse_method(method)?;
    let resp = client
        .request(m, url)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .send()
        .await
        .map_err(|e| format!("HTTP probe failed: {e}"))?;
    let status = resp.status().as_u16();
    let mut headers_map = std::collections::HashMap::new();
    for (k, v) in resp.headers().iter() {
        if let Ok(val) = v.to_str() {
            headers_map.insert(k.as_str().to_ascii_lowercase(), val.to_string());
        }
    }
    Ok((status, headers_map))
}

pub async fn download_to_file(
    url: &str,
    dest: &Path,
    max_bytes: u64,
    timeout_secs: u64,
) -> Result<u64, String> {
    let addrs = validate_public_url(url).await?;
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| "Malformed URL".to_string())?;
    let mut builder = Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10));
    if let Some(host) = parsed.host_str() {
        let host_clean = host.trim_matches(['[', ']']);
        builder = builder.resolve_to_addrs(host_clean, &addrs);
    }
    let client = builder
        .build()
        .map_err(|e| format!("Failed building pinned HTTP client: {e}"))?;
    let mut resp = client
        .get(url)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .send()
        .await
        .map_err(|e| format!("HTTP download failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("Remote server returned HTTP {}", status.as_u16()));
    }
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes {
            return Err(format!("Remote file exceeds max allowed size ({max_bytes} bytes)"));
        }
    }
    let mut file = tokio::fs::File::create(dest)
        .await
        .map_err(|e| format!("Failed creating destination file: {e}"))?;
    use tokio::io::AsyncWriteExt;
    let mut total: u64 = 0;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                total = total.saturating_add(chunk.len() as u64);
                if total > max_bytes {
                    drop(file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err(format!("Remote file exceeds max allowed size ({max_bytes} bytes)"));
                }
                if let Err(e) = file.write_all(&chunk).await {
                    drop(file);
                    let _ = tokio::fs::remove_file(dest).await;
                    return Err(format!("Failed writing downloaded file: {e}"));
                }
            }
            Ok(None) => break,
            Err(e) => {
                drop(file);
                let _ = tokio::fs::remove_file(dest).await;
                return Err(format!("Download interrupted: {e}"));
            }
        }
    }
    file.flush()
        .await
        .map_err(|e| format!("Failed flushing downloaded file: {e}"))?;
    Ok(total)
}

#[allow(clippy::too_many_arguments)]
pub async fn request_json_mtls(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    payload: Option<&Value>,
    ca_crt: &Path,
    client_crt: &Path,
    client_key: &Path,
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    let ca_pem = tokio::fs::read(ca_crt)
        .await
        .map_err(|e| format!("Failed reading CA cert: {e}"))?;
    let cert_pem = tokio::fs::read(client_crt)
        .await
        .map_err(|e| format!("Failed reading client cert: {e}"))?;
    let key_pem = tokio::fs::read(client_key)
        .await
        .map_err(|e| format!("Failed reading client key: {e}"))?;

    let ca = Certificate::from_pem(&ca_pem).map_err(|e| format!("Invalid CA PEM: {e}"))?;
    let mut combined = cert_pem;
    if !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    combined.extend_from_slice(&key_pem);
    let identity =
        Identity::from_pem(&combined).map_err(|e| format!("Invalid client mTLS PEM: {e}"))?;

    let client = Client::builder()
        .use_rustls_tls()
        .add_root_certificate(ca)
        .identity(identity)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .build()
        .map_err(|e| format!("Failed building mTLS client: {e}"))?;

    send_with_client(&client, method, url, headers, payload, timeout_secs).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_methods_and_inits_client() {
        assert_eq!(parse_method("get").unwrap(), Method::GET);
        assert_eq!(parse_method("POST").unwrap(), Method::POST);
        assert!(parse_method("INVALID METHOD").is_err());
        assert!(default_client().is_ok());
    }

    #[test]
    fn private_and_reserved_ip_detection() {
        let blocked = [
            "127.0.0.1",
            "::1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "fe80::1",
            "100.64.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "fc00::1",
        ];
        for raw in blocked {
            let ip: std::net::IpAddr = raw.parse().expect("valid ip");
            assert!(is_private_or_reserved_ip(ip), "expected {raw} to be blocked");
        }

        let public = ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"];
        for raw in public {
            let ip: std::net::IpAddr = raw.parse().expect("valid ip");
            assert!(
                !is_private_or_reserved_ip(ip),
                "expected {raw} to be allowed"
            );
        }
    }

    #[tokio::test]
    async fn validate_public_url_rejects_unsafe_targets() {
        let bad_urls = [
            "",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "http://localhost:8080",
            "http://metadata.google.internal/computeMetadata/v1/",
            "not a url",
        ];
        for url in bad_urls {
            assert!(
                validate_public_url(url).await.is_err(),
                "expected URL to be rejected: {url}"
            );
        }
    }
}
