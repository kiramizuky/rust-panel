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
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;
    Ok(DEFAULT_CLIENT.get_or_init(|| client))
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
}
