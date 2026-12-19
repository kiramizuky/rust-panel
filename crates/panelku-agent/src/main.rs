use std::env;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, Result};
use reqwest::{Certificate, Client, Identity};
use serde_json::json;
use sysinfo::{Disks, System};

fn print_usage() {
    println!(
        "PanelKu Cluster Agent Daemon (v{})

ENV / FLAGS:
  --url <URL>          Controller URL (env: PANELKU_CONTROLLER_URL)
  --node-id <ID>       Registered node ID (env: PANELKU_NODE_ID)
  --api-key <KEY>      Node API key (env: PANELKU_NODE_API_KEY)
  --interval <SECS>    Heartbeat interval seconds (env: PANELKU_HEARTBEAT_INTERVAL, default: 30)
  --ca-cert <PATH>     Optional mTLS CA cert (env: PANELKU_CA_CERT)
  --client-cert <PATH> Optional mTLS client cert (env: PANELKU_CLIENT_CERT)
  --client-key <PATH>  Optional mTLS client key (env: PANELKU_CLIENT_KEY)
  --security-sync      Stream auth log telemetry & pull fleet mesh bans (env: PANELKU_SECURITY_SYNC=1)",
        env!("CARGO_PKG_VERSION")
    );
}

fn build_http_client(
    ca_cert: Option<&PathBuf>,
    client_cert: Option<&PathBuf>,
    client_key: Option<&PathBuf>,
) -> Result<Client> {
    let mut builder = Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(10));

    if let Some(ca_path) = ca_cert {
        let ca_pem = std::fs::read(ca_path)?;
        let ca = Certificate::from_pem(&ca_pem)?;
        builder = builder.add_root_certificate(ca);
    }

    if let (Some(cert_path), Some(key_path)) = (client_cert, client_key) {
        let mut combined = std::fs::read(cert_path)?;
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
        let key_pem = std::fs::read(key_path)?;
        combined.extend_from_slice(&key_pem);
        let identity = Identity::from_pem(&combined)?;
        builder = builder.identity(identity);
    }

    Ok(builder.build()?)
}

fn collect_host_metrics() -> serde_json::Value {
    let mut sys = System::new_all();
    std::thread::sleep(Duration::from_millis(200));
    sys.refresh_cpu_all();
    sys.refresh_memory();

    let cpu = (sys.global_cpu_usage() as f64 * 10.0).round() / 10.0;
    let mem_used = sys.used_memory();
    let mem_total = sys.total_memory().max(1);
    let mem_pct = ((mem_used as f64 / mem_total as f64) * 100.0 * 10.0).round() / 10.0;

    let disks = Disks::new_with_refreshed_list();
    let disk_pct = disks
        .list()
        .first()
        .map(|d| {
            let tot = d.total_space().max(1) as f64;
            let used = d.total_space().saturating_sub(d.available_space()) as f64;
            ((used / tot) * 100.0 * 10.0).round() / 10.0
        })
        .unwrap_or(0.0);

    json!({
        "cpuPercent": cpu,
        "memPercent": mem_pct,
        "memoryUsed": mem_used,
        "memoryTotal": mem_total,
        "diskPercent": disk_pct,
        "uptime": System::uptime(),
        "hostname": System::host_name().unwrap_or_else(|| "unknown".into()),
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut controller_url = env::var("PANELKU_CONTROLLER_URL").unwrap_or_default();
    let mut node_id = env::var("PANELKU_NODE_ID").unwrap_or_default();
    let mut api_key = env::var("PANELKU_NODE_API_KEY").unwrap_or_default();
    let mut interval_secs: u64 = env::var("PANELKU_HEARTBEAT_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30)
        .max(5);
    let mut ca_cert = env::var("PANELKU_CA_CERT").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
    let mut client_cert = env::var("PANELKU_CLIENT_CERT").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
    let mut client_key = env::var("PANELKU_CLIENT_KEY").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
    let mut security_sync = env::var("PANELKU_SECURITY_SYNC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" if i + 1 < args.len() => { controller_url = args[i + 1].clone(); i += 2; }
            "--node-id" if i + 1 < args.len() => { node_id = args[i + 1].clone(); i += 2; }
            "--api-key" if i + 1 < args.len() => { api_key = args[i + 1].clone(); i += 2; }
            "--interval" if i + 1 < args.len() => { interval_secs = args[i + 1].parse().unwrap_or(30).max(5); i += 2; }
            "--ca-cert" if i + 1 < args.len() => { ca_cert = Some(PathBuf::from(&args[i + 1])); i += 2; }
            "--client-cert" if i + 1 < args.len() => { client_cert = Some(PathBuf::from(&args[i + 1])); i += 2; }
            "--client-key" if i + 1 < args.len() => { client_key = Some(PathBuf::from(&args[i + 1])); i += 2; }
            "--security-sync" => { security_sync = true; i += 1; }
            "-h" | "--help" => { print_usage(); return Ok(()); }
            other => return Err(anyhow!("Unknown argument: {other}")),
        }
    }

    if controller_url.trim().is_empty() || node_id.trim().is_empty() || api_key.trim().is_empty() {
        print_usage();
        return Err(anyhow!(
            "PANELKU_CONTROLLER_URL, PANELKU_NODE_ID, and PANELKU_NODE_API_KEY are required"
        ));
    }

    let client = build_http_client(ca_cert.as_ref(), client_cert.as_ref(), client_key.as_ref())?;
    let base_url = controller_url.trim().trim_end_matches('/').to_string();
    let endpoint = format!("{base_url}/api/cluster/nodes/{}/heartbeat", node_id.trim());
    let telemetry_endpoint = format!("{base_url}/api/fleet/agent/telemetry");

    println!("panelku-agent started: sending heartbeats to {endpoint} every {interval_secs}s (security_sync={security_sync})");
    let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
    loop {
        ticker.tick().await;
        let payload = tokio::task::spawn_blocking(collect_host_metrics)
            .await
            .unwrap_or_else(|_| json!({}));

        match client
            .post(&endpoint)
            .header("X-API-Key", api_key.trim())
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {}
            Ok(resp) => {
                eprintln!("Heartbeat rejected by controller: HTTP {}", resp.status());
            }
            Err(err) => {
                eprintln!("Heartbeat failed: {err}");
            }
        }

        if security_sync {
            let log_lines: Vec<String> = tokio::task::spawn_blocking(|| {
                for p in ["/var/log/auth.log", "/var/log/secure"] {
                    if let Ok(content) = std::fs::read_to_string(p) {
                        let mut lines: Vec<String> = content
                            .lines()
                            .rev()
                            .take(40)
                            .map(|s| s.to_string())
                            .collect();
                        lines.reverse();
                        return lines;
                    }
                }
                Vec::new()
            })
            .await
            .unwrap_or_default();

            if !log_lines.is_empty() {
                let sec_payload = json!({
                    "nodeId": node_id.trim(),
                    "source": "auth",
                    "lines": log_lines,
                });
                if let Ok(resp) = client
                    .post(&telemetry_endpoint)
                    .header("X-API-Key", api_key.trim())
                    .json(&sec_payload)
                    .send()
                    .await
                {
                    if let Ok(body) = resp.json::<serde_json::Value>().await {
                        if let Some(bans) = body["data"]["activeMeshBans"].as_array() {
                            println!("security-sync: {} active fleet mesh bans received", bans.len());
                        }
                    }
                }
            }
        }
    }
}
