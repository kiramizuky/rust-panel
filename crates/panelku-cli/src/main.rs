use std::env;
use std::time::Duration;

use anyhow::{anyhow, Result};
use reqwest::{Client, Method};
use serde_json::Value;

fn print_usage() {
    println!(
        "PanelKu Rust CLI (v{})

USAGE:
  panelku-cli [--url <URL>] [--token <TOKEN>] <COMMAND>

ENV:
  PANELKU_URL     Base URL panel (default: http://127.0.0.1:54321)
  PANELKU_TOKEN   JWT atau Scoped API Token (pk_tok_...)

COMMANDS:
  health                 Cek /api/health server panel
  status                 Ambil ringkasan sistem (/api/monitor/current)
  websites list          Daftar website terdaftar
  websites deploy <id>   Picu deployment website
  secops sigma           Jalankan evaluasi aturan korelasi Sigma
  secops cis [format]    Laporan kepatuhan CIS Benchmark (json|markdown|sarif)
  backup dr-drill        Jalankan verifikasi DR Restore Drill
  cluster nodes          Daftar node cluster & metrik
  tokens list            Daftar scoped API tokens aktif",
        env!("CARGO_PKG_VERSION")
    );
}

async fn call_api(
    client: &Client,
    method: Method,
    base_url: &str,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> Result<(u16, String)> {
    let url = format!("{}{}", base_url.trim_end_matches('/'), path);
    let mut req = client.request(method, &url);
    if !token.is_empty() {
        req = req.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(payload) = body {
        req = req.json(&payload);
    }
    let resp = req.send().await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    Ok((status, text))
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut base_url =
        env::var("PANELKU_URL").unwrap_or_else(|_| "http://127.0.0.1:54321".to_string());
    let mut token = env::var("PANELKU_TOKEN").unwrap_or_default();

    let raw_args: Vec<String> = env::args().skip(1).collect();
    let mut cmd_args: Vec<String> = Vec::new();
    let mut i = 0;
    while i < raw_args.len() {
        match raw_args[i].as_str() {
            "--url" if i + 1 < raw_args.len() => {
                base_url = raw_args[i + 1].clone();
                i += 2;
            }
            "--token" if i + 1 < raw_args.len() => {
                token = raw_args[i + 1].clone();
                i += 2;
            }
            "-h" | "--help" | "help" => {
                print_usage();
                return Ok(());
            }
            other => {
                cmd_args.push(other.to_string());
                i += 1;
            }
        }
    }

    if cmd_args.is_empty() {
        print_usage();
        return Ok(());
    }

    let client = Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(30))
        .build()?;

    let (method, path, body): (Method, String, Option<Value>) =
        match cmd_args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["health"] => (Method::GET, "/api/health".into(), None),
            ["status"] => (Method::GET, "/api/monitor/current".into(), None),
            ["websites", "list"] => (Method::GET, "/api/websites".into(), None),
            ["websites", "deploy", id] => {
                (Method::POST, format!("/api/websites/{id}/deploy"), Some(serde_json::json!({})))
            }
            ["secops", "sigma"] => (Method::POST, "/api/secops/sigma/evaluate".into(), Some(serde_json::json!({}))),
            ["secops", "cis"] => (Method::GET, "/api/secops/compliance/cis?format=json".into(), None),
            ["secops", "cis", fmt] => (Method::GET, format!("/api/secops/compliance/cis?format={fmt}"), None),
            ["backup", "dr-drill"] => (Method::POST, "/api/backup/dr-drill".into(), Some(serde_json::json!({}))),
            ["cluster", "nodes"] => (Method::GET, "/api/cluster/nodes".into(), None),
            ["tokens", "list"] => (Method::GET, "/api/auth/tokens".into(), None),
            _ => {
                print_usage();
                return Err(anyhow!("Perintah CLI tidak dikenali: {}", cmd_args.join(" ")));
            }
        };

    let (status, text) = call_api(&client, method, &base_url, &path, &token, body).await?;
    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        println!("{}", serde_json::to_string_pretty(&parsed)?);
    } else {
        println!("{text}");
    }

    if !(200..300).contains(&status) {
        return Err(anyhow!("API mengembalikan status HTTP {status}"));
    }
    Ok(())
}
