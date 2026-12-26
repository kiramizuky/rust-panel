use std::env;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, Result};
use reqwest::{Client, Method};
use serde_json::{json, Value};

fn print_usage() {
    println!(
        "PanelKu Rust CLI (v{})

USAGE:
  panelku-cli [--url <URL>] [--token <TOKEN>] [--json|--table] <COMMAND>

ENV:
  PANELKU_URL     Base URL panel (default: http://127.0.0.1:54321)
  PANELKU_TOKEN   JWT atau Scoped API Token (pk_tok_...)

COMMANDS:
  login [--url <U>] --username <USER> --password <PASS>
  login [--url <U>] --token <TOKEN>
  logout                 Hapus profil login tersimpan
  health                 Cek /api/health server panel
  status | monitor       Ambil ringkasan sistem (/api/monitor/current)
  docker containers      Daftar Docker containers
  docker networks        Daftar Docker networks
  docker volumes         Daftar Docker volumes
  docker start|stop|restart <id>
  firewall status        Status & rule firewall
  websites list          Daftar website terdaftar
  websites deploy <id>   Picu deployment website
  backup list            Daftar arsip backup
  backup dr-drill        Jalankan verifikasi DR Restore Drill
  users list             Daftar pengguna panel
  cluster nodes          Daftar node cluster & metrik
  tokens list            Daftar scoped API tokens aktif
  secops sigma           Jalankan evaluasi aturan korelasi Sigma
  secops cis [format]    Laporan kepatuhan CIS Benchmark (json|markdown|sarif)
  soc timeline [hours]   Unified incident correlation timeline
  soc recordings         Daftar rekaman sesi PTY/Bastion
  logs [limit] [--follow] Audit log terbaru (gunakan --follow untuk tail)",
        env!("CARGO_PKG_VERSION")
    );
}

fn config_path() -> PathBuf {
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("panelku").join("config.json");
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".config").join("panelku").join("config.json");
        }
    }
    if let Ok(appdata) = env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("panelku").join("config.json");
        }
    }
    PathBuf::from(".panelku-cli.json")
}

fn load_config_at(path: &std::path::Path) -> (Option<String>, Option<String>) {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        return (None, None);
    };
    let url = val.get("url").and_then(|v| v.as_str()).map(str::to_string);
    let token = val.get("token").and_then(|v| v.as_str()).map(str::to_string);
    (url, token)
}

fn save_config_at(path: &std::path::Path, url: &str, token: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let payload = json!({ "url": url.trim_end_matches('/'), "token": token });
    std::fs::write(path, serde_json::to_string_pretty(&payload)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn extract_table_rows(val: &Value) -> Option<&Vec<Value>> {
    if let Some(arr) = val.as_array() {
        return Some(arr);
    }
    let data = val.get("data").unwrap_or(val);
    if let Some(arr) = data.as_array() {
        return Some(arr);
    }
    if let Some(obj) = data.as_object() {
        for key in [
            "containers",
            "networks",
            "volumes",
            "websites",
            "users",
            "nodes",
            "tokens",
            "logs",
            "backups",
            "items",
            "sessions",
            "rules",
        ] {
            if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                return Some(arr);
            }
        }
    }
    None
}

fn format_table(val: &Value) -> String {
    let Some(rows) = extract_table_rows(val) else {
        return serde_json::to_string_pretty(val).unwrap_or_default();
    };
    if rows.is_empty() {
        return "(0 rows)".to_string();
    }
    let Some(first) = rows[0].as_object() else {
        return rows
            .iter()
            .map(|r| r.to_string())
            .collect::<Vec<_>>()
            .join("\n");
    };
    let cols: Vec<String> = first.keys().take(6).cloned().collect();
    let mut widths: Vec<usize> = cols.iter().map(|c| c.len()).collect();
    let rendered: Vec<Vec<String>> = rows
        .iter()
        .take(50)
        .map(|row| {
            cols.iter()
                .enumerate()
                .map(|(idx, c)| {
                    let s = match row.get(c) {
                        Some(Value::String(st)) => st.clone(),
                        Some(Value::Null) | None => "-".to_string(),
                        Some(other) => other.to_string(),
                    };
                    let clipped: String = s.chars().take(36).collect();
                    if clipped.len() > widths[idx] {
                        widths[idx] = clipped.len();
                    }
                    clipped
                })
                .collect()
        })
        .collect();

    let mut out = String::new();
    let header_line: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{:width$}", c.to_uppercase(), width = widths[i]))
        .collect();
    out.push_str(&header_line.join("  "));
    out.push('\n');
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    out.push_str(&sep.join("  "));
    out.push('\n');
    for r in rendered {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(i, cell)| format!("{:width$}", cell, width = widths[i]))
            .collect();
        out.push_str(&line.join("  "));
        out.push('\n');
    }
    out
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
    let cfg_path = config_path();
    let (saved_url, saved_token) = load_config_at(&cfg_path);

    let mut base_url = env::var("PANELKU_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(saved_url)
        .unwrap_or_else(|| "http://127.0.0.1:54321".to_string());
    let mut token = env::var("PANELKU_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(saved_token)
        .unwrap_or_default();
    let mut table_mode = false;
    let mut follow_mode = false;
    let mut username_arg: Option<String> = None;
    let mut password_arg: Option<String> = None;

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
            "--username" | "-u" if i + 1 < raw_args.len() => {
                username_arg = Some(raw_args[i + 1].clone());
                i += 2;
            }
            "--password" | "-p" if i + 1 < raw_args.len() => {
                password_arg = Some(raw_args[i + 1].clone());
                i += 2;
            }
            "--table" => {
                table_mode = true;
                i += 1;
            }
            "--json" => {
                table_mode = false;
                i += 1;
            }
            "--follow" | "-f" => {
                follow_mode = true;
                i += 1;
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

    let args_ref: Vec<&str> = cmd_args.iter().map(String::as_str).collect();
    if args_ref == ["logout"] {
        if cfg_path.exists() {
            std::fs::remove_file(&cfg_path)?;
        }
        println!("Profil login dihapus ({}).", cfg_path.display());
        return Ok(());
    }

    if args_ref == ["login"] {
        let mut final_token = token.clone();
        if final_token.is_empty() {
            let user = username_arg.ok_or_else(|| anyhow!("Sertakan --username <USER> dan --password <PASS>, atau --token <TOK>"))?;
            let pass = password_arg.ok_or_else(|| anyhow!("Sertakan --password <PASS>"))?;
            let (status, text) = call_api(
                &client,
                Method::POST,
                &base_url,
                "/api/auth/login",
                "",
                Some(json!({ "username": user, "password": pass })),
            )
            .await?;
            let parsed: Value = serde_json::from_str(&text)
                .map_err(|_| anyhow!("Respons login tidak valid (HTTP {status}): {text}"))?;
            if !(200..300).contains(&status) {
                return Err(anyhow!("Login gagal (HTTP {status}): {}", parsed["message"].as_str().unwrap_or(&text)));
            }
            final_token = parsed["data"]["accessToken"]
                .as_str()
                .or_else(|| parsed["data"]["token"].as_str())
                .unwrap_or("")
                .to_string();
            if final_token.is_empty() {
                return Err(anyhow!("Token tidak ditemukan (mungkin akun memerlukan 2FA; gunakan --token <TOK>)"));
            }
        }
        save_config_at(&cfg_path, &base_url, &final_token)?;
        println!("Login berhasil disimpan ke {} (mode 0600).", cfg_path.display());
        return Ok(());
    }

    if args_ref.first() == Some(&"logs") && follow_mode {
        let limit = args_ref.get(1).copied().unwrap_or("20");
        let mut seen = std::collections::HashSet::<String>::new();
        loop {
            let (status, text) = call_api(
                &client,
                Method::GET,
                &base_url,
                &format!("/api/system/audit/logs?limit={limit}"),
                &token,
                None,
            )
            .await?;
            if !(200..300).contains(&status) {
                return Err(anyhow!("API mengembalikan status HTTP {status}: {text}"));
            }
            if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                if let Some(rows) = extract_table_rows(&parsed) {
                    for row in rows.iter().rev() {
                        let id = row["id"].as_str().unwrap_or("").to_string();
                        if !id.is_empty() && seen.insert(id) {
                            println!(
                                "[{}] {} {} {}",
                                row["createdAt"].as_str().or_else(|| row["created_at"].as_str()).unwrap_or("-"),
                                row["username"].as_str().unwrap_or("-"),
                                row["action"].as_str().unwrap_or("-"),
                                row["resource"].as_str().unwrap_or("")
                            );
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    }

    let (method, path, body): (Method, String, Option<Value>) = match args_ref.as_slice() {
        ["health"] => (Method::GET, "/api/health".into(), None),
        ["status"] | ["monitor"] => (Method::GET, "/api/monitor/current".into(), None),
        ["docker", "containers"] => (Method::GET, "/api/docker/containers".into(), None),
        ["docker", "networks"] => (Method::GET, "/api/docker/networks".into(), None),
        ["docker", "volumes"] => (Method::GET, "/api/docker/volumes".into(), None),
        ["docker", act @ ("start" | "stop" | "restart"), id] => (
            Method::POST,
            format!("/api/docker/containers/{id}/{act}"),
            Some(json!({})),
        ),
        ["firewall", "status"] => (Method::GET, "/api/firewall/status".into(), None),
        ["websites", "list"] => (Method::GET, "/api/websites".into(), None),
        ["websites", "deploy", id] => (
            Method::POST,
            format!("/api/websites/{id}/deploy"),
            Some(json!({})),
        ),
        ["backup", "list"] => (Method::GET, "/api/backup".into(), None),
        ["backup", "dr-drill"] => (Method::POST, "/api/backup/dr-drill".into(), Some(json!({}))),
        ["users", "list"] => (Method::GET, "/api/users".into(), None),
        ["secops", "sigma"] => (
            Method::POST,
            "/api/secops/sigma/evaluate".into(),
            Some(json!({})),
        ),
        ["secops", "cis"] => (
            Method::GET,
            "/api/secops/compliance/cis?format=json".into(),
            None,
        ),
        ["secops", "cis", fmt] => (
            Method::GET,
            format!("/api/secops/compliance/cis?format={fmt}"),
            None,
        ),
        ["soc", "timeline"] => (Method::GET, "/api/soc/timeline?hours=72".into(), None),
        ["soc", "timeline", hrs] => (
            Method::GET,
            format!("/api/soc/timeline?hours={hrs}"),
            None,
        ),
        ["soc", "recordings"] => (Method::GET, "/api/soc/recordings".into(), None),
        ["logs"] => (Method::GET, "/api/system/audit/logs?limit=25".into(), None),
        ["logs", limit] => (
            Method::GET,
            format!("/api/system/audit/logs?limit={limit}"),
            None,
        ),
        ["cluster", "nodes"] => (Method::GET, "/api/cluster/nodes".into(), None),
        ["tokens", "list"] => (Method::GET, "/api/auth/tokens".into(), None),
        _ => {
            print_usage();
            return Err(anyhow!("Perintah CLI tidak dikenali: {}", cmd_args.join(" ")));
        }
    };

    let (status, text) = call_api(&client, method, &base_url, &path, &token, body).await?;
    if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
        if table_mode {
            print!("{}", format_table(&parsed));
        } else {
            println!("{}", serde_json::to_string_pretty(&parsed)?);
        }
    } else {
        println!("{text}");
    }

    if !(200..300).contains(&status) {
        return Err(anyhow!("API mengembalikan status HTTP {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_file_roundtrip_works() {
        let p = std::env::temp_dir().join(format!("panelku_cli_cfg_{}.json", std::process::id()));
        save_config_at(&p, "http://127.0.0.1:54321/", "pk_tok_test123").expect("save");
        let (u, t) = load_config_at(&p);
        let _ = std::fs::remove_file(&p);
        assert_eq!(u.as_deref(), Some("http://127.0.0.1:54321"));
        assert_eq!(t.as_deref(), Some("pk_tok_test123"));
    }

    #[test]
    fn format_table_handles_json_arrays() {
        let sample = json!({
            "success": true,
            "data": {
                "networks": [
                    { "name": "bridge", "driver": "bridge" },
                    { "name": "host", "driver": "host" }
                ]
            }
        });
        let out = format_table(&sample);
        assert!(out.contains("NAME"));
        assert!(out.contains("bridge"));
        assert!(out.contains("host"));
    }
}
