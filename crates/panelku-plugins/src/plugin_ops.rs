use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{
    distro::{pkg_install_cmd, service_control, service_is_active},
    guard::run_safe_command,
    http::{probe_url, request_json},
    response::ok,
    AppError,
};

use crate::router::PluginsCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginOpBody {
    pub op: String,
    #[serde(default)]
    pub params: Value,
}

fn valid_id(id: &str) -> Result<String, AppError> {
    let clean = id.trim();
    if clean.is_empty()
        || clean.len() > 80
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::BadRequest("ID plugin tidak valid".into()));
    }
    Ok(clean.to_string())
}

fn valid_safe_token(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/:@+=".contains(c))
}

async fn load_cfg(ctx: &PluginsCtx, id: &str) -> Value {
    let key = format!("plugin_cfg_{id}");
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    row.and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .unwrap_or_else(|| json!({}))
}

async fn save_cfg(ctx: &PluginsCtx, id: &str, cfg: &Value) -> Result<(), AppError> {
    let key = format!("plugin_cfg_{id}");
    let row_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'json', 'plugins', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&row_id)
    .bind(&key)
    .bind(cfg.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(())
}

fn fixed_config_path(id: &str) -> Option<&'static str> {
    match id {
        "adguard-manager" => Some("/opt/panelku-plugins/adguard/conf/AdGuardHome.yaml"),
        "fail2ban-manager" => Some("/etc/fail2ban/jail.local"),
        "wireguard-manager" => Some("/etc/wireguard/wg0.conf"),
        "home-assistant-manager" => Some("/opt/panelku-plugins/homeassistant/configuration.yaml"),
        "rclone-manager" | "rclone-backuper" => Some("/root/.config/rclone/rclone.conf"),
        _ => None,
    }
}

async fn detect_php_ini_path() -> String {
    if let Ok(mut rd) = tokio::fs::read_dir("/etc/php").await {
        let mut versions = Vec::new();
        while let Ok(Some(e)) = rd.next_entry().await {
            if e.path().is_dir() {
                versions.push(e.file_name().to_string_lossy().to_string());
            }
        }
        versions.sort();
        if let Some(v) = versions.pop() {
            let fpm_ini = format!("/etc/php/{v}/fpm/php.ini");
            if std::path::Path::new(&fpm_ini).exists() {
                return fpm_ini;
            }
            let cli_ini = format!("/etc/php/{v}/cli/php.ini");
            if std::path::Path::new(&cli_ini).exists() {
                return cli_ini;
            }
        }
    }
    "/etc/php.ini".to_string()
}

fn adguard_auth_header(ctx: &PluginsCtx, cfg: &Value) -> Option<String> {
    let user = cfg["adminUser"].as_str().unwrap_or("").trim();
    if user.is_empty() {
        return None;
    }
    let pw = cfg["encryptedAdminPassword"]
        .as_str()
        .and_then(|enc| ctx.vault.decrypt(enc).ok())
        .or_else(|| cfg["adminPassword"].as_str().map(String::from))
        .unwrap_or_default();
    if pw.is_empty() {
        return None;
    }
    Some(format!("Basic {}", B64.encode(format!("{user}:{pw}"))))
}

async fn adguard_api_req(
    ctx: &PluginsCtx,
    cfg: &Value,
    method: &str,
    path: &str,
    payload: Option<&Value>,
) -> Result<(u16, Value), String> {
    let port = cfg["webPort"].as_u64().unwrap_or(3000);
    let url = format!("http://127.0.0.1:{port}{path}");
    let auth = adguard_auth_header(ctx, cfg);
    let hdrs: Vec<(&str, &str)> = match auth.as_deref() {
        Some(h) => vec![("Authorization", h)],
        None => vec![],
    };
    let (status, text) = request_json(method, &url, &hdrs, payload, 4).await?;
    let val = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    Ok((status, val))
}

async fn docker_inspect_summary(container: &str) -> Value {
    let out = run_safe_command("docker", &["inspect", container], 3000).await;
    if !out.ok {
        return json!({ "exists": false, "running": false });
    }
    let arr: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]));
    let item = arr.get(0).cloned().unwrap_or_else(|| json!({}));
    json!({
        "exists": true,
        "running": item["State"]["Running"].as_bool().unwrap_or(false),
        "status": item["State"]["Status"].as_str().unwrap_or("unknown"),
        "image": item["Config"]["Image"].as_str().unwrap_or(""),
        "ports": item["NetworkSettings"]["Ports"],
        "mounts": item["Mounts"],
        "env": item["Config"]["Env"],
    })
}

fn sanitize_cfg_for_client(mut cfg: Value) -> Value {
    if let Some(obj) = cfg.as_object_mut() {
        let has_pw = obj.contains_key("encryptedAdminPassword");
        obj.remove("encryptedAdminPassword");
        obj.remove("adminPassword");
        if has_pw {
            obj.insert("hasAdminPassword".into(), Value::Bool(true));
        }
    }
    cfg
}

pub async fn get_plugin_workspace(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let id = valid_id(&raw_id)?;
    let cfg = load_cfg(&ctx, &id).await;

    let mut cfg_path = fixed_config_path(&id).map(String::from);
    if id == "php-manager" {
        cfg_path = Some(detect_php_ini_path().await);
    }
    let cfg_content = match &cfg_path {
        Some(p) => tokio::fs::read_to_string(p).await.unwrap_or_default(),
        None => String::new(),
    };

    let (mode, data) = match id.as_str() {
        "adguard-manager" => {
            let docker = docker_inspect_summary("adguard-app").await;
            let status_res = adguard_api_req(&ctx, &cfg, "GET", "/control/status", None).await;
            let stats_res = adguard_api_req(&ctx, &cfg, "GET", "/control/stats", None).await;
            let dns_res = adguard_api_req(&ctx, &cfg, "GET", "/control/dns_info", None).await;
            let filt_res = adguard_api_req(&ctx, &cfg, "GET", "/control/filtering/status", None).await;

            let mut api_reachable = false;
            let mut needs_auth = false;
            let status_json = match status_res {
                Ok((200..=299, v)) => {
                    api_reachable = true;
                    v
                }
                Ok((401 | 403, _)) => {
                    needs_auth = true;
                    json!({})
                }
                _ => json!({}),
            };
            let stats_json = stats_res.ok().filter(|(s, _)| (200..300).contains(s)).map(|(_, v)| v).unwrap_or_else(|| json!({}));
            let dns_json = dns_res.ok().filter(|(s, _)| (200..300).contains(s)).map(|(_, v)| v).unwrap_or_else(|| json!({}));
            let filt_json = filt_res.ok().filter(|(s, _)| (200..300).contains(s)).map(|(_, v)| v).unwrap_or_else(|| json!({}));

            (
                "adguard",
                json!({
                    "docker": docker,
                    "apiReachable": api_reachable,
                    "needsAuth": needs_auth,
                    "webPort": cfg["webPort"].as_u64().unwrap_or(3000),
                    "httpPort": cfg["httpPort"].as_u64().unwrap_or(8085),
                    "dnsPort": cfg["dnsPort"].as_u64().unwrap_or(53),
                    "protectionEnabled": status_json["protection_enabled"].as_bool(),
                    "version": status_json["version"].as_str().unwrap_or(""),
                    "dnsAddresses": status_json["dns_addresses"],
                    "dnsQueries": stats_json["num_dns_queries"].as_u64().unwrap_or(0),
                    "blockedFiltering": stats_json["num_blocked_filtering"].as_u64().unwrap_or(0),
                    "avgProcessingMs": ((stats_json["avg_processing_time"].as_f64().unwrap_or(0.0)) * 1000.0 * 100.0).round() / 100.0,
                    "upstreamDns": dns_json["upstream_dns"],
                    "filters": filt_json["filters"],
                }),
            )
        }
        "db-admin-manager"
        | "home-assistant-manager"
        | "media-cloud-manager"
        | "minio-manager"
        | "nextcloud-manager"
        | "uptime-kuma-manager" => {
            let (container, default_port) = match id.as_str() {
                "db-admin-manager" => ("adminer-app", 8082),
                "home-assistant-manager" => ("homeassistant", 8123),
                "media-cloud-manager" => ("jellyfin", 8096),
                "minio-manager" => ("minio-app", 9001),
                "nextcloud-manager" => ("nextcloud-app", 8088),
                _ => ("uptime-kuma", 3001),
            };
            let docker = docker_inspect_summary(container).await;
            (
                "docker_app",
                json!({
                    "container": container,
                    "defaultPort": cfg["port"].as_u64().unwrap_or(default_port),
                    "dataDir": cfg["dataDir"].as_str().unwrap_or(&format!("/opt/panelku-plugins/{id}")),
                    "envVars": cfg["envVars"].as_str().unwrap_or(""),
                    "docker": docker,
                }),
            )
        }
        "fail2ban-manager" => {
            let st = run_safe_command("fail2ban-client", &["status"], 3000).await;
            let jails: Vec<String> = st
                .stdout
                .lines()
                .find(|l| l.contains("Jail list:"))
                .map(|l| {
                    l.split_once(':')
                        .map(|(_, r)| r)
                        .unwrap_or("")
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            let mut jail_details = Vec::new();
            for j in &jails {
                let jd = run_safe_command("fail2ban-client", &["status", j], 3000).await;
                let banned: Vec<String> = jd
                    .stdout
                    .lines()
                    .find(|l| l.contains("Banned IP list:"))
                    .map(|l| {
                        l.split_once(':')
                            .map(|(_, r)| r)
                            .unwrap_or("")
                            .split_whitespace()
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let total_banned = jd
                    .stdout
                    .lines()
                    .find(|l| l.contains("Total banned:"))
                    .and_then(|l| l.split(':').nth(1))
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(banned.len() as u64);
                jail_details.push(json!({
                    "jail": j,
                    "currentlyBanned": banned.len(),
                    "totalBanned": total_banned,
                    "bannedIps": banned,
                }));
            }
            let (_, active, _) = service_is_active("fail2ban").await;
            (
                "fail2ban",
                json!({ "active": active, "installed": st.ok || active, "jails": jail_details }),
            )
        }
        "wireguard-manager" => {
            let installed = run_safe_command("which", &["wg"], 2000).await.ok;
            let wg_show = run_safe_command("wg", &["show"], 3000).await;
            let (_, active, _) = service_is_active("wg-quick@wg0").await;
            (
                "wireguard",
                json!({
                    "installed": installed,
                    "active": active || !wg_show.stdout.trim().is_empty(),
                    "show": wg_show.stdout,
                }),
            )
        }
        "php-manager" => {
            let ver = run_safe_command("php", &["-v"], 2000).await;
            let mods = run_safe_command("php", &["-m"], 2000).await;
            let extensions: Vec<&str> = mods
                .stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('['))
                .collect();
            (
                "php",
                json!({
                    "installed": ver.ok,
                    "version": ver.stdout.lines().next().unwrap_or(""),
                    "extensions": extensions,
                    "iniPath": cfg_path,
                }),
            )
        }
        "pm2-manager" => {
            let installed = run_safe_command("which", &["pm2"], 2000).await.ok;
            let jlist = if installed {
                run_safe_command("pm2", &["jlist"], 4000).await
            } else {
                panelku_core::guard::CommandOutput {
                    ok: false,
                    stdout: "[]".into(),
                    stderr: String::new(),
                    exit_code: 1,
                }
            };
            let raw_procs: Vec<Value> = serde_json::from_str(&jlist.stdout).unwrap_or_default();
            let processes: Vec<Value> = raw_procs
                .into_iter()
                .map(|p| {
                    json!({
                        "name": p["name"].as_str().unwrap_or(""),
                        "pid": p["pid"].as_u64().unwrap_or(0),
                        "status": p["pm2_env"]["status"].as_str().unwrap_or("unknown"),
                        "restarts": p["pm2_env"]["restart_time"].as_u64().unwrap_or(0),
                        "cpu": p["monit"]["cpu"].as_f64().unwrap_or(0.0),
                        "memoryMb": ((p["monit"]["memory"].as_f64().unwrap_or(0.0)) / 1024.0 / 1024.0 * 10.0).round() / 10.0,
                    })
                })
                .collect();
            (
                "pm2",
                json!({ "installed": installed, "processes": processes }),
            )
        }
        "lvm-manager" => {
            let pvs = run_safe_command("pvs", &["--noheadings", "-o", "pv_name,vg_name,pv_size,pv_free"], 3000).await;
            let vgs = run_safe_command("vgs", &["--noheadings", "-o", "vg_name,vg_size,vg_free,lv_count"], 3000).await;
            let lvs = run_safe_command("lvs", &["--noheadings", "-o", "lv_name,vg_name,lv_size,lv_path"], 3000).await;
            let lsblk = run_safe_command("lsblk", &["-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT"], 3000).await;
            (
                "lvm",
                json!({
                    "installed": run_safe_command("which", &["lvs"], 2000).await.ok,
                    "pvs": pvs.stdout,
                    "vgs": vgs.stdout,
                    "lvs": lvs.stdout,
                    "lsblk": lsblk.stdout,
                }),
            )
        }
        "rclone-manager" | "rclone-backuper" => {
            let installed = run_safe_command("which", &["rclone"], 2000).await.ok;
            let remotes_out = if installed {
                run_safe_command("rclone", &["listremotes"], 3000).await
            } else {
                panelku_core::guard::CommandOutput {
                    ok: false,
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 1,
                }
            };
            let remotes: Vec<&str> = remotes_out
                .stdout
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect();
            (
                "rclone",
                json!({
                    "installed": installed,
                    "remotes": remotes,
                    "profiles": cfg["profiles"].as_array().cloned().unwrap_or_default(),
                }),
            )
        }
        "git-deployer" => {
            let installed = run_safe_command("which", &["git"], 2000).await.ok;
            let saved_repos = cfg["repos"].as_array().cloned().unwrap_or_default();
            let mut repos = Vec::new();
            for mut r in saved_repos {
                let path = r["path"].as_str().unwrap_or("").trim().to_string();
                if !path.is_empty() {
                    let log = run_safe_command("git", &["-C", &path, "log", "-1", "--oneline"], 3000).await;
                    let branch = run_safe_command("git", &["-C", &path, "rev-parse", "--abbrev-ref", "HEAD"], 2000).await;
                    if let Some(o) = r.as_object_mut() {
                        o.insert("lastCommit".into(), json!(log.stdout.trim()));
                        o.insert("currentBranch".into(), json!(branch.stdout.trim()));
                    }
                }
                repos.push(r);
            }
            ("git_deployer", json!({ "installed": installed, "repos": repos }))
        }
        "log-analyzer-manager" => {
            let j = run_safe_command("journalctl", &["-n", "120", "--no-pager"], 4000).await;
            let errs = j
                .stdout
                .lines()
                .filter(|l| l.to_lowercase().contains("error") || l.to_lowercase().contains("failed"))
                .count();
            let warns = j
                .stdout
                .lines()
                .filter(|l| l.to_lowercase().contains("warn"))
                .count();
            (
                "log_analyzer",
                json!({ "logs": j.stdout, "errorCount": errs, "warnCount": warns }),
            )
        }
        "openclaw-manager" => {
            let installed = run_safe_command("which", &["openclaw"], 2000).await.ok;
            let gw_url = cfg["gatewayUrl"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("http://127.0.0.1:18789");
            let reachable = if gw_url == "http://127.0.0.1:18789"
                || panelku_core::http::validate_public_url(gw_url).await.is_ok()
            {
                probe_url("GET", gw_url, 2).await.is_ok()
            } else {
                false
            };
            (
                "openclaw",
                json!({ "installed": installed, "gatewayUrl": gw_url, "reachable": reachable }),
            )
        }
        "cdn-manager" | "gpu-manager" | "iot-manager" | "mail-manager" | "power-manager" | "whatsapp-manager" => {
            let native_route = match id.as_str() {
                "cdn-manager" => "/cdn",
                "gpu-manager" => "/gpu",
                "iot-manager" => "/iot",
                "mail-manager" => "/mail",
                "power-manager" => "/power",
                _ => "/whatsapp",
            };
            ("native", json!({ "nativeRoute": native_route }))
        }
        _ => ("generic", json!({})),
    };

    Ok(ok(
        json!({
            "pluginId": id,
            "mode": mode,
            "config": sanitize_cfg_for_client(cfg),
            "configFilePath": cfg_path,
            "configFileContent": cfg_content,
            "data": data,
        }),
        "Plugin workspace loaded",
    ))
}

pub async fn save_plugin_config(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = valid_id(&raw_id)?;

    let mut existing = load_cfg(&ctx, &id).await;
    if let (Some(dst), Some(src)) = (existing.as_object_mut(), body["config"].as_object()) {
        for (k, v) in src {
            if k == "adminPassword" {
                if let Some(pw) = v.as_str().filter(|s| !s.is_empty()) {
                    let enc = ctx.vault.encrypt(pw)?;
                    dst.insert("encryptedAdminPassword".into(), Value::String(enc));
                }
            } else {
                dst.insert(k.clone(), v.clone());
            }
        }
    }
    save_cfg(&ctx, &id, &existing).await?;

    let mut file_saved = false;
    if let Some(content) = body["configFileContent"].as_str() {
        let target_path = if id == "php-manager" {
            Some(detect_php_ini_path().await)
        } else {
            fixed_config_path(&id).map(String::from)
        };
        if let Some(path) = target_path {
            if let Some(parent) = std::path::Path::new(&path).parent() {
                tokio::fs::create_dir_all(parent)
                    .await
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            tokio::fs::write(&path, content.as_bytes())
                .await
                .map_err(|e| AppError::Internal(format!("Gagal menulis {path}: {e}")))?;
            file_saved = true;
        }
    }

    // Live API sync for AdGuard if upstream DNS provided
    let mut live_synced = false;
    if id == "adguard-manager" {
        if let Some(upstreams) = body["config"]["upstreamDns"].as_array() {
            let payload = json!({ "upstream_dns": upstreams });
            if let Ok((200..=299, _)) =
                adguard_api_req(&ctx, &existing, "POST", "/control/dns_config", Some(&payload)).await
            {
                live_synced = true;
            }
        }
    }

    if body["applyReload"].as_bool().unwrap_or(false) {
        match id.as_str() {
            "adguard-manager" => {
                let _ = run_safe_command("docker", &["restart", "adguard-app"], 10_000).await;
            }
            "fail2ban-manager" => {
                let _ = run_safe_command("fail2ban-client", &["reload"], 5000).await;
            }
            "wireguard-manager" => {
                let _ = service_control("wg-quick@wg0", "restart").await;
            }
            "php-manager" => {
                for svc in ["php8.3-fpm", "php8.2-fpm", "php8.1-fpm", "php-fpm"] {
                    let _ = run_safe_command("systemctl", &["reload", svc], 3000).await;
                }
            }
            _ => {}
        }
    }

    Ok(ok(
        json!({
            "saved": true,
            "fileSaved": file_saved,
            "liveSynced": live_synced,
            "config": sanitize_cfg_for_client(existing),
        }),
        "Konfigurasi plugin berhasil disimpan",
    ))
}

pub async fn run_plugin_op(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(raw_id): Path<String>,
    Json(body): Json<PluginOpBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    let id = valid_id(&raw_id)?;
    let op = body.op.trim();
    let cfg = load_cfg(&ctx, &id).await;

    match (id.as_str(), op) {
        // ---- AdGuard Home ----
        ("adguard-manager", "deploy_configured") => {
            let web_port = body.params["webPort"].as_u64().or_else(|| cfg["webPort"].as_u64()).unwrap_or(3000).clamp(1, 65535);
            let http_port = body.params["httpPort"].as_u64().or_else(|| cfg["httpPort"].as_u64()).unwrap_or(8085).clamp(1, 65535);
            let dns_port = body.params["dnsPort"].as_u64().or_else(|| cfg["dnsPort"].as_u64()).unwrap_or(53).clamp(1, 65535);

            let work_dir = "/opt/panelku-plugins/adguard/work";
            let conf_dir = "/opt/panelku-plugins/adguard/conf";
            tokio::fs::create_dir_all(work_dir).await.map_err(|e| AppError::Internal(e.to_string()))?;
            tokio::fs::create_dir_all(conf_dir).await.map_err(|e| AppError::Internal(e.to_string()))?;

            let _ = run_safe_command("docker", &["rm", "-f", "adguard-app"], 5000).await;
            let p_dns_tcp = format!("{dns_port}:53/tcp");
            let p_dns_udp = format!("{dns_port}:53/udp");
            let p_web = format!("{web_port}:3000");
            let p_http = format!("{http_port}:80");
            let v_work = format!("{work_dir}:/opt/adguardhome/work");
            let v_conf = format!("{conf_dir}:/opt/adguardhome/conf");
            let out = run_safe_command(
                "docker",
                &[
                    "run", "-d", "--name", "adguard-app", "--restart", "unless-stopped",
                    "-p", &p_dns_tcp, "-p", &p_dns_udp, "-p", &p_web, "-p", &p_http,
                    "-v", &v_work, "-v", &v_conf,
                    "adguard/adguardhome:latest",
                ],
                60_000,
            )
            .await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            let mut next_cfg = cfg;
            if let Some(obj) = next_cfg.as_object_mut() {
                obj.insert("webPort".into(), json!(web_port));
                obj.insert("httpPort".into(), json!(http_port));
                obj.insert("dnsPort".into(), json!(dns_port));
            }
            save_cfg(&ctx, &id, &next_cfg).await?;
            Ok(ok(json!({ "deployed": true, "webPort": web_port, "dnsPort": dns_port }), "AdGuard Home deployed with persistent volumes"))
        }
        ("adguard-manager", "toggle_protection") => {
            let enabled = body.params["enabled"].as_bool().unwrap_or(true);
            let payload = json!({ "enabled": enabled });
            let (st, resp) = adguard_api_req(&ctx, &cfg, "POST", "/control/protection", Some(&payload))
                .await
                .map_err(AppError::Internal)?;
            if st >= 400 {
                return Err(AppError::BadRequest(format!("AdGuard API returned HTTP {st}: {resp}")));
            }
            Ok(ok(json!({ "protectionEnabled": enabled }), "AdGuard protection toggled"))
        }
        ("adguard-manager", "update_upstream_dns") => {
            let list: Vec<String> = body.params["upstreams"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.trim().to_string())).filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            if list.is_empty() {
                return Err(AppError::BadRequest("Upstream DNS list cannot be empty".into()));
            }
            let payload = json!({ "upstream_dns": list });
            let (st, resp) = adguard_api_req(&ctx, &cfg, "POST", "/control/dns_config", Some(&payload))
                .await
                .map_err(AppError::Internal)?;
            if st >= 400 {
                return Err(AppError::BadRequest(format!("AdGuard API returned HTTP {st}: {resp}")));
            }
            Ok(ok(json!({ "updated": true, "upstreamDns": list }), "AdGuard upstream DNS updated"))
        }
        ("adguard-manager", "reset_stats") => {
            let (st, resp) = adguard_api_req(&ctx, &cfg, "POST", "/control/stats_reset", None)
                .await
                .map_err(AppError::Internal)?;
            if st >= 400 {
                return Err(AppError::BadRequest(format!("AdGuard API returned HTTP {st}: {resp}")));
            }
            Ok(ok(json!({ "reset": true }), "AdGuard stats cleared"))
        }

        // ---- Other Docker App Plugins ----
        (
            "db-admin-manager" | "home-assistant-manager" | "media-cloud-manager" | "minio-manager" | "nextcloud-manager" | "uptime-kuma-manager",
            "deploy_configured",
        ) => {
            let (cname, image, cport, volume_target): (&str, &str, u16, &str) = match id.as_str() {
                "db-admin-manager" => ("adminer-app", "adminer:latest", 8082, "/var/www/html"),
                "home-assistant-manager" => ("homeassistant", "ghcr.io/home-assistant/home-assistant:stable", 8123, "/config"),
                "media-cloud-manager" => ("jellyfin", "jellyfin/jellyfin:latest", 8096, "/config"),
                "minio-manager" => ("minio-app", "quay.io/minio/minio:latest", 9001, "/data"),
                "nextcloud-manager" => ("nextcloud-app", "nextcloud:latest", 8088, "/var/www/html"),
                _ => ("uptime-kuma", "louislam/uptime-kuma:1", 3001, "/app/data"),
            };
            let host_port = body.params["port"].as_u64().or_else(|| cfg["port"].as_u64()).unwrap_or(cport as u64).clamp(1, 65535);
            let data_dir = format!("/opt/panelku-plugins/{id}");
            tokio::fs::create_dir_all(&data_dir).await.map_err(|e| AppError::Internal(e.to_string()))?;

            let _ = run_safe_command("docker", &["rm", "-f", cname], 5000).await;
            let internal_port = match id.as_str() {
                "db-admin-manager" => 8080,
                "nextcloud-manager" => 80,
                _ => cport,
            };
            let port_map = format!("{host_port}:{internal_port}");
            let vol_map = format!("{data_dir}:{volume_target}");
            let mut args: Vec<String> = vec![
                "run".into(), "-d".into(), "--name".into(), cname.into(),
                "--restart".into(), "unless-stopped".into(),
                "-p".into(), port_map,
                "-v".into(), vol_map,
            ];
            let env_str = body.params["envVars"]
                .as_str()
                .or_else(|| cfg["envVars"].as_str())
                .unwrap_or("")
                .to_string();
            for line in env_str.lines() {
                let t = line.trim();
                if let Some((k, v)) = t.split_once('=') {
                    if k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !v.contains('\n') {
                        args.push("-e".into());
                        args.push(format!("{}={}", k.trim(), v.trim()));
                    }
                }
            }
            args.push(image.into());
            if id == "minio-manager" {
                args.push("server".into());
                args.push("/data".into());
                args.push("--console-address".into());
                args.push(":9001".into());
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_safe_command("docker", &arg_refs, 60_000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            let mut next_cfg = cfg;
            if let Some(obj) = next_cfg.as_object_mut() {
                obj.insert("port".into(), json!(host_port));
                if !env_str.is_empty() {
                    obj.insert("envVars".into(), json!(env_str));
                }
            }
            save_cfg(&ctx, &id, &next_cfg).await?;
            Ok(ok(json!({ "deployed": true, "container": cname, "port": host_port }), "Container deployed with custom config"))
        }

        // ---- Fail2Ban ----
        ("fail2ban-manager", "ban_ip" | "unban_ip") => {
            let jail = body.params["jail"].as_str().unwrap_or("sshd").trim();
            let ip = body.params["ip"].as_str().unwrap_or("").trim();
            if !valid_safe_token(jail) || !valid_safe_token(ip) {
                return Err(AppError::BadRequest("Jail atau IP tidak valid".into()));
            }
            let sub = if op == "ban_ip" { "banip" } else { "unbanip" };
            let out = run_safe_command("fail2ban-client", &["set", jail, sub, ip], 4000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            Ok(ok(json!({ "jail": jail, "ip": ip, "op": sub }), "Fail2Ban rule updated"))
        }
        ("fail2ban-manager", "reload") => {
            let out = run_safe_command("fail2ban-client", &["reload"], 5000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            Ok(ok(json!({ "reloaded": true }), "Fail2Ban reloaded"))
        }

        // ---- WireGuard ----
        ("wireguard-manager", "gen_keys") => {
            let priv_out = run_safe_command("wg", &["genkey"], 2000).await;
            if !priv_out.ok {
                return Err(AppError::Internal(if priv_out.stderr.is_empty() { "wg binary not installed".into() } else { priv_out.stderr }));
            }
            let priv_key = priv_out.stdout.trim().to_string();
            let mut child = tokio::process::Command::new("wg")
                .arg("pubkey")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(priv_key.as_bytes()).await;
            }
            let pub_out = child.wait_with_output().await.map_err(|e| AppError::Internal(e.to_string()))?;
            let pub_key = String::from_utf8_lossy(&pub_out.stdout).trim().to_string();
            Ok(ok(json!({ "privateKey": priv_key, "publicKey": pub_key }), "WireGuard keypair generated"))
        }
        ("wireguard-manager", "add_peer") => {
            let pub_key = body.params["publicKey"].as_str().unwrap_or("").trim();
            let allowed_ips = body.params["allowedIps"].as_str().unwrap_or("10.0.0.2/32").trim();
            let endpoint = body.params["endpoint"].as_str().unwrap_or("").trim();
            if !valid_safe_token(pub_key) || !valid_safe_token(allowed_ips) {
                return Err(AppError::BadRequest("PublicKey atau AllowedIPs tidak valid".into()));
            }
            let conf_path = "/etc/wireguard/wg0.conf";
            let mut conf = tokio::fs::read_to_string(conf_path).await.unwrap_or_default();
            if !conf.ends_with('\n') && !conf.is_empty() {
                conf.push('\n');
            }
            conf.push_str(&format!("\n[Peer]\nPublicKey = {pub_key}\nAllowedIPs = {allowed_ips}\n"));
            if !endpoint.is_empty() && valid_safe_token(endpoint) {
                conf.push_str(&format!("Endpoint = {endpoint}\n"));
            }
            tokio::fs::create_dir_all("/etc/wireguard").await.map_err(|e| AppError::Internal(e.to_string()))?;
            tokio::fs::write(conf_path, conf.as_bytes()).await.map_err(|e| AppError::Internal(e.to_string()))?;
            Ok(ok(json!({ "added": true, "publicKey": pub_key }), "WireGuard peer added to wg0.conf"))
        }

        // ---- PHP Manager ----
        ("php-manager", "install_ext") => {
            let ext = body.params["extension"].as_str().unwrap_or("").trim().trim_start_matches("php-");
            if !ext.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || ext.is_empty() {
                return Err(AppError::BadRequest("Nama ekstensi PHP tidak valid".into()));
            }
            let pkg = format!("php-{ext}");
            let cmd = pkg_install_cmd(&pkg).await;
            let lock = ctx.locks.try_acquire_owned(&format!("php_ext:{ext}")).map_err(AppError::Conflict)?;
            let pid = ctx.processes.spawn_command(format!("Install {pkg}"), "sh", vec!["-c".into(), cmd], Some(lock)).await;
            Ok(ok(json!({ "started": true, "processId": pid }), "PHP extension installation started"))
        }
        ("php-manager", "restart_fpm") => {
            let mut restarted = Vec::new();
            for svc in ["php8.3-fpm", "php8.2-fpm", "php8.1-fpm", "php-fpm"] {
                if run_safe_command("systemctl", &["restart", svc], 4000).await.ok {
                    restarted.push(svc);
                }
            }
            Ok(ok(json!({ "restarted": restarted }), "PHP-FPM reload/restart completed"))
        }

        // ---- PM2 ----
        ("pm2-manager", "start_app") => {
            let script = body.params["script"].as_str().unwrap_or("").trim();
            let name = body.params["name"].as_str().unwrap_or("app").trim();
            if !valid_safe_token(script) || !valid_safe_token(name) {
                return Err(AppError::BadRequest("Script atau name PM2 tidak valid".into()));
            }
            let out = run_safe_command("pm2", &["start", script, "--name", name], 8000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            Ok(ok(json!({ "started": true, "name": name }), "PM2 app started"))
        }
        ("pm2-manager", "restart_app" | "stop_app" | "delete_app") => {
            let name = body.params["name"].as_str().unwrap_or("").trim();
            if !valid_safe_token(name) {
                return Err(AppError::BadRequest("Nama proses PM2 tidak valid".into()));
            }
            let act = match op {
                "restart_app" => "restart",
                "stop_app" => "stop",
                _ => "delete",
            };
            let out = run_safe_command("pm2", &[act, name], 5000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            Ok(ok(json!({ "action": act, "name": name }), "PM2 action executed"))
        }

        // ---- LVM ----
        ("lvm-manager", "extend_lv") => {
            let lv_path = body.params["lvPath"].as_str().unwrap_or("").trim();
            let add_gb = body.params["addGb"].as_u64().ok_or_else(|| AppError::BadRequest("addGb is required".into()))?.clamp(1, 10000);
            if !lv_path.starts_with("/dev/") || !valid_safe_token(lv_path) {
                return Err(AppError::BadRequest("Path LV tidak valid (/dev/...)".into()));
            }
            let size_arg = format!("+{add_gb}G");
            let out = run_safe_command("lvextend", &["-r", "-L", &size_arg, lv_path], 15_000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            Ok(ok(json!({ "extended": true, "output": out.stdout }), "Logical volume extended"))
        }

        // ---- Rclone / Rclone Backuper ----
        ("rclone-manager" | "rclone-backuper", "list_path") => {
            let remote = body.params["remote"].as_str().unwrap_or("").trim();
            if remote.is_empty() || !valid_safe_token(remote) {
                return Err(AppError::BadRequest("Remote path tidak valid".into()));
            }
            let out = run_safe_command("rclone", &["lsjson", remote], 10_000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            let items: Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]));
            Ok(ok(json!({ "items": items }), "Rclone path listed"))
        }
        ("rclone-manager" | "rclone-backuper", "sync_now") => {
            let src = body.params["source"].as_str().unwrap_or("").trim();
            let dst = body.params["destination"].as_str().unwrap_or("").trim();
            if !valid_safe_token(src) || !valid_safe_token(dst) {
                return Err(AppError::BadRequest("Source atau destination rclone tidak valid".into()));
            }
            let lock = ctx.locks.try_acquire_owned("rclone:sync").map_err(AppError::Conflict)?;
            let pid = ctx
                .processes
                .spawn_command(
                    format!("Rclone Sync {src} -> {dst}"),
                    "rclone",
                    vec!["sync".into(), src.into(), dst.into(), "-v".into()],
                    Some(lock),
                )
                .await;
            Ok(ok(json!({ "started": true, "processId": pid }), "Rclone sync started"))
        }

        // ---- Git Auto-Deploy ----
        ("git-deployer", "add_repo") => {
            let path = body.params["path"].as_str().unwrap_or("").trim();
            let branch = body.params["branch"].as_str().unwrap_or("main").trim();
            if !path.starts_with('/') || path.contains("..") || !valid_safe_token(branch) {
                return Err(AppError::BadRequest("Path absolut atau branch tidak valid".into()));
            }
            let mut next_cfg = cfg;
            let repos = next_cfg["repos"].as_array().cloned().unwrap_or_default();
            let mut updated: Vec<Value> = repos.into_iter().filter(|r| r["path"].as_str() != Some(path)).collect();
            updated.push(json!({
                "id": uuid::Uuid::new_v4().to_string(),
                "name": body.params["name"].as_str().unwrap_or(path),
                "path": path,
                "branch": branch,
                "postCmd": body.params["postCmd"].as_str().unwrap_or(""),
            }));
            if let Some(obj) = next_cfg.as_object_mut() {
                obj.insert("repos".into(), Value::Array(updated));
            }
            save_cfg(&ctx, &id, &next_cfg).await?;
            Ok(ok(json!({ "added": true }), "Repository saved"))
        }
        ("git-deployer", "delete_repo") => {
            let path = body.params["path"].as_str().unwrap_or("").trim();
            let mut next_cfg = cfg;
            let repos: Vec<Value> = next_cfg["repos"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r["path"].as_str() != Some(path))
                .collect();
            if let Some(obj) = next_cfg.as_object_mut() {
                obj.insert("repos".into(), Value::Array(repos));
            }
            save_cfg(&ctx, &id, &next_cfg).await?;
            Ok(ok(json!({ "deleted": true }), "Repository removed"))
        }
        ("git-deployer", "deploy_repo") => {
            let path = body.params["path"].as_str().unwrap_or("").trim();
            let branch = body.params["branch"].as_str().unwrap_or("main").trim();
            if !path.starts_with('/') || path.contains("..") || !valid_safe_token(branch) {
                return Err(AppError::BadRequest("Path atau branch tidak valid".into()));
            }
            let out = run_safe_command("git", &["-C", path, "pull", "--", "origin", branch], 20_000).await;
            if !out.ok {
                return Err(AppError::Internal(out.stderr));
            }
            Ok(ok(json!({ "deployed": true, "output": out.stdout }), "Git pull completed"))
        }

        // ---- Log Analyzer ----
        ("log-analyzer-manager", "query_logs") => {
            let lines = body.params["lines"].as_u64().unwrap_or(150).clamp(10, 1000).to_string();
            let unit = body.params["unit"].as_str().unwrap_or("").trim();
            let grep = body.params["grep"].as_str().unwrap_or("").trim();
            let mut args: Vec<String> = vec!["-n".into(), lines, "--no-pager".into()];
            if !unit.is_empty() && valid_safe_token(unit) {
                args.push("-u".into());
                args.push(unit.into());
            }
            if !grep.is_empty() && !grep.contains('\n') {
                args.push("-g".into());
                args.push(grep.into());
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_safe_command("journalctl", &arg_refs, 5000).await;
            Ok(ok(json!({ "logs": out.stdout }), "Journal logs filtered"))
        }

        // ---- OpenClaw ----
        ("openclaw-manager", "test_gateway") => {
            let url = body.params["gatewayUrl"]
                .as_str()
                .or_else(|| cfg["gatewayUrl"].as_str())
                .unwrap_or("http://127.0.0.1:18789")
                .trim();
            if url != "http://127.0.0.1:18789" {
                panelku_core::http::validate_public_url(url)
                    .await
                    .map_err(AppError::BadRequest)?;
            }
            let probe = probe_url("GET", url, 3).await;
            Ok(ok(json!({ "reachable": probe.is_ok(), "url": url }), "OpenClaw gateway probe completed"))
        }

        _ => Err(AppError::BadRequest(format!("Operasi '{op}' tidak dikenal untuk plugin '{id}'"))),
    }
}
