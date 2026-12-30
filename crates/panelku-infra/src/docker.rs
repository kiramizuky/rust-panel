use axum::extract::{Path, State};
use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::guard::run_safe_command;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::Deserialize;
use serde_json::json;

use crate::router::InfraCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployComposeRequest {
    pub project_name: String,
    pub yaml: String,
}

fn parse_docker_ports(ports_str: &str) -> Vec<serde_json::Value> {
    if ports_str.trim().is_empty() {
        return Vec::new();
    }
    ports_str
        .split(',')
        .filter_map(|entry| {
            let e = entry.trim();
            if e.is_empty() {
                return None;
            }
            let (proto, main) = match e.rsplit_once('/') {
                Some((m, p)) => (p, m),
                None => ("tcp", e),
            };
            if let Some((left, right)) = main.split_once("->") {
                let pub_port = left.rsplit(':').next().and_then(|s| s.parse::<u16>().ok());
                let priv_port = right.parse::<u16>().ok().unwrap_or(0);
                Some(json!({ "PublicPort": pub_port, "PrivatePort": priv_port, "Type": proto }))
            } else {
                let priv_port = main.rsplit(':').next().and_then(|s| s.parse::<u16>().ok()).unwrap_or(0);
                Some(json!({ "PrivatePort": priv_port, "Type": proto }))
            }
        })
        .collect()
}

fn parse_docker_size(size_str: &str) -> u64 {
    let s = size_str.trim();
    let num_end = s.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(s.len());
    let val: f64 = s[..num_end].parse().unwrap_or(0.0);
    let unit = s[num_end..].trim().to_ascii_uppercase();
    let mult = match unit.as_str() {
        "KB" | "K" => 1024.0,
        "MB" | "M" => 1024.0 * 1024.0,
        "GB" | "G" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (val * mult) as u64
}

fn parse_docker_created(created_str: &str) -> i64 {
    // Format: "2026-12-16 12:00:00 +0700 WIB"
    let parts: Vec<&str> = created_str.split_whitespace().collect();
    if parts.len() >= 2 {
        let dt_str = format!("{} {}", parts[0], parts[1]);
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(&dt_str, "%Y-%m-%d %H:%M:%S") {
            return naive.and_utc().timestamp();
        }
    }
    0
}

pub async fn list_containers(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let which = run_safe_command("which", &["docker"], 2000).await;
    if !which.ok {
        return Ok(ok(
            json!({ "installed": false, "containers": [] }),
            "Docker not installed",
        ));
    }

    let out = run_safe_command(
        "docker",
        &["ps", "-a", "--format", "{{json .}}"],
        8000,
    )
    .await;

    if !out.ok {
        return Ok(ok(
            json!({ "installed": true, "containers": [] }),
            "Docker daemon unavailable",
        ));
    }

    let containers: Vec<serde_json::Value> = out
        .stdout
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .map(|raw| {
            let id = raw["ID"].as_str().unwrap_or("").to_string();
            let names_str = raw["Names"].as_str().unwrap_or("");
            let names: Vec<String> = names_str
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let state = raw["State"].as_str().unwrap_or("unknown").to_lowercase();
            let image = raw["Image"].as_str().unwrap_or("").to_string();
            let ports = parse_docker_ports(raw["Ports"].as_str().unwrap_or(""));
            let created = parse_docker_created(raw["CreatedAt"].as_str().unwrap_or(""));
            json!({
                "id": id,
                "names": if names.is_empty() { vec![id.clone()] } else { names },
                "state": state,
                "status": raw["Status"].as_str().unwrap_or(""),
                "image": image,
                "ports": ports,
                "created": created,
            })
        })
        .collect();

    Ok(ok(
        json!({ "installed": true, "containers": containers }),
        "Containers retrieved",
    ))
}

pub async fn container_action(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path((id, action)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !matches!(action.as_str(), "start" | "stop" | "restart" | "rm") {
        return Err(AppError::BadRequest("Invalid container action".into()));
    }
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(AppError::BadRequest("Invalid container ID".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire(&format!("docker:container:{id}"))
        .map_err(AppError::Conflict)?;

    let out = run_safe_command("docker", &[&action, &id], 20000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "id": id, "action": action }), "Container action executed"))
}

pub async fn list_images(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command("docker", &["images", "--format", "{{json .}}"], 8000).await;
    let images: Vec<serde_json::Value> = if out.ok {
        out.stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|raw| {
                let id = raw["ID"].as_str().unwrap_or("").to_string();
                let repo = raw["Repository"].as_str().unwrap_or("<none>");
                let tag = raw["Tag"].as_str().unwrap_or("<none>");
                let size = parse_docker_size(raw["Size"].as_str().unwrap_or("0B"));
                let created = parse_docker_created(raw["CreatedAt"].as_str().unwrap_or(""));
                json!({
                    "id": id,
                    "tags": [format!("{repo}:{tag}")],
                    "size": size,
                    "created": created,
                    "containers": [],
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(ok(json!({ "images": images }), "Images retrieved"))
}

pub async fn prune_images(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let _guard = ctx.locks.try_acquire("docker:prune").map_err(AppError::Conflict)?;

    let proc = ctx.processes.create(
        "Prune Unused Docker Images",
        "Reclaiming unused image layers",
        vec!["Run docker image prune -f".into()],
    );
    proc.start_step(0, "Pruning...");
    let out = run_safe_command("docker", &["image", "prune", "-f"], 30000).await;
    if out.ok {
        proc.complete_step(0, "Pruned");
        proc.finish("Docker image prune completed.");
        Ok(ok(
            json!({ "processId": proc.id(), "output": out.stdout }),
            "Unused images pruned",
        ))
    } else {
        proc.fail(&out.stderr);
        Err(AppError::Internal(out.stderr))
    }
}

pub async fn deploy_compose(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<DeployComposeRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !body
        .project_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        || body.project_name.is_empty()
    {
        return Err(AppError::BadRequest("Invalid project name".into()));
    }

    let _guard = ctx
        .locks
        .try_acquire(&format!("docker:compose:{}", body.project_name))
        .map_err(AppError::Conflict)?;

    let proc = ctx.processes.create(
        format!("Deploy Compose Stack: {}", body.project_name),
        "Writing docker-compose.yml and starting stack",
        vec!["Write compose file".into(), "Run docker compose up -d".into()],
    );

    proc.start_step(0, "Writing stack YAML...");
    let stack_dir = ctx.storage_dir.join("stacks").join(&body.project_name);
    tokio::fs::create_dir_all(&stack_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let compose_file = stack_dir.join("docker-compose.yml");
    tokio::fs::write(&compose_file, body.yaml.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    proc.complete_step(0, "Saved");

    proc.start_step(1, "Starting containers...");
    let file_str = compose_file.to_string_lossy().into_owned();
    let out = run_safe_command(
        "docker",
        &["compose", "-p", &body.project_name, "-f", &file_str, "up", "-d"],
        120_000,
    )
    .await;

    if out.ok {
        proc.complete_step(1, "Running");
        proc.finish(format!("Stack {} deployed.", body.project_name));
        Ok(ok(
            json!({ "processId": proc.id(), "projectName": body.project_name }),
            "Docker Compose deployed successfully",
        ))
    } else {
        proc.fail(&out.stderr);
        Err(AppError::Internal(out.stderr))
    }
}

pub async fn get_summary(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command("docker", &["info", "--format", "{{json .}}"], 5000).await;
    if out.ok {
        let info: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}));
        return Ok(ok(
            json!({
                "available": true,
                "containers": info["Containers"].as_u64().unwrap_or(0),
                "containersRunning": info["ContainersRunning"].as_u64().unwrap_or(0),
                "containersStopped": info["ContainersStopped"].as_u64().unwrap_or(0),
                "images": info["Images"].as_u64().unwrap_or(0),
            }),
            "Docker summary retrieved",
        ));
    }
    Ok(ok(
        json!({
            "available": false,
            "containers": 0,
            "containersRunning": 0,
            "containersStopped": 0,
            "images": 0,
        }),
        "Docker unavailable",
    ))
}

pub async fn get_container(
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid container id".into()));
    }
    let out = run_safe_command("docker", &["inspect", &id], 5000).await;
    if !out.ok {
        return Err(AppError::NotFound(out.stderr));
    }
    let parsed: serde_json::Value = serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]));
    Ok(ok(parsed, "Container details retrieved"))
}

pub async fn get_container_stats(
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid container id".into()));
    }
    let out = run_safe_command(
        "docker",
        &["stats", "--no-stream", "--format", "{{json .}}", &id],
        5000,
    )
    .await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    let parsed: serde_json::Value = serde_json::from_str(out.stdout.trim()).unwrap_or_else(|_| json!({}));
    let cpu_str = parsed["CPUPerc"].as_str().unwrap_or("0%").trim_end_matches('%');
    let mem_pct_str = parsed["MemPerc"].as_str().unwrap_or("0%").trim_end_matches('%');
    let mem_usage = parsed["MemUsage"].as_str().unwrap_or("0MiB / 0MiB");
    let (used_mb, limit_mb) = mem_usage
        .split_once('/')
        .map(|(u, l)| {
            let to_mb = |s: &str| -> String {
                let b = parse_docker_size(s.trim().trim_end_matches("iB")) as f64;
                format!("{:.1}", b / (1024.0 * 1024.0))
            };
            (to_mb(u), to_mb(l))
        })
        .unwrap_or_else(|| ("0".into(), "0".into()));

    Ok(ok(
        json!({
            "stats": {
                "cpuPercent": cpu_str,
                "memoryUsageMb": used_mb,
                "memoryLimitMb": limit_mb,
                "memoryPercent": mem_pct_str,
            },
            "raw": parsed
        }),
        "Container stats retrieved",
    ))
}

pub async fn get_container_logs(
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(AppError::BadRequest("Invalid container id".into()));
    }
    let out = run_safe_command("docker", &["logs", "--tail", "200", &id], 8000).await;
    let combined = format!("{}\n{}", out.stdout, out.stderr).trim().to_string();
    Ok(ok(json!({ "logs": combined }), "Container logs retrieved"))
}

#[derive(Deserialize)]
pub struct ExecContainerBody {
    pub cmd: String,
}

pub async fn exec_container(
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<ExecContainerBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.') {
        return Err(AppError::BadRequest("Invalid container id".into()));
    }
    let cmd = body.cmd.trim();
    if cmd.is_empty() {
        return Err(AppError::BadRequest("Command is empty".into()));
    }
    let out = run_safe_command("docker", &["exec", &id, "sh", "-c", cmd], 15_000).await;
    Ok(ok(
        json!({ "stdout": out.stdout, "stderr": out.stderr, "ok": out.ok }),
        "Command executed",
    ))
}

pub async fn remove_container(
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid container id".into()));
    }
    let out = run_safe_command("docker", &["rm", "-f", &id], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "id": id, "removed": true }), "Container removed"))
}

pub async fn remove_image(
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':') {
        return Err(AppError::BadRequest("Invalid image id".into()));
    }
    let out = run_safe_command("docker", &["rmi", "-f", &id], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "id": id, "removed": true }), "Image removed"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateContainerBody {
    pub name: Option<String>,
    pub image: String,
    pub ports: Option<Vec<String>>,
    pub env: Option<Vec<String>>,
    pub volumes: Option<Vec<String>>,
    pub restart_policy: Option<String>,
    pub network: Option<String>,
}

fn validate_docker_network_name(raw: &str) -> Result<String, AppError> {
    let net = raw.trim();
    if net.is_empty()
        || net.len() > 64
        || net.starts_with('-')
        || !net
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(AppError::BadRequest("Invalid Docker network name".into()));
    }
    Ok(net.to_string())
}

pub async fn list_networks(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command(
        "docker",
        &["network", "ls", "--format", "{{.ID}}|{{.Name}}|{{.Driver}}|{{.Scope}}"],
        8_000,
    )
    .await;
    let mut networks: Vec<serde_json::Value> = Vec::new();
    if out.ok {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('|').collect();
            if parts.len() >= 4 {
                networks.push(json!({
                    "id": parts[0].trim(),
                    "name": parts[1].trim(),
                    "driver": parts[2].trim(),
                    "scope": parts[3].trim(),
                }));
            }
        }
    }
    if networks.is_empty() {
        networks = vec![
            json!({ "id": "default-bridge", "name": "bridge", "driver": "bridge", "scope": "local" }),
            json!({ "id": "default-host", "name": "host", "driver": "host", "scope": "local" }),
            json!({ "id": "default-none", "name": "none", "driver": "null", "scope": "local" }),
        ];
    }
    Ok(ok(json!({ "networks": networks }), "Docker networks listed"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateNetworkBody {
    pub name: String,
    pub driver: Option<String>,
    pub subnet: Option<String>,
}

pub async fn create_network(
    user: AuthUser,
    axum::Json(body): axum::Json<CreateNetworkBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let name = validate_docker_network_name(&body.name)?;
    let driver = match body.driver.as_deref().unwrap_or("bridge").trim() {
        "overlay" => "overlay",
        "macvlan" => "macvlan",
        _ => "bridge",
    };
    let mut args = vec!["network".to_string(), "create".to_string(), "--driver".to_string(), driver.to_string()];
    if let Some(sub) = body.subnet.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if sub.contains(char::is_whitespace) || sub.starts_with('-') {
            return Err(AppError::BadRequest("Invalid subnet CIDR".into()));
        }
        args.push("--subnet".to_string());
        args.push(sub.to_string());
    }
    args.push(name.clone());
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_safe_command("docker", &refs, 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "name": name, "driver": driver }), "Docker network created"))
}

pub async fn delete_network(
    user: AuthUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let clean = validate_docker_network_name(&name)?;
    if matches!(clean.as_str(), "bridge" | "host" | "none") {
        return Err(AppError::BadRequest("Default Docker networks cannot be removed".into()));
    }
    let out = run_safe_command("docker", &["network", "rm", &clean], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "name": clean, "removed": true }), "Docker network removed"))
}

pub async fn list_volumes(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command(
        "docker",
        &["volume", "ls", "--format", "{{.Name}}|{{.Driver}}|{{.Mountpoint}}"],
        8_000,
    )
    .await;
    let mut volumes: Vec<serde_json::Value> = Vec::new();
    if out.ok {
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split('|').collect();
            if parts.len() >= 3 {
                volumes.push(json!({
                    "name": parts[0].trim(),
                    "driver": parts[1].trim(),
                    "mountpoint": parts[2].trim(),
                }));
            }
        }
    }
    Ok(ok(json!({ "volumes": volumes }), "Docker volumes listed"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVolumeBody {
    pub name: String,
    pub driver: Option<String>,
}

pub async fn create_volume(
    user: AuthUser,
    axum::Json(body): axum::Json<CreateVolumeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let name = validate_docker_network_name(&body.name)?;
    let driver = body
        .driver
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .unwrap_or("local");
    let out = run_safe_command("docker", &["volume", "create", "--driver", driver, &name], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "name": name, "driver": driver }), "Docker volume created"))
}

pub async fn delete_volume(
    user: AuthUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let clean = validate_docker_network_name(&name)?;
    let out = run_safe_command("docker", &["volume", "rm", &clean], 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "name": clean, "removed": true }), "Docker volume removed"))
}

pub async fn create_container(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<CreateContainerBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let img = body.image.trim();
    if img.is_empty() || img.contains(char::is_whitespace) {
        return Err(AppError::BadRequest("Invalid Docker image".into()));
    }
    let validated_network = match body.network.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => Some(validate_docker_network_name(n)?),
        None => None,
    };
    let is_host_or_none = matches!(validated_network.as_deref(), Some("host") | Some("none"));

    let mut args: Vec<String> = vec!["run".into(), "-d".into()];
    if let Some(ref name) = body.name {
        let n = name.trim();
        if !n.is_empty() {
            args.push("--name".into());
            args.push(n.to_string());
        }
    }
    if let Some(ref net) = validated_network {
        args.push("--network".into());
        args.push(net.clone());
    }
    if let Some(ref restart) = body.restart_policy {
        if !restart.trim().is_empty() {
            args.push("--restart".into());
            args.push(restart.trim().to_string());
        }
    }
    if !is_host_or_none {
        for p in body.ports.unwrap_or_default() {
            if !p.trim().is_empty() {
                args.push("-p".into());
                args.push(p.trim().to_string());
            }
        }
    }
    for e in body.env.unwrap_or_default() {
        if !e.trim().is_empty() {
            args.push("-e".into());
            args.push(e.trim().to_string());
        }
    }
    for v in body.volumes.unwrap_or_default() {
        if !v.trim().is_empty() {
            args.push("-v".into());
            args.push(v.trim().to_string());
        }
    }
    args.push(img.to_string());
    let guard = ctx.locks.try_acquire_owned("docker:create").map_err(AppError::Conflict)?;
    let process_id = ctx
        .processes
        .spawn_command(format!("Run container {img}"), "docker", args, Some(guard))
        .await;
    Ok(ok(json!({ "processId": process_id }), "Container creation started"))
}

pub async fn get_compose_stack(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid stack name".into()));
    }
    let compose_file = ctx.storage_dir.join("stacks").join(&name).join("docker-compose.yml");
    let yaml = tokio::fs::read_to_string(&compose_file).await.unwrap_or_default();
    Ok(ok(json!({ "stack": { "name": name, "yaml": yaml } }), "Compose stack retrieved"))
}

pub async fn list_compose_stacks(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command("docker", &["compose", "ls", "--format", "json"], 5000).await;
    let stacks: serde_json::Value = if out.ok {
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };
    Ok(ok(json!({ "stacks": stacks }), "Compose stacks retrieved"))
}

pub async fn compose_stack_action(
    user: AuthUser,
    Path((name, action)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid stack name".into()));
    }
    if !matches!(action.as_str(), "start" | "stop" | "restart" | "down") {
        return Err(AppError::BadRequest("Invalid stack action".into()));
    }
    let out = run_safe_command("docker", &["compose", "-p", &name, &action], 30_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "stack": name, "action": action }), "Stack action completed"))
}

pub async fn delete_compose_stack(
    user: AuthUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    compose_stack_action(user, Path((name, "down".to_string()))).await
}

pub async fn get_compose_stack_logs(
    user: AuthUser,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid stack name".into()));
    }
    let out = run_safe_command("docker", &["compose", "-p", &name, "logs", "--tail", "200"], 10_000).await;
    Ok(ok(json!({ "stack": name, "logs": out.stdout }), "Stack logs retrieved"))
}

#[derive(Deserialize)]
pub struct ImageSearchQuery {
    pub q: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContainerResourcesBody {
    pub cpus: Option<String>,
    pub memory: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppStoreInstallBody {
    pub id: Option<String>,
    pub template_id: Option<String>,
    pub project_name: Option<String>,
    pub custom_image: Option<String>,
    pub custom_values: Option<serde_json::Value>,
    pub network: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeProxyBody {
    pub domain: String,
    pub port: u16,
}

fn urlencode_query(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn validate_docker_image_ref(raw: &str) -> Result<String, AppError> {
    let img = raw.trim();
    if img.len() < 2
        || img.len() > 160
        || img.starts_with('-')
        || !img
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
    {
        return Err(AppError::BadRequest("Invalid Docker image reference".into()));
    }
    Ok(img.to_string())
}

pub async fn search_images(
    user: AuthUser,
    axum::extract::Query(query): axum::extract::Query<ImageSearchQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let term = query.q.trim();
    if term.is_empty() || term.len() > 80 || term.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest("Invalid search term".into()));
    }

    let hub_url = format!(
        "https://hub.docker.com/v2/search/repositories/?query={}&page_size=24",
        urlencode_query(term)
    );

    if let Ok((status, body_text)) =
        panelku_core::http::request_json("GET", &hub_url, &[], None, 10).await
    {
        if (200..300).contains(&status) {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body_text) {
                if let Some(arr) = parsed.get("results").and_then(|v| v.as_array()) {
                    let results: Vec<serde_json::Value> = arr
                        .iter()
                        .filter_map(|item| {
                            let repo_name = item
                                .get("repo_name")
                                .or_else(|| item.get("name"))
                                .and_then(|v| v.as_str())?
                                .trim();
                            if repo_name.is_empty() {
                                return None;
                            }
                            let is_official = item
                                .get("is_official")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let image_ref = if repo_name.contains(':') {
                                repo_name.to_string()
                            } else {
                                format!("{repo_name}:latest")
                            };
                            Some(json!({
                                "name": repo_name,
                                "image": image_ref,
                                "description": item.get("short_description").or_else(|| item.get("description")).and_then(|v| v.as_str()).unwrap_or(""),
                                "star_count": item.get("star_count").and_then(|v| v.as_u64()).unwrap_or(0),
                                "pull_count": item.get("pull_count").and_then(|v| v.as_u64()).unwrap_or(0),
                                "is_official": is_official,
                                "is_automated": item.get("is_automated").and_then(|v| v.as_bool()).unwrap_or(false),
                            }))
                        })
                        .collect();
                    return Ok(ok(
                        json!({ "results": results, "source": "docker_hub" }),
                        "Docker Hub search completed",
                    ));
                }
            }
        }
    }

    // Fallback to local `docker search` CLI if Docker Hub API is unreachable
    let first_token = term.split_whitespace().next().unwrap_or(term);
    let out = run_safe_command(
        "docker",
        &["search", "--limit", "20", "--format", "{{json .}}", first_token],
        10_000,
    )
    .await;
    let results: Vec<serde_json::Value> = if out.ok {
        out.stdout
            .lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .map(|item| {
                let name = item.get("Name").and_then(|v| v.as_str()).unwrap_or("");
                let image_ref = if name.contains(':') {
                    name.to_string()
                } else {
                    format!("{name}:latest")
                };
                json!({
                    "name": name,
                    "image": image_ref,
                    "description": item.get("Description").and_then(|v| v.as_str()).unwrap_or(""),
                    "star_count": item.get("StarCount").and_then(|v| v.as_str()).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0),
                    "pull_count": 0,
                    "is_official": item.get("IsOfficial").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("[OK]")).unwrap_or(false),
                    "is_automated": item.get("IsAutomated").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("[OK]")).unwrap_or(false),
                })
            })
            .collect()
    } else {
        Vec::new()
    };
    Ok(ok(
        json!({ "results": results, "source": "docker_cli" }),
        "Image search completed",
    ))
}

pub async fn update_container_resources(
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<ContainerResourcesBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return Err(AppError::BadRequest("Invalid container id".into()));
    }
    let mut args: Vec<String> = vec!["update".into()];
    if let Some(cpus) = &body.cpus {
        if !cpus.trim().is_empty() {
            args.push("--cpus".into());
            args.push(cpus.trim().to_string());
        }
    }
    if let Some(mem) = &body.memory {
        if !mem.trim().is_empty() {
            args.push("--memory".into());
            args.push(mem.trim().to_string());
        }
    }
    args.push(id.clone());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = run_safe_command("docker", &arg_refs, 10_000).await;
    if !out.ok {
        return Err(AppError::Internal(out.stderr));
    }
    Ok(ok(json!({ "id": id, "updated": true }), "Container resources updated"))
}

fn appstore_catalog_entries() -> Vec<serde_json::Value> {
    vec![
        // ── Web & CMS (6) ──
        json!({
            "id": "wordpress",
            "name": "WordPress",
            "category": "Web & CMS",
            "description": "Popular open-source CMS for websites, blogs, and e-commerce.",
            "icon": "bi-wordpress",
            "color": "#21759b",
            "image": "wordpress:latest",
            "defaultPort": 8081,
            "containerPort": 80,
            "volumes": ["./wp_data:/var/www/html"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "8081" },
                { "key": "WORDPRESS_DB_HOST", "label": "DB Host", "type": "text", "default": "host.docker.internal:3306" },
                { "key": "WORDPRESS_DB_NAME", "label": "DB Name", "type": "text", "default": "wordpress" },
                { "key": "WORDPRESS_DB_USER", "label": "DB User", "type": "text", "default": "root" },
                { "key": "WORDPRESS_DB_PASSWORD", "label": "DB Password", "type": "password", "default": "" }
            ]
        }),
        json!({
            "id": "ghost",
            "name": "Ghost CMS",
            "category": "Web & CMS",
            "description": "Modern publishing platform for newsletters, blogs, and memberships.",
            "icon": "bi-journal-richtext",
            "color": "#15171a",
            "image": "ghost:5-alpine",
            "defaultPort": 2368,
            "containerPort": 2368,
            "volumes": ["./ghost_data:/var/lib/ghost/content"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "2368" },
                { "key": "url", "label": "Public URL", "type": "text", "default": "http://localhost:2368" }
            ]
        }),
        json!({
            "id": "nginx-proxy-manager",
            "name": "Nginx Proxy Manager",
            "category": "Web & CMS",
            "description": "Visual reverse proxy UI with free Let's Encrypt SSL certificates.",
            "icon": "bi-diagram-3",
            "color": "#f15a29",
            "image": "jc21/nginx-proxy-manager:latest",
            "defaultPort": 81,
            "containerPort": 81,
            "volumes": ["./data:/data", "./letsencrypt:/etc/letsencrypt"],
            "fields": [{ "key": "port", "label": "Admin Port", "type": "number", "default": "81" }]
        }),
        json!({
            "id": "strapi",
            "name": "Strapi",
            "category": "Web & CMS",
            "description": "Open-source headless CMS for building customizable REST and GraphQL APIs.",
            "icon": "bi-braces-asterisk",
            "color": "#4945ff",
            "image": "strapi/strapi:latest",
            "defaultPort": 1337,
            "containerPort": 1337,
            "volumes": ["./strapi_app:/srv/app"],
            "fields": [{ "key": "port", "label": "API Port", "type": "number", "default": "1337" }]
        }),
        json!({
            "id": "directus",
            "name": "Directus",
            "category": "Web & CMS",
            "description": "Instant REST & GraphQL API and no-code data studio on any SQL database.",
            "icon": "bi-grid-1x2",
            "color": "#6644ff",
            "image": "directus/directus:latest",
            "defaultPort": 8055,
            "containerPort": 8055,
            "volumes": ["./uploads:/directus/uploads", "./database:/directus/database"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "8055" },
                { "key": "ADMIN_EMAIL", "label": "Admin Email", "type": "text", "default": "admin@example.com" },
                { "key": "ADMIN_PASSWORD", "label": "Admin Password", "type": "password", "default": "ChangeMe123!" }
            ]
        }),
        json!({
            "id": "wikijs",
            "name": "Wiki.js",
            "category": "Web & CMS",
            "description": "Modern, lightweight, and powerful wiki app built on Node.js.",
            "icon": "bi-book",
            "color": "#1976d2",
            "image": "ghcr.io/requarks/wiki:2",
            "defaultPort": 3008,
            "containerPort": 3000,
            "volumes": ["./wiki_data:/wiki/data"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "3008" },
                { "key": "DB_TYPE", "label": "DB Type (sqlite/postgres)", "type": "text", "default": "sqlite" },
                { "key": "DB_FILEPATH", "label": "SQLite Path", "type": "text", "default": "/wiki/data/database.sqlite" }
            ]
        }),
        // ── AI & LLM (5) ──
        json!({
            "id": "open-webui",
            "name": "Open WebUI",
            "category": "AI & LLM",
            "description": "User-friendly ChatGPT-like web interface for Ollama and OpenAI-compatible APIs.",
            "icon": "bi-robot",
            "color": "#38bdf8",
            "image": "ghcr.io/open-webui/open-webui:main",
            "defaultPort": 3005,
            "containerPort": 8080,
            "volumes": ["./open_webui_data:/app/backend/data"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "3005" },
                { "key": "OLLAMA_BASE_URL", "label": "Ollama URL", "type": "text", "default": "http://host.docker.internal:11434" }
            ]
        }),
        json!({
            "id": "ollama",
            "name": "Ollama",
            "category": "AI & LLM",
            "description": "Run Llama 3, Mistral, DeepSeek, and other LLMs locally via simple API.",
            "icon": "bi-cpu",
            "color": "#f8fafc",
            "image": "ollama/ollama:latest",
            "defaultPort": 11434,
            "containerPort": 11434,
            "volumes": ["./ollama_data:/root/.ollama"],
            "fields": [{ "key": "port", "label": "API Port", "type": "number", "default": "11434" }]
        }),
        json!({
            "id": "flowise",
            "name": "Flowise AI",
            "category": "AI & LLM",
            "description": "Drag & drop UI to build customized LLM flows, RAG pipelines, and AI agents.",
            "icon": "bi-node-plus",
            "color": "#8b5cf6",
            "image": "flowiseai/flowise:latest",
            "defaultPort": 3002,
            "containerPort": 3000,
            "volumes": ["./flowise_data:/root/.flowise"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "3002" },
                { "key": "FLOWISE_USERNAME", "label": "Username", "type": "text", "default": "admin" },
                { "key": "FLOWISE_PASSWORD", "label": "Password", "type": "password", "default": "ChangeMe123!" }
            ]
        }),
        json!({
            "id": "dify-web",
            "name": "Dify Web",
            "category": "AI & LLM",
            "description": "Open-source LLM app development platform with agentic workflows and RAG.",
            "icon": "bi-stars",
            "color": "#2563eb",
            "image": "langgenius/dify-web:latest",
            "defaultPort": 3006,
            "containerPort": 3000,
            "volumes": [],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "3006" }]
        }),
        json!({
            "id": "qdrant",
            "name": "Qdrant Vector DB",
            "category": "AI & LLM",
            "description": "High-performance vector similarity search engine for AI/RAG applications.",
            "icon": "bi-hexagon",
            "color": "#dc244c",
            "image": "qdrant/qdrant:latest",
            "defaultPort": 6333,
            "containerPort": 6333,
            "volumes": ["./qdrant_storage:/qdrant/storage"],
            "fields": [{ "key": "port", "label": "REST/UI Port", "type": "number", "default": "6333" }]
        }),
        // ── Dev & Tools (7) ──
        json!({
            "id": "portainer",
            "name": "Portainer CE",
            "category": "Dev & Tools",
            "description": "Lightweight Docker management UI for containers, images, networks, and volumes.",
            "icon": "bi-box-seam",
            "color": "#13bef9",
            "image": "portainer/portainer-ce:latest",
            "defaultPort": 9443,
            "containerPort": 9443,
            "volumes": ["/var/run/docker.sock:/var/run/docker.sock", "./portainer_data:/data"],
            "fields": [{ "key": "port", "label": "HTTPS Port", "type": "number", "default": "9443" }]
        }),
        json!({
            "id": "gitea",
            "name": "Gitea",
            "category": "Dev & Tools",
            "description": "Painless self-hosted Git service with issues, pull requests, and CI/CD.",
            "icon": "bi-git",
            "color": "#609926",
            "image": "gitea/gitea:latest",
            "defaultPort": 3000,
            "containerPort": 3000,
            "volumes": ["./gitea_data:/data"],
            "fields": [{ "key": "port", "label": "HTTP Port", "type": "number", "default": "3000" }]
        }),
        json!({
            "id": "code-server",
            "name": "VS Code Server",
            "category": "Dev & Tools",
            "description": "Run full VS Code inside your browser on your own server.",
            "icon": "bi-code-square",
            "color": "#007acc",
            "image": "lscr.io/linuxserver/code-server:latest",
            "defaultPort": 8443,
            "containerPort": 8443,
            "volumes": ["./config:/config"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "8443" },
                { "key": "PASSWORD", "label": "Access Password", "type": "password", "default": "ChangeMe123!" }
            ]
        }),
        json!({
            "id": "n8n",
            "name": "n8n Automation",
            "category": "Dev & Tools",
            "description": "Fair-code workflow automation tool with 400+ integrations and AI nodes.",
            "icon": "bi-shuffle",
            "color": "#ff6c37",
            "image": "docker.n8n.io/n8nio/n8n:latest",
            "defaultPort": 5678,
            "containerPort": 5678,
            "volumes": ["./n8n_data:/home/node/.n8n"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "5678" },
                { "key": "GENERIC_TIMEZONE", "label": "Timezone", "type": "text", "default": "Asia/Jakarta" }
            ]
        }),
        json!({
            "id": "minio",
            "name": "MinIO S3",
            "category": "Dev & Tools",
            "description": "High-performance S3-compatible object storage for backups and media.",
            "icon": "bi-hdd-network",
            "color": "#c72c48",
            "image": "minio/minio:latest",
            "defaultPort": 9001,
            "containerPort": 9001,
            "volumes": ["./minio_data:/data"],
            "command": "server /data --console-address \":9001\"",
            "fields": [
                { "key": "port", "label": "Console Port", "type": "number", "default": "9001" },
                { "key": "MINIO_ROOT_USER", "label": "Root User", "type": "text", "default": "minioadmin" },
                { "key": "MINIO_ROOT_PASSWORD", "label": "Root Password", "type": "password", "default": "ChangeMe123!" }
            ]
        }),
        json!({
            "id": "it-tools",
            "name": "IT-Tools",
            "category": "Dev & Tools",
            "description": "Handy collection of 80+ developer utilities (JWT, base64, regex, cron, etc.).",
            "icon": "bi-tools",
            "color": "#10b981",
            "image": "corentinth/it-tools:latest",
            "defaultPort": 8085,
            "containerPort": 80,
            "volumes": [],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "8085" }]
        }),
        json!({
            "id": "docmost",
            "name": "Docmost",
            "category": "Dev & Tools",
            "description": "Open-source collaborative wiki and documentation space (Notion alternative).",
            "icon": "bi-file-earmark-text",
            "color": "#4f46e5",
            "image": "docmost/docmost:latest",
            "defaultPort": 3007,
            "containerPort": 3000,
            "volumes": ["./docmost_data:/app/data/storage"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "3007" },
                { "key": "APP_URL", "label": "App URL", "type": "text", "default": "http://localhost:3007" }
            ]
        }),
        // ── Database (5) ──
        json!({
            "id": "postgres",
            "name": "PostgreSQL 16",
            "category": "Database",
            "description": "Advanced open-source relational database known for reliability and extensibility.",
            "icon": "bi-database-fill",
            "color": "#336791",
            "image": "postgres:16-alpine",
            "defaultPort": 5433,
            "containerPort": 5432,
            "volumes": ["./pg_data:/var/lib/postgresql/data"],
            "fields": [
                { "key": "port", "label": "Host Port", "type": "number", "default": "5433" },
                { "key": "POSTGRES_USER", "label": "Username", "type": "text", "default": "postgres" },
                { "key": "POSTGRES_PASSWORD", "label": "Password", "type": "password", "default": "ChangeMe123!" },
                { "key": "POSTGRES_DB", "label": "Default DB", "type": "text", "default": "appdb" }
            ]
        }),
        json!({
            "id": "mariadb",
            "name": "MariaDB 11",
            "category": "Database",
            "description": "Fast, drop-in open-source MySQL-compatible relational database server.",
            "icon": "bi-database",
            "color": "#003545",
            "image": "mariadb:11",
            "defaultPort": 3307,
            "containerPort": 3306,
            "volumes": ["./mariadb_data:/var/lib/mysql"],
            "fields": [
                { "key": "port", "label": "Host Port", "type": "number", "default": "3307" },
                { "key": "MARIADB_ROOT_PASSWORD", "label": "Root Password", "type": "password", "default": "ChangeMe123!" },
                { "key": "MARIADB_DATABASE", "label": "Default DB", "type": "text", "default": "appdb" }
            ]
        }),
        json!({
            "id": "redis",
            "name": "Redis 7",
            "category": "Database",
            "description": "In-memory key-value data store for caching, sessions, and queues.",
            "icon": "bi-lightning-charge",
            "color": "#dc382d",
            "image": "redis:7-alpine",
            "defaultPort": 6380,
            "containerPort": 6379,
            "volumes": ["./redis_data:/data"],
            "fields": [{ "key": "port", "label": "Host Port", "type": "number", "default": "6380" }]
        }),
        json!({
            "id": "mongo",
            "name": "MongoDB 7",
            "category": "Database",
            "description": "Popular NoSQL document database for scalable modern applications.",
            "icon": "bi-leaf",
            "color": "#47a248",
            "image": "mongo:7",
            "defaultPort": 27018,
            "containerPort": 27017,
            "volumes": ["./mongo_data:/data/db"],
            "fields": [
                { "key": "port", "label": "Host Port", "type": "number", "default": "27018" },
                { "key": "MONGO_INITDB_ROOT_USERNAME", "label": "Root Username", "type": "text", "default": "root" },
                { "key": "MONGO_INITDB_ROOT_PASSWORD", "label": "Root Password", "type": "password", "default": "ChangeMe123!" }
            ]
        }),
        json!({
            "id": "adminer",
            "name": "Adminer",
            "category": "Database",
            "description": "Lightweight single-file web UI to manage MySQL, PostgreSQL, SQLite, and more.",
            "icon": "bi-table",
            "color": "#34567c",
            "image": "adminer:latest",
            "defaultPort": 8082,
            "containerPort": 8080,
            "volumes": [],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "8082" }]
        }),
        // ── Media & Home (4) ──
        json!({
            "id": "jellyfin",
            "name": "Jellyfin",
            "category": "Media & Home",
            "description": "Free open-source media server to stream movies, TV shows, and music.",
            "icon": "bi-play-btn",
            "color": "#00a4dc",
            "image": "jellyfin/jellyfin:latest",
            "defaultPort": 8096,
            "containerPort": 8096,
            "volumes": ["./config:/config", "./cache:/cache", "./media:/media"],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "8096" }]
        }),
        json!({
            "id": "immich",
            "name": "Nextcloud",
            "category": "Media & Home",
            "description": "Self-hosted private cloud for files, photos, calendars, and collaboration.",
            "icon": "bi-cloud-fill",
            "color": "#0082c9",
            "image": "nextcloud:stable",
            "defaultPort": 8083,
            "containerPort": 80,
            "volumes": ["./nextcloud_data:/var/www/html"],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "8083" }]
        }),
        json!({
            "id": "homeassistant",
            "name": "Home Assistant",
            "category": "Media & Home",
            "description": "Open-source smart home automation prioritizing local control and privacy.",
            "icon": "bi-house-heart",
            "color": "#18bcf2",
            "image": "ghcr.io/home-assistant/home-assistant:stable",
            "defaultPort": 8123,
            "containerPort": 8123,
            "volumes": ["./config:/config"],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "8123" }]
        }),
        json!({
            "id": "syncthing",
            "name": "Syncthing",
            "category": "Media & Home",
            "description": "Continuous peer-to-peer file synchronization between your devices.",
            "icon": "bi-arrow-repeat",
            "color": "#0891b2",
            "image": "lscr.io/linuxserver/syncthing:latest",
            "defaultPort": 8384,
            "containerPort": 8384,
            "volumes": ["./config:/config", "./data:/data"],
            "fields": [{ "key": "port", "label": "Web GUI Port", "type": "number", "default": "8384" }]
        }),
        // ── Monitoring & Security (4) ──
        json!({
            "id": "uptime-kuma",
            "name": "Uptime Kuma",
            "category": "Monitoring & Security",
            "description": "Self-hosted monitoring tool with notifications for HTTP(s), TCP, DNS, and Docker.",
            "icon": "bi-activity",
            "color": "#5cdd8b",
            "image": "louislam/uptime-kuma:1",
            "defaultPort": 3001,
            "containerPort": 3001,
            "volumes": ["./kuma_data:/app/data"],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "3001" }]
        }),
        json!({
            "id": "vaultwarden",
            "name": "Vaultwarden",
            "category": "Monitoring & Security",
            "description": "Unofficial Bitwarden-compatible password manager server written in Rust.",
            "icon": "bi-shield-lock",
            "color": "#175ddc",
            "image": "vaultwarden/server:latest",
            "defaultPort": 8080,
            "containerPort": 80,
            "volumes": ["./vw_data:/data"],
            "fields": [{ "key": "port", "label": "Web Port", "type": "number", "default": "8080" }]
        }),
        json!({
            "id": "grafana",
            "name": "Grafana",
            "category": "Monitoring & Security",
            "description": "Open-source analytics and interactive visualization dashboards.",
            "icon": "bi-graph-up-arrow",
            "color": "#f46800",
            "image": "grafana/grafana-oss:latest",
            "defaultPort": 3003,
            "containerPort": 3000,
            "volumes": ["./grafana_data:/var/lib/grafana"],
            "fields": [
                { "key": "port", "label": "Web Port", "type": "number", "default": "3003" },
                { "key": "GF_SECURITY_ADMIN_PASSWORD", "label": "Admin Password", "type": "password", "default": "admin" }
            ]
        }),
        json!({
            "id": "adguard-home",
            "name": "AdGuard Home",
            "category": "Monitoring & Security",
            "description": "Network-wide DNS ad & tracker blocker with web admin dashboard.",
            "icon": "bi-shield-check",
            "color": "#68bc71",
            "image": "adguard/adguardhome:latest",
            "defaultPort": 3004,
            "containerPort": 3000,
            "volumes": ["./work:/opt/adguardhome/work", "./conf:/opt/adguardhome/conf"],
            "fields": [{ "key": "port", "label": "Setup UI Port", "type": "number", "default": "3004" }]
        }),
    ]
}

fn sanitize_compose_project(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(48)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn yaml_quote(s: &str) -> String {
    let esc = s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "");
    format!("\"{esc}\"")
}

pub async fn list_appstore(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let catalog = appstore_catalog_entries();
    Ok(ok(
        json!({ "catalog": catalog, "apps": catalog }),
        "Docker App Store catalog retrieved",
    ))
}

pub async fn install_appstore(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<AppStoreInstallBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "execute")?;
    let tpl_id = body
        .template_id
        .as_deref()
        .or(body.id.as_deref())
        .unwrap_or("")
        .trim();
    let custom_vals = body
        .custom_values
        .as_ref()
        .and_then(|v| v.as_object());

    let parse_port = |key: &str, default_p: u16| -> u16 {
        custom_vals
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_str().and_then(|s| s.trim().parse::<u16>().ok()).or_else(|| v.as_u64().map(|n| n as u16)))
            .filter(|p| *p >= 1)
            .unwrap_or(default_p)
    };

    let net = match body.network.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(n) => Some(validate_docker_network_name(n)?),
        None => None,
    };
    let is_host_or_none = matches!(net.as_deref(), Some("host") | Some("none"));
    let custom_net = net
        .as_deref()
        .filter(|n| !matches!(*n, "bridge" | "host" | "none"));

    // Custom Docker Hub image deploy path
    if let Some(raw_img) = body.custom_image.as_deref().filter(|s| !s.trim().is_empty()) {
        let image = validate_docker_image_ref(raw_img)?;
        let host_port = parse_port("port", 8080);
        let container_port = parse_port("containerPort", 80);
        let fallback_name = image
            .split('/')
            .next_back()
            .unwrap_or("dockerhub-app")
            .split(':')
            .next()
            .unwrap_or("dockerhub-app");
        let project = sanitize_compose_project(
            body.project_name.as_deref().unwrap_or(fallback_name),
            "dockerhub-app",
        );
        let mut yaml = format!(
            "services:\n  {project}:\n    image: {}\n    restart: unless-stopped\n",
            yaml_quote(&image)
        );
        if is_host_or_none {
            if let Some(mode) = net.as_deref() {
                yaml.push_str(&format!("    network_mode: {mode}\n"));
            }
        } else {
            yaml.push_str(&format!(
                "    ports:\n      - \"{host_port}:{container_port}\"\n"
            ));
            if let Some(cn) = custom_net {
                yaml.push_str(&format!("    networks:\n      - {cn}\n"));
            }
        }
        if let Some(cn) = custom_net {
            yaml.push_str(&format!("\nnetworks:\n  {cn}:\n    external: true\n"));
        }
        return deploy_compose(
            State(ctx),
            user,
            axum::Json(DeployComposeRequest { project_name: project, yaml }),
        )
        .await;
    }

    // Curated catalog template deploy path
    let catalog = appstore_catalog_entries();
    let entry = catalog
        .iter()
        .find(|e| e.get("id").and_then(|v| v.as_str()) == Some(tpl_id))
        .ok_or_else(|| AppError::NotFound("App not found in store".into()))?;

    let image = entry
        .get("image")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::Internal("Template image missing".into()))?;
    let default_port = entry.get("defaultPort").and_then(|v| v.as_u64()).unwrap_or(8080) as u16;
    let container_port = entry.get("containerPort").and_then(|v| v.as_u64()).unwrap_or(default_port as u64) as u16;
    let host_port = parse_port("port", default_port);

    let project = sanitize_compose_project(
        body.project_name.as_deref().unwrap_or(tpl_id),
        tpl_id,
    );

    let mut yaml = format!(
        "services:\n  {project}:\n    image: {}\n    restart: unless-stopped\n",
        yaml_quote(image)
    );
    if is_host_or_none {
        if let Some(mode) = net.as_deref() {
            yaml.push_str(&format!("    network_mode: {mode}\n"));
        }
    } else {
        yaml.push_str(&format!(
            "    ports:\n      - \"{host_port}:{container_port}\"\n"
        ));
        if let Some(cn) = custom_net {
            yaml.push_str(&format!("    networks:\n      - {cn}\n"));
        }
    }

    if let Some(cmd) = entry.get("command").and_then(|v| v.as_str()) {
        yaml.push_str(&format!("    command: {cmd}\n"));
    }

    if let Some(vols) = entry.get("volumes").and_then(|v| v.as_array()) {
        if !vols.is_empty() {
            yaml.push_str("    volumes:\n");
            for v in vols {
                if let Some(vs) = v.as_str() {
                    yaml.push_str(&format!("      - {}\n", yaml_quote(vs)));
                }
            }
        }
    }

    let mut env_lines = Vec::new();
    if let Some(fields) = entry.get("fields").and_then(|v| v.as_array()) {
        for f in fields {
            let key = f.get("key").and_then(|v| v.as_str()).unwrap_or("");
            if key.is_empty() || key == "port" || key == "containerPort" {
                continue;
            }
            let val = custom_vals
                .and_then(|m| m.get(key))
                .and_then(|v| v.as_str())
                .or_else(|| f.get("default").and_then(|v| v.as_str()))
                .unwrap_or("");
            if !val.is_empty() {
                env_lines.push(format!("      {key}: {}", yaml_quote(val)));
            }
        }
    }
    if !env_lines.is_empty() {
        yaml.push_str("    environment:\n");
        yaml.push_str(&env_lines.join("\n"));
        yaml.push('\n');
    }

    if let Some(cn) = custom_net {
        yaml.push_str(&format!("\nnetworks:\n  {cn}:\n    external: true\n"));
    }

    deploy_compose(
        State(ctx),
        user,
        axum::Json(DeployComposeRequest { project_name: project, yaml }),
    )
    .await
}

pub async fn compose_proxy(
    user: AuthUser,
    axum::Json(body): axum::Json<ComposeProxyBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("websites", "create")?;
    let domain = body.domain.trim().to_lowercase();
    if domain.is_empty() || !domain.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err(AppError::BadRequest("Invalid domain".into()));
    }
    let conf = format!(
        "server {{\n    listen 80;\n    server_name {domain};\n    location / {{\n        proxy_pass http://127.0.0.1:{};\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n    }}\n}}\n",
        body.port
    );
    let (path, enabled_opt) = panelku_core::distro::nginx_vhost_paths(&domain);
    tokio::fs::write(&path, conf.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if let Some(enabled_path) = enabled_opt {
        let _ = run_safe_command("ln", &["-sf", &path, &enabled_path], 3000).await;
    }
    let _ = run_safe_command("nginx", &["-t"], 5000).await;
    let _ = panelku_core::distro::service_control("nginx", "reload").await;
    Ok(ok(json!({ "domain": domain, "port": body.port }), "Reverse proxy configured"))
}

#[derive(Deserialize)]
pub struct ValidateComposeBody {
    pub yaml: String,
}

#[derive(Deserialize)]
pub struct ScanImageBody {
    pub image: String,
}

pub async fn validate_compose_yaml(
    State(ctx): State<InfraCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ValidateComposeBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let yaml = body.yaml.trim();
    if yaml.is_empty() {
        return Err(AppError::BadRequest("Konten docker-compose.yml tidak boleh kosong".into()));
    }

    let mut security_warnings = Vec::new();
    for (idx, line) in yaml.lines().enumerate() {
        let low = line.trim().to_ascii_lowercase();
        let ln = idx + 1;
        if low.starts_with('#') {
            continue;
        }
        if low.contains("privileged:") && low.contains("true") {
            security_warnings.push(json!({ "line": ln, "severity": "high", "message": "Privileged container mode terdeteksi (privileged: true)" }));
        }
        if low.contains("/:/") || low.contains("'/:/") || low.contains("\"/:/") {
            security_warnings.push(json!({ "line": ln, "severity": "critical", "message": "Bind mount host root '/' terdeteksi" }));
        }
        if low.contains("docker.sock") {
            security_warnings.push(json!({ "line": ln, "severity": "high", "message": "Docker socket mount (/var/run/docker.sock) memberi akses root daemon" }));
        }
        if low.contains("network_mode:") && low.contains("host") {
            security_warnings.push(json!({ "line": ln, "severity": "medium", "message": "network_mode: host melewati isolasi jaringan container" }));
        }
        if low.contains("pid:") && low.contains("host") {
            security_warnings.push(json!({ "line": ln, "severity": "high", "message": "pid: host membuka namespace proses host" }));
        }
        if low.contains("sys_admin") {
            security_warnings.push(json!({ "line": ln, "severity": "high", "message": "Capability SYS_ADMIN sangat berisiko" }));
        }
    }

    let tmp_dir = ctx.storage_dir.join("tmp");
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let tmp_file = tmp_dir.join(format!("compose-{}.yml", uuid::Uuid::new_v4()));
    tokio::fs::write(&tmp_file, yaml.as_bytes())
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_file, std::fs::Permissions::from_mode(0o600));
    }

    let tmp_str = tmp_file.to_string_lossy().into_owned();
    let has_docker = run_safe_command("which", &["docker"], 1500).await.ok;
    let (engine, syntax_valid, validation_output) = if has_docker {
        let out = run_safe_command("docker", &["compose", "-f", &tmp_str, "config", "--quiet"], 8000).await;
        ("docker-compose", out.ok, format!("{}\n{}", out.stdout, out.stderr).trim().to_string())
    } else if run_safe_command("which", &["podman"], 1500).await.ok {
        let out = run_safe_command("podman", &["compose", "-f", &tmp_str, "config", "--quiet"], 8000).await;
        ("podman-compose", out.ok, format!("{}\n{}", out.stdout, out.stderr).trim().to_string())
    } else {
        let basic_ok = yaml.contains("services:");
        ("static", basic_ok, if basic_ok { "YAML contains services section (docker compose CLI unavailable)".into() } else { "Missing 'services:' root key".into() })
    };

    let _ = tokio::fs::remove_file(&tmp_file).await;

    Ok(ok(
        json!({
            "valid": syntax_valid,
            "engine": engine,
            "output": validation_output,
            "securityWarnings": security_warnings,
            "warningCount": security_warnings.len(),
        }),
        if syntax_valid {
            "Validasi docker-compose.yml selesai"
        } else {
            "docker-compose.yml memiliki error sintaks"
        },
    ))
}

pub async fn runtime_info(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;

    let docker_installed = run_safe_command("which", &["docker"], 1500).await.ok;
    let podman_installed = run_safe_command("which", &["podman"], 1500).await.ok;
    let kubectl_installed = run_safe_command("which", &["kubectl"], 1500).await.ok;
    let k3s_installed = run_safe_command("which", &["k3s"], 1500).await.ok;

    let podman_containers: serde_json::Value = if podman_installed {
        let out = run_safe_command("podman", &["ps", "-a", "--format", "json"], 4000).await;
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!([]))
    } else {
        json!([])
    };

    let k8s_nodes: serde_json::Value = if kubectl_installed {
        let out = run_safe_command("kubectl", &["get", "nodes", "-o", "json"], 4000).await;
        serde_json::from_str::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|v| v.get("items").cloned())
            .unwrap_or_else(|| json!([]))
    } else {
        json!([])
    };

    Ok(ok(
        json!({
            "docker": { "installed": docker_installed },
            "podman": {
                "installed": podman_installed,
                "rootless": podman_installed,
                "containers": podman_containers,
            },
            "kubernetes": {
                "kubectlInstalled": kubectl_installed,
                "k3sInstalled": k3s_installed,
                "nodes": k8s_nodes,
            }
        }),
        "Informasi runtime container & K3s berhasil diambil",
    ))
}

pub async fn scan_image_trivy(
    user: AuthUser,
    axum::Json(body): axum::Json<ScanImageBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let image = body.image.trim();
    if image.is_empty()
        || image.len() > 256
        || image.starts_with('-')
        || image.contains("..")
        || image.chars().any(|c| {
            c.is_whitespace() || matches!(c, ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '<' | '>')
        })
    {
        return Err(AppError::BadRequest("Nama image Docker tidak valid".into()));
    }

    if !run_safe_command("which", &["trivy"], 1500).await.ok {
        return Ok(ok(
            json!({
                "scanner": "none",
                "installed": false,
                "image": image,
                "message": "Trivy belum terpasang pada host",
            }),
            "Trivy belum terpasang",
        ));
    }

    let out = run_safe_command(
        "trivy",
        &["image", "--format", "json", "--quiet", image],
        60_000,
    )
    .await;

    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut vulns_top = Vec::new();
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&out.stdout) {
        if let Some(results) = parsed.get("Results").and_then(|v| v.as_array()) {
            for r in results {
                if let Some(vulns) = r.get("Vulnerabilities").and_then(|v| v.as_array()) {
                    for v in vulns {
                        let sev = v["Severity"].as_str().unwrap_or("UNKNOWN").to_string();
                        *counts.entry(sev.clone()).or_insert(0) += 1;
                        if vulns_top.len() < 40 {
                            vulns_top.push(json!({
                                "id": v["VulnerabilityID"],
                                "pkgName": v["PkgName"],
                                "installedVersion": v["InstalledVersion"],
                                "fixedVersion": v["FixedVersion"],
                                "severity": sev,
                                "title": v["Title"],
                            }));
                        }
                    }
                }
            }
        }
    }

    Ok(ok(
        json!({
            "scanner": "trivy",
            "installed": true,
            "image": image,
            "severityCounts": counts,
            "vulnerabilities": vulns_top,
        }),
        "Pemindaian kerentanan image Docker selesai",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PodmanActionBody {
    pub container_id: String,
    pub action: String,
}

pub async fn podman_container_action(
    user: AuthUser,
    State(ctx): State<InfraCtx>,
    axum::Json(body): axum::Json<PodmanActionBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "manage")?;
    let cid = body.container_id.trim();
    if cid.is_empty()
        || cid.len() > 128
        || cid.starts_with('-')
        || !cid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(AppError::BadRequest("Invalid Podman container ID or name".into()));
    }
    let action = body.action.trim().to_lowercase();
    let args: Vec<&str> = match action.as_str() {
        "start" => vec!["start", cid],
        "stop" => vec!["stop", cid],
        "restart" => vec!["restart", cid],
        "rm" => vec!["rm", "-f", cid],
        _ => {
            return Err(AppError::BadRequest(
                "Unsupported Podman action (use start, stop, restart, rm)".into(),
            ));
        }
    };
    let out = run_safe_command("podman", &args, 15000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Podman {action} failed: {}",
            out.stderr.trim()
        )));
    }
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        format!("podman.{action}"),
        "docker",
        Some(cid.to_string()),
        None,
    );
    Ok(ok(
        json!({ "containerId": cid, "action": action, "output": out.stdout.trim() }),
        format!("Podman container {action} completed"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appstore_catalog_has_30_plus_valid_apps() {
        let catalog = appstore_catalog_entries();
        assert!(
            catalog.len() >= 30,
            "expected at least 30 apps, got {}",
            catalog.len()
        );
        for app in &catalog {
            assert!(app.get("id").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()));
            assert!(app.get("image").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()));
            let fields = app.get("fields").and_then(|v| v.as_array()).expect("fields array");
            for f in fields {
                assert!(
                    f.get("key").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()),
                    "field missing key in {:?}",
                    app.get("id")
                );
            }
        }
    }

    #[test]
    fn validate_docker_image_ref_checks_format() {
        assert!(validate_docker_image_ref("nginx:latest").is_ok());
        assert!(validate_docker_image_ref("ghcr.io/open-webui/open-webui:main").is_ok());
        assert!(validate_docker_image_ref("a").is_err());
        assert!(validate_docker_image_ref("-bad").is_err());
        assert!(validate_docker_image_ref("nginx; rm -rf /").is_err());
    }

    #[test]
    fn validate_docker_network_name_checks_format() {
        assert!(validate_docker_network_name("bridge").is_ok());
        assert!(validate_docker_network_name("host").is_ok());
        assert!(validate_docker_network_name("my_app-net.1").is_ok());
        assert!(validate_docker_network_name("").is_err());
        assert!(validate_docker_network_name("-invalid").is_err());
        assert!(validate_docker_network_name("net;rm -rf /").is_err());
    }
}
