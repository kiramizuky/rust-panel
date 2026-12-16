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
    let mut args: Vec<String> = vec!["run".into(), "-d".into()];
    if let Some(ref name) = body.name {
        let n = name.trim();
        if !n.is_empty() {
            args.push("--name".into());
            args.push(n.to_string());
        }
    }
    if let Some(ref restart) = body.restart_policy {
        if !restart.trim().is_empty() {
            args.push("--restart".into());
            args.push(restart.trim().to_string());
        }
    }
    for p in body.ports.unwrap_or_default() {
        if !p.trim().is_empty() {
            args.push("-p".into());
            args.push(p.trim().to_string());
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
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComposeProxyBody {
    pub domain: String,
    pub port: u16,
}

pub async fn search_images(
    user: AuthUser,
    axum::extract::Query(query): axum::extract::Query<ImageSearchQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let term = query.q.trim();
    if term.is_empty() || term.len() > 64 || term.contains(char::is_whitespace) {
        return Err(AppError::BadRequest("Invalid search term".into()));
    }
    let out = run_safe_command("docker", &["search", "--limit", "20", "--format", "{{json .}}", term], 10_000).await;
    let results: Vec<serde_json::Value> = if out.ok {
        out.stdout.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    } else {
        Vec::new()
    };
    Ok(ok(json!({ "results": results }), "Image search completed"))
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

pub async fn list_appstore(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let catalog = vec![
        json!({
            "id": "portainer",
            "name": "Portainer CE",
            "category": "management",
            "description": "Lightweight Docker management UI for containers, images, networks, and volumes.",
            "icon": "bi-box-seam",
            "color": "#13bef9",
            "defaultPort": 9443,
            "fields": [{ "name": "port", "label": "Web Port", "default": "9443" }]
        }),
        json!({
            "id": "uptime-kuma",
            "name": "Uptime Kuma",
            "category": "monitoring",
            "description": "Self-hosted monitoring tool with notifications for HTTP(s), TCP, DNS, and Docker.",
            "icon": "bi-activity",
            "color": "#5cdd8b",
            "defaultPort": 3001,
            "fields": [{ "name": "port", "label": "Web Port", "default": "3001" }]
        }),
        json!({
            "id": "gitea",
            "name": "Gitea",
            "category": "devtools",
            "description": "Painless self-hosted Git service with issues, pull requests, and CI/CD.",
            "icon": "bi-git",
            "color": "#609926",
            "defaultPort": 3000,
            "fields": [{ "name": "port", "label": "HTTP Port", "default": "3000" }]
        }),
        json!({
            "id": "minio",
            "name": "MinIO S3",
            "category": "storage",
            "description": "High-performance S3-compatible object storage for backups and media.",
            "icon": "bi-hdd-network",
            "color": "#c72c48",
            "defaultPort": 9001,
            "fields": [{ "name": "port", "label": "Console Port", "default": "9001" }]
        }),
        json!({
            "id": "vaultwarden",
            "name": "Vaultwarden",
            "category": "security",
            "description": "Unofficial Bitwarden-compatible password manager server written in Rust.",
            "icon": "bi-shield-lock",
            "color": "#175ddc",
            "defaultPort": 8080,
            "fields": [{ "name": "port", "label": "Web Port", "default": "8080" }]
        }),
    ];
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
        .unwrap_or("");
    let (image, port) = match tpl_id {
        "portainer" => ("portainer/portainer-ce:latest", 9443),
        "uptime-kuma" => ("louislam/uptime-kuma:1", 3001),
        "gitea" => ("gitea/gitea:latest", 3000),
        "minio" => ("minio/minio:latest", 9001),
        "vaultwarden" => ("vaultwarden/server:latest", 8080),
        _ => return Err(AppError::NotFound("App not found in store".into())),
    };
    let project = body.project_name.unwrap_or_else(|| tpl_id.to_string());
    let yaml = format!(
        "services:\n  {project}:\n    image: {image}\n    restart: unless-stopped\n    ports:\n      - \"{port}:{port}\"\n"
    );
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
