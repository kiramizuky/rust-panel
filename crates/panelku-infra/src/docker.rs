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

pub async fn list_containers(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("docker", "read")?;
    let out = run_safe_command(
        "docker",
        &["ps", "-a", "--format", "{{json .}}"],
        8000,
    )
    .await;

    if !out.ok {
        return Ok(ok(
            json!({ "installed": false, "containers": [] }),
            "Docker daemon unavailable",
        ));
    }

    let containers: Vec<serde_json::Value> = out
        .stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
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
        out.stdout.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
    } else {
        Vec::new()
    };
    Ok(ok(images, "Images retrieved"))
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
    let info: serde_json::Value = if out.ok {
        serde_json::from_str(&out.stdout).unwrap_or_else(|_| json!({}))
    } else {
        json!({ "available": false })
    };
    Ok(ok(info, "Docker summary retrieved"))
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
    Ok(ok(parsed, "Container stats retrieved"))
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
