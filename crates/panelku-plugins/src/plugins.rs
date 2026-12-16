use axum::{
    extract::{Path, State},
    response::IntoResponse,
    Json,
};
use serde::Deserialize;
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::PluginsCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutoUpdateBody {
    pub enabled: bool,
}

struct PluginDef {
    id: &'static str,
    name: &'static str,
    category: &'static str,
    binary: &'static str,
    logical_pkg: &'static str,
}

const CATALOG: &[PluginDef] = &[
    PluginDef {
        id: "docker",
        name: "Docker Engine & Compose",
        category: "containers",
        binary: "docker",
        logical_pkg: "docker",
    },
    PluginDef {
        id: "nginx",
        name: "Nginx Web Server",
        category: "webserver",
        binary: "nginx",
        logical_pkg: "nginx",
    },
    PluginDef {
        id: "caddy",
        name: "Caddy Web Server",
        category: "webserver",
        binary: "caddy",
        logical_pkg: "caddy",
    },
    PluginDef {
        id: "apache",
        name: "Apache HTTP Server",
        category: "webserver",
        binary: "apache2",
        logical_pkg: "apache",
    },
    PluginDef {
        id: "mariadb",
        name: "MariaDB / MySQL Server",
        category: "database",
        binary: "mysql",
        logical_pkg: "mariadb",
    },
    PluginDef {
        id: "postgres",
        name: "PostgreSQL Server",
        category: "database",
        binary: "psql",
        logical_pkg: "postgres",
    },
    PluginDef {
        id: "redis",
        name: "Redis In-Memory Store",
        category: "database",
        binary: "redis-server",
        logical_pkg: "redis",
    },
    PluginDef {
        id: "certbot",
        name: "Certbot Let's Encrypt SSL",
        category: "security",
        binary: "certbot",
        logical_pkg: "certbot",
    },
    PluginDef {
        id: "rclone",
        name: "Rclone Cloud Sync",
        category: "backup",
        binary: "rclone",
        logical_pkg: "rclone",
    },
    PluginDef {
        id: "fail2ban",
        name: "Fail2Ban Intrusion Prevention",
        category: "security",
        binary: "fail2ban-client",
        logical_pkg: "fail2ban",
    },
];

fn find_plugin(id: &str) -> Option<&'static PluginDef> {
    CATALOG.iter().find(|p| p.id == id)
}

pub async fn list_plugins(
    user: AuthUser,
    State(_ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;

    let mut items = Vec::with_capacity(CATALOG.len());
    for def in CATALOG {
        let installed = run_safe_command("which", &[def.binary], 2000).await.ok;
        items.push(json!({
            "id": def.id,
            "name": def.name,
            "category": def.category,
            "binary": def.binary,
            "installed": installed,
        }));
    }

    Ok(ok(
        json!({ "plugins": items }),
        "Daftar plugin berhasil diambil",
    ))
}

pub async fn install_or_update_plugin(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;

    let def = find_plugin(&id)
        .ok_or_else(|| AppError::NotFound("Plugin tidak ditemukan dalam katalog".into()))?;

    let lock_key = format!("plugin_op:{}", def.id);
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let cmd = if def.id == "docker" {
        "curl -fsSL https://get.docker.com | sh".to_string()
    } else {
        panelku_core::distro::pkg_install_cmd(def.logical_pkg).await
    };

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Install/Update {}", def.name),
            "bash",
            vec!["-c".into(), cmd],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({ "processId": process_id, "pluginId": def.id }),
        format!("Proses instalasi/pembaruan {} dimulai", def.name),
    ))
}

pub async fn uninstall_plugin(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;

    let def = find_plugin(&id)
        .ok_or_else(|| AppError::NotFound("Plugin tidak ditemukan dalam katalog".into()))?;

    let lock_key = format!("plugin_op:{}", def.id);
    let guard = ctx
        .locks
        .try_acquire_owned(&lock_key)
        .map_err(AppError::Conflict)?;

    let cmd = panelku_core::distro::pkg_remove_cmd(def.logical_pkg).await;

    let process_id = ctx
        .processes
        .spawn_command(
            format!("Uninstall {}", def.name),
            "bash",
            vec!["-c".into(), cmd],
            Some(guard),
        )
        .await;

    Ok(ok(
        json!({ "processId": process_id, "pluginId": def.id }),
        format!("Proses penghapusan {} dimulai", def.name),
    ))
}

pub async fn check_plugin_updates(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;

    let auto_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'plugins_auto_update'")
            .fetch_optional(&ctx.db)
            .await?;

    let auto_update = auto_row
        .and_then(|(v,)| v)
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);

    Ok(ok(
        json!({
            "autoUpdate": auto_update,
            "checkedAt": chrono::Utc::now().to_rfc3339(),
            "updatesAvailable": [],
        }),
        "Pemeriksaan pembaruan plugin selesai",
    ))
}

pub async fn set_auto_update(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    Json(body): Json<AutoUpdateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    let val = if body.enabled { "true" } else { "false" };

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'plugins_auto_update', ?2, 'boolean', 'plugins', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(val)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "autoUpdate": body.enabled }),
        "Pengaturan auto-update plugin diperbarui",
    ))
}
