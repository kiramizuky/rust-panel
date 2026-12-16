use std::path::Path;

use axum::extract::{Path as AxumPath, State};
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;

use crate::router::PluginsCtx;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginManifest {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub color: String,
}

/// Synchronously discover all plugins containing a `plugin.json` manifest in `plugins_dir`.
pub fn load_plugin_manifests(plugins_dir: &Path) -> Vec<PluginManifest> {
    let mut list = Vec::new();
    let Ok(entries) = std::fs::read_dir(plugins_dir) else {
        return list;
    };

    for entry in entries.flatten() {
        let dir_path = entry.path();
        if !dir_path.is_dir() {
            continue;
        }
        let folder = entry.file_name().to_string_lossy().to_string();
        if folder == "shared" || folder.starts_with('.') {
            continue;
        }
        let manifest_path = dir_path.join("plugin.json");
        if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
            if let Ok(mut manifest) = serde_json::from_str::<PluginManifest>(&raw) {
                if manifest.id.is_empty() {
                    manifest.id = folder.clone();
                }
                if manifest.path.is_empty() {
                    manifest.path = format!("/plugins/{folder}");
                }
                if manifest.icon.is_empty() {
                    manifest.icon = "bi-plugin".to_string();
                }
                if manifest.color.is_empty() {
                    manifest.color = "#38bdf8".to_string();
                }
                list.push(manifest);
            }
        }
    }

    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

pub async fn list_loaded_plugins(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "read")?;
    let manifests = load_plugin_manifests(&ctx.plugins_dir);
    Ok(ok(
        json!({ "plugins": manifests, "count": manifests.len() }),
        "Loaded plugins retrieved",
    ))
}

pub async fn toggle_plugin(
    user: AuthUser,
    State(ctx): State<PluginsCtx>,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("plugins", "manage")?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(AppError::BadRequest("Invalid plugin id".into()));
    }
    let key = format!("plugin_enabled_{id}");
    let existing: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = ?1")
            .bind(&key)
            .fetch_optional(&ctx.db)
            .await?;

    let currently_enabled = existing
        .and_then(|(v,)| v)
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);
    let next_enabled = !currently_enabled;

    let sid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'boolean', 'plugins', ?4, ?4)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&sid)
    .bind(&key)
    .bind(if next_enabled { "true" } else { "false" })
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "id": id, "enabled": next_enabled }),
        "Plugin state toggled",
    ))
}
