use axum::extract::{Path, State};
use axum::response::IntoResponse;
use axum::Json;
use chrono::Utc;
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use panelku_core::response::ok;
use panelku_core::AppError;

use crate::rbac::AuthUser;
use crate::router::AuthCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserBody {
    pub username: Option<String>,
    pub email: Option<String>,
    pub password: Option<String>,
    #[serde(alias = "role")]
    pub role_id: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub is_active: Option<bool>,
    pub status: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateAiSettingsBody {
    pub provider: Option<String>,
    pub api_key: Option<String>,
    pub model: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSsoConfigBody {
    pub enabled: Option<bool>,
    pub provider: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub issuer_url: Option<String>,
    pub redirect_uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveLdapConfigBody {
    pub enabled: Option<bool>,
    pub url: Option<String>,
    pub bind_dn: Option<String>,
    pub bind_password: Option<String>,
    pub base_dn: Option<String>,
    pub user_filter: Option<String>,
}

#[derive(Deserialize)]
pub struct LdapLoginBody {
    pub username: String,
    pub password: String,
}

pub async fn get_user(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "read")?;

    let row: Option<(
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
        i64,
        i64,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT u.id, u.username, u.email, u.role_id, u.first_name, u.last_name,
                u.is_active, u.is_super_admin, u.two_factor_enabled, u.created_at,
                r.name, r.slug, r.color
         FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
         WHERE u.id = ?1",
    )
    .bind(&id)
    .fetch_optional(&ctx.db)
    .await?;

    let (
        uid,
        username,
        email,
        role_id,
        first_name,
        last_name,
        is_active,
        is_super_admin,
        tfa,
        created_at,
        role_name,
        role_slug,
        role_color,
    ) = row.ok_or_else(|| AppError::NotFound("User not found".into()))?;

    let active = is_active != 0;
    let r_name = role_name.unwrap_or_else(|| role_id.clone());
    let r_slug = role_slug.unwrap_or_else(|| role_id.clone());
    let r_color = role_color.unwrap_or_else(|| "#6c757d".into());

    Ok(ok(
        json!({
            "id": uid,
            "username": username,
            "email": email,
            "roleId": role_id,
            "role": {
                "id": role_id,
                "name": r_name,
                "slug": r_slug,
                "color": r_color,
            },
            "firstName": first_name,
            "lastName": last_name,
            "isActive": active,
            "status": if active { "active" } else { "inactive" },
            "isSuperAdmin": is_super_admin != 0,
            "twoFactorEnabled": tfa != 0,
            "createdAt": created_at,
        }),
        "User retrieved",
    ))
}

pub async fn update_user(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
    Json(body): Json<UpdateUserBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "update")?;

    let exists: Option<(String,)> = sqlx::query_as("SELECT id FROM users WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    if exists.is_none() {
        return Err(AppError::NotFound("User not found".into()));
    }

    let now = Utc::now().to_rfc3339();
    if let Some(username) = body.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        sqlx::query("UPDATE users SET username = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(username)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(email) = &body.email {
        sqlx::query("UPDATE users SET email = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(email.trim())
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(role_raw) = body.role_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let resolved_role_id = crate::handlers::resolve_role_id(&ctx.db, Some(role_raw)).await?;
        sqlx::query("UPDATE users SET role_id = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(&resolved_role_id)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(first_name) = &body.first_name {
        sqlx::query("UPDATE users SET first_name = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(first_name.trim())
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(last_name) = &body.last_name {
        sqlx::query("UPDATE users SET last_name = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(last_name.trim())
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    let active_opt = body.is_active.or_else(|| {
        body.status.as_deref().map(|s| {
            let s = s.trim();
            !s.eq_ignore_ascii_case("inactive") && !s.eq_ignore_ascii_case("disabled")
        })
    });
    if let Some(active) = active_opt {
        sqlx::query("UPDATE users SET is_active = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(if active { 1_i64 } else { 0_i64 })
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(pw) = body.password.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let hashed = crate::password::hash_password(pw)?;
        sqlx::query("UPDATE users SET password = ?1, password_changed_at = ?2, updated_at = ?3 WHERE id = ?4")
            .bind(hashed)
            .bind(&now)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }

    Ok(ok(json!({ "id": id, "updated": true }), "User updated"))
}

pub async fn delete_user(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "delete")?;
    if user.id == id {
        return Err(AppError::BadRequest("Cannot delete your own account".into()));
    }

    sqlx::query("DELETE FROM sessions WHERE user_id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    let res = sqlx::query("DELETE FROM users WHERE id = ?1 AND is_super_admin = 0")
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    if res.rows_affected() == 0 {
        return Err(AppError::BadRequest("User not found or is super admin".into()));
    }

    Ok(ok(json!({ "id": id, "deleted": true }), "User deleted"))
}

pub async fn toggle_user(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "update")?;
    if user.id == id {
        return Err(AppError::BadRequest("Cannot disable your own account".into()));
    }

    let row: Option<(i64,)> = sqlx::query_as("SELECT is_active FROM users WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (current,) = row.ok_or_else(|| AppError::NotFound("User not found".into()))?;
    let next = if current == 0 { 1 } else { 0 };
    let now = Utc::now().to_rfc3339();

    sqlx::query("UPDATE users SET is_active = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(next)
        .bind(&now)
        .bind(&id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(
        json!({ "id": id, "isActive": next != 0 }),
        "User status toggled",
    ))
}

pub async fn generate_my_api_key(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    let mut bytes = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut bytes);
    let raw_key = format!("pk_{}", hex::encode(bytes));
    let encrypted = ctx.vault.encrypt(&raw_key)?;
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "UPDATE users SET api_key = ?1, api_key_enabled = 1, updated_at = ?2 WHERE id = ?3",
    )
    .bind(&encrypted)
    .bind(&now)
    .bind(&user.id)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({ "apiKey": raw_key, "enabled": true }),
        "API key generated (save it now; it will not be shown again)",
    ))
}

pub async fn revoke_my_api_key(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE users SET api_key = NULL, api_key_enabled = 0, updated_at = ?1 WHERE id = ?2",
    )
    .bind(&now)
    .bind(&user.id)
    .execute(&ctx.db)
    .await?;

    Ok(ok(json!({ "enabled": false }), "API key revoked"))
}

pub async fn get_my_ai_settings(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;

    let mut val: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "provider": "openai", "apiKey": "", "model": "gpt-4o-mini" }));

    if let Some(obj) = val.as_object_mut() {
        let has_key = obj
            .get("apiKey")
            .and_then(|v| v.as_str())
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        obj.insert("apiKey".into(), Value::String(if has_key { "********".into() } else { String::new() }));
        obj.insert("hasApiKey".into(), Value::Bool(has_key));
    }

    Ok(ok(val, "AI settings retrieved"))
}

pub async fn update_my_ai_settings(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<UpdateAiSettingsBody>,
) -> Result<impl IntoResponse, AppError> {
    let row: Option<(String,)> =
        sqlx::query_as("SELECT ai_settings FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;

    let mut current: Value = row
        .and_then(|(s,)| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "provider": "openai", "apiKey": "", "model": "gpt-4o-mini" }));

    if let Some(obj) = current.as_object_mut() {
        if let Some(p) = body.provider {
            obj.insert("provider".into(), Value::String(p));
        }
        if let Some(m) = body.model {
            obj.insert("model".into(), Value::String(m));
        }
        if let Some(k) = body.api_key {
            if !k.is_empty() && k != "********" {
                let enc = ctx.vault.encrypt(&k)?;
                obj.insert("apiKey".into(), Value::String(enc));
            }
        }
    }

    let now = Utc::now().to_rfc3339();
    sqlx::query("UPDATE users SET ai_settings = ?1, updated_at = ?2 WHERE id = ?3")
        .bind(current.to_string())
        .bind(&now)
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;

    Ok(ok(json!({ "saved": true }), "AI settings updated"))
}

async fn fetch_user_sessions(db: &sqlx::SqlitePool, user_id: &str) -> Result<Vec<Value>, AppError> {
    let rows: Vec<(String, Option<String>, Option<String>, Option<String>, i64, Option<String>, String, String)> =
        sqlx::query_as(
            "SELECT id, device_info, user_agent, ip, is_active, last_active, expires_at, created_at
             FROM sessions WHERE user_id = ?1 AND is_active = 1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(db)
        .await?;

    Ok(rows
        .into_iter()
        .map(|(id, device_info, ua, ip, is_active, last_active, expires_at, created_at)| {
            json!({
                "id": id,
                "deviceInfo": device_info,
                "userAgent": ua,
                "ip": ip,
                "isActive": is_active != 0,
                "lastActive": last_active,
                "expiresAt": expires_at,
                "createdAt": created_at,
            })
        })
        .collect())
}

pub async fn list_my_sessions(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    let sessions = fetch_user_sessions(&ctx.db, &user.id).await?;
    Ok(ok(json!({ "sessions": sessions }), "Sessions retrieved"))
}

pub async fn revoke_my_session(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    sqlx::query("UPDATE sessions SET is_active = 0 WHERE id = ?1 AND user_id = ?2")
        .bind(&session_id)
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "revoked": true }), "Session revoked"))
}

pub async fn revoke_all_my_sessions(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    sqlx::query("UPDATE sessions SET is_active = 0 WHERE user_id = ?1")
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "revokedAll": true }), "All sessions revoked"))
}

pub async fn list_user_sessions(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "read")?;
    let sessions = fetch_user_sessions(&ctx.db, &id).await?;
    Ok(ok(json!({ "sessions": sessions }), "User sessions retrieved"))
}

pub async fn revoke_user_session(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path((id, session_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "update")?;
    sqlx::query("UPDATE sessions SET is_active = 0 WHERE id = ?1 AND user_id = ?2")
        .bind(&session_id)
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "revoked": true }), "User session revoked"))
}

pub async fn revoke_all_user_sessions(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "update")?;
    sqlx::query("UPDATE sessions SET is_active = 0 WHERE user_id = ?1")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "revokedAll": true }), "All user sessions revoked"))
}

// --- Passkey / WebAuthn ---
pub async fn list_passkeys(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    let rows: Vec<(String, Option<String>, String, Option<String>)> = sqlx::query_as(
        "SELECT id, device_name, created_at, last_used_at FROM passkeys WHERE user_id = ?1 ORDER BY created_at DESC",
    )
    .bind(&user.id)
    .fetch_all(&ctx.db)
    .await?;

    let passkeys: Vec<Value> = rows
        .into_iter()
        .map(|(id, device_name, created_at, last_used_at)| {
            json!({
                "id": id,
                "deviceName": device_name,
                "createdAt": created_at,
                "lastUsedAt": last_used_at,
            })
        })
        .collect();

    Ok(ok(json!({ "passkeys": passkeys }), "Passkeys retrieved"))
}

pub async fn delete_passkey(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    sqlx::query("DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2")
        .bind(&id)
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "deleted": true }), "Passkey removed"))
}

pub async fn passkey_register_options(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    Ok(ok(
        json!({
            "challenge": hex::encode(challenge),
            "rp": { "name": "PanelKu", "id": "localhost" },
            "user": { "id": user.id, "name": user.username, "displayName": user.username },
        }),
        "WebAuthn registration options",
    ))
}

pub async fn passkey_auth_options() -> Result<impl IntoResponse, AppError> {
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    Ok(ok(
        json!({ "challenge": hex::encode(challenge), "timeout": 60000 }),
        "WebAuthn authentication options",
    ))
}

pub async fn passkey_not_implemented() -> Result<impl IntoResponse, AppError> {
    Err::<(), AppError>(AppError::BadRequest(
        "WebAuthn cryptographic assertion verification requires full RP origin configuration".into(),
    ))
}

// --- SSO & LDAP Config ---
pub async fn get_sso_config(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'auth_sso_config'")
            .fetch_optional(&ctx.db)
            .await?;

    let mut val: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "enabled": false, "provider": "oidc" }));

    if let Some(obj) = val.as_object_mut() {
        let has_secret = obj.get("encryptedSecret").is_some();
        obj.remove("encryptedSecret");
        obj.insert("hasClientSecret".into(), Value::Bool(has_secret));
    }

    Ok(ok(val, "SSO configuration retrieved"))
}

pub async fn save_sso_config(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<SaveSsoConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;

    let enc_secret = match body.client_secret.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(ctx.vault.encrypt(s)?),
        None => None,
    };

    let payload = json!({
        "enabled": body.enabled.unwrap_or(false),
        "provider": body.provider.unwrap_or_else(|| "oidc".into()),
        "clientId": body.client_id.unwrap_or_default(),
        "encryptedSecret": enc_secret,
        "issuerUrl": body.issuer_url.unwrap_or_default(),
        "redirectUri": body.redirect_uri.unwrap_or_default(),
    })
    .to_string();

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'auth_sso_config', ?2, 'json', 'auth', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(json!({ "saved": true }), "SSO configuration saved"))
}

pub async fn get_ldap_config(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'auth_ldap_config'")
            .fetch_optional(&ctx.db)
            .await?;

    let mut val: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({ "enabled": false }));

    if let Some(obj) = val.as_object_mut() {
        let has_pw = obj.get("encryptedBindPassword").is_some();
        obj.remove("encryptedBindPassword");
        obj.insert("hasBindPassword".into(), Value::Bool(has_pw));
    }

    Ok(ok(val, "LDAP configuration retrieved"))
}

pub async fn save_ldap_config(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<SaveLdapConfigBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;

    let enc_pw = match body.bind_password.as_deref().filter(|s| !s.is_empty()) {
        Some(s) => Some(ctx.vault.encrypt(s)?),
        None => None,
    };

    let payload = json!({
        "enabled": body.enabled.unwrap_or(false),
        "url": body.url.unwrap_or_default(),
        "bindDn": body.bind_dn.unwrap_or_default(),
        "encryptedBindPassword": enc_pw,
        "baseDn": body.base_dn.unwrap_or_default(),
        "userFilter": body.user_filter.unwrap_or_else(|| "(uid={{username}})".into()),
    })
    .to_string();

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'auth_ldap_config', ?2, 'json', 'auth', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(&payload)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(json!({ "saved": true }), "LDAP configuration saved"))
}

pub async fn test_ldap(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    Ok(ok(
        json!({ "reachable": false, "message": "LDAP bind client integration scheduled in R4" }),
        "LDAP test completed",
    ))
}

pub async fn ldap_login(Json(_body): Json<LdapLoginBody>) -> Result<impl IntoResponse, AppError> {
    Err::<(), AppError>(AppError::BadRequest("LDAP authentication is not enabled".into()))
}

pub async fn sso_authorize(Path(provider): Path<String>) -> Result<impl IntoResponse, AppError> {
    Err::<(), AppError>(AppError::BadRequest(format!(
        "SSO provider '{provider}' is not configured"
    )))
}

/// Seed default super_admin role and admin user on a fresh database (users == 0).
pub async fn seed_default_admin(db: &sqlx::SqlitePool) {
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(db)
        .await
        .unwrap_or((1,));
    if count.0 > 0 {
        return;
    }

    let now = Utc::now().to_rfc3339();
    let role_id = "role_super_admin";
    let _ = sqlx::query(
        "INSERT OR IGNORE INTO roles (id, name, slug, description, permissions, is_system, is_active, color, created_at, updated_at)
         VALUES (?1, 'Super Admin', 'super_admin', 'Full system access', '[\"*\"]', 1, 1, '#ef4444', ?2, ?2)",
    )
    .bind(role_id)
    .bind(&now)
    .execute(db)
    .await;

    let init_pw = std::env::var("ADMIN_INIT_PASSWORD")
        .ok()
        .filter(|s| s.len() >= 8)
        .unwrap_or_else(|| {
            let mut buf = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut buf);
            hex::encode(buf)
        });

    if let Ok(hashed) = crate::password::hash_password(&init_pw) {
        let uid = Uuid::new_v4().to_string();
        let res = sqlx::query(
            "INSERT INTO users (id, username, email, password, role_id, first_name, is_active, is_super_admin, must_change_password, created_at, updated_at)
             VALUES (?1, 'admin', 'admin@localhost.localdomain', ?2, ?3, 'Admin', 1, 1, 1, ?4, ?4)",
        )
        .bind(&uid)
        .bind(&hashed)
        .bind(role_id)
        .bind(&now)
        .execute(db)
        .await;

        if res.is_ok() {
            tracing::warn!(
                username = "admin",
                password = %init_pw,
                "Seeded initial super-admin account on fresh database (change password after first login)"
            );
        }
    }
}

pub async fn list_role_resources(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "read")?;
    Ok(ok(
        json!({
            "resources": [
                "dashboard", "monitor", "terminal", "filemanager", "docker", "websites",
                "ssl", "database", "backup", "cron", "firewall", "system", "waf",
                "alerts", "dns", "plugins", "cluster", "users", "roles", "vulnerabilities",
                "hardening", "fim", "autoheal", "updater", "analytics", "settings"
            ],
            "actions": ["read", "create", "update", "delete", "execute"]
        }),
        "Role resources retrieved",
    ))
}

pub async fn get_role(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "read")?;
    let row: Option<(String, String, String, Option<String>, String, i64, i64, String)> =
        sqlx::query_as(
            "SELECT id, name, slug, description, permissions, is_system, is_active, color FROM roles WHERE id = ?1",
        )
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let (rid, name, slug, desc, perms, is_sys, is_act, color) =
        row.ok_or_else(|| AppError::NotFound("Role not found".into()))?;
    Ok(ok(
        json!({
            "role": {
                "id": rid, "name": name, "slug": slug, "description": desc,
                "permissions": serde_json::from_str::<Value>(&perms).unwrap_or_else(|_| json!([])),
                "isSystem": is_sys != 0, "isActive": is_act != 0, "color": color,
            }
        }),
        "Role retrieved",
    ))
}

#[derive(Deserialize)]
pub struct UpdateRoleBody {
    pub name: Option<String>,
    pub description: Option<String>,
    pub permissions: Option<Vec<String>>,
    pub color: Option<String>,
}

pub async fn update_role(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
    Json(body): Json<UpdateRoleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "update")?;
    let now = Utc::now().to_rfc3339();
    if let Some(name) = &body.name {
        sqlx::query("UPDATE roles SET name = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(name.trim())
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(desc) = &body.description {
        sqlx::query("UPDATE roles SET description = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(desc)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(perms) = &body.permissions {
        let pjson = serde_json::to_string(perms).unwrap_or_else(|_| "[]".into());
        sqlx::query("UPDATE roles SET permissions = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(&pjson)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(color) = &body.color {
        sqlx::query("UPDATE roles SET color = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(color)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    Ok(ok(json!({ "id": id, "updated": true }), "Role updated"))
}

pub async fn delete_role(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "delete")?;
    let res = sqlx::query("DELETE FROM roles WHERE id = ?1 AND is_system = 0")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::BadRequest("Role not found or is a system role".into()));
    }
    Ok(ok(json!({ "id": id, "deleted": true }), "Role deleted"))
}

pub async fn audit_stats(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let total: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_logs")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let failed: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_logs WHERE status != 'success'")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    Ok(ok(
        json!({ "total": total.0, "failed": failed.0 }),
        "Audit stats retrieved",
    ))
}

pub async fn get_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'password_policy'")
            .fetch_optional(&ctx.db)
            .await?;
    let policy: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| {
            json!({
                "minLength": 8,
                "requireUppercase": true,
                "requireNumber": true,
                "requireSpecial": false,
                "maxAgeDays": 90
            })
        });
    Ok(ok(json!({ "policy": policy }), "Password policy retrieved"))
}

pub async fn update_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'password_policy', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(body.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    // Append to password_policy_history in SQLite settings
    let hist_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'password_policy_history'")
            .fetch_optional(&ctx.db)
            .await?;
    let mut history: Vec<Value> = hist_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    history.insert(
        0,
        json!({
            "id": Uuid::new_v4().to_string(),
            "changedBy": user.username,
            "changedAt": now,
            "policy": body,
        }),
    );
    history.truncate(50);
    let hist_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'password_policy_history', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&hist_id)
    .bind(serde_json::to_string(&history).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(json!({ "saved": true }), "Password policy updated"))
}

pub async fn password_policy_history(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let hist_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'password_policy_history'")
            .fetch_optional(&ctx.db)
            .await?;
    let history: Vec<Value> = hist_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    Ok(ok(json!({ "history": history }), "Password policy history retrieved"))
}

pub async fn verify_audit_chain(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let report = panelku_core::audit::verify_audit_chain(&ctx.db).await?;
    Ok(ok(report, "Verifikasi rantai SHA-256 audit log selesai"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateScopedTokenBody {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_in_days: Option<u32>,
}

async fn load_scoped_tokens_vec(db: &sqlx::SqlitePool) -> Result<Vec<Value>, AppError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'api_scoped_tokens'")
            .fetch_optional(db)
            .await?;
    Ok(row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

async fn save_scoped_tokens_vec(db: &sqlx::SqlitePool, tokens: &[Value]) -> Result<(), AppError> {
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'api_scoped_tokens', ?2, 'json', 'auth', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(serde_json::to_string(tokens).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn list_scoped_tokens(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    let all = load_scoped_tokens_vec(&ctx.db).await?;
    let visible: Vec<Value> = all
        .into_iter()
        .filter(|t| {
            user.is_super_admin
                || t.get("userId").and_then(|v| v.as_str()) == Some(user.id.as_str())
        })
        .map(|t| {
            json!({
                "id": t["id"],
                "name": t["name"],
                "userId": t["userId"],
                "username": t["username"],
                "tokenPrefix": t["tokenPrefix"],
                "scopes": t["scopes"],
                "expiresAt": t["expiresAt"],
                "revoked": t["revoked"],
                "createdAt": t["createdAt"],
            })
        })
        .collect();
    Ok(ok(
        json!({ "tokens": visible, "count": visible.len() }),
        "Daftar scoped API token diambil",
    ))
}

pub async fn create_scoped_token(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<CreateScopedTokenBody>,
) -> Result<impl IntoResponse, AppError> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(AppError::BadRequest("Nama token harus 1-80 karakter".into()));
    }
    let clean_scopes: Vec<String> = body
        .scopes
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            !s.is_empty()
                && s.contains(':')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '_' | '-' | '*'))
        })
        .collect();
    if clean_scopes.is_empty() {
        return Err(AppError::BadRequest(
            "Minimal satu scope (misal read:monitor, deploy:websites, sec:contain) harus dipilih".into(),
        ));
    }

    let id = Uuid::new_v4().to_string();
    let plaintext = format!("pk_tok_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = panelku_core::audit::sha256_hex(plaintext.as_bytes());
    let prefix: String = plaintext.chars().take(16).collect();
    let now = Utc::now();
    let expires_at = body
        .expires_in_days
        .filter(|&d| d > 0)
        .map(|d| (now + chrono::Duration::days(i64::from(d.min(3650)))).to_rfc3339());

    let mut all = load_scoped_tokens_vec(&ctx.db).await?;
    all.insert(
        0,
        json!({
            "id": id,
            "name": name,
            "userId": user.id,
            "username": user.username,
            "tokenPrefix": prefix,
            "tokenHash": token_hash,
            "scopes": clean_scopes,
            "expiresAt": expires_at,
            "revoked": false,
            "createdAt": now.to_rfc3339(),
        }),
    );
    save_scoped_tokens_vec(&ctx.db, &all).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "auth.scoped_token.create",
        "auth",
        Some(id.clone()),
        Some(json!({ "name": name, "scopes": clean_scopes }).to_string()),
    );

    Ok(ok(
        json!({
            "id": id,
            "name": name,
            "token": plaintext,
            "tokenPrefix": prefix,
            "scopes": clean_scopes,
            "expiresAt": expires_at,
        }),
        "Scoped API token dibuat (simpan sekarang, tidak ditampilkan lagi)",
    ))
}

pub async fn revoke_scoped_token(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let mut all = load_scoped_tokens_vec(&ctx.db).await?;
    let mut found = false;
    for entry in &mut all {
        if entry.get("id").and_then(|v| v.as_str()) == Some(id.as_str()) {
            let is_owner = entry.get("userId").and_then(|v| v.as_str()) == Some(user.id.as_str());
            if !is_owner && !user.is_super_admin {
                return Err(AppError::Forbidden("Cannot revoke another user's token".into()));
            }
            entry["revoked"] = Value::Bool(true);
            found = true;
            break;
        }
    }
    if !found {
        return Err(AppError::NotFound("Scoped token tidak ditemukan".into()));
    }
    save_scoped_tokens_vec(&ctx.db, &all).await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "auth.scoped_token.revoke",
        "auth",
        Some(id.clone()),
        None,
    );

    Ok(ok(json!({ "id": id, "revoked": true }), "Scoped API token dicabut"))
}
