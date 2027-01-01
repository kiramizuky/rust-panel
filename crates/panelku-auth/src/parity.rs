use axum::extract::{Path, Query, State};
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
    pub keys: Option<Vec<Value>>,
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

    let exists: Option<(String, i64, String)> =
        sqlx::query_as("SELECT id, is_super_admin, role_id FROM users WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let Some((_uid, target_is_super_admin, target_role_id)) = exists else {
        return Err(AppError::NotFound("User not found".into()));
    };
    if target_is_super_admin != 0 && !user.is_super_admin {
        return Err(AppError::Forbidden(
            "Only super_admin can modify a super_admin account".into(),
        ));
    }
    if !user.is_super_admin && id != user.id {
        if crate::handlers::role_is_privileged(&ctx.db, &target_role_id).await {
            return Err(AppError::Forbidden(
                "Only super_admin can modify a privileged account".into(),
            ));
        }
        let perms_row: Option<(String,)> =
            sqlx::query_as("SELECT permissions FROM roles WHERE id = ?1")
                .bind(&target_role_id)
                .fetch_optional(&ctx.db)
                .await?;
        if let Some((perms_raw,)) = perms_row {
            if let Ok(target_perms) = serde_json::from_str::<Vec<String>>(&perms_raw) {
                crate::handlers::validate_role_permissions_ceiling(&user, &target_perms)?;
            }
        }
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
        if id == user.id && !user.is_super_admin {
            return Err(AppError::Forbidden("Cannot change your own role".into()));
        }
        let resolved_role_id = crate::handlers::resolve_role_id(&ctx.db, Some(role_raw)).await?;
        if !user.is_super_admin && crate::handlers::role_is_privileged(&ctx.db, &resolved_role_id).await {
            return Err(AppError::Forbidden(
                "Only super_admin can assign a privileged role".into(),
            ));
        }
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
        enforce_password_policy(&ctx.db, pw).await?;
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

    let row: Option<(i64, i64, String)> =
        sqlx::query_as("SELECT is_active, is_super_admin, role_id FROM users WHERE id = ?1")
            .bind(&id)
            .fetch_optional(&ctx.db)
            .await?;
    let (current, target_is_super_admin, target_role_id) =
        row.ok_or_else(|| AppError::NotFound("User not found".into()))?;
    if target_is_super_admin != 0 && !user.is_super_admin {
        return Err(AppError::Forbidden(
            "Only super_admin can toggle a super_admin account".into(),
        ));
    }
    if !user.is_super_admin {
        if crate::handlers::role_is_privileged(&ctx.db, &target_role_id).await {
            return Err(AppError::Forbidden(
                "Only super_admin can toggle a privileged account".into(),
            ));
        }
        let perms_row: Option<(String,)> =
            sqlx::query_as("SELECT permissions FROM roles WHERE id = ?1")
                .bind(&target_role_id)
                .fetch_optional(&ctx.db)
                .await?;
        if let Some((perms_raw,)) = perms_row {
            if let Ok(target_perms) = serde_json::from_str::<Vec<String>>(&perms_raw) {
                crate::handlers::validate_role_permissions_ceiling(&user, &target_perms)?;
            }
        }
    }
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
        if let Some(Value::Array(arr)) = obj.get_mut("keys") {
            for item in arr.iter_mut() {
                if let Some(kobj) = item.as_object_mut() {
                    let hk = kobj
                        .get("apiKey")
                        .and_then(|v| v.as_str())
                        .map(|s| !s.is_empty())
                        .unwrap_or(false);
                    kobj.insert("apiKey".into(), Value::String(if hk { "********".into() } else { String::new() }));
                    kobj.insert("hasApiKey".into(), Value::Bool(hk));
                }
            }
        }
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

    let existing_keys: Vec<Value> = current
        .get("keys")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    if let Some(obj) = current.as_object_mut() {
        if let Some(raw_keys) = body.keys {
            let mut next_keys: Vec<Value> = Vec::new();
            for (idx, item) in raw_keys.into_iter().enumerate() {
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| Uuid::new_v4().simple().to_string()[..8].to_string());
                let provider = item
                    .get("provider")
                    .and_then(|v| v.as_str())
                    .unwrap_or("openai")
                    .trim()
                    .to_lowercase();
                let model = item
                    .get("model")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let label = item
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&provider)
                    .to_string();
                let enabled = item.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                let is_default = item.get("isDefault").and_then(|v| v.as_bool()).unwrap_or(false);
                let raw_key = item
                    .get("apiKey")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim();

                let enc_key = if !raw_key.is_empty() && raw_key != "********" {
                    ctx.vault.encrypt(raw_key)?
                } else {
                    existing_keys
                        .iter()
                        .find(|ek| ek.get("id").and_then(|v| v.as_str()) == Some(id.as_str()))
                        .and_then(|ek| ek.get("apiKey").and_then(|v| v.as_str()))
                        .map(str::to_string)
                        .unwrap_or_default()
                };

                next_keys.push(json!({
                    "id": id,
                    "label": label,
                    "provider": provider,
                    "model": model,
                    "apiKey": enc_key,
                    "enabled": enabled,
                    "isDefault": is_default,
                    "priority": idx as i64,
                }));
            }

            if !next_keys.is_empty()
                && !next_keys
                    .iter()
                    .any(|k| k["isDefault"].as_bool() == Some(true) && k["enabled"].as_bool() != Some(false))
            {
                if let Some(first_en) = next_keys.iter_mut().find(|k| k["enabled"].as_bool() != Some(false)) {
                    if let Some(m) = first_en.as_object_mut() {
                        m.insert("isDefault".into(), Value::Bool(true));
                    }
                } else if let Some(first) = next_keys.first_mut() {
                    if let Some(m) = first.as_object_mut() {
                        m.insert("isDefault".into(), Value::Bool(true));
                    }
                }
            }

            if let Some(def) = next_keys
                .iter()
                .find(|k| k["isDefault"].as_bool() == Some(true))
                .or_else(|| next_keys.first())
            {
                obj.insert("provider".into(), def["provider"].clone());
                obj.insert("model".into(), def["model"].clone());
                obj.insert("apiKey".into(), def["apiKey"].clone());
            } else {
                obj.insert("provider".into(), Value::String("built-in".into()));
                obj.insert("model".into(), Value::String(String::new()));
                obj.insert("apiKey".into(), Value::String(String::new()));
            }
            obj.insert("keys".into(), Value::Array(next_keys));
        } else {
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

static PASSKEY_CHALLENGES: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, (Option<String>, std::time::Instant)>>,
> = std::sync::OnceLock::new();

fn passkey_challenge_store(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (Option<String>, std::time::Instant)>> {
    PASSKEY_CHALLENGES.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn store_passkey_challenge(challenge: &str, user_id: Option<String>) {
    if let Ok(mut map) = passkey_challenge_store().lock() {
        let ttl = std::time::Duration::from_secs(300);
        map.retain(|_, (_, ts)| ts.elapsed() < ttl);
        map.insert(challenge.to_string(), (user_id, std::time::Instant::now()));
    }
}

fn consume_passkey_challenge(
    client_data_b64: Option<&str>,
    direct_challenge: Option<&str>,
    expected_type: &str,
    expected_user: Option<&str>,
    expected_rp_id: &str,
) -> Result<(), AppError> {
    let challenge_str = if let Some(cd_b64) = client_data_b64.map(str::trim).filter(|s| !s.is_empty())
    {
        let raw = crate::webauthn::decode_b64_flexible(cd_b64)?;
        crate::webauthn::verify_client_data(&raw, expected_type, expected_rp_id)?
    } else if let Some(ch) = direct_challenge.map(str::trim).filter(|s| !s.is_empty()) {
        ch.to_string()
    } else {
        return Err(AppError::BadRequest(
            "WebAuthn challenge atau clientDataJSON wajib disertakan".into(),
        ));
    };

    let Ok(mut map) = passkey_challenge_store().lock() else {
        return Err(AppError::Internal("Challenge store unavailable".into()));
    };
    let ttl = std::time::Duration::from_secs(300);
    map.retain(|_, (_, ts)| ts.elapsed() < ttl);

    let (stored_user, _ts) = map
        .remove(&challenge_str)
        .ok_or_else(|| AppError::Unauthorized("Invalid or expired WebAuthn challenge".into()))?;

    if let (Some(exp), Some(got)) = (expected_user, stored_user.as_deref()) {
        if exp != got {
            return Err(AppError::Forbidden("WebAuthn challenge user mismatch".into()));
        }
    }
    Ok(())
}

pub async fn passkey_register_options(
    user: AuthUser,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let rp_id = crate::webauthn::extract_rp_id(&headers);
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
    store_passkey_challenge(&challenge_b64, Some(user.id.clone()));

    Ok(ok(
        json!({
            "challenge": challenge_b64,
            "timeout": 60000,
            "rp": { "id": rp_id, "name": "PanelKu" },
            "user": { "id": user.id, "name": user.username, "displayName": user.username },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": -7 },
                { "type": "public-key", "alg": -8 }
            ],
            "authenticatorSelection": { "userVerification": "preferred" },
        }),
        "WebAuthn registration options",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegisterVerifyBody {
    pub credential_id: Option<String>,
    pub public_key: Option<String>,
    pub attestation_object: Option<String>,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Option<String>,
    pub challenge: Option<String>,
    pub device_name: Option<String>,
    pub transports: Option<Vec<String>>,
    pub aaguid: Option<String>,
    #[serde(default)]
    pub response: Option<Value>,
}

pub async fn passkey_register_verify(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    headers: axum::http::HeaderMap,
    Json(body): Json<PasskeyRegisterVerifyBody>,
) -> Result<impl IntoResponse, AppError> {
    let rp_id = crate::webauthn::extract_rp_id(&headers);
    let nested_resp = body.response.as_ref();
    let cred_id_owned = body
        .credential_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            nested_resp
                .and_then(|r| r["id"].as_str().or_else(|| r["rawId"].as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("")
        .to_string();
    if cred_id_owned.is_empty() {
        return Err(AppError::BadRequest("credentialId wajib diisi".into()));
    }

    let client_data_ref = body
        .client_data_json
        .as_deref()
        .or_else(|| nested_resp.and_then(|r| r["response"]["clientDataJSON"].as_str()));
    consume_passkey_challenge(
        client_data_ref,
        body.challenge.as_deref(),
        "webauthn.create",
        Some(&user.id),
        &rp_id,
    )?;

    let attestation_ref = body
        .attestation_object
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            nested_resp
                .and_then(|r| r["response"]["attestationObject"].as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });

    let (stored_key_json, init_counter, derived_aaguid) = if let Some(att_b64) = attestation_ref {
        let (cose_key, counter, aaguid_opt) =
            crate::webauthn::parse_attestation_and_extract_key(att_b64, &rp_id)?;
        let serialized = serde_json::to_string(&cose_key)
            .map_err(|e| AppError::Internal(format!("Failed to serialize COSE key: {e}")))?;
        (serialized, counter as i64, aaguid_opt.or(body.aaguid.clone()))
    } else if let Some(raw_pk) = body.public_key.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        let parsed: crate::webauthn::StoredCoseKey = serde_json::from_str(raw_pk).map_err(|_| {
            AppError::BadRequest(
                "publicKey must be a valid WebAuthn COSE JSON key (EC2 ES256 or OKP Ed25519)"
                    .into(),
            )
        })?;
        let serialized = serde_json::to_string(&parsed)
            .map_err(|e| AppError::Internal(format!("Failed to serialize COSE key: {e}")))?;
        (serialized, 0i64, body.aaguid.clone())
    } else {
        return Err(AppError::BadRequest(
            "attestationObject atau publicKey wajib diisi".into(),
        ));
    };

    let cred_id = cred_id_owned.as_str();
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let transports_vec: Vec<String> = body.transports.unwrap_or_else(|| {
        nested_resp
            .and_then(|r| r["response"]["transports"].as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    });
    let transports_json =
        serde_json::to_string(&transports_vec).unwrap_or_else(|_| "[]".into());
    let device_name = body
        .device_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Passkey Device");

    sqlx::query(
        "INSERT INTO passkeys (id, user_id, credential_id, public_key, counter, device_name, transports, aaguid, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )
    .bind(&id)
    .bind(&user.id)
    .bind(cred_id)
    .bind(&stored_key_json)
    .bind(init_counter)
    .bind(device_name)
    .bind(&transports_json)
    .bind(&derived_aaguid)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "auth.passkey.register",
        "auth",
        Some(id.clone()),
        Some(json!({ "deviceName": device_name, "rpId": rp_id, "counter": init_counter }).to_string()),
    );

    Ok(ok(
        json!({
            "id": id,
            "credentialId": cred_id,
            "deviceName": device_name,
            "rpId": rp_id,
            "verified": true,
        }),
        "Passkey berhasil didaftarkan",
    ))
}

#[derive(Deserialize, Default)]
pub struct PasskeyAuthOptionsQuery {
    pub username: Option<String>,
}

pub async fn passkey_auth_options(
    State(ctx): State<AuthCtx>,
    headers: axum::http::HeaderMap,
    Query(q): Query<PasskeyAuthOptionsQuery>,
) -> Result<impl IntoResponse, AppError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let rp_id = crate::webauthn::extract_rp_id(&headers);
    let mut challenge = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut challenge);
    let challenge_b64 = URL_SAFE_NO_PAD.encode(challenge);
    store_passkey_challenge(&challenge_b64, None);

    let mut allow_credentials: Vec<Value> = Vec::new();
    if let Some(uname) = q.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT p.credential_id, p.transports
             FROM passkeys p
             INNER JOIN users u ON u.id = p.user_id
             WHERE u.username = ?1 OR u.email = ?1",
        )
        .bind(uname)
        .fetch_all(&ctx.db)
        .await
        .unwrap_or_default();
        for (cid, tr_opt) in rows {
            let transports: Vec<String> = tr_opt
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_default();
            allow_credentials.push(json!({
                "type": "public-key",
                "id": cid,
                "transports": transports,
            }));
        }
    }

    let options = json!({
        "challenge": challenge_b64,
        "timeout": 60000,
        "rpId": rp_id,
        "userVerification": "preferred",
        "allowCredentials": allow_credentials,
    });

    Ok(ok(
        json!({
            "challenge": challenge_b64,
            "timeout": 60000,
            "rpId": rp_id,
            "challengeKey": challenge_b64,
            "options": options,
        }),
        "WebAuthn authentication options",
    ))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAuthVerifyBody {
    pub credential_id: Option<String>,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: Option<String>,
    pub authenticator_data: Option<String>,
    pub signature: Option<String>,
    pub challenge: Option<String>,
    pub counter: Option<i64>,
    #[serde(default)]
    pub response: Option<Value>,
}

type PasskeyLoginRow = (
    String,
    String,
    String,
    i64,
    String,
    String,
    String,
    i64,
    i64,
    i64,
);

pub async fn passkey_auth_verify(
    State(ctx): State<AuthCtx>,
    headers: axum::http::HeaderMap,
    Json(body): Json<PasskeyAuthVerifyBody>,
) -> Result<impl IntoResponse, AppError> {
    let rp_id = crate::webauthn::extract_rp_id(&headers);
    let nested = body.response.as_ref();

    let cred_id = body
        .credential_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            nested
                .and_then(|r| r["id"].as_str().or_else(|| r["rawId"].as_str()))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| AppError::BadRequest("credentialId wajib diisi".into()))?
        .to_string();

    let client_data_b64 = body
        .client_data_json
        .as_deref()
        .or_else(|| nested.and_then(|r| r["response"]["clientDataJSON"].as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("clientDataJSON wajib diisi".into()))?;
    let auth_data_b64 = body
        .authenticator_data
        .as_deref()
        .or_else(|| nested.and_then(|r| r["response"]["authenticatorData"].as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("authenticatorData wajib diisi".into()))?;
    let signature_b64 = body
        .signature
        .as_deref()
        .or_else(|| nested.and_then(|r| r["response"]["signature"].as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("signature wajib diisi".into()))?;

    let raw_client_data = crate::webauthn::decode_b64_flexible(client_data_b64)?;
    let raw_auth_data = crate::webauthn::decode_b64_flexible(auth_data_b64)?;
    let raw_sig = crate::webauthn::decode_b64_flexible(signature_b64)?;

    consume_passkey_challenge(
        Some(client_data_b64),
        body.challenge.as_deref(),
        "webauthn.get",
        None,
        &rp_id,
    )?;

    let row: Option<PasskeyLoginRow> = sqlx::query_as(
        "SELECT p.id, p.user_id, p.public_key, p.counter, u.username, u.email, u.role_id, u.is_active, u.is_super_admin, u.must_change_password
         FROM passkeys p
         INNER JOIN users u ON u.id = p.user_id
         WHERE p.credential_id = ?1",
    )
    .bind(&cred_id)
    .fetch_optional(&ctx.db)
    .await?;

    let Some((passkey_id, user_id, public_key_json, stored_counter, username, email, role_id, is_active, is_super_admin, must_change_pw)) = row
    else {
        return Err(AppError::Unauthorized("Passkey credential not registered".into()));
    };

    if is_active == 0 {
        return Err(AppError::Forbidden("Account is disabled".into()));
    }

    let new_counter = match crate::webauthn::verify_assertion(
        &public_key_json,
        &rp_id,
        stored_counter.max(0) as u32,
        &raw_client_data,
        &raw_auth_data,
        &raw_sig,
    ) {
        Ok(cnt) => cnt,
        Err(err) => {
            panelku_core::audit::record_audit(
                &ctx.db,
                &user_id,
                &username,
                "auth.passkey.verify_failed",
                "auth",
                Some(passkey_id),
                Some(json!({ "error": err.to_string() }).to_string()),
            );
            return Err(err);
        }
    };

    let now = Utc::now().to_rfc3339();
    let _ = sqlx::query(
        "UPDATE passkeys SET counter = ?1, last_used_at = ?2 WHERE id = ?3",
    )
    .bind(new_counter as i64)
    .bind(&now)
    .bind(&passkey_id)
    .execute(&ctx.db)
    .await;

    let (access_token, refresh_token) = crate::handlers::issue_session_tokens(
        &ctx,
        &user_id,
        &username,
        &role_id,
        is_super_admin != 0,
        &headers,
    )
    .await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user_id,
        &username,
        "auth.passkey.login",
        "auth",
        Some(passkey_id),
        Some(json!({ "rpId": rp_id, "counter": new_counter }).to_string()),
    );

    let mut resp = ok(
        json!({
            "accessToken": access_token,
            "refreshToken": refresh_token,
            "verified": true,
            "mustChangePassword": must_change_pw != 0,
            "user": {
                "id": user_id,
                "username": username,
                "email": email,
                "roleId": role_id,
                "isActive": true,
                "isSuperAdmin": is_super_admin != 0,
            }
        }),
        "Passkey authentication successful",
    )
    .into_response();
    if let Ok(cookie) = axum::http::HeaderValue::from_str(&crate::handlers::refresh_cookie_header(
        &refresh_token,
        &headers,
    )) {
        resp.headers_mut()
            .append(axum::http::header::SET_COOKIE, cookie);
    }
    Ok(resp)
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

pub async fn test_ldap(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'auth_ldap_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    let url = cfg["url"].as_str().unwrap_or("").trim().to_string();
    if url.is_empty() {
        return Ok(ok(
            json!({ "reachable": false, "message": "LDAP server URL is not configured" }),
            "LDAP test completed",
        ));
    }

    let bind_dn = cfg["bindDn"].as_str().unwrap_or("").trim().to_string();
    let bind_pw = cfg["encryptedBindPassword"]
        .as_str()
        .and_then(|enc| ctx.vault.decrypt(enc).ok())
        .unwrap_or_default();

    if let Some(has_whoami) = Some(
        panelku_core::guard::run_safe_command("which", &["ldapwhoami"], 2000)
            .await
            .ok,
    ) {
        if has_whoami && !bind_dn.is_empty() {
            let pw_file = write_temp_ldap_secret(&bind_pw).await?;
            let pw_str = pw_file.to_string_lossy().to_string();
            let out = panelku_core::guard::run_safe_command(
                "ldapwhoami",
                &["-H", &url, "-D", &bind_dn, "-y", &pw_str, "-x"],
                5000,
            )
            .await;
            let _ = tokio::fs::remove_file(&pw_file).await;
            return Ok(ok(
                json!({
                    "reachable": out.ok,
                    "url": url,
                    "message": if out.ok { out.stdout.trim().to_string() } else { out.stderr.trim().to_string() },
                }),
                "LDAP test completed",
            ));
        }
    }

    // Fallback: TCP reachability probe on parsed host:port
    let host_port = url
        .trim_start_matches("ldaps://")
        .trim_start_matches("ldap://")
        .split('/')
        .next()
        .unwrap_or("");
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else if url.starts_with("ldaps://") {
        format!("{host_port}:636")
    } else {
        format!("{host_port}:389")
    };
    let reachable = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map(|r| r.is_ok())
    .unwrap_or(false);

    Ok(ok(
        json!({
            "reachable": reachable,
            "url": url,
            "address": addr,
            "message": if reachable { "LDAP TCP endpoint reachable (install ldap-utils for full bind test)" } else { "LDAP server unreachable" },
        }),
        "LDAP test completed",
    ))
}

async fn write_temp_ldap_secret(secret: &str) -> Result<std::path::PathBuf, AppError> {
    let path = std::env::temp_dir().join(format!("pk_ldap_{}.pw", Uuid::new_v4().simple()));
    tokio::fs::write(&path, secret.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("Failed to prepare LDAP auth file: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(path)
}

pub async fn ldap_login(
    State(ctx): State<AuthCtx>,
    headers: axum::http::HeaderMap,
    Json(body): Json<LdapLoginBody>,
) -> Result<impl IntoResponse, AppError> {
    let username = body.username.trim();
    if username.is_empty()
        || body.password.is_empty()
        || !username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c))
    {
        return Err(AppError::BadRequest("Username atau password tidak valid".into()));
    }
    let lock_key = format!("ldap:{}", username.to_lowercase());
    if crate::handlers::is_account_locked(&lock_key) {
        return Err(AppError::Forbidden(
            "Too many failed login attempts. Account temporarily locked for 15 minutes.".into(),
        ));
    }

    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'auth_ldap_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    if !cfg["enabled"].as_bool().unwrap_or(false) {
        return Err(AppError::BadRequest("LDAP authentication is disabled in settings".into()));
    }
    let url = cfg["url"].as_str().unwrap_or("").trim();
    let base_dn = cfg["baseDn"].as_str().unwrap_or("").trim();
    if url.is_empty() || base_dn.is_empty() {
        return Err(AppError::BadRequest("LDAP URL atau baseDn belum dikonfigurasi".into()));
    }

    let svc_dn = cfg["bindDn"].as_str().unwrap_or("").trim();
    let svc_pw = cfg["encryptedBindPassword"]
        .as_str()
        .and_then(|enc| ctx.vault.decrypt(enc).ok())
        .unwrap_or_default();
    let filter_tpl = cfg["userFilter"].as_str().unwrap_or("(uid={{username}})");
    let filter = filter_tpl.replace("{{username}}", username);

    let svc_pw_file = write_temp_ldap_secret(&svc_pw).await?;
    let svc_pw_str = svc_pw_file.to_string_lossy().to_string();
    let search = panelku_core::guard::run_safe_command(
        "ldapsearch",
        &["-LLL", "-H", url, "-D", svc_dn, "-y", &svc_pw_str, "-x", "-b", base_dn, &filter, "dn"],
        5000,
    )
    .await;
    let _ = tokio::fs::remove_file(&svc_pw_file).await;
    if !search.ok {
        return Err(AppError::Unauthorized(format!(
            "LDAP user lookup failed: {}",
            search.stderr.trim()
        )));
    }
    let user_dn = match search
        .stdout
        .lines()
        .find_map(|l| l.strip_prefix("dn:").map(|s| s.trim().to_string()))
    {
        Some(dn) => dn,
        None => {
            crate::handlers::record_failed_attempt(&lock_key);
            return Err(AppError::Unauthorized("Invalid LDAP credentials".into()));
        }
    };

    let user_pw_file = write_temp_ldap_secret(&body.password).await?;
    let user_pw_str = user_pw_file.to_string_lossy().to_string();
    let bind = panelku_core::guard::run_safe_command(
        "ldapwhoami",
        &["-H", url, "-D", &user_dn, "-y", &user_pw_str, "-x"],
        5000,
    )
    .await;
    let _ = tokio::fs::remove_file(&user_pw_file).await;
    if !bind.ok {
        crate::handlers::record_failed_attempt(&lock_key);
        return Err(AppError::Unauthorized("Invalid LDAP credentials".into()));
    }
    crate::handlers::clear_failed_attempts(&lock_key);

    let now = Utc::now();
    let now_iso = now.to_rfc3339();
    let existing: Option<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT id, username, role_id, is_super_admin, is_active FROM users WHERE username = ?1",
    )
    .bind(username)
    .fetch_optional(&ctx.db)
    .await?;

    let (uid, uname, role_id, is_super_admin) = match existing {
        Some((id, uname, rid, isa, active)) => {
            if active == 0 {
                return Err(AppError::Forbidden("Account is disabled".into()));
            }
            (id, uname, rid, isa != 0)
        }
        None => {
            let role_id: String = sqlx::query_scalar(
                "SELECT id FROM roles WHERE name IN ('viewer', 'user', 'operator') ORDER BY CASE name WHEN 'viewer' THEN 0 WHEN 'user' THEN 1 ELSE 2 END LIMIT 1",
            )
            .fetch_optional(&ctx.db)
            .await?
            .unwrap_or_else(|| "viewer".into());
            let new_id = Uuid::new_v4().to_string();
            let random_pw = crate::password::hash_password(&Uuid::new_v4().to_string())
                .map_err(|e| AppError::Internal(e.to_string()))?;
            sqlx::query(
                "INSERT INTO users (id, username, email, password, role_id, is_active, is_super_admin, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, 0, ?6, ?6)",
            )
            .bind(&new_id)
            .bind(username)
            .bind(format!("{username}@ldap.local"))
            .bind(&random_pw)
            .bind(&role_id)
            .bind(&now_iso)
            .execute(&ctx.db)
            .await?;
            (new_id, username.to_string(), role_id, false)
        }
    };

    let access_token =
        crate::jwt::sign_access_token(&ctx.app_secret, &uid, &uname, &role_id, is_super_admin)?;
    let refresh_token = format!("rt_{}", Uuid::new_v4().simple());
    let expires_at = (now + chrono::Duration::days(7)).to_rfc3339();
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    sqlx::query(
        "INSERT INTO sessions (id, user_id, refresh_token, user_agent, is_active, last_active, expires_at, created_at)
         VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?5)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&uid)
    .bind(&refresh_token)
    .bind(ua)
    .bind(&now_iso)
    .bind(&expires_at)
    .execute(&ctx.db)
    .await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &uid,
        &uname,
        "auth.ldap.login",
        "auth",
        Some(user_dn),
        None,
    );

    Ok(ok(
        json!({
            "accessToken": access_token,
            "refreshToken": refresh_token,
            "user": { "id": uid, "username": uname, "roleId": role_id, "isSuperAdmin": is_super_admin }
        }),
        "LDAP login successful",
    ))
}

pub async fn sso_authorize(
    State(ctx): State<AuthCtx>,
    Path(provider): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'auth_sso_config'")
            .fetch_optional(&ctx.db)
            .await?;
    let cfg: Value = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    if !cfg["enabled"].as_bool().unwrap_or(false) {
        return Err(AppError::BadRequest(format!(
            "SSO provider '{provider}' is not enabled"
        )));
    }
    let issuer = cfg["issuerUrl"].as_str().unwrap_or("").trim().trim_end_matches('/');
    let client_id = cfg["clientId"].as_str().unwrap_or("").trim();
    let redirect_uri = cfg["redirectUri"].as_str().unwrap_or("").trim();
    if issuer.is_empty() || client_id.is_empty() {
        return Err(AppError::BadRequest(format!(
            "SSO provider '{provider}' is missing issuerUrl or clientId"
        )));
    }

    let discovery_url = format!("{issuer}/.well-known/openid-configuration");
    let discovered_ep = match panelku_core::http::request_json("GET", &discovery_url, &[], None, 4).await {
        Ok((200..=299, body)) => serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v["authorization_endpoint"].as_str().map(String::from)),
        _ => None,
    };
    let auth_endpoint = discovered_ep.unwrap_or_else(|| format!("{issuer}/authorize"));
    let state = Uuid::new_v4().simple().to_string();
    let authorize_url = format!(
        "{auth_endpoint}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20profile%20email&state={state}",
        urlencoding_minimal(client_id),
        urlencoding_minimal(redirect_uri),
    );

    Ok(ok(
        json!({
            "provider": provider,
            "configuredProvider": cfg["provider"].as_str().unwrap_or("oidc"),
            "authorizationEndpoint": auth_endpoint,
            "authorizeUrl": authorize_url,
            "state": state,
        }),
        "SSO authorization URL generated",
    ))
}

fn urlencoding_minimal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
                "Seeded initial super-admin account on fresh database (password NOT logged for security; change after first login)"
            );
        }
    }
}

pub async fn list_role_resources(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "read")?;
    Ok(ok(
        json!({
            "resources": [
                "dashboard", "monitor", "analytics", "terminal", "filemanager",
                "docker", "websites", "apache", "ssl", "database", "mongodb",
                "redis", "backup", "cron", "nodejs", "python", "dns",
                "firewall", "waf", "security", "vulnerabilities", "hardening",
                "fim", "autoheal", "alerts", "plugins", "cluster", "system",
                "updater", "users", "roles", "settings"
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
                "id": rid, "_id": rid, "name": name, "slug": slug, "description": desc,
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
    pub permissions: Option<Value>,
    pub color: Option<String>,
}

pub async fn update_role(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Path(id): Path<String>,
    Json(body): Json<UpdateRoleBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "update")?;
    let role_row: Option<(i64,)> = sqlx::query_as("SELECT is_system FROM roles WHERE id = ?1")
        .bind(&id)
        .fetch_optional(&ctx.db)
        .await?;
    let Some((is_system,)) = role_row else {
        return Err(AppError::NotFound("Role not found".into()));
    };
    if is_system != 0 && !user.is_super_admin {
        return Err(AppError::Forbidden(
            "Only super_admin can modify a system role".into(),
        ));
    }
    let normalized_perms = body
        .permissions
        .clone()
        .map(|p| crate::handlers::normalize_permissions_value(Some(p)));
    if let Some(perms) = &normalized_perms {
        crate::handlers::validate_role_permissions_ceiling(&user, perms)?;
    }
    let now = Utc::now().to_rfc3339();
    if is_system == 0 {
        if let Some(name) = &body.name {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                sqlx::query("UPDATE roles SET name = ?1, updated_at = ?2 WHERE id = ?3")
                    .bind(trimmed)
                    .bind(&now)
                    .bind(&id)
                    .execute(&ctx.db)
                    .await?;
            }
        }
    }
    if let Some(desc) = &body.description {
        sqlx::query("UPDATE roles SET description = ?1, updated_at = ?2 WHERE id = ?3")
            .bind(desc)
            .bind(&now)
            .bind(&id)
            .execute(&ctx.db)
            .await?;
    }
    if let Some(perms) = &normalized_perms {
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
    let assigned: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE role_id = ?1")
        .bind(&id)
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    if assigned.0 > 0 {
        return Err(AppError::BadRequest(format!(
            "Cannot delete role: {} user(s) are still assigned to this role",
            assigned.0
        )));
    }
    let res = sqlx::query("DELETE FROM roles WHERE id = ?1 AND is_system = 0")
        .bind(&id)
        .execute(&ctx.db)
        .await?;
    if res.rows_affected() == 0 {
        return Err(AppError::BadRequest("Role not found or is a system role".into()));
    }
    Ok(ok(json!({ "id": id, "deleted": true }), "Role deleted"))
}

type AuditStatsRow = (String, Option<String>, String);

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

    let today = Utc::now().date_naive();
    let mut days: Vec<String> = Vec::with_capacity(7);
    for offset in 0..7 {
        let d = today - chrono::Duration::days(offset);
        days.push(d.format("%Y-%m-%d").to_string());
    }
    let since_iso = (today - chrono::Duration::days(6))
        .format("%Y-%m-%dT00:00:00")
        .to_string();

    let rows: Vec<AuditStatsRow> = sqlx::query_as(
        "SELECT action, resource, created_at FROM audit_logs WHERE created_at >= ?1",
    )
    .bind(&since_iso)
    .fetch_all(&ctx.db)
    .await
    .unwrap_or_default();

    let mut login_by_day: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    let mut term_by_day: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    let mut term_counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    let mut action_counts: std::collections::HashMap<String, i64> = std::collections::HashMap::new();

    for (action, resource, created_at) in rows {
        let day: String = created_at.chars().take(10).collect();
        let action_low = action.to_ascii_lowercase();
        let res_low = resource.as_deref().unwrap_or("").to_ascii_lowercase();
        let is_login = action_low.contains("login");
        let is_term = res_low == "terminal"
            || action_low.contains("terminal")
            || action_low.contains("exec")
            || action_low.contains("command");

        if is_login {
            *login_by_day.entry(day.clone()).or_insert(0) += 1;
        }
        if is_term {
            *term_by_day.entry(day).or_insert(0) += 1;
            *term_counts.entry(action.clone()).or_insert(0) += 1;
        }
        *action_counts.entry(action).or_insert(0) += 1;
    }

    let logins: Vec<Value> = days
        .iter()
        .map(|d| json!({ "date": d, "count": *login_by_day.get(d).unwrap_or(&0) }))
        .collect();
    let terminal_cmds: Vec<Value> = days
        .iter()
        .map(|d| json!({ "date": d, "count": *term_by_day.get(d).unwrap_or(&0) }))
        .collect();
    let total_logins_7d: i64 = login_by_day.values().sum();
    let total_term_7d: i64 = term_by_day.values().sum();

    let source_counts = if term_counts.is_empty() {
        action_counts
    } else {
        term_counts
    };
    let mut top_vec: Vec<(String, i64)> = source_counts.into_iter().collect();
    top_vec.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_vec.truncate(5);
    let top_commands: Vec<Value> = top_vec
        .into_iter()
        .map(|(cmd, count)| json!({ "cmd": cmd, "count": count }))
        .collect();

    Ok(ok(
        json!({
            "total": total.0,
            "failed": failed.0,
            "logins": logins,
            "terminalCmds": terminal_cmds,
            "topCommands": top_commands,
            "totalLogins7d": total_logins_7d,
            "totalTerminalCmds7d": total_term_7d,
        }),
        "Audit stats retrieved",
    ))
}

fn default_password_policy() -> Value {
    json!({
        "minLength": 12,
        "expiryDays": 90,
        "reminderDays": 14,
        "requireUppercase": true,
        "requireLowercase": true,
        "requireNumber": true,
        "requireSpecial": true,
        "expiryEnabled": false
    })
}

fn normalize_password_policy(raw: &Value) -> Result<Value, AppError> {
    let src = if raw.get("minLength").is_none() && raw.get("data").is_some_and(|d| d.is_object()) {
        &raw["data"]
    } else {
        raw
    };
    let def = default_password_policy();
    let min_length = src
        .get("minLength")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| def["minLength"].as_u64().unwrap_or(12));
    if !(6..=128).contains(&min_length) {
        return Err(AppError::BadRequest(
            "minLength must be between 6 and 128".into(),
        ));
    }
    let expiry_days = src
        .get("expiryDays")
        .or_else(|| src.get("maxAgeDays"))
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| def["expiryDays"].as_u64().unwrap_or(90));
    if !(1..=3650).contains(&expiry_days) {
        return Err(AppError::BadRequest(
            "expiryDays must be between 1 and 3650".into(),
        ));
    }
    let reminder_days = src
        .get("reminderDays")
        .and_then(|v| v.as_u64())
        .unwrap_or_else(|| def["reminderDays"].as_u64().unwrap_or(14));
    if !(1..=90).contains(&reminder_days) {
        return Err(AppError::BadRequest(
            "reminderDays must be between 1 and 90".into(),
        ));
    }
    let require_uppercase = src
        .get("requireUppercase")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let require_lowercase = src
        .get("requireLowercase")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let require_number = src
        .get("requireNumber")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let require_special = src
        .get("requireSpecial")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let expiry_enabled = src
        .get("expiryEnabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    Ok(json!({
        "minLength": min_length,
        "expiryDays": expiry_days,
        "reminderDays": reminder_days,
        "requireUppercase": require_uppercase,
        "requireLowercase": require_lowercase,
        "requireNumber": require_number,
        "requireSpecial": require_special,
        "expiryEnabled": expiry_enabled
    }))
}

async fn load_password_policy(db: &sqlx::SqlitePool) -> Result<Value, AppError> {
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'password_policy'")
            .fetch_optional(db)
            .await?;
    let parsed = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    match parsed {
        Some(val) => Ok(normalize_password_policy(&val).unwrap_or_else(|_| default_password_policy())),
        None => Ok(default_password_policy()),
    }
}

async fn save_password_policy_and_history(
    db: &sqlx::SqlitePool,
    username: &str,
    policy: &Value,
    action: &str,
    summary: &str,
) -> Result<(), AppError> {
    let prev = load_password_policy(db).await?;
    let mut changes: Vec<Value> = Vec::new();
    for field in [
        "minLength",
        "requireUppercase",
        "requireLowercase",
        "requireNumber",
        "requireSpecial",
        "expiryEnabled",
        "expiryDays",
        "reminderDays",
    ] {
        if prev.get(field) != policy.get(field) {
            changes.push(json!({
                "field": field,
                "from": prev.get(field).cloned().unwrap_or(Value::Null),
                "to": policy.get(field).cloned().unwrap_or(Value::Null),
            }));
        }
    }

    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'password_policy', ?2, 'json', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(&id)
    .bind(policy.to_string())
    .bind(&now)
    .execute(db)
    .await?;

    let hist_row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'password_policy_history'")
            .fetch_optional(db)
            .await?;
    let mut history: Vec<Value> = hist_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    history.insert(
        0,
        json!({
            "id": Uuid::new_v4().to_string(),
            "timestamp": now,
            "username": username,
            "changedBy": username,
            "changedAt": now,
            "action": action,
            "summary": summary,
            "details": { "changes": changes },
            "policy": policy,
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
    .execute(db)
    .await?;
    Ok(())
}

fn validate_remote_policy_url(raw: &str) -> Result<String, AppError> {
    let url = raw.trim();
    let rest = if let Some(r) = url.strip_prefix("https://") {
        r
    } else if let Some(r) = url.strip_prefix("http://") {
        r
    } else {
        return Err(AppError::BadRequest(
            "URL must start with https:// or http://".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(stripped) = host_port.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h == "::1"
        || h == "::"
        || h.starts_with("127.")
        || h.starts_with("0.")
        || h.starts_with("10.")
        || h.starts_with("192.168.")
        || h.starts_with("169.254.")
    {
        return Err(AppError::BadRequest(
            "Blocked private or loopback policy URL host".into(),
        ));
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        let blocked = match ip {
            std::net::IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()
            }
        };
        if blocked {
            return Err(AppError::BadRequest(
                "Blocked private or loopback IP host".into(),
            ));
        }
    }
    Ok(url.to_string())
}

pub async fn get_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let policy = load_password_policy(&ctx.db).await?;
    let mut payload = policy.clone();
    if let Some(map) = payload.as_object_mut() {
        map.insert("policy".into(), policy);
    }
    Ok(ok(payload, "Password policy retrieved"))
}

pub async fn update_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let policy = normalize_password_policy(&body)?;
    save_password_policy_and_history(
        &ctx.db,
        &user.username,
        &policy,
        "PASSWORD_POLICY_UPDATED",
        "Password policy updated",
    )
    .await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "password_policy.update",
        "settings",
        Some("password_policy".into()),
        None,
    );
    Ok(ok(json!({ "saved": true, "policy": policy }), "Password policy updated"))
}

pub async fn reset_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let policy = default_password_policy();
    save_password_policy_and_history(
        &ctx.db,
        &user.username,
        &policy,
        "PASSWORD_POLICY_RESET",
        "Password policy reset to defaults",
    )
    .await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "password_policy.reset",
        "settings",
        Some("password_policy".into()),
        None,
    );
    Ok(ok(policy, "Password policy reset to defaults"))
}

#[derive(Deserialize)]
pub struct ValidatePasswordBody {
    pub password: String,
}

pub(crate) async fn enforce_password_policy(
    db: &sqlx::SqlitePool,
    pw: &str,
) -> Result<(), AppError> {
    let policy = load_password_policy(db).await?;
    let min_len = policy["minLength"].as_u64().unwrap_or(12) as usize;
    if pw.chars().count() < min_len {
        return Err(AppError::BadRequest(format!(
            "Password must be at least {min_len} characters long"
        )));
    }
    if policy["requireUppercase"].as_bool().unwrap_or(true) && !pw.chars().any(|c| c.is_uppercase()) {
        return Err(AppError::BadRequest(
            "Password must contain at least one uppercase letter".into(),
        ));
    }
    if policy["requireLowercase"].as_bool().unwrap_or(true) && !pw.chars().any(|c| c.is_lowercase()) {
        return Err(AppError::BadRequest(
            "Password must contain at least one lowercase letter".into(),
        ));
    }
    if policy["requireNumber"].as_bool().unwrap_or(true) && !pw.chars().any(|c| c.is_ascii_digit()) {
        return Err(AppError::BadRequest(
            "Password must contain at least one digit".into(),
        ));
    }
    if policy["requireSpecial"].as_bool().unwrap_or(true) && !pw.chars().any(|c| !c.is_alphanumeric()) {
        return Err(AppError::BadRequest(
            "Password must contain at least one special character".into(),
        ));
    }
    Ok(())
}

pub async fn validate_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<ValidatePasswordBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let policy = load_password_policy(&ctx.db).await?;
    let min_len = policy["minLength"].as_u64().unwrap_or(12) as usize;
    let pw = &body.password;
    let mut errors: Vec<String> = Vec::new();
    if pw.chars().count() < min_len {
        errors.push(format!("Password must be at least {min_len} characters long"));
    }
    if policy["requireUppercase"].as_bool().unwrap_or(true) && !pw.chars().any(|c| c.is_uppercase()) {
        errors.push("Password must contain at least one uppercase letter".into());
    }
    if policy["requireLowercase"].as_bool().unwrap_or(true) && !pw.chars().any(|c| c.is_lowercase()) {
        errors.push("Password must contain at least one lowercase letter".into());
    }
    if policy["requireNumber"].as_bool().unwrap_or(true) && !pw.chars().any(|c| c.is_ascii_digit()) {
        errors.push("Password must contain at least one digit".into());
    }
    if policy["requireSpecial"].as_bool().unwrap_or(true) && !pw.chars().any(|c| !c.is_alphanumeric()) {
        errors.push("Password must contain at least one special character".into());
    }
    Ok(ok(
        json!({ "valid": errors.is_empty(), "errors": errors }),
        "Password validated",
    ))
}

#[derive(Deserialize)]
pub struct PreviewPolicyUrlQuery {
    pub url: String,
}

pub async fn preview_password_policy_url(
    user: AuthUser,
    Query(q): Query<PreviewPolicyUrlQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let safe_url = validate_remote_policy_url(&q.url)?;
    panelku_core::http::validate_public_url(&safe_url)
        .await
        .map_err(AppError::BadRequest)?;
    let (status, resp_body) =
        panelku_core::http::request_json("GET", &safe_url, &[], None, 6)
            .await
            .map_err(AppError::BadRequest)?;
    if !(200..300).contains(&status) {
        return Err(AppError::BadRequest(format!(
            "Remote server returned HTTP {status}"
        )));
    }
    let parsed: Value = serde_json::from_str(&resp_body)
        .map_err(|_| AppError::BadRequest("Remote URL did not return valid JSON".into()))?;
    let normalized = normalize_password_policy(&parsed)?;
    Ok(ok(
        json!({
            "data": normalized,
            "schema": { "version": "2" },
            "sourceUrl": safe_url,
        }),
        "Policy preview loaded",
    ))
}

pub async fn import_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;
    let normalized = normalize_password_policy(&body)?;
    save_password_policy_and_history(
        &ctx.db,
        &user.username,
        &normalized,
        "PASSWORD_POLICY_IMPORTED",
        "Password policy imported",
    )
    .await?;
    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "password_policy.import",
        "settings",
        Some("password_policy".into()),
        None,
    );
    Ok(ok(normalized, "Password policy imported"))
}

pub async fn export_password_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let mut policy = load_password_policy(&ctx.db).await?;
    if let Some(map) = policy.as_object_mut() {
        map.insert(
            "_schema".into(),
            json!({ "version": "2", "exportedAt": Utc::now().to_rfc3339() }),
        );
    }
    Ok(ok(policy, "Password policy exported"))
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
    let raw_history: Vec<Value> = hist_row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let history: Vec<Value> = raw_history
        .into_iter()
        .map(|mut item| {
            if let Some(obj) = item.as_object_mut() {
                if !obj.contains_key("timestamp") {
                    if let Some(v) = obj.get("changedAt").cloned() {
                        obj.insert("timestamp".into(), v);
                    }
                }
                if !obj.contains_key("username") {
                    if let Some(v) = obj.get("changedBy").cloned() {
                        obj.insert("username".into(), v);
                    }
                }
                if !obj.contains_key("action") {
                    obj.insert("action".into(), Value::String("PASSWORD_POLICY_UPDATED".into()));
                }
                if !obj.contains_key("summary") {
                    obj.insert("summary".into(), Value::String("Password policy updated".into()));
                }
                if !obj.contains_key("details") {
                    obj.insert("details".into(), json!({ "changes": [] }));
                }
            }
            item
        })
        .collect();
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
    if !user.is_super_admin {
        let mut expanded = std::collections::HashSet::new();
        for scope in &clean_scopes {
            if scope.contains('*') {
                return Err(AppError::Forbidden(
                    "Only super_admin can create wildcard scoped tokens".into(),
                ));
            }
            crate::rbac::expand_scope_permissions(scope, &mut expanded);
        }
        for perm in &expanded {
            if let Some((res, act)) = perm.split_once(':') {
                user.require_permission(res, act)?;
            } else {
                return Err(AppError::Forbidden(format!("Scope permission not allowed: {perm}")));
            }
        }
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

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MobilePairingBody {
    pub base_url: Option<String>,
    pub label: Option<String>,
    pub tag: Option<String>,
}

fn percent_encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub async fn create_mobile_pairing(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    body: Option<Json<MobilePairingBody>>,
) -> Result<impl IntoResponse, AppError> {
    let body = body.map(|b| b.0).unwrap_or_default();
    let base_url = body
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("https://panel.example.com")
        .trim_end_matches('/')
        .to_string();
    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("PanelKu Server")
        .to_string();
    let tag = body
        .tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("production")
        .to_string();

    let clean_scopes: Vec<String> = if user.is_super_admin {
        vec!["*:*".to_string()]
    } else if user.permissions.is_empty() {
        vec!["system:read".to_string(), "monitor:read".to_string()]
    } else {
        user.permissions.iter().cloned().collect()
    };

    let id = Uuid::new_v4().to_string();
    let plaintext = format!("pk_tok_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_hash = panelku_core::audit::sha256_hex(plaintext.as_bytes());
    let prefix: String = plaintext.chars().take(16).collect();
    let now = Utc::now();
    let expires_at = (now + chrono::Duration::days(365)).to_rfc3339();
    let name = format!("PanelKu Mobile ({})", now.format("%Y-%m-%d %H:%M"));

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

    let pairing_uri = format!(
        "panelku://pair?url={}&key={}&label={}&tag={}",
        percent_encode_uri_component(&base_url),
        percent_encode_uri_component(&plaintext),
        percent_encode_uri_component(&label),
        percent_encode_uri_component(&tag),
    );

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "auth.mobile_pairing",
        "auth",
        Some(id.clone()),
        Some(json!({ "name": name, "label": label }).to_string()),
    );

    Ok(ok(
        json!({
            "id": id,
            "pairingUri": pairing_uri,
            "token": plaintext,
            "prefix": prefix,
            "label": label,
            "baseUrl": base_url,
            "tag": tag,
            "expiresAt": expires_at,
        }),
        "Mobile pairing token created",
    ))
}

pub async fn get_enterprise_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "read")?;
    let raw: Option<Option<String>> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'enterprise_auth_policy'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let cfg: Value = raw
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    Ok(ok(
        json!({
            "requireMfaForAdmins": cfg["requireMfaForAdmins"].as_bool().unwrap_or(false),
            "requirePasskeyForSuperAdmin": cfg["requirePasskeyForSuperAdmin"].as_bool().unwrap_or(false),
            "oidcEnabled": cfg["oidcEnabled"].as_bool().unwrap_or(false),
            "oidcProviderName": cfg["oidcProviderName"].as_str().unwrap_or("Generic OIDC"),
            "oidcIssuerUrl": cfg["oidcIssuerUrl"].as_str().unwrap_or(""),
            "oidcClientId": cfg["oidcClientId"].as_str().unwrap_or(""),
            "hasOidcSecret": cfg["encryptedOidcSecret"].as_str().is_some_and(|s| !s.is_empty()),
            "maxApiTokenDays": cfg["maxApiTokenDays"].as_i64().unwrap_or(90),
            "allowedEmailDomains": cfg["allowedEmailDomains"].as_str().unwrap_or(""),
        }),
        "Enterprise identity policy retrieved",
    ))
}

pub async fn save_enterprise_policy(
    user: AuthUser,
    State(ctx): State<AuthCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("settings", "manage")?;

    let oidc_enabled = body["oidcEnabled"].as_bool().unwrap_or(false);
    let issuer = body["oidcIssuerUrl"].as_str().unwrap_or("").trim().to_string();
    if oidc_enabled && !issuer.is_empty() {
        panelku_core::http::validate_public_url(&issuer)
            .await
            .map_err(|e| AppError::BadRequest(format!("Invalid OIDC Issuer URL: {e}")))?;
    }

    let prev_raw: Option<Option<String>> =
        sqlx::query_scalar("SELECT value FROM settings WHERE key = 'enterprise_auth_policy'")
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();
    let prev: Value = prev_raw
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));

    let encrypted_secret = match body["oidcClientSecret"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sec) => ctx.vault.encrypt(sec)?,
        None => prev["encryptedOidcSecret"].as_str().unwrap_or("").to_string(),
    };

    let max_days = body["maxApiTokenDays"].as_i64().unwrap_or(90).clamp(1, 365);
    let now = Utc::now().to_rfc3339();
    let payload = json!({
        "requireMfaForAdmins": body["requireMfaForAdmins"].as_bool().unwrap_or(false),
        "requirePasskeyForSuperAdmin": body["requirePasskeyForSuperAdmin"].as_bool().unwrap_or(false),
        "oidcEnabled": oidc_enabled,
        "oidcProviderName": body["oidcProviderName"].as_str().unwrap_or("Generic OIDC").trim(),
        "oidcIssuerUrl": issuer,
        "oidcClientId": body["oidcClientId"].as_str().unwrap_or("").trim(),
        "encryptedOidcSecret": encrypted_secret,
        "maxApiTokenDays": max_days,
        "allowedEmailDomains": body["allowedEmailDomains"].as_str().unwrap_or("").trim(),
        "updatedAt": now,
    });

    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, 'enterprise_auth_policy', ?2, 'json', 'auth', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(payload.to_string())
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "auth.enterprise_policy.update",
        "settings",
        Some("enterprise_auth_policy".into()),
        None,
    );

    Ok(ok(json!({ "saved": true }), "Enterprise identity policy saved"))
}
