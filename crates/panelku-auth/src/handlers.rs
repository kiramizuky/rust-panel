use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use chrono::{Duration, Utc};
use panelku_core::response::ok;
use panelku_core::AppError;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::jwt::{sign_access_token, sign_temp_2fa_token, verify_token};
use crate::password::{hash_password, verify_password};
use crate::rbac::AuthUser;
use crate::router::AuthCtx;
use crate::totp::{generate_2fa_secret, verify_totp_code};

#[derive(Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorVerifyRequest {
    pub temp_token: String,
    #[serde(alias = "otp")]
    pub code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Deserialize)]
pub struct TwoFactorCodeRequest {
    #[serde(alias = "otp")]
    pub code: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProfileRequest {
    pub username: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub email: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateUserRequest {
    pub username: String,
    pub email: String,
    pub password: String,
    #[serde(alias = "role")]
    pub role_id: Option<String>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub status: Option<String>,
    pub is_active: Option<bool>,
}

#[derive(Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    pub slug: Option<String>,
    pub description: Option<String>,
    pub permissions: Option<serde_json::Value>,
    pub color: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdatePermissionsRequest {
    pub permissions: Vec<String>,
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SafeUser {
    pub id: String,
    pub username: String,
    pub email: String,
    pub role_id: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub two_factor_enabled: bool,
    pub is_active: bool,
    pub is_super_admin: bool,
}

async fn write_audit(
    ctx: &AuthCtx,
    user_id: Option<&str>,
    username: Option<&str>,
    action: &str,
    resource: &str,
    status: &str,
    details: serde_json::Value,
) {
    panelku_core::audit::record_audit_with_status(
        &ctx.db,
        user_id.map(str::to_string),
        username.map(str::to_string),
        action,
        resource,
        None,
        status,
        Some(details.to_string()),
    );
}

pub(crate) async fn issue_session_tokens(
    ctx: &AuthCtx,
    user_id: &str,
    username: &str,
    role_id: &str,
    is_super_admin: bool,
    headers: &HeaderMap,
) -> Result<(String, String), AppError> {
    let access_token = sign_access_token(&ctx.app_secret, user_id, username, role_id, is_super_admin)?;
    let refresh_token = format!("rt_{}", Uuid::new_v4().simple());
    let now = Utc::now();
    let expires_at = (now + Duration::days(7)).to_rfc3339();
    let ua = headers
        .get(axum::http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown");

    sqlx::query(
        "INSERT INTO sessions (id, user_id, refresh_token, user_agent, is_active, last_active, expires_at, created_at)
         VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(user_id)
    .bind(&refresh_token)
    .bind(ua)
    .bind(now.to_rfc3339())
    .bind(expires_at)
    .bind(now.to_rfc3339())
    .execute(&ctx.db)
    .await?;

    let _ = sqlx::query("UPDATE users SET last_login = ?, login_count = login_count + 1 WHERE id = ?")
        .bind(now.to_rfc3339())
        .bind(user_id)
        .execute(&ctx.db)
        .await;

    Ok((access_token, refresh_token))
}

static FAILED_LOGINS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>>,
> = std::sync::OnceLock::new();

const LOCKOUT_MAX_ATTEMPTS: u32 = 5;
const LOCKOUT_WINDOW_SECS: u64 = 15 * 60;

fn failed_login_map(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>> {
    FAILED_LOGINS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

pub(crate) fn is_account_locked(username_key: &str) -> bool {
    let Ok(mut map) = failed_login_map().lock() else {
        return false;
    };
    let window = std::time::Duration::from_secs(LOCKOUT_WINDOW_SECS);
    map.retain(|_, (_, ts)| ts.elapsed() < window);
    map.get(username_key)
        .is_some_and(|(count, ts)| *count >= LOCKOUT_MAX_ATTEMPTS && ts.elapsed() < window)
}

pub(crate) fn record_failed_attempt(username_key: &str) -> u32 {
    let Ok(mut map) = failed_login_map().lock() else {
        return 0;
    };
    let now = std::time::Instant::now();
    let window = std::time::Duration::from_secs(LOCKOUT_WINDOW_SECS);
    let entry = map.entry(username_key.to_string()).or_insert((0, now));
    if now.duration_since(entry.1) >= window {
        *entry = (1, now);
    } else {
        entry.0 += 1;
        entry.1 = now;
    }
    entry.0
}

pub(crate) fn clear_failed_attempts(username_key: &str) {
    if let Ok(mut map) = failed_login_map().lock() {
        map.remove(username_key);
    }
}

pub(crate) fn refresh_cookie_header(refresh_token: &str, headers: &HeaderMap) -> String {
    let is_https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || std::env::var("PANELKU_SECURE_COOKIES")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    if is_https {
        format!(
            "refreshToken={refresh_token}; HttpOnly; Secure; Path=/api/auth; SameSite=Lax; Max-Age=604800"
        )
    } else {
        format!(
            "refreshToken={refresh_token}; HttpOnly; Path=/api/auth; SameSite=Lax; Max-Age=604800"
        )
    }
}

pub async fn login(
    State(ctx): State<AuthCtx>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<LoginRequest>,
) -> Result<impl IntoResponse, AppError> {
    let lock_key = body.username.trim().to_lowercase();
    if is_account_locked(&lock_key) {
        write_audit(
            &ctx,
            None,
            Some(&body.username),
            "auth.login",
            "auth",
            "locked_out",
            json!({"reason": "too_many_failed_attempts"}),
        )
        .await;
        return Err(AppError::Forbidden(
            "Account temporarily locked due to too many failed login attempts. Try again in 15 minutes.".into(),
        ));
    }

    let row: Option<(String, String, String, String, String, i64, Option<String>, i64, i64)> =
        sqlx::query_as(
            "SELECT id, username, email, password, role_id, two_factor_enabled, two_factor_secret, is_active, is_super_admin
             FROM users WHERE username = ? OR email = ?",
        )
        .bind(&body.username)
        .bind(&body.username)
        .fetch_optional(&ctx.db)
        .await?;

    let Some((id, username, email, pw_hash, role_id, tfa_enabled, _tfa_secret, is_active, is_super_admin)) = row
    else {
        let attempts = record_failed_attempt(&lock_key);
        let status = if attempts >= LOCKOUT_MAX_ATTEMPTS { "locked_out" } else { "failed" };
        write_audit(&ctx, None, Some(&body.username), "auth.login", "auth", status, json!({"reason": "not_found", "attempts": attempts})).await;
        return Err(AppError::Unauthorized("Invalid credentials".into()));
    };

    if is_active == 0 {
        return Err(AppError::Forbidden("Account is disabled".into()));
    }

    if !verify_password(&body.password, &pw_hash) {
        let attempts = record_failed_attempt(&lock_key);
        let status = if attempts >= LOCKOUT_MAX_ATTEMPTS { "locked_out" } else { "failed" };
        write_audit(&ctx, Some(&id), Some(&username), "auth.login", "auth", status, json!({"reason": "bad_password", "attempts": attempts})).await;
        return Err(AppError::Unauthorized("Invalid credentials".into()));
    }

    clear_failed_attempts(&lock_key);

    if tfa_enabled != 0 {
        let temp_token = sign_temp_2fa_token(&ctx.app_secret, &id, &username)?;
        return Ok(ok(
            json!({ "requiresTwoFactor": true, "tempToken": temp_token }),
            "2FA verification required",
        )
        .into_response());
    }

    let (access_token, refresh_token) =
        issue_session_tokens(&ctx, &id, &username, &role_id, is_super_admin != 0, &headers).await?;

    write_audit(&ctx, Some(&id), Some(&username), "auth.login", "auth", "success", json!({})).await;

    let mut resp = ok(
        json!({
            "accessToken": access_token,
            "refreshToken": refresh_token,
            "user": SafeUser {
                id,
                username,
                email,
                role_id,
                first_name: None,
                last_name: None,
                two_factor_enabled: false,
                is_active: true,
                is_super_admin: is_super_admin != 0,
            }
        }),
        "Login successful",
    )
    .into_response();
    if let Ok(cookie) = axum::http::HeaderValue::from_str(&refresh_cookie_header(&refresh_token, &headers)) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, cookie);
    }
    Ok(resp)
}

pub async fn verify_two_factor(
    State(ctx): State<AuthCtx>,
    headers: HeaderMap,
    axum::Json(body): axum::Json<TwoFactorVerifyRequest>,
) -> Result<impl IntoResponse, AppError> {
    let claims = verify_token(&ctx.app_secret, &body.temp_token)
        .map_err(|_| AppError::Unauthorized("Invalid or expired 2FA token".into()))?;
    if claims.token_type != "2fa_temp" {
        return Err(AppError::Unauthorized("Invalid token type".into()));
    }

    let row: Option<(String, String, String, Option<String>, i64)> = sqlx::query_as(
        "SELECT id, username, role_id, two_factor_secret, is_super_admin FROM users WHERE id = ?",
    )
    .bind(&claims.sub)
    .fetch_optional(&ctx.db)
    .await?;

    let (id, username, role_id, secret_opt, is_super_admin) =
        row.ok_or_else(|| AppError::Unauthorized("User not found".into()))?;

    let lock_key = format!("2fa:{id}");
    if is_account_locked(&lock_key) {
        return Err(AppError::Forbidden(
            "Too many failed 2FA attempts. Account temporarily locked.".into(),
        ));
    }

    let encrypted_secret = secret_opt.ok_or_else(|| AppError::BadRequest("2FA is not configured".into()))?;
    let plain_secret = ctx.vault.decrypt(&encrypted_secret)?;

    if !verify_totp_code(&plain_secret, &body.code) {
        record_failed_attempt(&lock_key);
        write_audit(&ctx, Some(&id), Some(&username), "auth.2fa_verify", "auth", "failed", json!({})).await;
        return Err(AppError::Unauthorized("Invalid 2FA verification code".into()));
    }
    clear_failed_attempts(&lock_key);

    let (access_token, refresh_token) =
        issue_session_tokens(&ctx, &id, &username, &role_id, is_super_admin != 0, &headers).await?;
    write_audit(&ctx, Some(&id), Some(&username), "auth.2fa_verify", "auth", "success", json!({})).await;

    let mut resp = ok(
        json!({
            "accessToken": access_token,
            "refreshToken": refresh_token,
            "user": { "id": id, "username": username, "roleId": role_id, "isSuperAdmin": is_super_admin != 0 }
        }),
        "2FA verification successful",
    )
    .into_response();
    if let Ok(cookie) = axum::http::HeaderValue::from_str(&refresh_cookie_header(&refresh_token, &headers)) {
        resp.headers_mut().append(axum::http::header::SET_COOKIE, cookie);
    }
    Ok(resp)
}

pub async fn refresh(
    State(ctx): State<AuthCtx>,
    headers: HeaderMap,
    body: Option<axum::Json<RefreshRequest>>,
) -> Result<impl IntoResponse, AppError> {
    let token_from_body = body.map(|b| b.0.refresh_token).filter(|s| !s.is_empty());
    let token_from_cookie = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .map(str::trim)
                .find_map(|kv| kv.strip_prefix("refreshToken="))
                .map(str::to_string)
        });
    let rt = token_from_body
        .or(token_from_cookie)
        .ok_or_else(|| AppError::Unauthorized("Refresh token missing".into()))?;

    let row: Option<(String, String, i64, String)> = sqlx::query_as(
        "SELECT id, user_id, is_active, expires_at FROM sessions WHERE refresh_token = ?",
    )
    .bind(&rt)
    .fetch_optional(&ctx.db)
    .await?;

    let (sess_id, user_id, is_active, expires_at) =
        row.ok_or_else(|| AppError::Unauthorized("Invalid refresh token".into()))?;

    if is_active == 0 {
        return Err(AppError::Unauthorized("Session revoked".into()));
    }

    if let Ok(exp) = chrono::DateTime::parse_from_rfc3339(&expires_at) {
        if exp < Utc::now() {
            return Err(AppError::Unauthorized("Refresh token expired".into()));
        }
    }

    let user: Option<(String, String, i64)> =
        sqlx::query_as("SELECT username, role_id, is_super_admin FROM users WHERE id = ? AND is_active = 1")
            .bind(&user_id)
            .fetch_optional(&ctx.db)
            .await?;

    let (username, role_id, is_super_admin) =
        user.ok_or_else(|| AppError::Unauthorized("User inactive or missing".into()))?;

    let access_token = sign_access_token(&ctx.app_secret, &user_id, &username, &role_id, is_super_admin != 0)?;
    let _ = sqlx::query("UPDATE sessions SET last_active = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(&sess_id)
        .execute(&ctx.db)
        .await;

    Ok(ok(json!({ "accessToken": access_token }), "Token refreshed"))
}

pub async fn logout(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    headers: HeaderMap,
    body: Option<axum::Json<RefreshRequest>>,
) -> Result<impl IntoResponse, AppError> {
    let token_from_body = body.map(|axum::Json(r)| r.refresh_token).filter(|s| !s.trim().is_empty());
    let token_from_cookie = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .map(str::trim)
                .find_map(|kv| kv.strip_prefix("refreshToken="))
                .map(str::to_string)
        });
    if let Some(rt) = token_from_body.or(token_from_cookie) {
        let _ = sqlx::query("UPDATE sessions SET is_active = 0 WHERE refresh_token = ? AND user_id = ?")
            .bind(&rt)
            .bind(&user.id)
            .execute(&ctx.db)
            .await;
    }
    let is_https = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
        || std::env::var("PANELKU_SECURE_COOKIES")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let clear_cookie = if is_https {
        "refreshToken=; HttpOnly; Secure; Path=/api/auth; SameSite=Lax; Max-Age=0"
    } else {
        "refreshToken=; HttpOnly; Path=/api/auth; SameSite=Lax; Max-Age=0"
    };
    let mut resp = ok(json!({}), "Logged out successfully").into_response();
    if let Ok(val) = axum::http::HeaderValue::from_str(clear_cookie) {
        resp.headers_mut().insert(axum::http::header::SET_COOKIE, val);
    }
    Ok(resp)
}

pub async fn logout_all(State(ctx): State<AuthCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    sqlx::query("UPDATE sessions SET is_active = 0 WHERE user_id = ?")
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({}), "All sessions revoked"))
}

pub async fn get_profile(State(ctx): State<AuthCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let row: (String, String, String, String, Option<String>, Option<String>, i64, i64, i64) =
        sqlx::query_as(
            "SELECT id, username, email, role_id, first_name, last_name, two_factor_enabled, is_active, is_super_admin
             FROM users WHERE id = ?",
        )
        .bind(&user.id)
        .fetch_one(&ctx.db)
        .await?;

    let role_row: Option<(String, String, String)> =
        sqlx::query_as("SELECT name, slug, permissions FROM roles WHERE id = ?")
            .bind(&row.3)
            .fetch_optional(&ctx.db)
            .await
            .ok()
            .flatten();

    let role_json = match role_row {
        Some((name, slug, perms)) => json!({
            "id": row.3,
            "name": name,
            "slug": slug,
            "permissions": serde_json::from_str::<serde_json::Value>(&perms).unwrap_or_else(|_| json!([])),
        }),
        None => json!({ "id": row.3, "name": "User", "slug": "user", "permissions": [] }),
    };

    Ok(ok(
        json!({
            "user": {
                "id": row.0,
                "username": row.1,
                "email": row.2,
                "roleId": row.3,
                "role": role_json,
                "firstName": row.4,
                "lastName": row.5,
                "twoFactorEnabled": row.6 != 0,
                "isActive": row.7 != 0,
                "isSuperAdmin": row.8 != 0,
            }
        }),
        "Profile retrieved",
    ))
}

pub async fn setup_2fa(State(ctx): State<AuthCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let (secret, qr_code) = generate_2fa_secret(&user.username)?;
    let encrypted = ctx.vault.encrypt(&secret)?;
    sqlx::query("UPDATE users SET two_factor_secret = ?, updated_at = ? WHERE id = ?")
        .bind(encrypted)
        .bind(Utc::now().to_rfc3339())
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "secret": secret, "qrCode": qr_code }), "2FA setup initialized"))
}

pub async fn enable_2fa(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<TwoFactorCodeRequest>,
) -> Result<impl IntoResponse, AppError> {
    let (secret_opt,): (Option<String>,) =
        sqlx::query_as("SELECT two_factor_secret FROM users WHERE id = ?")
            .bind(&user.id)
            .fetch_one(&ctx.db)
            .await?;

    let enc = secret_opt.ok_or_else(|| AppError::BadRequest("Run 2FA setup first".into()))?;
    let plain = ctx.vault.decrypt(&enc)?;
    if !verify_totp_code(&plain, &body.code) {
        return Err(AppError::BadRequest("Invalid verification code".into()));
    }

    sqlx::query("UPDATE users SET two_factor_enabled = 1, updated_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({ "enabled": true }), "2FA enabled"))
}

#[derive(serde::Deserialize, Default)]
pub struct Disable2faRequest {
    #[serde(alias = "currentPassword")]
    pub password: Option<String>,
    #[serde(alias = "otp")]
    pub code: Option<String>,
}

pub async fn disable_2fa(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    body: Option<axum::Json<Disable2faRequest>>,
) -> Result<impl IntoResponse, AppError> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let password = req.password.as_deref().map(str::trim).unwrap_or("");
    if password.is_empty() {
        return Err(AppError::BadRequest(
            "Current password is required to disable 2FA".into(),
        ));
    }
    let row: Option<(String, Option<String>, i64)> =
        sqlx::query_as("SELECT password, two_factor_secret, two_factor_enabled FROM users WHERE id = ?1")
            .bind(&user.id)
            .fetch_optional(&ctx.db)
            .await?;
    let (pw_hash, secret_opt, enabled) =
        row.ok_or_else(|| AppError::NotFound("User not found".into()))?;
    if !verify_password(password, &pw_hash) {
        return Err(AppError::Unauthorized("Current password is incorrect".into()));
    }
    if enabled != 0 {
        if let Some(enc) = secret_opt.as_deref() {
            let code = req.code.as_deref().map(str::trim).unwrap_or("");
            if code.is_empty() {
                return Err(AppError::BadRequest(
                    "Current 2FA verification code is required to disable 2FA".into(),
                ));
            }
            let plain = ctx.vault.decrypt(enc)?;
            if !verify_totp_code(&plain, code) {
                return Err(AppError::Unauthorized("Invalid 2FA verification code".into()));
            }
        }
    }

    sqlx::query("UPDATE users SET two_factor_enabled = 0, two_factor_secret = NULL, updated_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    write_audit(&ctx, Some(&user.id), Some(&user.username), "auth.2fa_disable", "auth", "success", json!({})).await;
    Ok(ok(json!({ "enabled": false }), "2FA disabled"))
}

pub async fn get_sessions(State(ctx): State<AuthCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let rows: Vec<(String, Option<String>, Option<String>, i64, Option<String>, String, String)> =
        sqlx::query_as(
            "SELECT id, user_agent, ip, is_active, last_active, expires_at, created_at
             FROM sessions WHERE user_id = ? AND is_active = 1 ORDER BY created_at DESC",
        )
        .bind(&user.id)
        .fetch_all(&ctx.db)
        .await?;

    let sessions: Vec<_> = rows
        .into_iter()
        .map(|r| {
            json!({
                "id": r.0, "userAgent": r.1, "ip": r.2, "isActive": r.3 != 0,
                "lastActive": r.4, "expiresAt": r.5, "createdAt": r.6
            })
        })
        .collect();
    Ok(ok(sessions, "Sessions retrieved"))
}

pub async fn revoke_session(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    Path(session_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    sqlx::query("UPDATE sessions SET is_active = 0 WHERE id = ? AND user_id = ?")
        .bind(session_id)
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({}), "Session revoked"))
}

pub(crate) async fn resolve_role_id(
    db: &sqlx::SqlitePool,
    role_input: Option<&str>,
) -> Result<String, AppError> {
    if let Some(raw) = role_input.map(str::trim).filter(|s| !s.is_empty()) {
        let found: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM roles WHERE id = ?1 OR slug = ?1 OR LOWER(name) = LOWER(?1) LIMIT 1",
        )
        .bind(raw)
        .fetch_optional(db)
        .await?;
        return found
            .map(|(id,)| id)
            .ok_or_else(|| AppError::BadRequest(format!("Role '{}' not found", raw)));
    }

    let default_role: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM roles WHERE slug IN ('viewer', 'user', 'member', 'operator') LIMIT 1",
    )
    .fetch_optional(db)
    .await?;
    if let Some((id,)) = default_role {
        return Ok(id);
    }

    let any_role: Option<(String,)> =
        sqlx::query_as("SELECT id FROM roles ORDER BY created_at ASC LIMIT 1")
            .fetch_optional(db)
            .await?;
    any_role
        .map(|(id,)| id)
        .ok_or_else(|| AppError::BadRequest("No roles configured".into()))
}

pub async fn list_users(State(ctx): State<AuthCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "read")?;
    let rows: Vec<(
        String,
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        i64,
        i64,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT u.id, u.username, u.email, u.role_id, u.first_name, u.last_name,
                u.two_factor_enabled, u.is_active, u.is_super_admin,
                r.name, r.slug, r.color
         FROM users u
         LEFT JOIN roles r ON r.id = u.role_id
         ORDER BY u.created_at DESC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let users: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|r| {
            let active = r.7 != 0;
            let role_id = r.3;
            let role_name = r.9.unwrap_or_else(|| role_id.clone());
            let role_slug = r.10.unwrap_or_else(|| role_id.clone());
            let role_color = r.11.unwrap_or_else(|| "#6c757d".into());
            json!({
                "id": r.0,
                "username": r.1,
                "email": r.2,
                "roleId": role_id,
                "firstName": r.4,
                "lastName": r.5,
                "twoFactorEnabled": r.6 != 0,
                "isActive": active,
                "status": if active { "active" } else { "inactive" },
                "isSuperAdmin": r.8 != 0,
                "role": {
                    "id": role_id,
                    "name": role_name,
                    "slug": role_slug,
                    "color": role_color,
                }
            })
        })
        .collect();
    Ok(ok(users, "Users retrieved"))
}

pub(crate) async fn role_is_privileged(db: &sqlx::SqlitePool, role_id: &str) -> bool {
    if role_id.eq_ignore_ascii_case("super_admin") {
        return true;
    }
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT slug, permissions FROM roles WHERE id = ?1")
            .bind(role_id)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    if let Some((slug, perms_raw)) = row {
        if slug.eq_ignore_ascii_case("super_admin") {
            return true;
        }
        if let Ok(perms) = serde_json::from_str::<Vec<String>>(&perms_raw) {
            if perms.iter().any(|p| p.trim() == "*" || p.trim() == "*:*") {
                return true;
            }
        }
    }
    false
}

pub(crate) fn validate_role_permissions_ceiling(
    user: &AuthUser,
    perms: &[String],
) -> Result<(), AppError> {
    if user.is_super_admin {
        return Ok(());
    }
    for raw in perms {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if p == "*" || p == "*:*" || p.ends_with(":*") || p.starts_with("*:") {
            return Err(AppError::Forbidden(
                "Only super_admin can grant wildcard permissions".into(),
            ));
        }
        let Some((res, act)) = p.split_once(':') else {
            return Err(AppError::BadRequest(format!("Invalid permission format: {p}")));
        };
        user.require_permission(res, act)?;
    }
    Ok(())
}

pub async fn create_user(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<CreateUserRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("users", "create")?;

    let username = body.username.trim();
    let email = body.email.trim();
    let password = body.password.trim();
    if username.is_empty() || email.is_empty() || password.is_empty() {
        return Err(AppError::BadRequest(
            "Username, email, and password are required".into(),
        ));
    }

    let dup: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM users WHERE LOWER(username) = LOWER(?1) OR LOWER(email) = LOWER(?2) LIMIT 1",
    )
    .bind(username)
    .bind(email)
    .fetch_optional(&ctx.db)
    .await?;
    if dup.is_some() {
        return Err(AppError::Conflict("Username or email already exists".into()));
    }

    let role_id = resolve_role_id(&ctx.db, body.role_id.as_deref()).await?;
    if !user.is_super_admin && role_is_privileged(&ctx.db, &role_id).await {
        return Err(AppError::Forbidden(
            "Only super_admin can assign a privileged role".into(),
        ));
    }
    let is_active = body.is_active.unwrap_or_else(|| {
        body.status
            .as_deref()
            .map(|s| {
                let s = s.trim();
                !s.eq_ignore_ascii_case("inactive") && !s.eq_ignore_ascii_case("disabled")
            })
            .unwrap_or(true)
    });

    crate::parity::enforce_password_policy(&ctx.db, password).await?;
    let hashed = hash_password(password)?;
    let id = Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO users (id, username, email, password, role_id, first_name, last_name, is_active, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(username)
    .bind(email)
    .bind(hashed)
    .bind(&role_id)
    .bind(&body.first_name)
    .bind(&body.last_name)
    .bind(if is_active { 1_i64 } else { 0_i64 })
    .bind(&now)
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    write_audit(&ctx, Some(&user.id), Some(&user.username), "users.create", "users", "success", json!({"target": username})).await;
    Ok(ok(json!({ "id": id, "username": username, "roleId": role_id, "isActive": is_active }), "User created"))
}

pub async fn update_my_profile(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<UpdateProfileRequest>,
) -> Result<impl IntoResponse, AppError> {
    let next_username = match body.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => {
            if u.len() < 3
                || u.len() > 48
                || !u
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                return Err(AppError::BadRequest(
                    "Username must be 3-48 characters (alphanumeric, '_', '-', '.')".into(),
                ));
            }
            let conflict: Option<(String,)> =
                sqlx::query_as("SELECT id FROM users WHERE username = ?1 AND id != ?2")
                    .bind(u)
                    .bind(&user.id)
                    .fetch_optional(&ctx.db)
                    .await?;
            if conflict.is_some() {
                return Err(AppError::Conflict("Username is already taken".into()));
            }
            Some(u.to_string())
        }
        None => None,
    };

    let now = Utc::now().to_rfc3339();
    sqlx::query(
        "UPDATE users SET username = COALESCE(?, username), first_name = COALESCE(?, first_name), last_name = COALESCE(?, last_name), email = COALESCE(?, email), updated_at = ? WHERE id = ?",
    )
    .bind(next_username)
    .bind(body.first_name)
    .bind(body.last_name)
    .bind(body.email)
    .bind(now)
    .bind(&user.id)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({}), "Profile updated"))
}

pub async fn change_my_password(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<ChangePasswordRequest>,
) -> Result<impl IntoResponse, AppError> {
    let (pw_hash,): (String,) = sqlx::query_as("SELECT password FROM users WHERE id = ?")
        .bind(&user.id)
        .fetch_one(&ctx.db)
        .await?;
    if !verify_password(&body.current_password, &pw_hash) {
        return Err(AppError::BadRequest("Current password is incorrect".into()));
    }
    crate::parity::enforce_password_policy(&ctx.db, &body.new_password).await?;
    let new_hash = hash_password(&body.new_password)?;
    let now = Utc::now().to_rfc3339();
    sqlx::query("UPDATE users SET password = ?, password_changed_at = ?, updated_at = ? WHERE id = ?")
        .bind(new_hash)
        .bind(&now)
        .bind(&now)
        .bind(&user.id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({}), "Password changed successfully"))
}

pub(crate) fn normalize_permissions_value(val: Option<serde_json::Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        } else if let Some(obj) = item.as_object() {
            let resource = obj
                .get("resource")
                .and_then(|r| r.as_str())
                .map(str::trim)
                .unwrap_or("");
            if resource.is_empty() {
                continue;
            }
            if let Some(actions) = obj.get("actions").and_then(|a| a.as_array()) {
                for act in actions {
                    if let Some(act_s) = act.as_str() {
                        let a = act_s.trim();
                        if !a.is_empty() {
                            let perm = format!("{resource}:{a}");
                            if seen.insert(perm.clone()) {
                                out.push(perm);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn slugify_role_name(name: &str, fallback_id: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch == '_' {
            slug.push('_');
            prev_dash = false;
        } else if (ch.is_whitespace() || ch == '-') && !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        let short = fallback_id.chars().take(8).collect::<String>();
        format!("role-{short}")
    } else {
        slug
    }
}

pub async fn list_roles(State(ctx): State<AuthCtx>, user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "read")?;
    let rows: Vec<(String, String, String, Option<String>, String, i64, String)> = sqlx::query_as(
        "SELECT id, name, slug, description, permissions, is_system, color FROM roles ORDER BY name ASC",
    )
    .fetch_all(&ctx.db)
    .await?;

    let roles: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let perms: Vec<String> = serde_json::from_str(&r.4).unwrap_or_default();
            json!({
                "id": r.0, "_id": r.0, "name": r.1, "slug": r.2, "description": r.3,
                "permissions": perms, "isSystem": r.5 != 0, "color": r.6
            })
        })
        .collect();
    Ok(ok(roles, "Roles retrieved"))
}

pub async fn create_role(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<CreateRoleRequest>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("roles", "create")?;
    let name = body.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("Role name is required".into()));
    }
    let id = Uuid::new_v4().to_string();
    let slug = match body.slug.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => slugify_role_name(s, &id),
        None => slugify_role_name(&name, &id),
    };
    let dup: Option<(String,)> = sqlx::query_as(
        "SELECT id FROM roles WHERE LOWER(name) = LOWER(?1) OR LOWER(slug) = LOWER(?2) LIMIT 1",
    )
    .bind(&name)
    .bind(&slug)
    .fetch_optional(&ctx.db)
    .await?;
    if dup.is_some() {
        return Err(AppError::BadRequest("Role name or slug already exists".into()));
    }
    let raw_perms = normalize_permissions_value(body.permissions);
    validate_role_permissions_ceiling(&user, &raw_perms)?;
    let now = Utc::now().to_rfc3339();
    let perms = serde_json::to_string(&raw_perms).unwrap_or_else(|_| "[]".into());
    sqlx::query(
        "INSERT INTO roles (id, name, slug, description, permissions, color, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&slug)
    .bind(&body.description)
    .bind(perms)
    .bind(body.color.unwrap_or_else(|| "#6c757d".into()))
    .bind(&now)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(
        json!({ "id": id, "_id": id, "name": name, "slug": slug, "permissions": raw_perms }),
        "Role created",
    ))
}

pub async fn update_role_permissions(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    Path(id): Path<String>,
    axum::Json(body): axum::Json<UpdatePermissionsRequest>,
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
    validate_role_permissions_ceiling(&user, &body.permissions)?;
    let perms = serde_json::to_string(&body.permissions).unwrap_or_else(|_| "[]".into());
    sqlx::query("UPDATE roles SET permissions = ?, updated_at = ? WHERE id = ?")
        .bind(perms)
        .bind(Utc::now().to_rfc3339())
        .bind(id)
        .execute(&ctx.db)
        .await?;
    Ok(ok(json!({}), "Role permissions updated"))
}

type AuditLogRow = (
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    String,
);

pub async fn list_audit_logs(
    State(ctx): State<AuthCtx>,
    user: AuthUser,
    Query(q): Query<AuditQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("system", "read")?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let offset = q.offset.unwrap_or(0).max(0);
    let rows: Vec<AuditLogRow> = sqlx::query_as(
        "SELECT id, user_id, username, action, resource, details, ip, status, created_at
         FROM audit_logs ORDER BY created_at DESC LIMIT ? OFFSET ?",
    )
    .bind(limit)
    .bind(offset)
    .fetch_all(&ctx.db)
    .await?;

    let logs: Vec<_> = rows
        .into_iter()
        .map(|r| {
            let action_low = r.3.to_ascii_lowercase();
            let res_low = r.4.as_deref().unwrap_or("").to_ascii_lowercase();
            let log_type = if res_low == "terminal"
                || action_low.starts_with("terminal.")
                || action_low.contains("exec")
            {
                "terminal"
            } else {
                "system"
            };
            let details_clean = r
                .5
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "{}")
                .map(str::to_string)
                .unwrap_or_else(|| {
                    let res_label = r.4.as_deref().unwrap_or("system");
                    match r.6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        Some(ip) => format!("{res_label} · {} · {ip}", r.7),
                        None => format!("{res_label} · {}", r.7),
                    }
                });
            json!({
                "id": r.0,
                "userId": r.1,
                "username": r.2,
                "type": log_type,
                "action": r.3,
                "resource": r.4,
                "details": details_clean,
                "ip": r.6,
                "status": r.7,
                "createdAt": r.8,
                "timestamp": r.8,
            })
        })
        .collect();
    Ok(ok(logs, "Audit logs retrieved"))
}
