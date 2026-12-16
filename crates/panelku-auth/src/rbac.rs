use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use panelku_core::AppError;
use sqlx::SqlitePool;
use std::collections::HashSet;

use crate::jwt::verify_token;
use crate::router::AuthCtx;

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: String,
    pub username: String,
    pub role_id: String,
    pub is_super_admin: bool,
    pub permissions: HashSet<String>,
}

impl AuthUser {
    pub fn require_permission(&self, resource: &str, action: &str) -> Result<(), AppError> {
        if self.is_super_admin || self.permissions.contains("*") {
            return Ok(());
        }
        let exact = format!("{resource}:{action}");
        let wildcard = format!("{resource}:*");
        if self.permissions.contains(&exact) || self.permissions.contains(&wildcard) {
            return Ok(());
        }
        // Compatibility with linux-panel RBAC actions (read/create/update/delete/execute)
        if action == "manage" {
            for compat in ["execute", "update", "create", "delete"] {
                if self.permissions.contains(&format!("{resource}:{compat}")) {
                    return Ok(());
                }
            }
        }
        Err(AppError::Forbidden(format!(
            "Missing required permission: {resource}:{action}"
        )))
    }
}

pub async fn load_role_permissions(db: &SqlitePool, role_id: &str) -> HashSet<String> {
    let row: Option<(String,)> = sqlx::query_as("SELECT permissions FROM roles WHERE id = ?")
        .bind(role_id)
        .fetch_optional(db)
        .await
        .ok()
        .flatten();

    row.and_then(|(raw,)| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default()
        .into_iter()
        .collect()
}

impl<S> FromRequestParts<S> for AuthUser
where
    AuthCtx: axum::extract::FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let ctx = <AuthCtx as axum::extract::FromRef<S>>::from_ref(state);

        if let Some(auth_header) = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let token = auth_header
                .strip_prefix("Bearer ")
                .ok_or_else(|| AppError::Unauthorized("Invalid Bearer token".into()))?;

            let claims = verify_token(&ctx.app_secret, token)
                .map_err(|_| AppError::Unauthorized("Invalid or expired token".into()))?;

            if claims.token_type != "access" {
                return Err(AppError::Unauthorized("Invalid token type".into()));
            }

            let user_row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
                "SELECT id, username, role_id, is_super_admin, is_active FROM users WHERE id = ?",
            )
            .bind(&claims.sub)
            .fetch_optional(&ctx.db)
            .await
            .map_err(AppError::from)?;

            let (id, username, role_id, is_super_admin, is_active) =
                user_row.ok_or_else(|| AppError::Unauthorized("User not found".into()))?;

            if is_active == 0 {
                return Err(AppError::Forbidden("Account is disabled".into()));
            }

            let permissions = load_role_permissions(&ctx.db, &role_id).await;
            return Ok(AuthUser {
                id,
                username,
                role_id,
                is_super_admin: is_super_admin != 0,
                permissions,
            });
        }

        // Fallback: X-API-Key header for cluster agents and automation
        if let Some(api_key) = parts
            .headers
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
        {
            let rows: Vec<(String, String, String, i64, Option<String>)> = sqlx::query_as(
                "SELECT id, username, role_id, is_super_admin, api_key
                 FROM users WHERE is_active = 1 AND api_key_enabled = 1 AND api_key IS NOT NULL",
            )
            .fetch_all(&ctx.db)
            .await
            .map_err(AppError::from)?;

            for (id, username, role_id, is_super_admin, enc_key) in rows {
                if let Some(enc) = enc_key {
                    if let Ok(plain) = ctx.vault.decrypt(&enc) {
                        if constant_time_eq(plain.as_bytes(), api_key.as_bytes()) {
                            let permissions = load_role_permissions(&ctx.db, &role_id).await;
                            return Ok(AuthUser {
                                id,
                                username,
                                role_id,
                                is_super_admin: is_super_admin != 0,
                                permissions,
                            });
                        }
                    }
                }
            }
            return Err(AppError::Unauthorized("Invalid API key".into()));
        }

        Err(AppError::Unauthorized("Authorization header missing".into()))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
