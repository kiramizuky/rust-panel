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

    /// Resource-scoped RBAC check (Fase 5 Multi-Tenant).
    /// Allows access if the user has global `{resource}:{action}` or scoped `{resource}:{action}:{resource_id}` / `{resource}:*:{resource_id}`.
    pub fn require_scoped_permission(
        &self,
        resource: &str,
        action: &str,
        resource_id: &str,
    ) -> Result<(), AppError> {
        if self.require_permission(resource, action).is_ok() {
            return Ok(());
        }
        let scoped_exact = format!("{resource}:{action}:{resource_id}");
        let scoped_wild = format!("{resource}:*:{resource_id}");
        if self.permissions.contains(&scoped_exact) || self.permissions.contains(&scoped_wild) {
            return Ok(());
        }
        Err(AppError::Forbidden(format!(
            "Missing required scoped permission: {resource}:{action}:{resource_id}"
        )))
    }

    /// Returns `None` if user has unrestricted access to `resource:action`,
    /// or `Some(ids)` when restricted to specific resource IDs.
    pub fn allowed_resource_ids(&self, resource: &str, action: &str) -> Option<HashSet<String>> {
        if self.require_permission(resource, action).is_ok() {
            return None;
        }
        let prefix_exact = format!("{resource}:{action}:");
        let prefix_wild = format!("{resource}:*:");
        let mut ids = HashSet::new();
        for p in &self.permissions {
            if let Some(id) = p.strip_prefix(&prefix_exact).or_else(|| p.strip_prefix(&prefix_wild)) {
                if !id.is_empty() {
                    ids.insert(id.to_string());
                }
            }
        }
        Some(ids)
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
                .ok_or_else(|| AppError::Unauthorized("Invalid Bearer token".into()))?
                .trim();

            if token.starts_with("pk_tok_") {
                return authenticate_scoped_token(&ctx.db, token).await;
            }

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

pub async fn authenticate_jwt_user(
    db: &SqlitePool,
    app_secret: &str,
    token: &str,
) -> Result<AuthUser, AppError> {
    let claims = verify_token(app_secret, token)
        .map_err(|_| AppError::Unauthorized("Invalid or expired token".into()))?;
    if claims.token_type != "access" {
        return Err(AppError::Unauthorized("Invalid token type".into()));
    }
    let user_row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT id, username, role_id, is_super_admin, is_active FROM users WHERE id = ?1",
    )
    .bind(&claims.sub)
    .fetch_optional(db)
    .await
    .map_err(AppError::from)?;
    let (id, username, role_id, is_super_admin, is_active) =
        user_row.ok_or_else(|| AppError::Unauthorized("User not found".into()))?;
    if is_active == 0 {
        return Err(AppError::Forbidden("Account is disabled".into()));
    }
    let permissions = load_role_permissions(db, &role_id).await;
    Ok(AuthUser {
        id,
        username,
        role_id,
        is_super_admin: is_super_admin != 0,
        permissions,
    })
}

pub(crate) fn expand_scope_permissions(scope: &str, out: &mut HashSet<String>) {
    let s = scope.trim().to_ascii_lowercase();
    match s.as_str() {
        "read:monitor" => {
            out.insert("monitor:read".into());
            out.insert("analytics:read".into());
            out.insert("dashboard:read".into());
        }
        "deploy:websites" => {
            out.insert("websites:read".into());
            out.insert("websites:manage".into());
            out.insert("websites:execute".into());
            out.insert("docker:read".into());
            out.insert("docker:manage".into());
        }
        "sec:contain" => {
            out.insert("vulnerabilities:read".into());
            out.insert("vulnerabilities:manage".into());
            out.insert("waf:read".into());
            out.insert("waf:manage".into());
            out.insert("firewall:read".into());
            out.insert("firewall:manage".into());
        }
        "backup:run" => {
            out.insert("backup:read".into());
            out.insert("backup:manage".into());
        }
        "cluster:exec" => {
            out.insert("cluster:read".into());
            out.insert("cluster:manage".into());
        }
        _ => {
            if let Some((left, right)) = s.split_once(':') {
                if left == "read" && !right.is_empty() {
                    out.insert(format!("{right}:read"));
                } else if matches!(left, "write" | "manage" | "deploy") && !right.is_empty() {
                    out.insert(format!("{right}:read"));
                    out.insert(format!("{right}:manage"));
                } else if !left.is_empty() && !right.is_empty() {
                    out.insert(format!("{left}:{right}"));
                }
            }
        }
    }
}

async fn authenticate_scoped_token(db: &SqlitePool, token: &str) -> Result<AuthUser, AppError> {
    let token_hash = panelku_core::audit::sha256_hex(token.as_bytes());
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'api_scoped_tokens'")
            .fetch_optional(db)
            .await
            .map_err(AppError::from)?;

    let entries: Vec<serde_json::Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut matched: Option<serde_json::Value> = None;
    for entry in entries {
        if let Some(stored_hash) = entry.get("tokenHash").and_then(|v| v.as_str()) {
            if constant_time_eq(stored_hash.as_bytes(), token_hash.as_bytes()) {
                matched = Some(entry);
                break;
            }
        }
    }

    let tok_entry =
        matched.ok_or_else(|| AppError::Unauthorized("Invalid scoped API token".into()))?;
    if tok_entry.get("revoked").and_then(|v| v.as_bool()) == Some(true) {
        return Err(AppError::Unauthorized("Scoped API token has been revoked".into()));
    }
    if let Some(exp_str) = tok_entry.get("expiresAt").and_then(|v| v.as_str()) {
        if let Ok(exp_dt) = chrono::DateTime::parse_from_rfc3339(exp_str) {
            if exp_dt.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
                return Err(AppError::Unauthorized("Scoped API token expired".into()));
            }
        }
    }

    let owner_id = tok_entry
        .get("userId")
        .and_then(|v| v.as_str())
        .ok_or_else(|| AppError::Unauthorized("Invalid token owner".into()))?;

    let user_row: Option<(String, String, String, i64, i64)> = sqlx::query_as(
        "SELECT id, username, role_id, is_super_admin, is_active FROM users WHERE id = ?1",
    )
    .bind(owner_id)
    .fetch_optional(db)
    .await
    .map_err(AppError::from)?;

    let (id, username, role_id, is_super_admin, is_active) =
        user_row.ok_or_else(|| AppError::Unauthorized("Token owner not found".into()))?;
    if is_active == 0 {
        return Err(AppError::Forbidden("Token owner account is disabled".into()));
    }

    let mut requested_perms = HashSet::new();
    if let Some(scopes) = tok_entry.get("scopes").and_then(|v| v.as_array()) {
        for s in scopes {
            if let Some(scope_str) = s.as_str() {
                expand_scope_permissions(scope_str, &mut requested_perms);
            }
        }
    }

    let permissions = if is_super_admin != 0 {
        requested_perms
    } else {
        let role_perms = load_role_permissions(db, &role_id).await;
        if role_perms.contains("*") {
            requested_perms
        } else {
            requested_perms
                .into_iter()
                .filter(|perm| {
                    if perm == "*" || perm == "*:*" {
                        return false;
                    }
                    if role_perms.contains(perm) {
                        return true;
                    }
                    if let Some((res, _act)) = perm.split_once(':') {
                        if role_perms.contains(&format!("{res}:*")) {
                            return true;
                        }
                    }
                    false
                })
                .collect()
        }
    };

    Ok(AuthUser {
        id,
        username,
        role_id,
        is_super_admin: false,
        permissions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_user(is_super_admin: bool, perms: &[&str]) -> AuthUser {
        AuthUser {
            id: "u-test".into(),
            username: "tester".into(),
            role_id: "r-test".into(),
            is_super_admin,
            permissions: perms.iter().map(|p| (*p).to_string()).collect(),
        }
    }

    #[test]
    fn super_admin_and_wildcard_allow_everything() {
        let super_user = make_user(true, &[]);
        assert!(super_user.require_permission("users", "delete").is_ok());

        let wildcard_user = make_user(false, &["*"]);
        assert!(wildcard_user.require_permission("firewall", "manage").is_ok());
    }

    #[test]
    fn exact_and_resource_wildcard_permissions() {
        let user = make_user(false, &["websites:read", "docker:*"]);
        assert!(user.require_permission("websites", "read").is_ok());
        assert!(user.require_permission("websites", "delete").is_err());
        assert!(user.require_permission("docker", "restart").is_ok());
        assert!(user.require_permission("database", "read").is_err());
    }

    #[test]
    fn manage_action_accepts_legacy_crud_permissions() {
        for compat in ["execute", "update", "create", "delete"] {
            let perm = format!("firewall:{compat}");
            let user = make_user(false, &[perm.as_str()]);
            assert!(
                user.require_permission("firewall", "manage").is_ok(),
                "expected {perm} to satisfy firewall:manage"
            );
        }
        let read_only = make_user(false, &["firewall:read"]);
        assert!(read_only.require_permission("firewall", "manage").is_err());
    }

    #[test]
    fn resource_scoped_rbac_restricts_to_specific_ids() {
        let user = make_user(false, &["websites:read:site-a", "websites:*:site-b"]);
        assert!(user.require_scoped_permission("websites", "read", "site-a").is_ok());
        assert!(user.require_scoped_permission("websites", "delete", "site-b").is_ok());
        assert!(user.require_scoped_permission("websites", "read", "site-c").is_err());
        let allowed = user.allowed_resource_ids("websites", "read").expect("scoped set");
        assert!(allowed.contains("site-a"));
        assert!(allowed.contains("site-b"));
        assert!(!allowed.contains("site-c"));

        let global = make_user(false, &["websites:read"]);
        assert!(global.allowed_resource_ids("websites", "read").is_none());
    }
}
