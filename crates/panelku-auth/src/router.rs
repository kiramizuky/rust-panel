use axum::extract::FromRef;
use axum::routing::{delete, get, patch, post, put};
use axum::Router;
use panelku_core::SecretVault;
use sqlx::SqlitePool;
use std::sync::Arc;

use crate::{handlers, parity};

#[derive(Clone)]
pub struct AuthCtx {
    pub db: SqlitePool,
    pub app_secret: String,
    pub vault: Arc<SecretVault>,
}

pub fn auth_router<S>() -> Router<S>
where
    AuthCtx: FromRef<S>,
    S: Clone + Send + Sync + 'static,
{
    Router::new()
        .route("/api/auth/login", post(handlers::login))
        .route("/api/auth/2fa/verify", post(handlers::verify_two_factor))
        .route("/api/auth/refresh", post(handlers::refresh))
        .route("/api/auth/logout", post(handlers::logout))
        .route("/api/auth/logout/all", post(handlers::logout_all))
        .route("/api/auth/profile", get(handlers::get_profile))
        .route("/api/auth/sessions", get(handlers::get_sessions))
        .route("/api/auth/sessions/{session_id}", delete(handlers::revoke_session))
        .route("/api/auth/2fa/setup", post(handlers::setup_2fa))
        .route("/api/auth/2fa/enable", post(handlers::enable_2fa))
        .route("/api/auth/2fa/disable", post(handlers::disable_2fa))
        // Passkey / WebAuthn
        .route("/api/auth/passkey/list", get(parity::list_passkeys))
        .route("/api/auth/passkey/{id}", delete(parity::delete_passkey))
        .route("/api/auth/passkey/register-options", get(parity::passkey_register_options))
        .route("/api/auth/passkey/register-verify", post(parity::passkey_register_verify))
        .route("/api/auth/passkey/auth-options", get(parity::passkey_auth_options))
        .route("/api/auth/passkey/auth-verify", post(parity::passkey_auth_verify))
        // SSO & LDAP
        .route("/api/auth/sso/config", get(parity::get_sso_config).post(parity::save_sso_config))
        .route("/api/auth/sso/{provider}/authorize", get(parity::sso_authorize))
        .route("/api/auth/sso/{provider}/callback", get(parity::sso_authorize))
        .route("/api/auth/ldap/config", get(parity::get_ldap_config).post(parity::save_ldap_config))
        .route("/api/auth/ldap/test", post(parity::test_ldap))
        .route("/api/auth/ldap/login", post(parity::ldap_login))
        .route(
            "/api/auth/enterprise-policy",
            get(parity::get_enterprise_policy).put(parity::save_enterprise_policy),
        )
        // Scoped API Tokens
        .route(
            "/api/auth/tokens",
            get(parity::list_scoped_tokens).post(parity::create_scoped_token),
        )
        .route("/api/auth/tokens/{id}", delete(parity::revoke_scoped_token))
        .route("/api/auth/mobile-pairing", post(parity::create_mobile_pairing))
        // Users
        .route("/api/users", get(handlers::list_users).post(handlers::create_user))
        .route("/api/users/me/profile", put(handlers::update_my_profile))
        .route("/api/users/me/password", post(handlers::change_my_password))
        .route("/api/users/me/api-key", post(parity::generate_my_api_key).delete(parity::revoke_my_api_key))
        .route("/api/users/me/ai", get(parity::get_my_ai_settings).put(parity::update_my_ai_settings))
        .route(
            "/api/users/me/sessions",
            get(parity::list_my_sessions).delete(parity::revoke_all_my_sessions),
        )
        .route("/api/users/me/sessions/{session_id}", delete(parity::revoke_my_session))
        .route(
            "/api/users/{id}",
            get(parity::get_user)
                .put(parity::update_user)
                .delete(parity::delete_user),
        )
        .route("/api/users/{id}/toggle", patch(parity::toggle_user))
        .route(
            "/api/users/{id}/sessions",
            get(parity::list_user_sessions).delete(parity::revoke_all_user_sessions),
        )
        .route("/api/users/{id}/sessions/{session_id}", delete(parity::revoke_user_session))
        // Roles & Audit & Password Policy
        .route("/api/roles", get(handlers::list_roles).post(handlers::create_role))
        .route("/api/roles/resources", get(parity::list_role_resources))
        .route(
            "/api/roles/{id}",
            get(parity::get_role)
                .put(parity::update_role)
                .delete(parity::delete_role),
        )
        .route("/api/roles/{id}/permissions", put(handlers::update_role_permissions))
        .route("/api/system/audit", get(handlers::list_audit_logs))
        .route("/api/system/audit/logs", get(handlers::list_audit_logs))
        .route("/api/system/audit/stats", get(parity::audit_stats))
        .route("/api/system/audit/verify-chain", get(parity::verify_audit_chain))
        .route(
            "/api/system/password-policy",
            get(parity::get_password_policy).put(parity::update_password_policy),
        )
        .route(
            "/api/system/password-policy/history",
            get(parity::password_policy_history),
        )
        .route(
            "/api/system/password-policy/reset",
            post(parity::reset_password_policy),
        )
        .route(
            "/api/system/password-policy/validate",
            post(parity::validate_password_policy),
        )
        .route(
            "/api/system/password-policy/preview-url",
            get(parity::preview_password_policy_url),
        )
        .route(
            "/api/system/password-policy/import",
            post(parity::import_password_policy),
        )
        .route(
            "/api/system/password-policy/export",
            get(parity::export_password_policy),
        )
}
