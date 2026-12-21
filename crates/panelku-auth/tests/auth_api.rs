use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use chrono::Utc;
use panelku_auth::password::hash_password;
use panelku_auth::{auth_router, AuthCtx};
use panelku_core::SecretVault;
use serde_json::{json, Value};
use sqlx::sqlite::SqlitePoolOptions;
use tower::ServiceExt;

async fn setup_app() -> axum::Router {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .expect("in-memory sqlite");

    panelku_core::db::MIGRATOR
        .run(&pool)
        .await
        .expect("run migrations");

    let now = Utc::now().to_rfc3339();

    sqlx::query(
        "INSERT INTO roles (id, name, slug, description, permissions, is_system, is_active, color, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, '#3b82f6', ?6, ?6)",
    )
    .bind("role-admin")
    .bind("Admin")
    .bind("admin")
    .bind("Full access")
    .bind(r#"["*"]"#)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed admin role");

    sqlx::query(
        "INSERT INTO roles (id, name, slug, description, permissions, is_system, is_active, color, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 0, 1, '#6c757d', ?6, ?6)",
    )
    .bind("role-viewer")
    .bind("Viewer")
    .bind("viewer")
    .bind("Read-only monitor access")
    .bind(r#"["monitor:read"]"#)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed viewer role");

    let admin_hash = hash_password("AdminPass!123").expect("hash admin password");
    let viewer_hash = hash_password("ViewerPass!123").expect("hash viewer password");

    sqlx::query(
        "INSERT INTO users (id, username, email, password, role_id, is_active, is_super_admin, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?7)",
    )
    .bind("u-admin")
    .bind("admin")
    .bind("admin@example.local")
    .bind(&admin_hash)
    .bind("role-admin")
    .bind(1i64)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed admin user");

    sqlx::query(
        "INSERT INTO users (id, username, email, password, role_id, is_active, is_super_admin, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, ?7)",
    )
    .bind("u-viewer")
    .bind("viewer")
    .bind("viewer@example.local")
    .bind(&viewer_hash)
    .bind("role-viewer")
    .bind(0i64)
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed viewer user");

    let ctx = AuthCtx {
        db: pool,
        app_secret: "integration-test-app-secret-key-32bytes".into(),
        vault: Arc::new(SecretVault::from_secret("integration-test-vault-secret")),
    };

    auth_router::<AuthCtx>().with_state(ctx)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json body")
}

#[tokio::test]
async fn auth_login_profile_and_rbac_flow() {
    let app = setup_app().await;

    // 1. Unauthenticated profile request -> 401 Unauthorized
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/profile")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("profile request");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Login with wrong password -> 401 Unauthorized
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "admin", "password": "wrong-password" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("bad login request");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Login as admin -> 200 OK + accessToken + refreshToken cookie
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "admin", "password": "AdminPass!123" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("admin login request");
    assert_eq!(resp.status(), StatusCode::OK);
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    assert!(
        set_cookie.contains("refreshToken="),
        "expected refreshToken cookie, got: {set_cookie}"
    );
    let admin_json = json_body(resp).await;
    let admin_token = admin_json["data"]["accessToken"]
        .as_str()
        .expect("admin accessToken")
        .to_string();

    // 4. Profile with valid admin token -> 200 OK
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/auth/profile")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("admin profile request");
    assert_eq!(resp.status(), StatusCode::OK);
    let profile_json = json_body(resp).await;
    assert_eq!(profile_json["data"]["user"]["username"], json!("admin"));

    // 5. Login as viewer -> 200 OK
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "username": "viewer", "password": "ViewerPass!123" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .expect("viewer login request");
    assert_eq!(resp.status(), StatusCode::OK);
    let viewer_json = json_body(resp).await;
    let viewer_token = viewer_json["data"]["accessToken"]
        .as_str()
        .expect("viewer accessToken")
        .to_string();

    // 6. Viewer denied on /api/users -> 403 Forbidden
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/users")
                .header(header::AUTHORIZATION, format!("Bearer {viewer_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("viewer list_users request");
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 7. Admin allowed on /api/users -> 200 OK
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/users")
                .header(header::AUTHORIZATION, format!("Bearer {admin_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .expect("admin list_users request");
    assert_eq!(resp.status(), StatusCode::OK);
}
