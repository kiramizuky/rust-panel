use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::extract::FromRef;
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::Utc;
use panelku_auth::jwt::sign_access_token;
use panelku_auth::router::AuthCtx;
use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};
use panelku_security::{security_router, SecurityCtx};
use serde_json::{json, Value};
use sqlx::sqlite::SqlitePoolOptions;
use tower::ServiceExt;

#[derive(Clone)]
struct TestState {
    sec: SecurityCtx,
    auth: AuthCtx,
}

impl FromRef<TestState> for SecurityCtx {
    fn from_ref(s: &TestState) -> Self {
        s.sec.clone()
    }
}

impl FromRef<TestState> for AuthCtx {
    fn from_ref(s: &TestState) -> Self {
        s.auth.clone()
    }
}

async fn setup() -> (Router, String, String) {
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
         VALUES ('r-admin', 'Admin', 'admin', 'Full', '[\"*\"]', 1, 1, '#3b82f6', ?1, ?1)",
    )
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed admin role");

    sqlx::query(
        "INSERT INTO roles (id, name, slug, description, permissions, is_system, is_active, color, created_at, updated_at)
         VALUES ('r-viewer', 'Viewer', 'viewer', 'Read only', '[\"security:read\"]', 0, 1, '#6c757d', ?1, ?1)",
    )
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed viewer role");

    sqlx::query(
        "INSERT INTO users (id, username, email, password, role_id, is_active, is_super_admin, created_at, updated_at)
         VALUES ('u-admin', 'admin', 'admin@local', 'hash', 'r-admin', 1, 1, ?1, ?1)",
    )
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed admin user");

    sqlx::query(
        "INSERT INTO users (id, username, email, password, role_id, is_active, is_super_admin, created_at, updated_at)
         VALUES ('u-viewer', 'viewer', 'viewer@local', 'hash', 'r-viewer', 1, 0, ?1, ?1)",
    )
    .bind(&now)
    .execute(&pool)
    .await
    .expect("seed viewer user");

    let secret = "integration-test-sec-secret-key-32bytes".to_string();
    let admin_tok = sign_access_token(&secret, "u-admin", "admin", "r-admin", true).expect("admin token");
    let viewer_tok = sign_access_token(&secret, "u-viewer", "viewer", "r-viewer", false).expect("viewer token");

    let tmp_dir = std::env::temp_dir().join(format!("panelku_sec_test_{}", uuid::Uuid::new_v4()));
    let _ = std::fs::create_dir_all(&tmp_dir);
    let vault = Arc::new(SecretVault::from_secret("test-vault-secret-key-32bytes!!!"));

    let state = TestState {
        sec: SecurityCtx {
            db: pool.clone(),
            app_secret: secret.clone(),
            locks: Arc::new(ResourceLocks::new()),
            processes: ProcessRunner::new(),
            vault: Arc::clone(&vault),
            storage_dir: tmp_dir,
        },
        auth: AuthCtx {
            db: pool,
            app_secret: secret,
            vault,
        },
    };

    let app = security_router::<TestState>().with_state(state);
    (app, admin_tok, viewer_tok)
}

async fn send_json(app: &Router, method: &str, uri: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    let req = match body {
        Some(v) => builder.body(Body::from(v.to_string())).expect("req"),
        None => builder.body(Body::empty()).expect("req"),
    };
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.expect("bytes");
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

#[tokio::test]
async fn soc_live_sigma_timeline_and_rbac_flow() {
    let (app, admin_tok, viewer_tok) = setup().await;

    // 1. Viewer cannot create custom sigma rules (403)
    let (st, _) = send_json(
        &app,
        "POST",
        "/api/soc/sigma/custom",
        &viewer_tok,
        Some(json!({ "title": "Unauthorized Rule", "keywords": ["sudo"] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 2. Admin creates custom sigma rule
    let (st, created) = send_json(
        &app,
        "POST",
        "/api/soc/sigma/custom",
        &admin_tok,
        Some(json!({
            "title": "Suspicious curl pipe",
            "severity": "critical",
            "logSource": "all",
            "matchMode": "any",
            "keywords": ["curl", "wget"],
            "pattern": "*curl*|*sh*",
            "mitreTactic": "execution",
            "mitreTechnique": "T1059"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rule_id = created["data"]["id"].as_str().expect("rule id").to_string();

    // 3. List custom sigma rules
    let (st, list_res) = send_json(&app, "GET", "/api/soc/sigma/custom", &viewer_tok, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list_res["data"]["rules"].as_array().map(|a| a.len()), Some(1));

    // 4. Dry-run sigma rule & SOAR playbook
    let (st, dry_res) = send_json(
        &app,
        "POST",
        "/api/soc/sigma/dry-run",
        &viewer_tok,
        Some(json!({ "title": "Test", "keywords": ["sudo"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(dry_res["data"]["generatedYaml"].as_str().unwrap_or("").contains("title: Test"));

    let (st, soar_res) = send_json(
        &app,
        "POST",
        "/api/soc/soar/dry-run",
        &viewer_tok,
        Some(json!({ "name": "Sim", "triggerType": "xdr_alert", "actions": ["block_ip_nftables", "notify_all"] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(soar_res["data"]["simulatedOnly"], true);

    // 5. Timeline & SARIF export + recordings list
    let (st, tl_res) = send_json(&app, "GET", "/api/soc/timeline?hours=72", &viewer_tok, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(tl_res["data"]["items"].is_array());

    let (st, sarif_res) = send_json(&app, "GET", "/api/soc/timeline/export?format=sarif", &viewer_tok, None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sarif_res["version"], "2.1.0");

    let (st, rec_res) = send_json(&app, "GET", "/api/soc/recordings", &viewer_tok, None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(rec_res["data"]["sessions"].is_array());

    // 6. Delete custom sigma rule
    let (st, _) = send_json(&app, "DELETE", &format!("/api/soc/sigma/custom/{rule_id}"), &admin_tok, None).await;
    assert_eq!(st, StatusCode::OK);
}
