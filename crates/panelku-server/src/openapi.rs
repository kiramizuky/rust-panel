//! OpenAPI 3.1 contract (Fase v8-2).
//!
//! The spec is generated from the Rust sources by `scripts/gen-openapi.js`
//! (Axum route registrations + handler signatures + serde request structs +
//! RBAC `require_permission` calls) and embedded at compile time. CI rejects
//! any drift via `node scripts/gen-openapi.js --check`.

use std::sync::OnceLock;

use axum::http::header;
use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde_json::Value;

const RAW_SPEC: &str = include_str!("../openapi/openapi.json");

fn spec() -> &'static Value {
    static SPEC: OnceLock<Value> = OnceLock::new();
    SPEC.get_or_init(|| {
        let mut v: Value = serde_json::from_str(RAW_SPEC).unwrap_or_else(|e| {
            tracing::error!("Embedded OpenAPI spec is invalid JSON: {e}");
            serde_json::json!({
                "openapi": "3.1.0",
                "info": { "title": "PanelKu Rust Engine API" },
                "paths": {}
            })
        });
        if let Some(info) = v.get_mut("info").and_then(Value::as_object_mut) {
            info.insert(
                "version".into(),
                Value::String(env!("CARGO_PKG_VERSION").to_string()),
            );
        }
        v
    })
}

/// OpenAPI 3.1 specification wrapped in the standard PanelKu envelope.
pub async fn api_docs(_user: AuthUser) -> Result<impl IntoResponse, AppError> {
    Ok(ok(spec().clone(), "OpenAPI 3.1 specification retrieved"))
}

/// Raw OpenAPI 3.1 JSON document (for Swagger/Postman/codegen tooling).
pub async fn spec_json(_user: AuthUser) -> Result<impl IntoResponse, AppError> {
    let body = serde_json::to_string(spec()).map_err(|e| AppError::Internal(e.to_string()))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_refs(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    match (k.as_str(), val.as_str()) {
                        ("$ref", Some(r)) => out.push(r.to_string()),
                        _ => collect_refs(val, out),
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    collect_refs(item, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn embedded_spec_is_valid_openapi_31() {
        let v: Value = serde_json::from_str(RAW_SPEC).expect("embedded spec must be valid JSON");
        assert_eq!(v["openapi"], "3.1.0");
        let paths = v["paths"].as_object().expect("paths object");
        assert!(paths.len() > 100, "expected the full API surface, got {}", paths.len());
        for required in [
            "/api/health",
            "/api/auth/login",
            "/api/updater/history",
            "/api/api-docs/spec.json",
        ] {
            assert!(paths.contains_key(required), "missing path {required}");
        }
        assert!(v["components"]["securitySchemes"]["bearerAuth"].is_object());
    }

    #[test]
    fn every_ref_resolves() {
        let v: Value = serde_json::from_str(RAW_SPEC).expect("valid JSON");
        let mut refs = Vec::new();
        collect_refs(&v, &mut refs);
        assert!(!refs.is_empty());
        for r in refs {
            let pointer = r.strip_prefix('#').expect("local $ref");
            assert!(v.pointer(pointer).is_some(), "unresolved $ref {r}");
        }
    }

    #[test]
    fn operation_ids_are_unique() {
        let v: Value = serde_json::from_str(RAW_SPEC).expect("valid JSON");
        let mut seen = std::collections::HashSet::new();
        for item in v["paths"].as_object().expect("paths").values() {
            for op in item.as_object().expect("path item").values() {
                let id = op["operationId"].as_str().expect("operationId").to_string();
                assert!(seen.insert(id.clone()), "duplicate operationId {id}");
            }
        }
    }

    #[test]
    fn runtime_version_is_patched() {
        assert_eq!(spec()["info"]["version"], env!("CARGO_PKG_VERSION"));
    }
}
