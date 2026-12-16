use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{delete, get, post},
    Router,
};
use sqlx::SqlitePool;

use panelku_core::{ProcessRunner, ResourceLocks, SecretVault};

use crate::{apache, caddy, dns, docker, runtimes, ssl, websites};

#[derive(Clone)]
pub struct InfraCtx {
    pub db: SqlitePool,
    pub locks: Arc<ResourceLocks>,
    pub processes: ProcessRunner,
    pub vault: Arc<SecretVault>,
    pub storage_dir: PathBuf,
}

pub fn infra_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    InfraCtx: axum::extract::FromRef<S>,
    panelku_auth::router::AuthCtx: axum::extract::FromRef<S>,
{
    Router::new()
        // Docker
        .route("/api/docker/summary", get(docker::get_summary))
        .route("/api/docker/containers", get(docker::list_containers))
        .route(
            "/api/docker/containers/{id}",
            get(docker::get_container).delete(docker::remove_container),
        )
        .route(
            "/api/docker/containers/{id}/stats",
            get(docker::get_container_stats),
        )
        .route(
            "/api/docker/containers/{id}/{action}",
            post(docker::container_action),
        )
        .route("/api/docker/images", get(docker::list_images))
        .route("/api/docker/images/prune", post(docker::prune_images))
        .route(
            "/api/docker/images/{id}",
            delete(docker::remove_image),
        )
        .route("/api/docker/compose", post(docker::deploy_compose))
        .route(
            "/api/docker/compose/stacks",
            get(docker::list_compose_stacks),
        )
        .route(
            "/api/docker/compose/stacks/{name}",
            delete(docker::delete_compose_stack),
        )
        .route(
            "/api/docker/compose/stacks/{name}/logs",
            get(docker::get_compose_stack_logs),
        )
        .route(
            "/api/docker/compose/stacks/{name}/{action}",
            post(docker::compose_stack_action),
        )
        // Websites / Nginx
        .route(
            "/api/websites",
            get(websites::list_websites).post(websites::create_website),
        )
        .route(
            "/api/websites/{id}",
            get(websites::get_website)
                .put(websites::update_website)
                .delete(websites::delete_website),
        )
        .route("/api/websites/{id}/deploy", post(websites::deploy_website))
        .route(
            "/api/websites/{id}/nginx-config",
            get(websites::get_nginx_config).put(websites::save_nginx_config),
        )
        .route(
            "/api/websites/{id}/nginx-config/reset",
            post(websites::reset_nginx_config),
        )
        .route(
            "/api/websites/{id}/logs",
            get(websites::get_logs),
        )
        .route(
            "/api/websites/{id}/logs/clear",
            post(websites::clear_logs),
        )
        // Caddy
        .route("/api/caddy/status", get(caddy::get_status))
        .route("/api/caddy/service", post(caddy::service_action))
        .route("/api/caddy/caddyfile", post(caddy::save_caddyfile))
        .route("/api/caddy/validate", post(caddy::get_status))
        // Apache
        .route("/api/apache/status", get(apache::get_status))
        .route("/api/apache/service", post(apache::service_action))
        .route("/api/apache/test", post(apache::test_config))
        .route("/api/apache/configtest", post(apache::test_config))
        // Runtimes (Node.js & Python)
        .route("/api/nodejs/status", get(runtimes::nodejs_status))
        .route("/api/nodejs/info", get(runtimes::nodejs_status))
        .route("/api/nodejs/versions/local", get(runtimes::nodejs_status))
        .route("/api/nodejs/pm2", get(runtimes::nodejs_status))
        .route(
            "/api/nodejs/install",
            post(runtimes::nodejs_install_version),
        )
        .route(
            "/api/nodejs/versions/install",
            post(runtimes::nodejs_install_version),
        )
        .route("/api/python/status", get(runtimes::python_status))
        .route("/api/python/info", get(runtimes::python_status))
        .route("/api/python/versions/local", get(runtimes::python_status))
        .route(
            "/api/python/install",
            post(runtimes::python_install_version),
        )
        .route(
            "/api/python/versions/install",
            post(runtimes::python_install_version),
        )
        // SSL
        .route("/api/ssl", get(ssl::list_certificates))
        .route("/api/ssl/certificates", get(ssl::list_certificates))
        .route("/api/ssl/details/{website_id}", get(ssl::get_details))
        .route("/api/ssl/issue", post(ssl::issue_certificate))
        .route("/api/ssl/renew/{website_id}", post(ssl::renew_certificate))
        .route("/api/ssl/disable/{website_id}", post(ssl::disable_ssl))
        // DNS
        .route(
            "/api/dns/providers",
            get(dns::get_providers).post(dns::save_provider_config),
        )
        .route("/api/dns/providers/{provider}", post(dns::save_provider_by_path))
        .route("/api/dns/providers/{provider}/test", post(dns::test_provider))
        .route("/api/dns/record-types", get(dns::get_record_types))
}
