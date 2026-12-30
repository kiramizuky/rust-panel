use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    routing::{delete, get, post, put},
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
        .route("/api/docker/runtime/info", get(docker::runtime_info))
        .route("/api/docker/images/scan", post(docker::scan_image_trivy))
        .route("/api/docker/compose/validate", post(docker::validate_compose_yaml))
        .route("/api/docker/containers", get(docker::list_containers).post(docker::create_container))
        .route(
            "/api/docker/containers/{id}",
            get(docker::get_container).delete(docker::remove_container),
        )
        .route(
            "/api/docker/containers/{id}/stats",
            get(docker::get_container_stats),
        )
        .route(
            "/api/docker/containers/{id}/logs",
            get(docker::get_container_logs),
        )
        .route(
            "/api/docker/containers/{id}/exec",
            post(docker::exec_container),
        )
        .route(
            "/api/docker/containers/{id}/{action}",
            post(docker::container_action),
        )
        .route("/api/docker/images", get(docker::list_images))
        .route(
            "/api/docker/networks",
            get(docker::list_networks).post(docker::create_network),
        )
        .route("/api/docker/networks/{name}", delete(docker::delete_network))
        .route(
            "/api/docker/volumes",
            get(docker::list_volumes).post(docker::create_volume),
        )
        .route("/api/docker/volumes/{name}", delete(docker::delete_volume))
        .route("/api/docker/images/search", get(docker::search_images))
        .route("/api/docker/images/prune", post(docker::prune_images))
        .route(
            "/api/docker/images/{id}",
            delete(docker::remove_image),
        )
        .route(
            "/api/docker/containers/{id}/resources",
            post(docker::update_container_resources),
        )
        .route("/api/docker/appstore", get(docker::list_appstore))
        .route("/api/docker/appstore/install", post(docker::install_appstore))
        .route("/api/docker/compose", post(docker::deploy_compose))
        .route("/api/docker/podman/action", post(docker::podman_container_action))
        .route("/api/docker/compose/proxy", post(docker::compose_proxy))
        .route(
            "/api/docker/compose/stacks",
            get(docker::list_compose_stacks),
        )
        .route(
            "/api/docker/compose/stacks/{name}",
            get(docker::get_compose_stack).delete(docker::delete_compose_stack),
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
        .route(
            "/api/websites/{id}/edge-config/preview",
            post(websites::preview_edge_config),
        )
        .route(
            "/api/websites/{id}/edge-config/apply",
            post(websites::apply_edge_config),
        )
        .route(
            "/api/websites/{id}/traffic",
            get(websites::get_traffic_routing),
        )
        .route(
            "/api/websites/{id}/traffic/switch",
            post(websites::switch_traffic_routing),
        )
        .route(
            "/api/websites/{id}/gitops",
            get(websites::get_gitops_config).post(websites::save_gitops_config),
        )
        .route(
            "/api/websites/{id}/gitops/releases",
            get(websites::list_gitops_releases),
        )
        .route(
            "/api/websites/{id}/gitops/deploy",
            post(websites::run_gitops_deploy),
        )
        .route(
            "/api/websites/{id}/gitops/traffic",
            post(websites::switch_gitops_traffic),
        )
        .route(
            "/api/websites/{id}/gitops/rollback",
            post(websites::rollback_gitops_release),
        )
        .route(
            "/api/websites/{id}/gitops/secret/rotate",
            post(websites::rotate_gitops_secret),
        )
        .route(
            "/api/websites/{id}/env",
            get(websites::get_website_env).put(websites::save_website_env),
        )
        .route(
            "/api/gitops/webhook/{website_id}",
            post(websites::trigger_gitops_webhook),
        )
        // Caddy
        .route("/api/caddy/status", get(caddy::get_status))
        .route("/api/caddy/service", post(caddy::service_action))
        .route("/api/caddy/install", post(caddy::install_caddy))
        .route("/api/caddy/uninstall", post(caddy::uninstall_caddy))
        .route("/api/caddy/caddyfile", get(caddy::get_caddyfile).post(caddy::save_caddyfile).put(caddy::save_caddyfile))
        .route("/api/caddy/caddyfile/format", post(caddy::format_caddyfile))
        .route("/api/caddy/validate", get(caddy::validate_caddyfile).post(caddy::validate_caddyfile))
        .route("/api/caddy/sites", get(caddy::list_sites).post(caddy::add_site))
        .route("/api/caddy/sites/{domain}", get(caddy::get_site).delete(caddy::delete_site))
        .route("/api/caddy/certificates", get(caddy::list_certificates))
        .route("/api/caddy/logs", get(caddy::get_logs))
        // Apache
        .route("/api/apache/status", get(apache::get_status))
        .route("/api/apache/install", post(apache::install_apache))
        .route("/api/apache/service", post(apache::service_action))
        .route("/api/apache/test", get(apache::test_config).post(apache::test_config))
        .route("/api/apache/configtest", get(apache::test_config).post(apache::test_config))
        .route("/api/apache/vhosts", get(apache::list_vhosts).post(apache::create_vhost))
        .route("/api/apache/vhosts/toggle", post(apache::toggle_vhost))
        .route("/api/apache/vhosts/{name}", get(apache::get_vhost).delete(apache::delete_vhost))
        .route("/api/apache/modules", get(apache::list_modules))
        .route("/api/apache/modules/enable", post(apache::enable_module))
        .route("/api/apache/modules/disable", post(apache::disable_module))
        .route("/api/apache/config", get(apache::get_config).post(apache::save_config).put(apache::save_config))
        .route("/api/apache/logs", get(apache::get_logs))
        // Runtimes (Node.js & Python)
        .route("/api/nodejs/status", get(runtimes::nodejs_status))
        .route("/api/nodejs/info", get(runtimes::nodejs_status))
        .route("/api/nodejs/nvm/install", post(runtimes::install_nvm))
        .route("/api/nodejs/versions/local", get(runtimes::nodejs_status))
        .route("/api/nodejs/versions/remote", get(runtimes::nodejs_remote_versions))
        .route("/api/nodejs/versions/use", post(runtimes::nodejs_use_version))
        .route("/api/nodejs/versions/default", post(runtimes::nodejs_use_version))
        .route("/api/nodejs/versions/uninstall", post(runtimes::nodejs_uninstall_version))
        .route("/api/nodejs/packages", get(runtimes::nodejs_list_packages))
        .route("/api/nodejs/packages/install", post(runtimes::nodejs_install_package))
        .route("/api/nodejs/packages/uninstall", post(runtimes::nodejs_uninstall_package))
        .route("/api/nodejs/pm2", get(runtimes::nodejs_status))
        .route("/api/nodejs/pm2/start", post(runtimes::pm2_start))
        .route("/api/nodejs/pm2/action", post(runtimes::pm2_action))
        .route("/api/nodejs/pm2/logs", get(runtimes::pm2_logs))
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
        .route("/api/python/pyenv/install", post(runtimes::install_pyenv))
        .route("/api/python/versions/local", get(runtimes::python_status))
        .route("/api/python/versions/remote", get(runtimes::python_remote_versions))
        .route("/api/python/versions/global", post(runtimes::python_set_global_version))
        .route("/api/python/versions/uninstall", post(runtimes::python_uninstall_version))
        .route("/api/python/venvs", get(runtimes::python_list_venvs).post(runtimes::python_create_venv))
        .route("/api/python/venvs/{name}", delete(runtimes::python_delete_venv))
        .route("/api/python/packages", get(runtimes::python_list_packages))
        .route("/api/python/packages/install", post(runtimes::python_install_package))
        .route("/api/python/packages/uninstall", post(runtimes::python_uninstall_package))
        .route("/api/python/wsgi", get(runtimes::python_wsgi_status))
        .route("/api/python/wsgi/start", post(runtimes::python_wsgi_start))
        .route("/api/python/wsgi/stop", post(runtimes::python_wsgi_stop))
        .route("/api/python/supervisor", get(runtimes::python_supervisor_status))
        .route("/api/python/supervisor/config", post(runtimes::python_supervisor_save_config))
        .route("/api/python/supervisor/action", post(runtimes::python_supervisor_action))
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
        .route("/api/ssl/observatory", get(ssl::observatory))
        .route("/api/ssl/observatory/{website_id}", get(ssl::observatory_by_website))
        .route("/api/ssl/auto-renew/check", post(ssl::auto_renew_check))
        // DNS
        .route(
            "/api/dns/providers",
            get(dns::get_providers).post(dns::save_provider_config),
        )
        .route("/api/dns/providers/{provider}", post(dns::save_provider_by_path))
        .route("/api/dns/providers/{provider}/test", post(dns::test_provider))
        .route("/api/dns/record-types", get(dns::get_record_types))
        .route("/api/dns/{provider}/zones", get(dns::list_zones))
        .route(
            "/api/dns/{provider}/zones/{zone_id}/records",
            get(dns::list_records).post(dns::upsert_record),
        )
        .route(
            "/api/dns/{provider}/zones/{zone_id}/records/{record_id}",
            put(dns::update_record).delete(dns::delete_record),
        )
        .route(
            "/api/dns/{provider}/zones/{zone_id}/dnssec",
            get(dns::get_dnssec),
        )
        .route(
            "/api/dns/{provider}/zones/{zone_id}/dnssec/{action}",
            post(dns::toggle_dnssec),
        )
        .route("/api/dns/duckdns/dynamic", post(dns::dynamic_dns_update))
        .route("/api/dns/noip/dynamic", post(dns::dynamic_dns_update))
}
