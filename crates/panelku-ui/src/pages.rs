use std::path::PathBuf;
use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    http::StatusCode,
    response::{Html, IntoResponse},
    routing::get,
    Router,
};
use minijinja::{context, path_loader, Environment};

use panelku_core::AppError;

#[derive(Clone)]
pub struct CspNonce(pub String);

#[derive(Clone)]
pub struct UiCtx {
    pub env: Arc<Environment<'static>>,
    pub plugins_dir: PathBuf,
}

impl UiCtx {
    pub fn new(templates_dir: PathBuf, plugins_dir: PathBuf) -> Self {
        let mut env = Environment::new();
        env.set_loader(path_loader(templates_dir));
        Self {
            env: Arc::new(env),
            plugins_dir,
        }
    }
}

fn inject_nonce(html: String, nonce: &str) -> String {
    if nonce.is_empty() {
        return html;
    }
    let attr = format!(" nonce=\"{nonce}\"");
    html.replace("<script ", &format!("<script{attr} "))
        .replace("<script>", &format!("<script{attr}>"))
        .replace("<style ", &format!("<style{attr} "))
        .replace("<style>", &format!("<style{attr}>"))
}

fn asset_version() -> &'static str {
    static VER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VER.get_or_init(|| {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{}-{ts}", env!("CARGO_PKG_VERSION"))
    })
}

async fn render_page(
    ctx: &UiCtx,
    template: &str,
    title: Option<&str>,
    nonce: Option<Extension<CspNonce>>,
) -> Result<impl IntoResponse, AppError> {
    let tmpl = ctx
        .env
        .get_template(template)
        .map_err(|e| AppError::Internal(format!("Template error ({template}): {e}")))?;

    let loaded_plugins = panelku_plugins::load_plugin_manifests(&ctx.plugins_dir);
    let rendered = tmpl
        .render(context! {
            title => title.unwrap_or(""),
            loadedPlugins => loaded_plugins,
            assetVersion => asset_version(),
        })
        .map_err(|e| AppError::Internal(format!("Render error ({template}): {e}")))?;

    let final_html = match nonce {
        Some(Extension(CspNonce(n))) => inject_nonce(rendered, &n),
        None => rendered,
    };

    Ok((StatusCode::OK, Html(final_html)))
}

macro_rules! page_route {
    ($fn_name:ident, $tmpl:literal) => {
        async fn $fn_name(
            State(ctx): State<UiCtx>,
            nonce: Option<Extension<CspNonce>>,
        ) -> Result<impl IntoResponse, AppError> {
            render_page(&ctx, $tmpl, None, nonce).await
        }
    };
    ($fn_name:ident, $tmpl:literal, $title:literal) => {
        async fn $fn_name(
            State(ctx): State<UiCtx>,
            nonce: Option<Extension<CspNonce>>,
        ) -> Result<impl IntoResponse, AppError> {
            render_page(&ctx, $tmpl, Some($title), nonce).await
        }
    };
}

page_route!(page_login, "login/index.html");
page_route!(page_login_2fa, "login/2fa.html");
page_route!(page_dashboard, "dashboard/index.html", "Dashboard");
page_route!(page_monitor, "monitor/index.html", "Monitoring");
page_route!(page_terminal, "terminal/index.html", "Terminal");
page_route!(page_filemanager, "filemanager/index.html", "File Manager");
page_route!(page_docker, "docker/index.html", "Docker");
page_route!(page_websites, "websites/index.html", "Websites");
page_route!(page_database, "database/index.html", "Databases");
page_route!(page_backup, "backup/index.html", "Backups");
page_route!(page_cron, "cron/index.html", "Cron");
page_route!(page_firewall, "firewall/index.html", "Firewall");
page_route!(page_system, "system/index.html", "System");
page_route!(page_ssl, "ssl/index.html", "SSL Certificates");
page_route!(page_waf, "waf/index.html", "WAF");
page_route!(page_alerts, "alerts/index.html", "Notification Alerts");
page_route!(page_dns, "dns/index.html", "DNS Manager");
page_route!(page_cloudflare, "cloudflare/index.html", "Cloudflare Tunnel");
page_route!(page_n8n, "n8n/index.html", "n8n Automation");
page_route!(page_tailscale, "tailscale/index.html", "Tailscale VPN");
page_route!(page_plugins, "plugins/index.html", "Plugins");
page_route!(page_cluster, "cluster/index.html", "Cluster Manager");
page_route!(page_settings_users, "settings/users.html", "Users");
page_route!(page_settings_roles, "settings/roles.html", "Roles");
page_route!(page_settings_profile, "settings/profile.html", "Profile");
page_route!(page_settings_audit, "settings/audit.html", "Audit Log");
page_route!(page_settings_changelog, "settings/changelog.html", "Changelog");
page_route!(page_settings_auth, "settings/auth.html", "SSO / LDAP");
page_route!(page_settings_themes, "settings/themes.html", "Themes");
page_route!(page_settings_pw_policy, "settings/password-policy.html", "Password Policy");
page_route!(page_settings_pw_history, "settings/password-policy-history.html", "Policy History");
page_route!(page_whatsapp, "whatsapp/index.html", "WhatsApp API");
page_route!(page_api_docs, "api-docs/index.html", "API Documentation");
page_route!(page_nodejs, "nodejs/index.html", "Node.js Manager");
page_route!(page_python, "python/index.html", "Python Manager");
page_route!(page_mongodb, "mongodb/index.html", "MongoDB Manager");
page_route!(page_redis, "redis/index.html", "Redis Manager");
page_route!(page_apache, "apache/index.html", "Apache Manager");
page_route!(page_analytics, "analytics/index.html", "Analytics Dashboard");
page_route!(page_autoheal, "autoheal/index.html", "Auto-Healing");
page_route!(page_ai_repair, "ai-repair/index.html", "AI Auto-Repair");
page_route!(page_vulnerabilities, "vulnerabilities/index.html", "AI Vulnerability Scanner & Remediation");
page_route!(page_updater, "updater/index.html", "Panel Updater");
page_route!(page_caddy, "caddy/index.html", "Caddy Server");
page_route!(page_gpu, "gpu/index.html", "GPU Manager");
page_route!(page_power, "power/index.html", "Power Manager");
page_route!(page_mail, "mail/index.html", "Mail Server");
page_route!(page_cdn, "cdn/index.html", "CDN Manager");
page_route!(page_iot, "iot/index.html", "IoT Manager");
page_route!(page_security_center, "security-center/index.html", "Security Center v5");
page_route!(page_deploy, "deploy/index.html", "GitOps Deploy");
page_route!(page_topology, "topology/index.html", "Infrastructure Topology");

async fn page_plugin_view(
    State(ctx): State<UiCtx>,
    axum::extract::Path(name): axum::extract::Path<String>,
    nonce: Option<Extension<CspNonce>>,
) -> Result<axum::response::Response, AppError> {
    let clean = name.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::BadRequest("Invalid plugin identifier".into()));
    }

    let native_redirect = match clean {
        "cdn-manager" => Some("/cdn"),
        "gpu-manager" => Some("/gpu"),
        "iot-manager" => Some("/iot"),
        "mail-manager" => Some("/mail"),
        "power-manager" => Some("/power"),
        "whatsapp-manager" => Some("/whatsapp"),
        _ => None,
    };
    if let Some(target) = native_redirect {
        return Ok(axum::response::Redirect::temporary(target).into_response());
    }

    let tmpl = ctx
        .env
        .get_template("plugins/detail.html")
        .map_err(|e| AppError::Internal(format!("Template error (plugins/detail.html): {e}")))?;

    let loaded_plugins = panelku_plugins::load_plugin_manifests(&ctx.plugins_dir);
    let plugin = loaded_plugins
        .iter()
        .find(|m| m.id == clean)
        .cloned()
        .unwrap_or_else(|| panelku_plugins::loader::PluginManifest {
            id: clean.to_string(),
            name: clean.to_string(),
            version: "1.0.0".to_string(),
            description: "Plugin runtime workspace & configuration".to_string(),
            path: format!("/plugins/{clean}"),
            icon: "bi-plugin".to_string(),
            color: "#38bdf8".to_string(),
        });

    let rendered = tmpl
        .render(context! {
            title => plugin.name.clone(),
            pluginId => clean,
            plugin => plugin,
            loadedPlugins => loaded_plugins,
            assetVersion => asset_version(),
        })
        .map_err(|e| AppError::Internal(format!("Render error (plugins/detail.html): {e}")))?;

    let final_html = match nonce {
        Some(Extension(CspNonce(n))) => inject_nonce(rendered, &n),
        None => rendered,
    };

    Ok((StatusCode::OK, Html(final_html)).into_response())
}

pub fn ui_router<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    UiCtx: axum::extract::FromRef<S>,
{
    Router::new()
        .route("/", get(page_login))
        .route("/login/2fa", get(page_login_2fa))
        .route("/dashboard", get(page_dashboard))
        .route("/monitor", get(page_monitor))
        .route("/terminal", get(page_terminal))
        .route("/filemanager", get(page_filemanager))
        .route("/docker", get(page_docker))
        .route("/websites", get(page_websites))
        .route("/database", get(page_database))
        .route("/backup", get(page_backup))
        .route("/cron", get(page_cron))
        .route("/firewall", get(page_firewall))
        .route("/system", get(page_system))
        .route("/ssl", get(page_ssl))
        .route("/waf", get(page_waf))
        .route("/alerts", get(page_alerts))
        .route("/dns", get(page_dns))
        .route("/cloudflare", get(page_cloudflare))
        .route("/n8n", get(page_n8n))
        .route("/tailscale", get(page_tailscale))
        .route("/plugins", get(page_plugins))
        .route("/plugins/{name}", get(page_plugin_view))
        .route("/cluster", get(page_cluster))
        .route("/settings/users", get(page_settings_users))
        .route("/settings/roles", get(page_settings_roles))
        .route("/settings/profile", get(page_settings_profile))
        .route("/settings/audit", get(page_settings_audit))
        .route("/settings/changelog", get(page_settings_changelog))
        .route("/settings/auth", get(page_settings_auth))
        .route("/settings/themes", get(page_settings_themes))
        .route("/settings/password-policy", get(page_settings_pw_policy))
        .route("/settings/password-policy-history", get(page_settings_pw_history))
        .route("/whatsapp", get(page_whatsapp))
        .route("/api-docs", get(page_api_docs))
        .route("/nodejs", get(page_nodejs))
        .route("/python", get(page_python))
        .route("/mongodb", get(page_mongodb))
        .route("/redis-manager", get(page_redis))
        .route("/apache", get(page_apache))
        .route("/analytics", get(page_analytics))
        .route("/autoheal", get(page_autoheal))
        .route("/ai-repair", get(page_ai_repair))
        .route("/vulnerabilities", get(page_vulnerabilities))
        .route("/updater", get(page_updater))
        .route("/caddy", get(page_caddy))
        .route("/gpu", get(page_gpu))
        .route("/power", get(page_power))
        .route("/mail", get(page_mail))
        .route("/cdn", get(page_cdn))
        .route("/iot", get(page_iot))
        .route("/security-center", get(page_security_center))
        .route("/deploy", get(page_deploy))
        .route("/topology", get(page_topology))
}
