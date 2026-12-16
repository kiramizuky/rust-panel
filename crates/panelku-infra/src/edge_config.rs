use panelku_core::guard::run_safe_command;
use panelku_core::AppError;
use serde::{Deserialize, Serialize};

fn default_engine() -> String {
    "nginx".into()
}

fn default_site_type() -> String {
    "proxy".into()
}

fn default_weight() -> u32 {
    100
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpstreamTarget {
    pub address: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct EdgeVhostSpec {
    pub domain: String,
    #[serde(default = "default_engine")]
    pub engine: String,
    #[serde(default = "default_site_type")]
    pub site_type: String,
    pub root_directory: Option<String>,
    pub php_version: Option<String>,
    pub upstreams: Vec<UpstreamTarget>,
    pub http3: bool,
    pub brotli: bool,
    pub zstd: bool,
    pub ocsp_stapling: bool,
    pub hsts_preload: bool,
    pub rate_limit_rps: Option<u32>,
    pub keepalive: Option<u32>,
    pub waf_enabled: bool,
    pub ssl_cert_path: Option<String>,
    pub ssl_key_path: Option<String>,
}

pub fn validate_domain(domain: &str) -> Result<String, AppError> {
    let d = domain.trim().to_lowercase();
    if d.is_empty()
        || d.len() > 253
        || d.starts_with('-')
        || d.starts_with('.')
        || d.contains("..")
        || !d
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return Err(AppError::BadRequest("Format domain tidak valid".into()));
    }
    Ok(d)
}

pub fn validate_upstream(raw: &str) -> Result<String, AppError> {
    let trimmed = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.chars().any(|c| {
            c.is_whitespace() || matches!(c, ';' | '{' | '}' | '\'' | '"' | '$' | '`' | '\\')
        })
    {
        return Err(AppError::BadRequest(format!(
            "Format upstream tidak valid: '{raw}'"
        )));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if !host.contains(']') {
            let port: u16 = port_str.parse().map_err(|_| {
                AppError::BadRequest(format!("Port upstream tidak valid: '{raw}'"))
            })?;
            if port == 0 {
                return Err(AppError::BadRequest("Port upstream harus 1-65535".into()));
            }
        }
    }
    Ok(trimmed.to_string())
}

fn validate_safe_path(val: &str, label: &str) -> Result<String, AppError> {
    let s = val.trim();
    if s.is_empty()
        || s.contains("..")
        || s.chars()
            .any(|c| matches!(c, '\n' | '\r' | ';' | '{' | '}' | '\'' | '"' | '$' | '`'))
    {
        return Err(AppError::BadRequest(format!("{label} mengandung karakter tidak valid")));
    }
    Ok(s.to_string())
}

pub fn validate_spec(spec: &EdgeVhostSpec) -> Result<EdgeVhostSpec, AppError> {
    let mut clean = spec.clone();
    clean.domain = validate_domain(&spec.domain)?;
    clean.engine = if spec.engine.trim().is_empty() {
        "nginx".into()
    } else {
        spec.engine.trim().to_lowercase()
    };
    if !matches!(clean.engine.as_str(), "nginx" | "caddy" | "apache") {
        return Err(AppError::BadRequest(
            "Engine harus salah satu dari: nginx, caddy, apache".into(),
        ));
    }

    clean.site_type = if spec.site_type.trim().is_empty() {
        "proxy".into()
    } else {
        spec.site_type.trim().to_lowercase()
    };
    if !matches!(
        clean.site_type.as_str(),
        "static" | "proxy" | "php" | "ws" | "grpc"
    ) {
        return Err(AppError::BadRequest(
            "Tipe site harus salah satu dari: static, proxy, php, ws, grpc".into(),
        ));
    }

    let mut clean_upstreams = Vec::with_capacity(spec.upstreams.len());
    for u in &spec.upstreams {
        let addr = validate_upstream(&u.address)?;
        clean_upstreams.push(UpstreamTarget {
            address: addr,
            weight: u.weight.max(1),
        });
    }
    clean.upstreams = clean_upstreams;

    if let Some(ref root) = spec.root_directory {
        if !root.trim().is_empty() {
            clean.root_directory = Some(validate_safe_path(root, "rootDirectory")?);
        }
    }
    if let Some(ref ver) = spec.php_version {
        let v = ver.trim();
        if !v.is_empty() {
            if !v.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return Err(AppError::BadRequest("Versi PHP tidak valid".into()));
            }
            clean.php_version = Some(v.to_string());
        }
    }
    if let Some(ref cert) = spec.ssl_cert_path {
        if !cert.trim().is_empty() {
            clean.ssl_cert_path = Some(validate_safe_path(cert, "sslCertPath")?);
        }
    }
    if let Some(ref key) = spec.ssl_key_path {
        if !key.trim().is_empty() {
            clean.ssl_key_path = Some(validate_safe_path(key, "sslKeyPath")?);
        }
    }
    Ok(clean)
}

pub fn generate_nginx_config(spec: &EdgeVhostSpec) -> String {
    let domain = &spec.domain;
    let sanitized = domain.replace(['.', '-'], "_");
    let up_name = format!("panelku_up_{sanitized}");
    let root_dir = spec
        .root_directory
        .clone()
        .unwrap_or_else(|| format!("/var/www/{domain}"));
    let php_ver = spec.php_version.clone().unwrap_or_else(|| "8.2".into());

    let mut out = String::new();
    let uses_upstream = matches!(spec.site_type.as_str(), "proxy" | "ws" | "grpc");

    if let Some(rps) = spec.rate_limit_rps {
        if rps > 0 {
            out.push_str(&format!(
                "limit_req_zone $binary_remote_addr zone=rl_{sanitized}:10m rate={rps}r/s;\n"
            ));
        }
    }

    if uses_upstream {
        let targets = if spec.upstreams.is_empty() {
            vec![UpstreamTarget {
                address: "127.0.0.1:8080".into(),
                weight: 100,
            }]
        } else {
            spec.upstreams.clone()
        };
        out.push_str(&format!("upstream {up_name} {{\n"));
        for u in &targets {
            if u.weight > 0 && targets.len() > 1 {
                out.push_str(&format!("    server {} weight={};\n", u.address, u.weight));
            } else {
                out.push_str(&format!("    server {};\n", u.address));
            }
        }
        let ka = spec.keepalive.unwrap_or(32);
        if ka > 0 {
            out.push_str(&format!("    keepalive {ka};\n"));
        }
        out.push_str("}\n\n");
    }

    out.push_str("server {\n");
    out.push_str("    listen 80;\n");
    out.push_str(&format!("    server_name {domain};\n"));

    if let (Some(cert), Some(key)) = (&spec.ssl_cert_path, &spec.ssl_key_path) {
        out.push_str("    listen 443 ssl;\n");
        out.push_str("    http2 on;\n");
        if spec.http3 {
            out.push_str("    listen 443 quic reuseport;\n");
            out.push_str("    add_header Alt-Svc 'h3=\":443\"; ma=86400' always;\n");
        }
        out.push_str(&format!("    ssl_certificate {cert};\n"));
        out.push_str(&format!("    ssl_certificate_key {key};\n"));
        out.push_str("    ssl_protocols TLSv1.2 TLSv1.3;\n");
        out.push_str("    ssl_prefer_server_ciphers off;\n");
        if spec.ocsp_stapling {
            out.push_str("    ssl_stapling on;\n");
            out.push_str("    ssl_stapling_verify on;\n");
        }
        if spec.hsts_preload {
            out.push_str(
                "    add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;\n",
            );
        } else {
            out.push_str(
                "    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n",
            );
        }
    }

    if spec.brotli {
        out.push_str("    brotli on;\n    brotli_comp_level 6;\n");
    }
    if spec.zstd {
        out.push_str("    # zstd compression enabled (requires ngx_zstd module)\n");
        out.push_str("    gzip on;\n    gzip_vary on;\n");
    } else if spec.brotli || uses_upstream || spec.site_type == "static" {
        out.push_str("    gzip on;\n    gzip_vary on;\n");
    }

    if spec.waf_enabled {
        out.push_str("    modsecurity on;\n");
        out.push_str("    modsecurity_rules_file /etc/nginx/modsec/panelku-overrides.conf;\n");
    }

    out.push_str(&format!("    access_log /var/log/nginx/{domain}.access.log;\n"));
    out.push_str(&format!("    error_log /var/log/nginx/{domain}.error.log;\n\n"));

    let rl_line = spec
        .rate_limit_rps
        .filter(|&r| r > 0)
        .map(|r| format!("        limit_req zone=rl_{sanitized} burst={} nodelay;\n", r.saturating_mul(2)))
        .unwrap_or_default();

    match spec.site_type.as_str() {
        "grpc" => {
            out.push_str("    location / {\n");
            out.push_str(&rl_line);
            out.push_str(&format!("        grpc_pass grpc://{up_name};\n"));
            out.push_str("    }\n");
        }
        "ws" => {
            out.push_str("    location / {\n");
            out.push_str(&rl_line);
            out.push_str(&format!("        proxy_pass http://{up_name};\n"));
            out.push_str("        proxy_http_version 1.1;\n");
            out.push_str("        proxy_set_header Upgrade $http_upgrade;\n");
            out.push_str("        proxy_set_header Connection \"upgrade\";\n");
            out.push_str("        proxy_set_header Host $host;\n");
            out.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
            out.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
            out.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
            out.push_str("    }\n");
        }
        "proxy" => {
            out.push_str("    location / {\n");
            out.push_str(&rl_line);
            out.push_str(&format!("        proxy_pass http://{up_name};\n"));
            out.push_str("        proxy_http_version 1.1;\n");
            out.push_str("        proxy_set_header Connection \"\";\n");
            out.push_str("        proxy_set_header Host $host;\n");
            out.push_str("        proxy_set_header X-Real-IP $remote_addr;\n");
            out.push_str("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n");
            out.push_str("        proxy_set_header X-Forwarded-Proto $scheme;\n");
            out.push_str("    }\n");
        }
        "php" => {
            out.push_str(&format!("    root {root_dir};\n"));
            out.push_str("    index index.php index.html;\n\n");
            out.push_str("    location / {\n");
            out.push_str(&rl_line);
            out.push_str("        try_files $uri $uri/ /index.php?$query_string;\n");
            out.push_str("    }\n\n");
            out.push_str("    location ~ \\.php$ {\n");
            out.push_str("        include fastcgi_params;\n");
            out.push_str(&format!(
                "        fastcgi_pass unix:/run/php/php{php_ver}-fpm.sock;\n"
            ));
            out.push_str("        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n");
            out.push_str("    }\n");
        }
        _ => {
            out.push_str(&format!("    root {root_dir};\n"));
            out.push_str("    index index.html index.htm;\n\n");
            out.push_str("    location / {\n");
            out.push_str(&rl_line);
            out.push_str("        try_files $uri $uri/ =404;\n");
            out.push_str("    }\n");
        }
    }

    out.push_str("}\n");
    out
}

pub fn generate_caddy_config(spec: &EdgeVhostSpec) -> String {
    let domain = &spec.domain;
    let root_dir = spec
        .root_directory
        .clone()
        .unwrap_or_else(|| format!("/var/www/{domain}"));
    let mut out = format!("{domain} {{\n");

    if spec.zstd || spec.brotli {
        out.push_str("    encode zstd gzip\n");
    }
    if spec.hsts_preload {
        out.push_str(
            "    header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\"\n",
        );
    } else if spec.ssl_cert_path.is_some() {
        out.push_str(
            "    header Strict-Transport-Security \"max-age=31536000; includeSubDomains\"\n",
        );
    }

    if matches!(spec.site_type.as_str(), "proxy" | "ws" | "grpc") {
        let up_list: Vec<String> = if spec.upstreams.is_empty() {
            vec!["127.0.0.1:8080".into()]
        } else {
            spec.upstreams.iter().map(|u| u.address.clone()).collect()
        };
        let joined = up_list.join(" ");
        if spec.site_type == "grpc" {
            out.push_str(&format!("    reverse_proxy {joined} {{\n"));
            out.push_str("        transport http {\n            versions h2c 2\n        }\n");
            out.push_str("    }\n");
        } else if up_list.len() > 1 {
            let weights: Vec<String> = spec
                .upstreams
                .iter()
                .map(|u| u.weight.max(1).to_string())
                .collect();
            out.push_str(&format!("    reverse_proxy {joined} {{\n"));
            out.push_str(&format!(
                "        lb_policy weighted_round_robin {}\n",
                weights.join(" ")
            ));
            out.push_str("    }\n");
        } else {
            out.push_str(&format!("    reverse_proxy {joined}\n"));
        }
    } else {
        out.push_str(&format!("    root * {root_dir}\n"));
        if spec.site_type == "php" {
            let ver = spec.php_version.clone().unwrap_or_else(|| "8.2".into());
            out.push_str(&format!(
                "    php_fastcgi unix//run/php/php{ver}-fpm.sock\n"
            ));
        }
        out.push_str("    file_server\n");
    }

    out.push_str("}\n");
    out
}

pub fn generate_apache_config(spec: &EdgeVhostSpec) -> String {
    let domain = &spec.domain;
    let root_dir = spec
        .root_directory
        .clone()
        .unwrap_or_else(|| format!("/var/www/{domain}"));
    let primary_upstream = spec
        .upstreams
        .first()
        .map(|u| u.address.as_str())
        .unwrap_or("127.0.0.1:8080");

    let mut body = String::new();
    body.push_str(&format!("    ServerName {domain}\n"));
    body.push_str("    Protocols h2 h2c http/1.1\n");

    match spec.site_type.as_str() {
        "ws" => {
            body.push_str("    ProxyPreserveHost On\n");
            body.push_str(&format!("    ProxyPass / ws://{primary_upstream}/\n"));
            body.push_str(&format!("    ProxyPassReverse / ws://{primary_upstream}/\n"));
        }
        "proxy" | "grpc" => {
            body.push_str("    ProxyPreserveHost On\n");
            body.push_str(&format!("    ProxyPass / http://{primary_upstream}/\n"));
            body.push_str(&format!("    ProxyPassReverse / http://{primary_upstream}/\n"));
        }
        _ => {
            body.push_str(&format!("    DocumentRoot {root_dir}\n"));
            body.push_str(&format!("    <Directory {root_dir}>\n"));
            body.push_str("        AllowOverride All\n        Require all granted\n");
            body.push_str("    </Directory>\n");
        }
    }

    let mut out = format!("<VirtualHost *:80>\n{body}</VirtualHost>\n");
    if let (Some(cert), Some(key)) = (&spec.ssl_cert_path, &spec.ssl_key_path) {
        let hsts = if spec.hsts_preload {
            "max-age=63072000; includeSubDomains; preload"
        } else {
            "max-age=31536000; includeSubDomains"
        };
        out.push_str(&format!(
            "\n<VirtualHost *:443>\n{body}    SSLEngine on\n    SSLCertificateFile {cert}\n    SSLCertificateKeyFile {key}\n    Header always set Strict-Transport-Security \"{hsts}\"\n</VirtualHost>\n"
        ));
    }
    out
}

pub fn generate_for_engine(spec: &EdgeVhostSpec) -> Result<String, AppError> {
    let clean = validate_spec(spec)?;
    Ok(match clean.engine.as_str() {
        "caddy" => generate_caddy_config(&clean),
        "apache" => generate_apache_config(&clean),
        _ => generate_nginx_config(&clean),
    })
}

pub async fn atomic_write_and_validate(
    conf_path: &str,
    content: &str,
    validator_bin: &str,
    validator_args: &[&str],
    reload_service: &str,
) -> Result<bool, AppError> {
    if let Some(parent) = std::path::Path::new(conf_path).parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }

    let prev = tokio::fs::read_to_string(conf_path).await.ok();
    tokio::fs::write(conf_path, content.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("Gagal menulis konfigurasi {conf_path}: {e}")))?;

    let test = run_safe_command(validator_bin, validator_args, 8000).await;
    if !test.ok {
        if let Some(old) = prev {
            let _ = tokio::fs::write(conf_path, old.as_bytes()).await;
        } else {
            let _ = tokio::fs::remove_file(conf_path).await;
        }
        let detail = if test.stderr.trim().is_empty() {
            test.stdout.trim()
        } else {
            test.stderr.trim()
        };
        return Err(AppError::BadRequest(format!(
            "Validasi konfigurasi gagal ({validator_bin}): {detail}"
        )));
    }

    let _ = panelku_core::distro::service_control(reload_service, "reload").await;
    Ok(true)
}
