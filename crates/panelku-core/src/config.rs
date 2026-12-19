use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub port: u16,
    pub host: String,
    pub app_secret: String,
    pub vault_secret: String,
    pub db_path: PathBuf,
    pub storage_dir: PathBuf,
    pub plugins_dir: PathBuf,
    pub static_dir: PathBuf,
    pub templates_dir: PathBuf,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let _ = dotenvy::dotenv();

        let is_prod = env::var("PANELKU_ENV")
            .map(|v| v.eq_ignore_ascii_case("production"))
            .unwrap_or(false);

        let port = env::var("PORT")
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(54321);
        let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string());

        let app_secret = match env::var("APP_SECRET") {
            Ok(s) if s.trim().len() >= 16 => s,
            _ if is_prod => {
                panic!("FATAL: APP_SECRET must be set (>= 16 chars) when PANELKU_ENV=production");
            }
            _ => {
                let generated = format!(
                    "{}{}",
                    uuid::Uuid::new_v4().simple(),
                    uuid::Uuid::new_v4().simple()
                );
                tracing::warn!(
                    "APP_SECRET not set; generated ephemeral CSPRNG secret for this session (set APP_SECRET in production)"
                );
                generated
            }
        };

        let key_from_file = env::var("VAULT_KEY_FILE")
            .ok()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .and_then(|p| {
                #[cfg(unix)]
                if let Ok(meta) = std::fs::metadata(&p) {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = meta.permissions().mode();
                    if (mode & 0o077) != 0 {
                        tracing::warn!(
                            "VAULT_KEY_FILE {} has overly permissive permissions ({:o}); recommend chmod 0600",
                            p,
                            mode & 0o777
                        );
                    }
                }
                std::fs::read_to_string(&p)
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| s.len() >= 16)
            });

        let vault_secret = if let Some(k) = key_from_file {
            k
        } else {
            match env::var("VAULT_SECRET") {
                Ok(s) if s.trim().len() >= 16 => s,
                _ if is_prod => {
                    panic!("FATAL: VAULT_SECRET or readable VAULT_KEY_FILE must be set (>= 16 chars) when PANELKU_ENV=production");
                }
                _ => format!("{app_secret}:vault-key"),
            }
        };

        let storage_dir = PathBuf::from(env::var("STORAGE_DIR").unwrap_or_else(|_| "storage".into()));

        // Support both DB_PATH and DATABASE_URL (sqlite:/path/to/db.sqlite?mode=rwc)
        let db_path = if let Ok(p) = env::var("DB_PATH") {
            PathBuf::from(p)
        } else if let Ok(url) = env::var("DATABASE_URL") {
            let stripped = url
                .strip_prefix("sqlite://")
                .or_else(|| url.strip_prefix("sqlite:"))
                .unwrap_or(&url);
            let clean = stripped.split('?').next().unwrap_or(stripped);
            PathBuf::from(clean)
        } else {
            storage_dir.join("panelku.db")
        };

        let plugins_dir = PathBuf::from(env::var("PLUGINS_DIR").unwrap_or_else(|_| "plugins".into()));
        let static_dir = PathBuf::from(
            env::var("STATIC_DIR").unwrap_or_else(|_| "public".into()),
        );
        let templates_dir = PathBuf::from(
            env::var("TEMPLATES_DIR").unwrap_or_else(|_| "templates".into()),
        );

        Self {
            port,
            host,
            app_secret,
            vault_secret,
            db_path,
            storage_dir,
            plugins_dir,
            static_dir,
            templates_dir,
        }
    }
}
