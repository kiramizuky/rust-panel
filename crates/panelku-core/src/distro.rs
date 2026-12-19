use std::path::Path;

use crate::guard::{run_safe_command, CommandOutput};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageManager {
    Apt,
    Dnf,
    Yum,
    Pacman,
    Apk,
    Zypper,
    Unknown,
}

pub async fn detect_pm() -> PackageManager {
    for (bin, pm) in [
        ("apt-get", PackageManager::Apt),
        ("dnf", PackageManager::Dnf),
        ("yum", PackageManager::Yum),
        ("pacman", PackageManager::Pacman),
        ("apk", PackageManager::Apk),
        ("zypper", PackageManager::Zypper),
    ] {
        if run_safe_command("which", &[bin], 1500).await.ok {
            return pm;
        }
    }
    PackageManager::Unknown
}

pub fn pm_metadata(pm: PackageManager) -> (&'static str, &'static str, &'static str, &'static str) {
    match pm {
        PackageManager::Apt => (
            "apt",
            "APT",
            "Update Lists (apt update)",
            "Upgrade Packages (apt upgrade)",
        ),
        PackageManager::Dnf => (
            "dnf",
            "DNF",
            "Check Updates (dnf check-update)",
            "Upgrade Packages (dnf upgrade)",
        ),
        PackageManager::Yum => (
            "yum",
            "YUM",
            "Check Updates (yum check-update)",
            "Upgrade Packages (yum update)",
        ),
        PackageManager::Pacman => (
            "pacman",
            "Pacman",
            "Sync DB (pacman -Sy)",
            "System Upgrade (pacman -Syu)",
        ),
        PackageManager::Apk => (
            "apk",
            "APK",
            "Update Index (apk update)",
            "Upgrade Packages (apk upgrade)",
        ),
        PackageManager::Zypper => (
            "zypper",
            "Zypper",
            "Refresh Repos (zypper ref)",
            "Update Packages (zypper up)",
        ),
        PackageManager::Unknown => (
            "unknown",
            "Package Manager",
            "Update Lists",
            "Upgrade Packages",
        ),
    }
}

pub fn map_package(pm: PackageManager, logical: &str) -> String {
    let key = logical.trim().to_ascii_lowercase();
    match key.as_str() {
        "apache" | "apache2" | "httpd" => match pm {
            PackageManager::Dnf | PackageManager::Yum => "httpd".into(),
            PackageManager::Pacman => "apache".into(),
            _ => "apache2".into(),
        },
        "mariadb" | "mysql" | "mariadb-server" => match pm {
            PackageManager::Apt => "mariadb-server".into(),
            PackageManager::Dnf | PackageManager::Yum | PackageManager::Zypper => {
                "mariadb-server mariadb".into()
            }
            PackageManager::Pacman | PackageManager::Apk => "mariadb".into(),
            PackageManager::Unknown => "mariadb-server".into(),
        },
        "postgres" | "postgresql" => match pm {
            PackageManager::Dnf | PackageManager::Yum => "postgresql-server postgresql".into(),
            _ => "postgresql".into(),
        },
        "redis" | "redis-server" => match pm {
            PackageManager::Apt => "redis-server".into(),
            _ => "redis".into(),
        },
        "docker" => match pm {
            PackageManager::Apt => "docker.io".into(),
            PackageManager::Dnf | PackageManager::Yum | PackageManager::Zypper => "docker".into(),
            _ => "docker".into(),
        },
        "certbot" => match pm {
            PackageManager::Apt | PackageManager::Dnf | PackageManager::Yum => {
                "certbot python3-certbot-nginx".into()
            }
            PackageManager::Pacman | PackageManager::Apk | PackageManager::Zypper => {
                "certbot certbot-nginx".into()
            }
            PackageManager::Unknown => "certbot".into(),
        },
        "sqlite" | "sqlite3" => match pm {
            PackageManager::Apt => "sqlite3".into(),
            _ => "sqlite".into(),
        },
        "mongodb" => match pm {
            PackageManager::Apt => "mongodb || apt-get install -y mongodb-org".into(),
            _ => "mongodb".into(),
        },
        "clamav" => match pm {
            PackageManager::Dnf | PackageManager::Yum => "clamav clamd".into(),
            _ => "clamav".into(),
        },
        _ => logical.trim().to_string(),
    }
}

pub async fn pkg_install_cmd(logical: &str) -> String {
    let pm = detect_pm().await;
    let pkg = map_package(pm, logical);
    match pm {
        PackageManager::Apt => {
            format!("DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y {pkg}")
        }
        PackageManager::Dnf => format!("dnf install -y {pkg}"),
        PackageManager::Yum => format!("yum install -y {pkg}"),
        PackageManager::Pacman => format!("pacman -Sy --noconfirm --needed {pkg}"),
        PackageManager::Apk => format!("apk add --no-cache {pkg}"),
        PackageManager::Zypper => format!("zypper install -y {pkg}"),
        PackageManager::Unknown => format!("echo 'Unsupported package manager for installing {pkg}' >&2 && exit 1"),
    }
}

pub async fn pkg_remove_cmd(logical: &str) -> String {
    let pm = detect_pm().await;
    let pkg = map_package(pm, logical);
    match pm {
        PackageManager::Apt => format!("DEBIAN_FRONTEND=noninteractive apt-get remove -y {pkg}"),
        PackageManager::Dnf => format!("dnf remove -y {pkg}"),
        PackageManager::Yum => format!("yum remove -y {pkg}"),
        PackageManager::Pacman => format!("pacman -R --noconfirm {pkg}"),
        PackageManager::Apk => format!("apk del {pkg}"),
        PackageManager::Zypper => format!("zypper remove -y {pkg}"),
        PackageManager::Unknown => format!("echo 'Unsupported package manager for removing {pkg}' >&2 && exit 1"),
    }
}

pub async fn pkg_update_cmd() -> String {
    match detect_pm().await {
        PackageManager::Apt => "DEBIAN_FRONTEND=noninteractive apt-get update".into(),
        PackageManager::Dnf => "dnf check-update || true".into(),
        PackageManager::Yum => "yum check-update || true".into(),
        PackageManager::Pacman => "pacman -Sy".into(),
        PackageManager::Apk => "apk update".into(),
        PackageManager::Zypper => "zypper refresh".into(),
        PackageManager::Unknown => "echo 'Unsupported package manager' >&2 && exit 1".into(),
    }
}

pub async fn pkg_upgrade_cmd() -> String {
    match detect_pm().await {
        PackageManager::Apt => {
            "DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y".into()
        }
        PackageManager::Dnf => "dnf upgrade -y".into(),
        PackageManager::Yum => "yum update -y".into(),
        PackageManager::Pacman => "pacman -Syu --noconfirm".into(),
        PackageManager::Apk => "apk upgrade".into(),
        PackageManager::Zypper => "zypper update -y".into(),
        PackageManager::Unknown => "echo 'Unsupported package manager' >&2 && exit 1".into(),
    }
}

pub async fn pkg_clean_cmd() -> String {
    match detect_pm().await {
        PackageManager::Apt => "apt-get clean".into(),
        PackageManager::Dnf => "dnf clean all".into(),
        PackageManager::Yum => "yum clean all".into(),
        PackageManager::Pacman => "pacman -Sc --noconfirm".into(),
        PackageManager::Apk => "apk cache clean".into(),
        PackageManager::Zypper => "zypper clean --all".into(),
        PackageManager::Unknown => "true".into(),
    }
}

pub async fn clean_pkg_cache() -> CommandOutput {
    match detect_pm().await {
        PackageManager::Apt => run_safe_command("apt-get", &["clean"], 30_000).await,
        PackageManager::Dnf => run_safe_command("dnf", &["clean", "all"], 30_000).await,
        PackageManager::Yum => run_safe_command("yum", &["clean", "all"], 30_000).await,
        PackageManager::Pacman => {
            run_safe_command("pacman", &["-Sc", "--noconfirm"], 30_000).await
        }
        PackageManager::Apk => run_safe_command("apk", &["cache", "clean"], 30_000).await,
        PackageManager::Zypper => run_safe_command("zypper", &["clean", "--all"], 30_000).await,
        PackageManager::Unknown => CommandOutput {
            ok: false,
            stdout: String::new(),
            stderr: "Package manager tidak dikenali".into(),
            exit_code: 1,
        },
    }
}

pub async fn pkg_upgradable_count() -> usize {
    match detect_pm().await {
        PackageManager::Apt => {
            let out = run_safe_command("apt", &["list", "--upgradable"], 8000).await;
            if out.ok {
                out.stdout.lines().filter(|l| l.contains("[upgradable")).count()
            } else {
                0
            }
        }
        PackageManager::Dnf => {
            let out = run_safe_command("dnf", &["check-update", "-q"], 8000).await;
            out.stdout.lines().filter(|l| !l.trim().is_empty()).count()
        }
        PackageManager::Yum => {
            let out = run_safe_command("yum", &["check-update", "-q"], 8000).await;
            out.stdout.lines().filter(|l| !l.trim().is_empty()).count()
        }
        PackageManager::Pacman => {
            let out = run_safe_command("pacman", &["-Qu"], 6000).await;
            if out.ok {
                out.stdout.lines().filter(|l| !l.trim().is_empty()).count()
            } else {
                0
            }
        }
        PackageManager::Apk => {
            let out = run_safe_command("apk", &["list", "-u"], 6000).await;
            if out.ok {
                out.stdout.lines().filter(|l| !l.trim().is_empty()).count()
            } else {
                0
            }
        }
        PackageManager::Zypper => {
            let out = run_safe_command("zypper", &["lu", "-t", "package"], 8000).await;
            if out.ok {
                out.stdout.lines().filter(|l| l.starts_with("v |")).count()
            } else {
                0
            }
        }
        PackageManager::Unknown => 0,
    }
}

fn candidate_units(logical: &str) -> Vec<&str> {
    match logical.trim() {
        "apache" | "apache2" | "httpd" => vec!["apache2", "httpd"],
        "redis" | "redis-server" => vec!["redis-server", "redis"],
        "ssh" | "sshd" => vec!["ssh", "sshd"],
        "mysql" | "mariadb" => vec!["mariadb", "mysql", "mysqld"],
        "postgres" | "postgresql" => vec!["postgresql"],
        "cron" | "crond" => vec!["cron", "crond"],
        other => vec![other],
    }
}

async fn has_systemd() -> bool {
    Path::new("/run/systemd/system").exists()
        || run_safe_command("which", &["systemctl"], 1500).await.ok
}

pub async fn resolve_service_name(logical: &str) -> String {
    let candidates = candidate_units(logical);
    let systemd = has_systemd().await;
    for &c in &candidates {
        if systemd {
            if run_safe_command("systemctl", &["cat", c], 1500).await.ok {
                return c.to_string();
            }
        }
        if Path::new(&format!("/etc/init.d/{c}")).exists() {
            return c.to_string();
        }
    }
    candidates.first().copied().unwrap_or(logical).to_string()
}

pub async fn service_is_active(logical: &str) -> (String, bool, String) {
    let unit = resolve_service_name(logical).await;
    if has_systemd().await {
        let out = run_safe_command("systemctl", &["is-active", &unit], 3000).await;
        let state = out.stdout.trim().to_string();
        let active = out.ok && state == "active";
        return (
            unit,
            active,
            if state.is_empty() { "inactive".into() } else { state },
        );
    }
    let out = run_safe_command("rc-service", &[&unit, "status"], 3000).await;
    let active = out.ok && out.stdout.to_lowercase().contains("started");
    (
        unit,
        active,
        if active { "active".into() } else { "inactive".into() },
    )
}

pub async fn service_control(logical: &str, action: &str) -> CommandOutput {
    let unit = resolve_service_name(logical).await;
    if has_systemd().await {
        return run_safe_command("systemctl", &[action, &unit], 15_000).await;
    }
    let rc_action = if action == "reload" { "restart" } else { action };
    run_safe_command("rc-service", &[&unit, rc_action], 15_000).await
}

pub fn nginx_vhost_paths(domain: &str) -> (String, Option<String>) {
    if Path::new("/etc/nginx/sites-available").exists() {
        (
            format!("/etc/nginx/sites-available/{domain}.conf"),
            Some(format!("/etc/nginx/sites-enabled/{domain}.conf")),
        )
    } else {
        (format!("/etc/nginx/conf.d/{domain}.conf"), None)
    }
}

pub fn apache_vhost_dir() -> (&'static str, Option<&'static str>, &'static str) {
    if Path::new("/etc/apache2").exists() {
        (
            "/etc/apache2/sites-available",
            Some("/etc/apache2/sites-enabled"),
            "/etc/apache2/apache2.conf",
        )
    } else {
        ("/etc/httpd/conf.d", None, "/etc/httpd/conf/httpd.conf")
    }
}

pub fn php_fpm_pool_path(ver: &str) -> (String, String) {
    let deb_path = format!("/etc/php/{ver}/fpm/pool.d/www.conf");
    if Path::new(&deb_path).exists() || Path::new("/etc/php").exists() {
        (deb_path, format!("php{ver}-fpm"))
    } else {
        ("/etc/php-fpm.d/www.conf".into(), "php-fpm".into())
    }
}

pub fn syslog_path(kind: &str) -> &'static str {
    match kind {
        "auth" => {
            if Path::new("/var/log/auth.log").exists() {
                "/var/log/auth.log"
            } else {
                "/var/log/secure"
            }
        }
        "kern" | "kernel" => {
            if Path::new("/var/log/kern.log").exists() {
                "/var/log/kern.log"
            } else {
                "/var/log/messages"
            }
        }
        _ => {
            if Path::new("/var/log/syslog").exists() {
                "/var/log/syslog"
            } else {
                "/var/log/messages"
            }
        }
    }
}
