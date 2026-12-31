use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::{json, Value};

use panelku_auth::AuthUser;
use panelku_core::{guard::run_safe_command, response::ok, AppError};

use crate::router::SecurityCtx;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemediateBody {
    #[serde(alias = "fixAction", alias = "finding_id")]
    pub finding_id: String,
}

#[derive(Deserialize)]
pub struct RunScanBody {
    #[serde(rename = "type")]
    pub scan_type: Option<String>,
}

#[derive(Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
}

async fn check_nginx_server_tokens_off() -> bool {
    // Cek via `nginx -T` terlebih dahulu agar mencakup seluruh include / conf.d
    let dump = run_safe_command("nginx", &["-T"], 5000).await;
    if dump.ok {
        for line in dump.stdout.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('#') && trimmed.contains("server_tokens") && trimmed.contains("off") {
                return true;
            }
        }
    }
    // Fallback baca langsung /etc/nginx/nginx.conf
    if let Ok(content) = tokio::fs::read_to_string("/etc/nginx/nginx.conf").await {
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('#') && trimmed.contains("server_tokens") && trimmed.contains("off") {
                return true;
            }
        }
    }
    false
}

fn enrich_finding(mut f: Value) -> Value {
    let id = f["id"].as_str().unwrap_or("").to_string();
    let remediable = f["remediable"].as_bool().unwrap_or(false);
    let remediation = f["remediation"].as_str().unwrap_or("").to_string();

    let (category, impact, manual_steps, auto_fix_cmd, auto_fix_safe) = match id.as_str() {
        "nginx_server_tokens" => (
            "websites",
            "Server header exposes exact Nginx & OS build versions to attackers.",
            "sudo sed -i '/http {/a \\    server_tokens off;' /etc/nginx/nginx.conf\nsudo nginx -t && sudo systemctl reload nginx",
            Some("sed -i '/http {/a \\    server_tokens off;' /etc/nginx/nginx.conf && nginx -t && systemctl reload nginx"),
            true,
        ),
        "ssh_disable_root" => (
            "os",
            "Direct root login over SSH allows brute-force targeting the superuser account.",
            "sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config\nsudo sshd -t && sudo systemctl reload ssh || sudo systemctl reload sshd",
            Some("sed -i 's/^PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && sshd -t && systemctl reload ssh"),
            false,
        ),
        "ssh_password_auth" => (
            "os",
            "Password-based SSH logins are vulnerable to dictionary and credential-stuffing attacks.",
            "# Ensure your SSH public key is installed in ~/.ssh/authorized_keys first!\nsudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config\nsudo sshd -t && sudo systemctl reload ssh || sudo systemctl reload sshd",
            Some("sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sshd -t && systemctl reload ssh"),
            false,
        ),
        "enable_firewall" => (
            "cis",
            "Without an active host firewall, all listening TCP/UDP services are exposed to the network.",
            "sudo ufw allow 22/tcp\nsudo ufw allow 54321/tcp\nsudo ufw --force enable\nsudo ufw status verbose",
            Some("ufw allow 22/tcp && ufw --force enable"),
            false,
        ),
        "fail2ban_inactive" => (
            "cis",
            "Repeated failed authentication attempts on SSH and web endpoints are not automatically banned.",
            "sudo apt install -y fail2ban || sudo dnf install -y fail2ban || sudo pacman -S --noconfirm fail2ban\nsudo systemctl enable --now fail2ban\nsudo fail2ban-client status",
            Some("systemctl enable --now fail2ban"),
            true,
        ),
        "kernel_suid_dumpable" => (
            "os",
            "SetUID binaries may write core dumps containing sensitive in-memory secrets or credentials.",
            "sudo sysctl -w fs.suid_dumpable=0\necho 'fs.suid_dumpable = 0' | sudo tee -a /etc/sysctl.d/99-hardening.conf",
            Some("sysctl -w fs.suid_dumpable=0"),
            true,
        ),
        "malware_detected_clamav" => (
            "plugins",
            "ClamAV flagged active malware signatures on disk that may lead to full host compromise.",
            "sudo clamscan -r --infected /tmp /dev/shm /var/www\n# Quarantine or remove confirmed malicious files after verifying hashes",
            None,
            false,
        ),
        "suspicious_tmp_executables" => (
            "plugins",
            "World-writable directories (/tmp, /dev/shm) are commonly used to stage unauthorized binaries.",
            "find /tmp /dev/shm -maxdepth 2 -type f -executable -ls\n# Inspect file type (`file <path>`) and remove unauthorized binaries",
            None,
            false,
        ),
        "kernel_syncookies" => (
            "os",
            "TCP stack is less resilient against SYN flood denial-of-service attacks.",
            "sudo sysctl -w net.ipv4.tcp_syncookies=1\necho 'net.ipv4.tcp_syncookies = 1' | sudo tee -a /etc/sysctl.d/99-hardening.conf",
            Some("sysctl -w net.ipv4.tcp_syncookies=1"),
            true,
        ),
        "kernel_aslr" => (
            "os",
            "Disabled or partial ASLR makes memory-corruption exploits significantly more reliable.",
            "sudo sysctl -w kernel.randomize_va_space=2\necho 'kernel.randomize_va_space = 2' | sudo tee -a /etc/sysctl.d/99-hardening.conf",
            Some("sysctl -w kernel.randomize_va_space=2"),
            true,
        ),
        "auto_updates_disabled" => (
            "os",
            "Critical security patches may remain unapplied until manually triggered.",
            "sudo apt install -y unattended-upgrades && sudo dpkg-reconfigure -f noninteractive unattended-upgrades  # or dnf-automatic",
            Some("printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' > /etc/apt/apt.conf.d/20auto-upgrades"),
            true,
        ),
        "os_packages_outdated" => (
            "os",
            "Outdated system packages may contain known CVEs.",
            "sudo apt update && sudo apt upgrade -y  # or dnf upgrade -y / pacman -Syu",
            Some("apt update && apt upgrade -y"),
            true,
        ),
        other if other.starts_with("exposed_port_") => (
            "cis",
            "Database or internal cache port bound to 0.0.0.0 / :: is reachable from untrusted networks.",
            "",
            None,
            false,
        ),
        _ => (
            "cis",
            "Potential security misconfiguration or exposure detected.",
            "",
            None,
            false,
        ),
    };

    if let Some(obj) = f.as_object_mut() {
        let cur_cat = obj.get("category").and_then(|v| v.as_str()).unwrap_or("");
        let mapped_cat = match cur_cat {
            "" => category,
            "kev" => "kev",
            "web" => "websites",
            "ssh" | "kernel" | "packages" => "os",
            "network" | "security" => "cis",
            "malware" => "plugins",
            other => other,
        };
        obj.insert("category".into(), json!(mapped_cat));
        if obj.get("cvss_score").is_none() {
            if let Some(cv) = obj.get("cvss").cloned() {
                obj.insert("cvss_score".into(), cv);
            }
        }
        if obj.get("impact").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            obj.insert("impact".into(), json!(impact));
        }
        if obj.get("status").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            obj.insert("status".into(), json!("open"));
        }
        if obj.get("manual_steps").and_then(|v| v.as_str()).unwrap_or("").is_empty() {
            let steps = if !manual_steps.is_empty() {
                manual_steps.to_string()
            } else if id.starts_with("exposed_port_") {
                let port = id.trim_start_matches("exposed_port_");
                format!(
                    "# Verify service bind-address (prefer 127.0.0.1) and deny public traffic:\nsudo ss -tulnp | grep ':{port}'\nsudo ufw deny {port}/tcp && sudo ufw reload"
                )
            } else if !remediation.is_empty() {
                format!("# {remediation}")
            } else {
                "# Inspect the affected service configuration and restrict access".to_string()
            };
            obj.insert("manual_steps".into(), json!(steps));
        }
        if remediable && obj.get("auto_fix_command").is_none() {
            if let Some(cmd) = auto_fix_cmd {
                obj.insert("auto_fix_command".into(), json!(cmd));
                obj.insert("auto_fix_safe".into(), json!(auto_fix_safe));
            }
        }
    }
    f
}

pub async fn run_scan(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    body: Option<Json<RunScanBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let scan_type = body
        .and_then(|b| b.0.scan_type)
        .unwrap_or_else(|| "full".into())
        .trim()
        .to_lowercase();

    let mut findings: Vec<Value> = Vec::new();
    let mut score: i64 = 100;

    // 1. Nginx Server Tokens check (mengatasi false positive dengan parsing komentar & nginx -T)
    let nginx_installed = run_safe_command("which", &["nginx"], 3000).await.ok;
    if nginx_installed && !check_nginx_server_tokens_off().await {
        score -= 10;
        findings.push(json!({
            "id": "nginx_server_tokens",
            "title": "Nginx Server Header Information Disclosure",
            "severity": "medium",
            "cvss": 5.3,
            "component": "Nginx Web Server",
            "remediable": true,
            "description": "Directive server_tokens off; belum terdeteksi aktif di konfigurasi Nginx.",
        }));
    }

    // 2. SSH Root Login & Password Auth check
    if let Ok(sshd) = tokio::fs::read_to_string("/etc/ssh/sshd_config").await {
        let permit_root_yes = sshd.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.eq_ignore_ascii_case("PermitRootLogin yes")
        });
        if permit_root_yes {
            score -= 20;
            findings.push(json!({
                "id": "ssh_disable_root",
                "title": "SSH PermitRootLogin Enabled",
                "severity": "high",
                "cvss": 7.5,
                "component": "OpenSSH Server",
                "remediable": true,
                "remediation": "Set `PermitRootLogin prohibit-password` in /etc/ssh/sshd_config and reload sshd.",
                "description": "Login root langsung via SSH diizinkan di /etc/ssh/sshd_config.",
            }));
        }
        let pw_auth_yes = sshd.lines().any(|l| {
            let t = l.trim();
            !t.starts_with('#') && t.eq_ignore_ascii_case("PasswordAuthentication yes")
        });
        if pw_auth_yes {
            score -= 10;
            findings.push(json!({
                "id": "ssh_password_auth",
                "title": "SSH Password Authentication Enabled",
                "severity": "medium",
                "cvss": 5.8,
                "component": "OpenSSH Server",
                "remediable": true,
                "remediation": "Disable PasswordAuthentication in /etc/ssh/sshd_config once SSH keys are configured.",
                "description": "Autentikasi password SSH aktif; rentan terhadap brute-force jika tidak dibatasi key-only.",
            }));
        }
    }

    // 3. Firewall active check (UFW / nftables)
    let ufw = run_safe_command("ufw", &["status"], 3000).await;
    let nft = run_safe_command("nft", &["list", "ruleset"], 3000).await;
    let fw_active = (ufw.ok && ufw.stdout.contains("Status: active"))
        || (nft.ok && !nft.stdout.trim().is_empty());
    if !fw_active {
        score -= 20;
        findings.push(json!({
            "id": "enable_firewall",
            "title": "Host Firewall Inactive",
            "severity": "high",
            "cvss": 7.8,
            "component": "UFW / nftables",
            "remediable": true,
            "description": "Tidak ada aturan firewall aktif (UFW maupun nftables).",
        }));
    }

    // 4. Fail2Ban intrusion prevention check
    let f2b = run_safe_command("systemctl", &["is-active", "fail2ban"], 3000).await;
    if !(f2b.ok && f2b.stdout.trim() == "active") {
        score -= 10;
        findings.push(json!({
            "id": "fail2ban_inactive",
            "title": "Fail2Ban Intrusion Prevention Inactive",
            "severity": "medium",
            "cvss": 5.9,
            "component": "Fail2Ban",
            "remediable": true,
            "description": "Layanan fail2ban tidak aktif untuk memblokir brute-force SSH/HTTP.",
        }));
    }

    // 5. Kernel core dump hardening (fs.suid_dumpable)
    let suid_dump = run_safe_command("sysctl", &["-n", "fs.suid_dumpable"], 2000).await;
    if suid_dump.ok && suid_dump.stdout.trim() != "0" {
        score -= 5;
        findings.push(json!({
            "id": "kernel_suid_dumpable",
            "title": "SUID Core Dumps Enabled (fs.suid_dumpable != 0)",
            "severity": "low",
            "cvss": 3.3,
            "component": "Linux Kernel sysctl",
            "remediable": true,
            "description": "fs.suid_dumpable bernilai non-nol; disarankan disetel ke 0.",
        }));
    }

    // 6. Virus & Malware Scan (ClamAV if installed + /tmp & /dev/shm executable check)
    let has_clam = run_safe_command("which", &["clamscan"], 2000).await.ok;
    if has_clam {
        let clam = run_safe_command("clamscan", &["-r", "--infected", "--no-summary", "/tmp", "/dev/shm"], 15_000).await;
        if !clam.stdout.trim().is_empty() {
            score -= 30;
            findings.push(json!({
                "id": "malware_detected_clamav",
                "title": "Malware / Virus Detected by ClamAV",
                "severity": "critical",
                "cvss": 9.8,
                "component": "ClamAV Antivirus",
                "remediable": false,
                "description": clam.stdout.trim(),
            }));
        }
    }
    let tmp_exec = run_safe_command(
        "find",
        &["/tmp", "/dev/shm", "-maxdepth", "2", "-type", "f", "-executable"],
        4000,
    )
    .await;
    if tmp_exec.ok && !tmp_exec.stdout.trim().is_empty() {
        let sample: Vec<&str> = tmp_exec.stdout.lines().take(5).collect();
        score -= 10;
        findings.push(json!({
            "id": "suspicious_tmp_executables",
            "title": "Executable Files Found in /tmp or /dev/shm",
            "severity": "medium",
            "cvss": 6.1,
            "component": "Malware / File Scanner",
            "remediable": false,
            "remediation": "Inspect listed binaries/scripts in /tmp and /dev/shm and remove unauthorized executables.",
            "description": format!("File executable terdeteksi di direktori sementara: {}", sample.join(", ")),
        }));
    }

    // 7. Kernel SYN Cookies & ASLR check
    let syncookies = run_safe_command("sysctl", &["-n", "net.ipv4.tcp_syncookies"], 2000).await;
    if syncookies.ok && syncookies.stdout.trim() != "1" {
        score -= 5;
        findings.push(json!({
            "id": "kernel_syncookies",
            "title": "TCP SYN Cookies Disabled",
            "severity": "medium",
            "cvss": 5.0,
            "component": "Linux Kernel sysctl",
            "remediable": true,
            "remediation": "sysctl -w net.ipv4.tcp_syncookies=1",
            "description": "Proteksi SYN flood (net.ipv4.tcp_syncookies) tidak aktif.",
        }));
    }
    let aslr = run_safe_command("sysctl", &["-n", "kernel.randomize_va_space"], 2000).await;
    if aslr.ok && aslr.stdout.trim() != "2" {
        score -= 10;
        findings.push(json!({
            "id": "kernel_aslr",
            "title": "Full ASLR Disabled (kernel.randomize_va_space != 2)",
            "severity": "high",
            "cvss": 7.0,
            "component": "Linux Kernel sysctl",
            "remediable": true,
            "remediation": "sysctl -w kernel.randomize_va_space=2",
            "description": "Address Space Layout Randomization penuh tidak aktif.",
        }));
    }

    // 8. Unattended Security Updates check (APT distros)
    let pm = panelku_core::distro::detect_pm().await;
    if pm == panelku_core::distro::PackageManager::Apt {
        let auto_upg = tokio::fs::read_to_string("/etc/apt/apt.conf.d/20auto-upgrades")
            .await
            .unwrap_or_default();
        if !auto_upg.contains("\"1\"") {
            score -= 5;
            findings.push(json!({
                "id": "auto_updates_disabled",
                "title": "Automatic Security Updates Not Enabled",
                "severity": "low",
                "cvss": 3.7,
                "component": "APT Package Manager",
                "remediable": true,
                "remediation": "Enable Auto-Update in System -> Package Manager or /etc/apt/apt.conf.d/20auto-upgrades.",
                "description": "Pembaruan keamanan otomatis APT belum diaktifkan.",
            }));
        }
    }

    // 9. Publicly Exposed Database / Redis Ports Check (0.0.0.0:3306, 5432, 6379, 27017)
    let ss_out = run_safe_command("ss", &["-tuln"], 3000).await;
    if ss_out.ok {
        let risky_ports = [("3306", "MySQL/MariaDB"), ("5432", "PostgreSQL"), ("6379", "Redis"), ("27017", "MongoDB")];
        for (port, svc_name) in risky_ports {
            let exposed = ss_out.stdout.lines().any(|l| {
                l.contains(&format!("0.0.0.0:{port}")) || l.contains(&format!("*:{port}")) || l.contains(&format!("[::]:{port}"))
            });
            if exposed {
                score -= 10;
                findings.push(json!({
                    "id": format!("exposed_port_{port}"),
                    "title": format!("{svc_name} Port {port} Listening on All Interfaces"),
                    "severity": "medium",
                    "cvss": 6.5,
                    "component": format!("{svc_name} Network Binding"),
                    "remediable": false,
                    "remediation": format!("Bind {svc_name} to 127.0.0.1 or restrict port {port} via UFW/nftables."),
                    "description": format!("Port {port} ({svc_name}) terbuka di seluruh interface publik (0.0.0.0 / ::)."),
                }));
            }
        }
    }

    // 10. Pending OS Security Updates count
    let upg_count = panelku_core::distro::pkg_upgradable_count().await;
    if upg_count > 0 {
        let (_, pm_label, _, _) = panelku_core::distro::pm_metadata(pm);
        let upg_cmd = panelku_core::distro::pkg_upgrade_cmd().await;
        score -= 5;
        findings.push(json!({
            "id": "os_packages_outdated",
            "title": format!("{upg_count} OS Packages Have Pending Updates"),
            "severity": "low",
            "cvss": 4.0,
            "component": format!("OS Packages ({pm_label})"),
            "remediable": true,
            "remediation": format!("Run `{upg_cmd}` or use System -> Upgrade."),
            "description": format!("Terdapat {upg_count} paket sistem operasi ({pm_label}) yang belum diperbarui."),
        }));
    }

    // 11. CISA KEV & Live Future-CVE Correlation (OSV.dev + Distro Advisories + Custom 0-Days)
    if scan_type.is_empty() || scan_type == "full" || scan_type == "all" || scan_type == "kev" {
        let kev_findings = crate::kev::scan_host_kev_findings(&ctx.db, &ctx.storage_dir).await;
        let mut cve_penalty: i64 = 0;
        for kf in kev_findings {
            let is_kev = kf["is_kev"].as_bool().unwrap_or(false);
            let pen = if is_kev { 25 } else { 10 };
            if cve_penalty < 50 {
                let applied = pen.min(50 - cve_penalty);
                score -= applied;
                cve_penalty += applied;
            }
            findings.push(kf);
        }
    }

    let mut findings: Vec<Value> = findings.into_iter().map(enrich_finding).collect();
    if !scan_type.is_empty() && scan_type != "full" && scan_type != "all" {
        findings.retain(|f| f["category"].as_str().unwrap_or("") == scan_type);
    }
    let final_score = score.max(0);
    let summary = json!({
        "scanType": scan_type,
        "totalFindings": findings.len(),
        "critical": findings.iter().filter(|f| f["severity"] == "critical").count(),
        "high": findings.iter().filter(|f| f["severity"] == "high").count(),
        "medium": findings.iter().filter(|f| f["severity"] == "medium").count(),
        "low": findings.iter().filter(|f| f["severity"] == "low").count(),
    });

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO security_scans (id, score, summary, findings, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
    )
    .bind(&id)
    .bind(final_score)
    .bind(summary.to_string())
    .bind(serde_json::to_string(&findings).unwrap_or_else(|_| "[]".into()))
    .bind(&now)
    .execute(&ctx.db)
    .await?;

    Ok(ok(
        json!({
            "id": id,
            "score": final_score,
            "summary": summary,
            "findings": findings,
            "createdAt": now,
        }),
        "Pemindaian kerentanan selesai",
    ))
}

pub async fn get_history(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;

    let rows: Vec<(String, i64, String, String, String)> = sqlx::query_as(
        "SELECT id, score, summary, findings, created_at FROM security_scans ORDER BY created_at DESC LIMIT 20",
    )
    .fetch_all(&ctx.db)
    .await?;

    let scans: Vec<Value> = rows
        .into_iter()
        .map(|(id, score, summary, findings, created_at)| {
            json!({
                "id": id,
                "score": score,
                "summary": serde_json::from_str::<Value>(&summary).unwrap_or_else(|_| json!({})),
                "findings": serde_json::from_str::<Value>(&findings).unwrap_or_else(|_| json!([])),
                "createdAt": created_at,
            })
        })
        .collect();

    Ok(ok(
        json!({ "scans": scans }),
        "Riwayat pemindaian kerentanan berhasil diambil",
    ))
}

#[derive(Deserialize)]
pub struct FindingsQuery {
    pub severity: Option<String>,
    pub search: Option<String>,
    pub status: Option<String>,
}

fn score_rating(score: i64) -> Value {
    if score >= 90 {
        json!({ "grade": "A", "label": "Secure", "color": "#10b981" })
    } else if score >= 75 {
        json!({ "grade": "B", "label": "Good", "color": "#3b82f6" })
    } else if score >= 60 {
        json!({ "grade": "C", "label": "Fair", "color": "#f59e0b" })
    } else {
        json!({ "grade": "D", "label": "At Risk", "color": "#ef4444" })
    }
}

pub async fn get_summary(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let row: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT score, summary, findings, created_at FROM security_scans ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await?;

    if let Some((score, _summary_str, findings_str, created_at)) = row {
        let ignored_rows: Vec<(String,)> =
            sqlx::query_as("SELECT key FROM settings WHERE key LIKE 'vuln_ignored_%'")
                .fetch_all(&ctx.db)
                .await
                .unwrap_or_default();
        let ignored: std::collections::HashSet<String> = ignored_rows
            .into_iter()
            .map(|(k,)| k.trim_start_matches("vuln_ignored_").to_string())
            .collect();
        let findings: Vec<Value> = serde_json::from_str(&findings_str).unwrap_or_default();
        let open_findings: Vec<&Value> = findings
            .iter()
            .filter(|f| !ignored.contains(f["id"].as_str().unwrap_or("")))
            .collect();
        let fixed_count = findings
            .iter()
            .filter(|f| f["status"].as_str() == Some("fixed"))
            .count();
        return Ok(ok(
            json!({
                "score": score,
                "rating": score_rating(score),
                "lastScan": {
                    "completedAt": created_at,
                    "totalFindings": open_findings.len(),
                },
                "counts": {
                    "critical": open_findings.iter().filter(|f| f["severity"] == "critical").count(),
                    "high": open_findings.iter().filter(|f| f["severity"] == "high").count(),
                    "medium": open_findings.iter().filter(|f| f["severity"] == "medium").count(),
                    "low": open_findings.iter().filter(|f| f["severity"] == "low").count(),
                    "fixed": fixed_count,
                },
            }),
            "Vulnerability summary retrieved",
        ));
    }

    Ok(ok(
        json!({
            "score": 100,
            "rating": score_rating(100),
            "lastScan": Value::Null,
            "counts": { "critical": 0, "high": 0, "medium": 0, "low": 0, "fixed": 0 },
        }),
        "No scans yet",
    ))
}

pub async fn get_findings(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Query(q): axum::extract::Query<FindingsQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let row: Option<(i64, String)> = sqlx::query_as(
        "SELECT score, findings FROM security_scans ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await?;

    let ignored_rows: Vec<(String,)> =
        sqlx::query_as("SELECT key FROM settings WHERE key LIKE 'vuln_ignored_%'")
            .fetch_all(&ctx.db)
            .await
            .unwrap_or_default();
    let ignored: std::collections::HashSet<String> = ignored_rows
        .into_iter()
        .map(|(k,)| k.trim_start_matches("vuln_ignored_").to_string())
        .collect();

    let (score, mut findings) = match row {
        Some((s, f_str)) => (
            s,
            serde_json::from_str::<Vec<Value>>(&f_str)
                .unwrap_or_default()
                .into_iter()
                .map(|v| {
                    let mut ef = enrich_finding(v);
                    let fid = ef["id"].as_str().unwrap_or("").to_string();
                    if ignored.contains(&fid) {
                        ef["status"] = json!("ignored");
                    }
                    ef
                })
                .collect(),
        ),
        None => (100, Vec::new()),
    };

    let status_filter = q
        .status
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_else(|| "open".into());

    findings.retain(|f| {
        let cur_status = f["status"].as_str().unwrap_or("open");
        if status_filter != "all" && !status_filter.is_empty() && cur_status != status_filter {
            return false;
        }
        if let Some(ref sev) = q.severity {
            let s = sev.trim().to_lowercase();
            if !s.is_empty() && s != "all" && f["severity"].as_str().unwrap_or("") != s {
                return false;
            }
        }
        if let Some(ref term) = q.search {
            let t = term.trim().to_lowercase();
            if !t.is_empty() {
                let hay = format!(
                    "{} {} {}",
                    f["title"].as_str().unwrap_or(""),
                    f["component"].as_str().unwrap_or(""),
                    f["description"].as_str().unwrap_or("")
                )
                .to_lowercase();
                if !hay.contains(&t) {
                    return false;
                }
            }
        }
        true
    });

    Ok(ok(
        json!({ "findings": findings, "total": findings.len(), "score": score }),
        "Vulnerability findings retrieved",
    ))
}

pub async fn remediate(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<RemediateBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;

    let guard = ctx
        .locks
        .try_acquire_owned("vuln_remediate")
        .map_err(AppError::Conflict)?;

    let fail2ban_install = panelku_core::distro::pkg_install_cmd("fail2ban").await;
    let fail2ban_script = format!("systemctl enable --now fail2ban || ({fail2ban_install} && systemctl enable --now fail2ban)");
    let upgrade_script = panelku_core::distro::pkg_upgrade_cmd().await;
    let is_apt = panelku_core::distro::detect_pm().await == panelku_core::distro::PackageManager::Apt;
    let (label, script): (&str, String) = match body.finding_id.as_str() {
        "nginx_server_tokens" => (
            "Remediasi Nginx server_tokens off",
            "if ! grep -qE '^[[:space:]]*server_tokens[[:space:]]+off;' /etc/nginx/nginx.conf; then sed -i '/http {/a \\    server_tokens off;' /etc/nginx/nginx.conf; fi && nginx -t && systemctl reload nginx".into(),
        ),
        "ssh_disable_root" => (
            "Remediasi SSH PermitRootLogin",
            "sed -i 's/^PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && sshd -t && (systemctl reload ssh || systemctl reload sshd)".into(),
        ),
        "enable_firewall" => (
            "Aktivasi UFW Firewall",
            "ufw allow 22/tcp && ufw --force enable".into(),
        ),
        "fail2ban_inactive" => (
            "Aktivasi Fail2Ban",
            fail2ban_script,
        ),
        "kernel_suid_dumpable" => (
            "Hardening fs.suid_dumpable=0",
            "sysctl -w fs.suid_dumpable=0 && (grep -q '^fs.suid_dumpable' /etc/sysctl.conf && sed -i 's/^fs.suid_dumpable.*/fs.suid_dumpable = 0/' /etc/sysctl.conf || echo 'fs.suid_dumpable = 0' >> /etc/sysctl.conf)".into(),
        ),
        "ssh_password_auth" => (
            "Disable SSH PasswordAuthentication",
            "sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sshd -t && (systemctl reload ssh || systemctl reload sshd)".into(),
        ),
        "kernel_syncookies" => (
            "Enable net.ipv4.tcp_syncookies=1",
            "sysctl -w net.ipv4.tcp_syncookies=1".into(),
        ),
        "kernel_aslr" => (
            "Enable full ASLR (randomize_va_space=2)",
            "sysctl -w kernel.randomize_va_space=2".into(),
        ),
        "auto_updates_disabled" => {
            if !is_apt {
                return Err(AppError::BadRequest(
                    "Unattended upgrades remediation only applies to APT systems".into(),
                ));
            }
            (
                "Enable APT Unattended Security Updates",
                "printf 'APT::Periodic::Update-Package-Lists \"1\";\\\\nAPT::Periodic::Unattended-Upgrade \"1\";\\\\n' > /etc/apt/apt.conf.d/20auto-upgrades".into(),
            )
        }
        "os_packages_outdated" => (
            "Upgrade Outdated OS Packages",
            upgrade_script,
        ),
        _ => return Err(AppError::BadRequest("ID temuan remediasi tidak dikenal".into())),
    };

    let process_id = ctx
        .processes
        .spawn_command(label, "bash", vec!["-c".into(), script], Some(guard))
        .await;

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "remediate",
        "vulnerabilities",
        Some(body.finding_id.clone()),
        Some(label.to_string()),
    );

    Ok(ok(
        json!({ "processId": process_id, "findingId": body.finding_id }),
        "Proses remediasi dimulai",
    ))
}

pub async fn remediate_by_path(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    remediate(user, State(ctx), Json(RemediateBody { finding_id: id })).await
}

pub async fn export_report(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Query(q): axum::extract::Query<ExportQuery>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let row: Option<(i64, String, String, String)> = sqlx::query_as(
        "SELECT score, summary, findings, created_at FROM security_scans ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_optional(&ctx.db)
    .await?;

    let (score, findings_vec, created_at) = match row {
        Some((sc, _summary, findings_str, ts)) => (
            sc,
            serde_json::from_str::<Vec<Value>>(&findings_str)
                .unwrap_or_default()
                .into_iter()
                .map(enrich_finding)
                .collect::<Vec<_>>(),
            ts,
        ),
        None => (100, Vec::new(), chrono::Utc::now().to_rfc3339()),
    };

    let format = q.format.as_deref().unwrap_or("markdown").trim().to_lowercase();
    match format.as_str() {
        "json" => {
            let payload = json!({
                "generatedAt": created_at,
                "score": score,
                "totalFindings": findings_vec.len(),
                "findings": findings_vec,
            });
            Ok((
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8")],
                serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()),
            )
                .into_response())
        }
        "sarif" => {
            let results: Vec<Value> = findings_vec
                .iter()
                .map(|f| {
                    let level = match f["severity"].as_str().unwrap_or("medium") {
                        "critical" | "high" => "error",
                        "medium" => "warning",
                        _ => "note",
                    };
                    json!({
                        "ruleId": f["id"].as_str().unwrap_or("finding"),
                        "level": level,
                        "message": { "text": format!("{} — {}", f["title"].as_str().unwrap_or(""), f["description"].as_str().unwrap_or("")) },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": f["component"].as_str().unwrap_or("host") }
                            }
                        }],
                    })
                })
                .collect();
            let sarif = json!({
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [{
                    "tool": { "driver": { "name": "PanelKu Security Scanner", "version": "5.0.0" } },
                    "results": results,
                }],
            });
            Ok((
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8")],
                serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into()),
            )
                .into_response())
        }
        _ => {
            let mut md = format!(
                "# PanelKu Vulnerability Report\n\n- Date: {created_at}\n- Score: {score}/100\n- Total Findings: {}\n\n",
                findings_vec.len()
            );
            if findings_vec.is_empty() {
                md.push_str("No vulnerabilities detected.\n");
            } else {
                for f in &findings_vec {
                    md.push_str(&format!(
                        "## [{}] {}\n- Category: {}\n- Component: {}\n- Description: {}\n- Remediation:\n```bash\n{}\n```\n\n",
                        f["severity"].as_str().unwrap_or("info").to_uppercase(),
                        f["title"].as_str().unwrap_or(""),
                        f["category"].as_str().unwrap_or("cis"),
                        f["component"].as_str().unwrap_or("host"),
                        f["description"].as_str().unwrap_or(""),
                        f["manual_steps"].as_str().unwrap_or(""),
                    ));
                }
            }
            Ok((
                axum::http::StatusCode::OK,
                [(axum::http::header::CONTENT_TYPE, "text/markdown; charset=utf-8")],
                md,
            )
                .into_response())
        }
    }
}

pub async fn ask_ai(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "read")?;
    let finding = body.get("context").and_then(|c| c.get("finding"));
    let title = finding
        .and_then(|f| f["title"].as_str())
        .or_else(|| body["title"].as_str())
        .or_else(|| body["findingId"].as_str())
        .unwrap_or("Security Finding");
    let description = finding
        .and_then(|f| f["description"].as_str())
        .or_else(|| body["description"].as_str())
        .unwrap_or("");
    let remediation = finding
        .and_then(|f| f["manual_steps"].as_str().or_else(|| f["remediation"].as_str()))
        .or_else(|| body["remediation"].as_str())
        .unwrap_or("Review service configuration, apply least privilege, and restrict network exposure.");
    let question = body["question"].as_str().unwrap_or("").trim();

    let user_prompt = format!(
        "Vulnerability: {title}\nDescription: {description}\nSuggested remediation: {remediation}\nUser question: {question}\nExplain the risk briefly and provide safe Linux shell verification/remediation steps."
    );

    let advice = match panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are a Linux server security auditor. Provide concise, safe, actionable remediation guidance.",
        &user_prompt,
    )
    .await
    {
        Ok(reply) => reply,
        Err(_) => format!(
            "Analysis for '{title}': {remediation}\n\nVerify configuration syntax (e.g. `nginx -t` / `sshd -t`) before reloading services. (Configure your AI Key in Settings -> Profile for deeper AI analysis.)"
        ),
    };

    Ok(ok(
        json!({ "answer": advice, "advice": advice }),
        "AI remediation guidance generated",
    ))
}

pub async fn ignore_finding(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("vulnerabilities", "manage")?;
    let key = format!("vuln_ignored_{}", id.trim());
    let uid = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();
    sqlx::query(
        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
         VALUES (?1, ?2, 'true', 'boolean', 'security', ?3, ?3)
         ON CONFLICT(key) DO UPDATE SET value = 'true', updated_at = excluded.updated_at",
    )
    .bind(&uid)
    .bind(&key)
    .bind(&now)
    .execute(&ctx.db)
    .await?;
    Ok(ok(json!({ "id": id, "ignored": true }), "Finding ignored"))
}
