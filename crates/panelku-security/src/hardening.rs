use axum::{extract::State, response::IntoResponse, Json};
use serde::Deserialize;
use serde_json::json;

use panelku_auth::AuthUser;
use panelku_core::{response::ok, AppError};

use crate::router::SecurityCtx;

fn default_hardening_profile() -> String {
    "web".to_string()
}

#[derive(Deserialize)]
pub struct ProfileBody {
    #[serde(default = "default_hardening_profile")]
    pub profile: String,
}

fn sysctl_for_profile(profile: &str) -> Result<(&'static str, &'static str), AppError> {
    match profile {
        "web" => Ok((
            "Web Server Hardening",
            "# PanelKu Hardening: Web\nnet.ipv4.tcp_syncookies = 1\nkernel.randomize_va_space = 2\nfs.suid_dumpable = 0\nnet.ipv4.conf.all.rp_filter = 1\n",
        )),
        "database" => Ok((
            "Database Server Hardening",
            "# PanelKu Hardening: Database\nnet.ipv4.tcp_syncookies = 1\nkernel.randomize_va_space = 2\nfs.suid_dumpable = 0\nvm.swappiness = 1\n",
        )),
        "bastion" => Ok((
            "Bastion Host Hardening",
            "# PanelKu Hardening: Bastion\nnet.ipv4.tcp_syncookies = 1\nkernel.randomize_va_space = 2\nfs.suid_dumpable = 0\nnet.ipv4.ip_forward = 0\nnet.ipv4.conf.all.accept_redirects = 0\n",
        )),
        _ => Err(AppError::BadRequest("Profil hardening tidak dikenal".into())),
    }
}

pub async fn list_profiles(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("hardening", "read")?;

    Ok(ok(
        json!({
            "profiles": [
                { "id": "web", "name": "Web Server Hardening", "targets": ["sysctl", "SYN cookies", "ASLR", "suid_dumpable=0"] },
                { "id": "database", "name": "Database Server Hardening", "targets": ["sysctl", "ASLR", "swappiness=1", "suid_dumpable=0"] },
                { "id": "bastion", "name": "Bastion Host Hardening", "targets": ["sysctl", "no ip_forward", "no redirects", "SYN cookies"] }
            ]
        }),
        "Daftar profil baseline hardening berhasil diambil",
    ))
}

pub async fn preview_diff(
    user: AuthUser,
    State(_ctx): State<SecurityCtx>,
    Json(body): Json<ProfileBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("hardening", "read")?;

    let (title, proposed) = sysctl_for_profile(body.profile.trim())?;
    let current = tokio::fs::read_to_string("/etc/sysctl.d/99-panelku.conf")
        .await
        .unwrap_or_default();

    Ok(ok(
        json!({
            "profile": body.profile,
            "title": title,
            "targetFile": "/etc/sysctl.d/99-panelku.conf",
            "current": current,
            "proposed": proposed,
        }),
        "Preview diff hardening berhasil dibuat",
    ))
}

pub async fn apply_profile(
    user: AuthUser,
    State(ctx): State<SecurityCtx>,
    Json(body): Json<ProfileBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("hardening", "manage")?;

    let (title, proposed) = sysctl_for_profile(body.profile.trim())?;
    let _guard = ctx
        .locks
        .try_acquire("hardening_apply")
        .map_err(AppError::Conflict)?;

    let target_path = "/etc/sysctl.d/99-panelku.conf";
    let previous = tokio::fs::read_to_string(target_path).await.ok();

    tokio::fs::write(target_path, proposed)
        .await
        .map_err(|e| AppError::Internal(format!("Gagal menulis konfigurasi sysctl: {e}")))?;

    let proc = ctx.processes.create(
        format!("Apply {title}"),
        "Applying sysctl hardening with healthcheck & rollback",
        vec!["Apply sysctl".into(), "Verify SSH healthcheck".into()],
    );
    proc.start_step(0, "Running sysctl --system...");
    let sysctl_out = panelku_core::guard::run_safe_command("sysctl", &["--system"], 10_000).await;

    proc.start_step(1, "Checking SSH service health...");
    let ssh_ok = panelku_core::guard::run_safe_command("systemctl", &["is-active", "ssh"], 3000)
        .await
        .ok
        || panelku_core::guard::run_safe_command("systemctl", &["is-active", "sshd"], 3000)
            .await
            .ok;

    if !sysctl_out.ok || !ssh_ok {
        match previous {
            Some(old) => {
                let _ = tokio::fs::write(target_path, old.as_bytes()).await;
            }
            None => {
                let _ = tokio::fs::remove_file(target_path).await;
            }
        }
        let _ = panelku_core::guard::run_safe_command("sysctl", &["--system"], 10_000).await;
        proc.fail("Healthcheck failed; rolled back sysctl configuration");
        return Err(AppError::Internal(
            "Hardening healthcheck gagal; konfigurasi otomatis di-rollback".into(),
        ));
    }

    proc.complete_step(1, "Healthy");
    proc.finish(format!("{title} applied and verified"));

    panelku_core::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "apply",
        "hardening",
        Some(body.profile.clone()),
        Some(target_path.to_string()),
    );

    Ok(ok(
        json!({
            "processId": proc.id(),
            "profile": body.profile,
            "appliedFile": target_path,
            "rolledBack": false,
        }),
        "Profil hardening berhasil diterapkan dan lolos healthcheck",
    ))
}
