use axum::response::IntoResponse;
use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;
use serde_json::json;
use sysinfo::{Disks, Networks, System};

static MONITOR_NET_PREV: std::sync::OnceLock<
    std::sync::Mutex<(std::time::Instant, std::collections::HashMap<String, (u64, u64)>)>,
> = std::sync::OnceLock::new();

pub async fn get_stats(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let data = tokio::task::spawn_blocking(|| {
        let mut sys = System::new_all();
        let mut nets = Networks::new_with_refreshed_list();
        let has_prev = MONITOR_NET_PREV
            .get()
            .and_then(|m| m.lock().ok())
            .map(|g| !g.1.is_empty() && g.0.elapsed().as_secs_f64() < 60.0)
            .unwrap_or(false);

        std::thread::sleep(std::time::Duration::from_millis(250));
        sys.refresh_cpu_all();
        sys.refresh_memory();
        if !has_prev {
            nets.refresh(true);
        }

        let total_mem = sys.total_memory();
        let used_mem = sys.used_memory();
        let cpu_usage = sys.global_cpu_usage();
        let load = System::load_average();

        let disks_info = Disks::new_with_refreshed_list();
        let disks: Vec<_> = disks_info
            .list()
            .iter()
            .map(|d| {
                let total = d.total_space();
                let avail = d.available_space();
                let used = total.saturating_sub(avail);
                let used_pct = if total > 0 {
                    (((used as f64 / total as f64) * 100.0) * 10.0).round() / 10.0
                } else {
                    0.0
                };
                json!({
                    "name": d.name().to_string_lossy(),
                    "fs": d.name().to_string_lossy(),
                    "mount": d.mount_point().to_string_lossy(),
                    "totalBytes": total,
                    "availableBytes": avail,
                    "total": total,
                    "used": used,
                    "available": avail,
                    "usedPercent": used_pct,
                })
            })
            .collect();

        let now = std::time::Instant::now();
        let mut cur_map = std::collections::HashMap::new();
        let lock = MONITOR_NET_PREV.get_or_init(|| {
            std::sync::Mutex::new((now, std::collections::HashMap::new()))
        });
        let mut guard = lock.lock().ok();
        let dt = guard
            .as_ref()
            .map(|g| g.0.elapsed().as_secs_f64())
            .unwrap_or(0.0);

        let mut rx_bytes: u64 = 0;
        let mut tx_bytes: u64 = 0;
        let mut rx_sec_total: u64 = 0;
        let mut tx_sec_total: u64 = 0;
        let mut networks_list = Vec::new();
        for (name, net) in nets.list() {
            let tr = net.total_received();
            let tt = net.total_transmitted();
            rx_bytes += tr;
            tx_bytes += tt;
            if name == "lo" {
                continue;
            }
            cur_map.insert(name.clone(), (tr, tt));
            let (rx_sec, tx_sec) = if !has_prev {
                (
                    ((net.received() as f64) / 0.25).round() as u64,
                    ((net.transmitted() as f64) / 0.25).round() as u64,
                )
            } else if dt >= 0.05 {
                let (pr, pt) = guard
                    .as_ref()
                    .and_then(|g| g.1.get(name).copied())
                    .unwrap_or((tr, tt));
                (
                    ((tr.saturating_sub(pr) as f64) / dt).round() as u64,
                    ((tt.saturating_sub(pt) as f64) / dt).round() as u64,
                )
            } else {
                (0, 0)
            };
            rx_sec_total += rx_sec;
            tx_sec_total += tx_sec;

            let ip4 = net
                .ip_networks()
                .iter()
                .find(|ip| ip.addr.is_ipv4())
                .map(|ip| ip.addr.to_string())
                .unwrap_or_default();
            let mac = net.mac_address().to_string();
            let is_up = !ip4.is_empty() || tr > 0 || tt > 0;
            networks_list.push(json!({
                "iface": name,
                "operstate": if is_up { "up" } else { "down" },
                "ip4": if ip4.is_empty() { "No IP".to_string() } else { ip4 },
                "mac": mac,
                "rxSec": rx_sec,
                "txSec": tx_sec,
                "rx_sec": rx_sec,
                "tx_sec": tx_sec,
                "rxBytes": tr,
                "txBytes": tt,
            }));
        }
        if let Some(ref mut g) = guard {
            g.0 = now;
            g.1 = cur_map;
        }

        let cores = sys.cpus().len();
        let cpu_brand = sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default();
        let cpu_vendor = sys
            .cpus()
            .first()
            .map(|c| c.vendor_id().trim().to_string())
            .unwrap_or_default();
        let mem_pct = if total_mem > 0 {
            (((used_mem as f64 / total_mem as f64) * 100.0) * 10.0).round() / 10.0
        } else {
            0.0
        };
        let cpu_rounded = (cpu_usage * 10.0).round() / 10.0;

        json!({
            "cpu": {
                "usage": cpu_rounded,
                "cores": cores,
                "brand": cpu_brand,
                "manufacturer": cpu_vendor,
            },
            "cpuPercent": cpu_rounded,
            "cpuCores": cores,
            "memory": {
                "total": total_mem,
                "used": used_mem,
                "percent": mem_pct,
            },
            "ramTotal": total_mem,
            "ramUsed": used_mem,
            "ramPercent": mem_pct,
            "loadAvg": [load.one, load.five, load.fifteen],
            "loadavg": [load.one, load.five, load.fifteen],
            "uptimeSeconds": System::uptime(),
            "uptime": System::uptime(),
            "hostname": System::host_name(),
            "os": {
                "hostname": System::host_name(),
                "distro": System::long_os_version(),
                "platform": std::env::consts::OS,
                "kernel": System::kernel_version(),
                "arch": std::env::consts::ARCH,
            },
            "disk": disks,
            "disks": disks,
            "networks": networks_list,
            "network": { "rxBytes": rx_bytes, "txBytes": tx_bytes, "rxSec": rx_sec_total, "txSec": tx_sec_total }
        })
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(data, "System metrics retrieved"))
}

fn is_protected_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "systemd"
            | "init"
            | "sshd"
            | "ssh"
            | "panelku-server"
            | "dbus-daemon"
            | "systemd-journald"
            | "systemd-udevd"
            | "systemd-logind"
            | "systemd-resolved"
            | "dockerd"
            | "containerd"
            | "kthreadd"
    ) || lower.starts_with("kworker")
        || lower.starts_with("migration")
        || lower.starts_with("rcu_")
}

fn classify_process(
    pid: u32,
    self_pid: u32,
    name: &str,
    state: &str,
    cpu: f64,
    mem_bytes: u64,
) -> (bool, &'static str, bool, &'static str) {
    if pid <= 1 || pid == self_pid || is_protected_process_name(name) {
        return (
            true,
            "critical",
            false,
            "Proses kritis sistem atau PanelKu. Dilindungi dan tidak boleh dihentikan dari panel karena dapat membuat server tidak dapat diakses atau crash.",
        );
    }
    if state == "zombie" {
        return (
            false,
            "zombie",
            true,
            "Proses zombie (defunct) sudah selesai berjalan tetapi masih tercatat di tabel proses karena proses induknya belum membersihkan exit code. Mengirim sinyal ke proses induk biasanya diperlukan; aman untuk ditinjau.",
        );
    }
    let lower = name.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "nginx"
            | "caddy"
            | "apache2"
            | "httpd"
            | "postgres"
            | "mysqld"
            | "mariadbd"
            | "redis-server"
            | "mongod"
            | "fail2ban-server"
            | "cron"
            | "crond"
    ) {
        return (
            false,
            "service",
            false,
            "Layanan server aktif (web server/database/security). Menghentikannya akan memutus layanan terkait bagi pengguna. Sebaiknya gunakan menu System Services untuk restart/stop yang bersih.",
        );
    }
    if mem_bytes >= 100 * 1024 * 1024 && cpu < 0.2 {
        return (
            false,
            "idle_heavy",
            true,
            "Kandidat proses idle/tidak terpakai dengan penggunaan RAM tinggi (>= 100 MB, CPU < 0.2%). Pastikan bukan worker cache/aplikasi penting sebelum dihentikan; menghentikannya akan membebaskan RAM yang dipakainya.",
        );
    }
    (
        false,
        "app",
        false,
        "Proses aplikasi biasa. Menghentikannya akan menutup aplikasi/tugas tersebut; data yang belum disimpan di memori mungkin hilang jika menggunakan SIGKILL.",
    )
}

pub async fn get_processes(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let self_pid = std::process::id();
    let list = tokio::task::spawn_blocking(move || {
        let mut sys = System::new_all();
        std::thread::sleep(std::time::Duration::from_millis(250));
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        sys.refresh_memory();
        let total_mem = sys.total_memory().max(1) as f64;
        let mut procs: Vec<_> = sys
            .processes()
            .values()
            .map(|p| {
                let pid = p.pid().as_u32();
                let name = p.name().to_string_lossy().into_owned();
                let cpu = ((p.cpu_usage() as f64) * 10.0).round() / 10.0;
                let mem_bytes = p.memory();
                let mem_pct = ((mem_bytes as f64 / total_mem) * 100.0 * 10.0).round() / 10.0;
                let state = match p.status() {
                    sysinfo::ProcessStatus::Run => "running",
                    sysinfo::ProcessStatus::Sleep | sysinfo::ProcessStatus::Idle => "sleeping",
                    sysinfo::ProcessStatus::Stop => "stopped",
                    sysinfo::ProcessStatus::Zombie => "zombie",
                    _ => "sleeping",
                };
                let cmd_raw = p
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" ");
                let cmd: String = cmd_raw.chars().take(180).collect();
                let (protected, category, unused_candidate, explanation) =
                    classify_process(pid, self_pid, &name, state, cpu, mem_bytes);
                json!({
                    "pid": pid,
                    "name": name,
                    "cmd": cmd,
                    "cpu": cpu,
                    "cpuPercent": cpu,
                    "mem": mem_pct,
                    "memRss": mem_bytes / 1024,
                    "memoryBytes": mem_bytes,
                    "user": p.user_id().map(|u| u.to_string()).unwrap_or_else(|| "root".to_string()),
                    "state": state,
                    "protected": protected,
                    "category": category,
                    "unusedCandidate": unused_candidate,
                    "explanation": explanation,
                })
            })
            .collect();
        procs.sort_by(|a, b| {
            b["cpu"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["cpu"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        procs.truncate(100);
        procs
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    Ok(ok(list, "Processes retrieved"))
}

pub async fn get_history(
    axum::extract::State(ctx): axum::extract::State<crate::router::OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, timestamp, metrics FROM monitor_history ORDER BY timestamp DESC LIMIT 120",
    )
    .fetch_all(&ctx.db)
    .await?;

    let history: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|(id, timestamp, metrics)| {
            json!({
                "id": id,
                "timestamp": timestamp,
                "metrics": serde_json::from_str::<serde_json::Value>(&metrics).unwrap_or_else(|_| json!({})),
            })
        })
        .collect();

    Ok(ok(json!({ "history": history }), "Monitor history retrieved"))
}

pub async fn get_dashboard(
    axum::extract::State(ctx): axum::extract::State<crate::router::OpsCtx>,
    user: AuthUser,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let websites_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM websites")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let users_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));
    let snapshots_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM backup_snapshots")
        .fetch_one(&ctx.db)
        .await
        .unwrap_or((0,));

    Ok(ok(
        json!({
            "user": { "id": user.id, "username": user.username },
            "counts": {
                "websites": websites_count.0,
                "users": users_count.0,
                "backups": snapshots_count.0,
            }
        }),
        "Dashboard summary retrieved",
    ))
}

#[derive(serde::Deserialize)]
pub struct KillProcessBody {
    pub signal: Option<String>,
}

pub async fn kill_process(
    axum::extract::State(ctx): axum::extract::State<crate::router::OpsCtx>,
    user: AuthUser,
    axum::extract::Path(pid): axum::extract::Path<u32>,
    body: Option<axum::Json<KillProcessBody>>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "delete")?;
    if pid <= 1 {
        return Err(AppError::BadRequest("Cannot kill PID <= 1".into()));
    }
    if pid == std::process::id() {
        return Err(AppError::BadRequest(
            "Cannot kill the Panelku server process itself".into(),
        ));
    }

    let proc_name = tokio::task::spawn_blocking(move || {
        let mut sys = System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::Some(&[sysinfo::Pid::from_u32(pid)]), true);
        sys.process(sysinfo::Pid::from_u32(pid))
            .map(|p| p.name().to_string_lossy().into_owned())
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();

    if !proc_name.is_empty() && is_protected_process_name(&proc_name) {
        return Err(AppError::Forbidden(format!(
            "Proses kritis sistem '{proc_name}' (PID {pid}) dilindungi dan tidak boleh dihentikan dari panel."
        )));
    }

    let raw_sig = body
        .and_then(|b| b.0.signal)
        .unwrap_or_else(|| "SIGTERM".into());
    let (flag, sig_name) = match raw_sig.trim().to_ascii_uppercase().as_str() {
        "SIGKILL" | "9" | "KILL" => ("-9", "SIGKILL"),
        "SIGHUP" | "1" | "HUP" => ("-1", "SIGHUP"),
        "SIGINT" | "2" | "INT" => ("-2", "SIGINT"),
        _ => ("-15", "SIGTERM"),
    };
    let pid_str = pid.to_string();
    let out = panelku_core::guard::run_safe_command("kill", &[flag, &pid_str], 3000).await;
    if !out.ok {
        return Err(AppError::Internal(format!(
            "Failed to send {sig_name} to process {pid}: {}",
            out.stderr
        )));
    }
    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "monitor.process.kill",
        "monitor",
        Some(format!("{pid}:{proc_name}")),
        Some(json!({ "pid": pid, "name": proc_name, "signal": sig_name }).to_string()),
    );
    Ok(ok(
        json!({ "pid": pid, "name": proc_name, "signal": sig_name, "killed": true }),
        format!("Sent {sig_name} to process {pid} ({proc_name})"),
    ))
}

// ── RAM & System Cleaner ─────────────────────────────────────────────────

#[derive(serde::Deserialize)]
pub struct CleanupRunBody {
    pub action: String,
}

fn read_proc_meminfo_bytes() -> (u64, u64, u64, u64, u64, u64) {
    let mut mem_total = 0u64;
    let mut mem_avail = 0u64;
    let mut buffers = 0u64;
    let mut cached = 0u64;
    let mut sreclaim = 0u64;
    let mut swap_total = 0u64;
    let mut swap_free = 0u64;

    if let Ok(content) = std::fs::read_to_string("/proc/meminfo") {
        for line in content.lines() {
            let mut it = line.split_whitespace();
            let Some(k) = it.next() else { continue };
            let Some(v_s) = it.next() else { continue };
            let bytes = v_s.parse::<u64>().unwrap_or(0) * 1024;
            match k {
                "MemTotal:" => mem_total = bytes,
                "MemAvailable:" => mem_avail = bytes,
                "Buffers:" => buffers = bytes,
                "Cached:" => cached = bytes,
                "SReclaimable:" => sreclaim = bytes,
                "SwapTotal:" => swap_total = bytes,
                "SwapFree:" => swap_free = bytes,
                _ => {}
            }
        }
        let used = mem_total.saturating_sub(mem_avail);
        let cache_total = buffers.saturating_add(cached).saturating_add(sreclaim);
        let swap_used = swap_total.saturating_sub(swap_free);
        return (mem_total, used, mem_avail, cache_total, swap_total, swap_used);
    }

    let mut sys = System::new();
    sys.refresh_memory();
    let total = sys.total_memory();
    let used = sys.used_memory();
    let avail = sys.available_memory();
    let st = sys.total_swap();
    let su = sys.used_swap();
    (total, used, avail, 0, st, su)
}

async fn quick_dir_bytes(path: &str) -> u64 {
    if !std::path::Path::new(path).exists() {
        return 0;
    }
    let out = panelku_core::guard::run_safe_command("du", &["-sb", path], 4000).await;
    if out.ok {
        out.stdout
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    } else {
        0
    }
}

pub async fn cleanup_preview(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "read")?;
    let (mem_total, mem_used, mem_avail, cached, swap_total, swap_used) =
        read_proc_meminfo_bytes();

    let self_pid = std::process::id();
    let (zombie_count, idle_heavy_count) = tokio::task::spawn_blocking(move || {
        let mut sys = System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut z = 0usize;
        let mut ih = 0usize;
        for p in sys.processes().values() {
            let pid = p.pid().as_u32();
            let name = p.name().to_string_lossy();
            let state = match p.status() {
                sysinfo::ProcessStatus::Zombie => "zombie",
                _ => "other",
            };
            let (prot, cat, _unused, _exp) =
                classify_process(pid, self_pid, &name, state, p.cpu_usage() as f64, p.memory());
            if !prot {
                if cat == "zombie" {
                    z += 1;
                } else if cat == "idle_heavy" {
                    ih += 1;
                }
            }
        }
        (z, ih)
    })
    .await
    .unwrap_or((0, 0));

    let journal_bytes = quick_dir_bytes("/var/log/journal").await;
    let pkg_cache_bytes = match panelku_core::distro::detect_pm().await {
        panelku_core::distro::PackageManager::Apt => quick_dir_bytes("/var/cache/apt/archives").await,
        panelku_core::distro::PackageManager::Dnf => quick_dir_bytes("/var/cache/dnf").await,
        panelku_core::distro::PackageManager::Yum => quick_dir_bytes("/var/cache/yum").await,
        panelku_core::distro::PackageManager::Pacman => quick_dir_bytes("/var/cache/pacman/pkg").await,
        _ => 0,
    };
    let tmp_bytes = quick_dir_bytes("/tmp").await;

    let actions = vec![
        json!({
            "id": "drop_caches",
            "title": "Bersihkan RAM PageCache, Dentries & Inodes",
            "risk": "Aman",
            "reclaimableBytes": cached,
            "description": "Menjalankan sync lalu menulis 3 ke /proc/sys/vm/drop_caches untuk melepas cache file di RAM.",
            "confirmExplanation": "Tindakan ini TIDAK menghentikan aplikasi apa pun dan tidak menghapus file di disk. Disk yang sudah kotor akan di-flush (sync) terlebih dahulu. Performa baca file bisa sedikit melambat sesaat hingga cache terbentuk kembali.",
        }),
        json!({
            "id": "clear_swap",
            "title": "Flush / Segarkan Swap Memory",
            "risk": "Sedang",
            "reclaimableBytes": swap_used,
            "description": "Memindahkan data dari swap kembali ke RAM aktif (swapoff -a && swapon -a).",
            "confirmExplanation": "Panel hanya menjalankan aksi ini jika RAM tersedia lebih besar dari ukuran swap + 128 MB cadangan agar terhindar dari OOM. Proses bisa melambat sementara saat halaman memori dipindah kembali ke RAM.",
        }),
        json!({
            "id": "vacuum_journal",
            "title": "Bersihkan Log systemd Journal (> 7 Hari)",
            "risk": "Aman",
            "reclaimableBytes": journal_bytes,
            "description": "Menjalankan journalctl --vacuum-time=7d untuk menghapus arsip log lama.",
            "confirmExplanation": "Hanya log sistem berusia lebih dari 7 hari yang dihapus untuk menghemat ruang disk. Log 7 hari terakhir tetap aman dan utuh.",
        }),
        json!({
            "id": "clean_pkg_cache",
            "title": "Bersihkan Cache Package Manager",
            "risk": "Aman",
            "reclaimableBytes": pkg_cache_bytes,
            "description": "Menghapus arsip paket unduhan lama (auto-detect APT/DNF/YUM/Pacman/APK/Zypper).",
            "confirmExplanation": "Paket yang sudah terinstal TIDAK akan dihapus. Hanya file installer cache (.deb/.rpm/.pkg) di disk yang dibersihkan.",
        }),
        json!({
            "id": "clean_tmp",
            "title": "Bersihkan File Sementara (/tmp > 1 Hari)",
            "risk": "Sedang",
            "reclaimableBytes": tmp_bytes,
            "description": "Menghapus file lama di /tmp berusia lebih dari 24 jam (kecuali file panelku*).",
            "confirmExplanation": "Pastikan tidak ada skrip atau proses aktif yang masih menyimpan data penting di /tmp lebih dari 1 hari.",
        }),
        json!({
            "id": "docker_prune",
            "title": "Docker Prune (Container/Network/Image Menganggur)",
            "risk": "Sedang",
            "reclaimableBytes": 0,
            "description": "Menjalankan docker system prune -f untuk membersihkan container berhenti & dangling image.",
            "confirmExplanation": "Container yang SEDANG BERJALAN tidak tersentuh. Container yang sudah berhenti (stopped), network tak terpakai, dan dangling image akan dihapus permanen. Volume tidak dihapus.",
        }),
    ];

    Ok(ok(
        json!({
            "memory": {
                "total": mem_total,
                "used": mem_used,
                "available": mem_avail,
                "cached": cached,
                "swapTotal": swap_total,
                "swapUsed": swap_used,
            },
            "zombieCount": zombie_count,
            "idleHeavyCount": idle_heavy_count,
            "actions": actions,
        }),
        "Cleanup preview retrieved",
    ))
}

pub async fn run_cleanup(
    axum::extract::State(ctx): axum::extract::State<crate::router::OpsCtx>,
    user: AuthUser,
    axum::Json(body): axum::Json<CleanupRunBody>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("monitor", "delete")?;
    let action = body.action.trim().to_ascii_lowercase();
    let (_t0, _u0, before_avail, _c0, _st0, swap_used) = read_proc_meminfo_bytes();

    let (ok_flag, output) = match action.as_str() {
        "drop_caches" => {
            let _ = panelku_core::guard::run_safe_command("sync", &[], 10_000).await;
            match tokio::fs::write("/proc/sys/vm/drop_caches", b"3\n").await {
                Ok(_) => (true, "RAM PageCache, dentries, dan inodes berhasil dibersihkan.".to_string()),
                Err(e) => (false, format!("Gagal menulis /proc/sys/vm/drop_caches: {e} (pastikan panel berjalan sebagai root/CAP_SYS_ADMIN)")),
            }
        }
        "clear_swap" => {
            let reserve = 128 * 1024 * 1024;
            if swap_used == 0 {
                (true, "Swap saat ini kosong (0 B digunakan).".to_string())
            } else if before_avail <= swap_used.saturating_add(reserve) {
                return Err(AppError::BadRequest(
                    "RAM tersedia tidak mencukupi untuk memindahkan swap (risiko OOM). Kosongkan cache RAM atau hentikan proses berat terlebih dahulu.".into(),
                ));
            } else {
                let off = panelku_core::guard::run_safe_command("swapoff", &["-a"], 60_000).await;
                let on = panelku_core::guard::run_safe_command("swapon", &["-a"], 30_000).await;
                (
                    off.ok && on.ok,
                    format!("{}\n{}", off.stderr.trim(), on.stderr.trim()).trim().to_string(),
                )
            }
        }
        "vacuum_journal" => {
            let out = panelku_core::guard::run_safe_command(
                "journalctl",
                &["--vacuum-time=7d"],
                30_000,
            )
            .await;
            (out.ok, format!("{}\n{}", out.stdout.trim(), out.stderr.trim()).trim().to_string())
        }
        "clean_pkg_cache" => {
            let out = panelku_core::distro::clean_pkg_cache().await;
            (out.ok, format!("{}\n{}", out.stdout.trim(), out.stderr.trim()).trim().to_string())
        }
        "clean_tmp" => {
            let out = panelku_core::guard::run_safe_command(
                "find",
                &[
                    "/tmp",
                    "-mindepth",
                    "1",
                    "-maxdepth",
                    "2",
                    "-mtime",
                    "+1",
                    "-not",
                    "-name",
                    "panelku*",
                    "-delete",
                ],
                20_000,
            )
            .await;
            (out.ok, if out.stderr.trim().is_empty() { "File sementara lama (> 1 hari) dibersihkan.".into() } else { out.stderr.trim().to_string() })
        }
        "docker_prune" => {
            let out = panelku_core::guard::run_safe_command(
                "docker",
                &["system", "prune", "-f"],
                60_000,
            )
            .await;
            (out.ok, format!("{}\n{}", out.stdout.trim(), out.stderr.trim()).trim().to_string())
        }
        _ => return Err(AppError::BadRequest("Aksi pembersihan tidak dikenali".into())),
    };

    let (_t1, _u1, after_avail, _c1, _st1, _su1) = read_proc_meminfo_bytes();
    let freed_bytes = after_avail.saturating_sub(before_avail);

    panelku_core::audit::record_audit(
        &ctx.db,
        &user.id,
        &user.username,
        "monitor.cleanup.run",
        "monitor",
        Some(action.clone()),
        Some(json!({ "ok": ok_flag, "freedBytes": freed_bytes }).to_string()),
    );

    if !ok_flag {
        return Err(AppError::Internal(if output.is_empty() {
            format!("Aksi pembersihan '{action}' gagal")
        } else {
            output
        }));
    }

    Ok(ok(
        json!({
            "action": action,
            "ok": true,
            "freedBytes": freed_bytes,
            "beforeAvailable": before_avail,
            "afterAvailable": after_avail,
            "output": output,
        }),
        format!("Pembersihan '{action}' selesai"),
    ))
}
