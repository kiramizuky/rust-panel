use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use socketioxide::extract::{Data, SocketRef};
use socketioxide::layer::SocketIoLayer;
use socketioxide::SocketIo;
use sysinfo::System;
use tokio::sync::mpsc;
use uuid::Uuid;

use panelku_auth::rbac::authenticate_jwt_user;
use panelku_auth::AuthUser;
use panelku_core::ProcessRunner;

struct PtyRecorder {
    started_at: Instant,
    cast_file: Mutex<Option<std::fs::File>>,
    event_count: Mutex<i64>,
    cmd_buf: Mutex<String>,
    commands: Mutex<Vec<Value>>,
    suppress_next_line: Mutex<bool>,
}

impl PtyRecorder {
    fn open(cast_path: &std::path::Path, cols: u16, rows: u16, username: &str) -> Self {
        let mut file_opt = None;
        if let Some(parent) = cast_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::File::create(cast_path) {
            let header = json!({
                "version": 2,
                "width": cols,
                "height": rows,
                "timestamp": chrono::Utc::now().timestamp(),
                "title": format!("PanelKu PTY - {username}"),
            });
            let _ = writeln!(f, "{header}");
            let _ = f.flush();
            file_opt = Some(f);
        }
        Self {
            started_at: Instant::now(),
            cast_file: Mutex::new(file_opt),
            event_count: Mutex::new(0),
            cmd_buf: Mutex::new(String::new()),
            commands: Mutex::new(Vec::new()),
            suppress_next_line: Mutex::new(false),
        }
    }

    fn record_output(&self, text: &str) {
        let low = text.to_ascii_lowercase();
        if low.contains("password:") || low.contains("passphrase") {
            if let Ok(mut s) = self.suppress_next_line.lock() {
                *s = true;
            }
        }
        let elapsed = self.started_at.elapsed().as_secs_f64();
        let line = json!([elapsed, "o", text]);
        if let Ok(mut guard) = self.cast_file.lock() {
            if let Some(ref mut f) = *guard {
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
            }
        }
        if let Ok(mut cnt) = self.event_count.lock() {
            *cnt += 1;
        }
    }

    fn record_input(&self, data: &str) {
        let elapsed = self.started_at.elapsed().as_secs_f64();
        let Ok(mut buf) = self.cmd_buf.lock() else {
            return;
        };
        for ch in data.chars() {
            if ch == '\r' || ch == '\n' {
                let cmd = buf.trim().to_string();
                buf.clear();
                let mut suppress = self.suppress_next_line.lock().unwrap_or_else(|e| e.into_inner());
                if *suppress {
                    *suppress = false;
                    continue;
                }
                if !cmd.is_empty() {
                    if let Ok(mut cmds) = self.commands.lock() {
                        if cmds.len() < 200 {
                            let clipped: String = cmd.chars().take(180).collect();
                            cmds.push(json!({ "t": (elapsed * 100.0).round() / 100.0, "cmd": clipped }));
                        }
                    }
                }
            } else if ch == '\u{0008}' || ch == '\u{007f}' {
                buf.pop();
            } else if !ch.is_control() && buf.len() < 256 {
                buf.push(ch);
            }
        }
    }

    fn finish_metadata(&self) -> (i64, i64, String) {
        let dur_ms = self.started_at.elapsed().as_millis() as i64;
        let evs = self.event_count.lock().map(|g| *g).unwrap_or(0);
        let cmds = self
            .commands
            .lock()
            .map(|g| serde_json::to_string(&*g).unwrap_or_else(|_| "[]".into()))
            .unwrap_or_else(|_| "[]".into());
        (dur_ms, evs, cmds)
    }
}

struct PtySessionHandle {
    owner_user_id: String,
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    active_socket: Mutex<Option<SocketRef>>,
    output_buffer: Mutex<Vec<u8>>,
    total_offset: Mutex<usize>,
    exited: Mutex<Option<u32>>,
    recorder: Arc<PtyRecorder>,
}

const MAX_TERMINAL_SCROLLBACK_BYTES: usize = 128 * 1024;

fn extract_token(socket: &SocketRef, auth: Option<&Value>) -> Option<String> {
    if let Some(t) = auth
        .and_then(|v| v.get("token"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        return Some(t.to_string());
    }

    socket
        .req_parts()
        .headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::to_string)
}

async fn authenticate_socket(
    socket: &SocketRef,
    auth: Option<&Value>,
    db: &sqlx::SqlitePool,
    app_secret: &str,
) -> Option<AuthUser> {
    let token = extract_token(socket, auth)?;
    authenticate_jwt_user(db, app_secret, &token).await.ok()
}

fn sample_realtime_payload(
    sys: &mut System,
    nets: &mut sysinfo::Networks,
    disks_info: &mut sysinfo::Disks,
    refresh_disks: bool,
    dt: f64,
) -> Value {
    sys.refresh_cpu_all();
    sys.refresh_memory();
    nets.refresh(true);

    let cpu_rounded = (sys.global_cpu_usage() * 10.0).round() / 10.0;
    let total_mem = sys.total_memory();
    let used_mem = sys.used_memory();
    let mem_pct = if total_mem > 0 {
        (((used_mem as f64 / total_mem as f64) * 100.0) * 10.0).round() / 10.0
    } else {
        0.0
    };
    let load = System::load_average();

    if refresh_disks {
        disks_info.refresh(true);
    }
    let disks: Vec<Value> = disks_info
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
                "total": total,
                "used": used,
                "available": avail,
                "usedPercent": used_pct,
            })
        })
        .collect();

    let mut networks_list = Vec::new();
    let mut rx_sec_total = 0u64;
    let mut tx_sec_total = 0u64;
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    for (name, net) in nets.list() {
        let tr = net.total_received();
        let tt = net.total_transmitted();
        rx_bytes += tr;
        tx_bytes += tt;
        if name == "lo" {
            continue;
        }
        let rx_sec = ((net.received() as f64) / dt).round() as u64;
        let tx_sec = ((net.transmitted() as f64) / dt).round() as u64;
        rx_sec_total += rx_sec;
        tx_sec_total += tx_sec;
        let ip4 = net
            .ip_networks()
            .iter()
            .find(|ip| ip.addr.is_ipv4())
            .map(|ip| ip.addr.to_string())
            .unwrap_or_default();
        let is_up = !ip4.is_empty() || tr > 0 || tt > 0;
        networks_list.push(json!({
            "iface": name,
            "operstate": if is_up { "up" } else { "down" },
            "ip4": if ip4.is_empty() { "No IP".to_string() } else { ip4 },
            "mac": net.mac_address().to_string(),
            "rxSec": rx_sec,
            "txSec": tx_sec,
            "rx_sec": rx_sec,
            "tx_sec": tx_sec,
            "rxBytes": tr,
            "txBytes": tt,
        }));
    }

    let up = System::uptime();
    json!({
        "cpu": { "usage": cpu_rounded },
        "cpuUsage": cpu_rounded,
        "cpuPercent": cpu_rounded,
        "memory": { "total": total_mem, "used": used_mem, "percent": mem_pct },
        "ramTotal": total_mem,
        "ramUsed": used_mem,
        "ramPercent": mem_pct,
        "memUsed": used_mem,
        "memTotal": total_mem,
        "loadAvg": [load.one, load.five, load.fifteen],
        "uptime": up,
        "disks": disks,
        "networks": networks_list,
        "network": { "rxBytes": rx_bytes, "txBytes": tx_bytes, "rxSec": rx_sec_total, "txSec": tx_sec_total },
    })
}

pub fn init_socketio(
    processes: ProcessRunner,
    db: sqlx::SqlitePool,
    app_secret: String,
    storage_dir: PathBuf,
) -> SocketIoLayer {
    let (layer, io) = SocketIo::builder()
        .ping_interval(Duration::from_secs(10))
        .ping_timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(30))
        .build_layer();
    let pty_sessions: Arc<DashMap<String, Arc<PtySessionHandle>>> = Arc::new(DashMap::new());

    let secret_root = app_secret.clone();
    let db_root = db.clone();
    io.ns("/", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_root.clone();
        let db = db_root.clone();
        async move {
            if authenticate_socket(&socket, auth.as_ref(), &db, &secret)
                .await
                .is_none()
            {
                let _ = socket.disconnect();
                return;
            }
            tracing::debug!(id = %socket.id, "Socket.IO connected on /");
        }
    });

    let mon_clients = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mon_clients_ns = Arc::clone(&mon_clients);
    let secret_mon = app_secret.clone();
    let db_mon = db.clone();
    io.ns("/monitor", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_mon.clone();
        let db = db_mon.clone();
        let clients = Arc::clone(&mon_clients_ns);
        async move {
            if authenticate_socket(&socket, auth.as_ref(), &db, &secret)
                .await
                .is_none()
            {
                let _ = socket.disconnect();
                return;
            }
            clients.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let clients_disc = Arc::clone(&clients);
            socket.on_disconnect(move || {
                let _ = clients_disc.fetch_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |n| Some(n.saturating_sub(1)),
                );
            });
            socket.on("request:metrics", |socket: SocketRef| async move {
                let payload = tokio::task::spawn_blocking(|| {
                    let mut sys = System::new_with_specifics(
                        sysinfo::RefreshKind::nothing()
                            .with_cpu(sysinfo::CpuRefreshKind::everything())
                            .with_memory(sysinfo::MemoryRefreshKind::everything()),
                    );
                    let mut nets = sysinfo::Networks::new_with_refreshed_list();
                    let mut disks = sysinfo::Disks::new_with_refreshed_list();
                    std::thread::sleep(Duration::from_millis(200));
                    sample_realtime_payload(&mut sys, &mut nets, &mut disks, false, 0.2)
                })
                .await;
                if let Ok(p) = payload {
                    let _ = socket.emit("metrics", &p);
                }
            });
        }
    });

    let secret_term = app_secret.clone();
    let db_term = db.clone();
    let storage_term = storage_dir;
    let sessions_ns = Arc::clone(&pty_sessions);
    io.ns("/terminal", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_term.clone();
        let db = db_term.clone();
        let storage_for_ns = storage_term.clone();
        let sessions = Arc::clone(&sessions_ns);
        async move {
            let Some(auth_user) = authenticate_socket(&socket, auth.as_ref(), &db, &secret).await else {
                let _ = socket.disconnect();
                return;
            };
            if auth_user.require_permission("terminal", "execute").is_err() {
                let _ = socket.emit("terminal:error", &json!({ "message": "Forbidden: missing terminal:execute permission" }));
                let _ = socket.disconnect();
                return;
            }
            let owner_id = auth_user.id.clone();
            let owner_username = auth_user.username.clone();

            socket.on("terminal:ping", |socket: SocketRef| async move {
                let _ = socket.emit("terminal:pong", &json!({}));
            });

            let sessions_create = Arc::clone(&sessions);
            let owner_create = owner_id.clone();
            let username_create = owner_username.clone();
            let db_create = db.clone();
            let storage_create = storage_for_ns.clone();
            socket.on("terminal:create", move |socket: SocketRef, Data(payload): Data<Option<Value>>| {
                let sessions = Arc::clone(&sessions_create);
                let owner_user_id = owner_create.clone();
                let username = username_create.clone();
                let db_rec = db_create.clone();
                let storage_dir = storage_create.clone();
                async move {
                    let cols = payload
                        .as_ref()
                        .and_then(|v| v.get("cols"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(80)
                        .clamp(10, 500) as u16;
                    let rows = payload
                        .as_ref()
                        .and_then(|v| v.get("rows"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(24)
                        .clamp(5, 200) as u16;

                    let pty_system = native_pty_system();
                    let Ok(pair) = pty_system.openpty(PtySize {
                        rows,
                        cols,
                        pixel_width: 0,
                        pixel_height: 0,
                    }) else {
                        let _ = socket.emit("terminal:error", &json!({ "message": "Failed to open PTY" }));
                        return;
                    };

                    // Never spawn passwordless `su` to a client-supplied OS user, and avoid raw /bin/login
                    // which exits immediately in non-utmp systemd PTYs.
                    // Instead, drop privilege to `nobody` before invoking `su - <user>` so PAM always
                    // prompts for the OS user's password inside the terminal.
                    let mut cmd = if cfg!(windows) {
                        CommandBuilder::new("powershell.exe")
                    } else {
                        let env_user = std::env::var("PANELKU_TERMINAL_USER").ok();
                        let target_user = env_user
                            .as_deref()
                            .map(str::trim)
                            .filter(|u| {
                                !u.is_empty()
                                    && *u != "root"
                                    && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                            });
                        if let Some(os_user) = target_user {
                            let mut c = CommandBuilder::new("sh");
                            c.args([
                                "-c",
                                "if su --help 2>&1 | grep -q -- --pty; then exec su -P - \"$1\"; else exec su - \"$1\"; fi",
                                "_",
                                os_user,
                            ]);
                            c
                        } else {
                            let req_user = payload
                                .as_ref()
                                .and_then(|v| v.get("osUser"))
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|u| {
                                    !u.is_empty()
                                        && !u.eq_ignore_ascii_case("root")
                                        && u.len() <= 32
                                        && !u.starts_with('-')
                                        && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                                });
                            let mut c = CommandBuilder::new("su");
                            if let Some(u) = req_user {
                                c.args([
                                    "-s",
                                    "/bin/sh",
                                    "nobody",
                                    "-c",
                                    "if su --help 2>&1 | grep -q -- --pty; then exec su -P - \"$1\"; else exec su - \"$1\"; fi",
                                    "_",
                                    u,
                                ]);
                            } else {
                                c.args([
                                    "-s",
                                    "/bin/sh",
                                    "nobody",
                                    "-c",
                                    "printf 'PanelKu OS Login (non-root user)\\nUsername: '; read -r u; case \"$u\" in ''|root|*[!a-zA-Z0-9_-]*) echo 'Login root langsung dinonaktifkan. Masukkan username Linux non-root lalu gunakan sudo.'; exit 1;; esac; if su --help 2>&1 | grep -q -- --pty; then exec su -P - \"$u\"; else exec su - \"$u\"; fi",
                                ]);
                            }
                            c
                        }
                    };
                    cmd.env("TERM", "xterm-256color");
                    cmd.env("COLORTERM", "truecolor");

                    let Ok(mut child) = pair.slave.spawn_command(cmd) else {
                        let _ = socket.emit("terminal:error", &json!({ "message": "Failed to spawn shell" }));
                        return;
                    };
                    drop(pair.slave);

                    let Ok(mut reader) = pair.master.try_clone_reader() else {
                        return;
                    };
                    let Ok(writer) = pair.master.take_writer() else {
                        return;
                    };

                    let tab_id = payload
                        .as_ref()
                        .and_then(|v| v.get("tabId"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let session_id = Uuid::new_v4().to_string();
                    let cast_path = storage_dir.join("recordings").join(format!("{session_id}.cast"));
                    let recorder = Arc::new(PtyRecorder::open(&cast_path, cols, rows, &username));
                    let started_at_iso = chrono::Utc::now().to_rfc3339();
                    let cast_path_str = cast_path.to_string_lossy().into_owned();
                    let _ = sqlx::query(
                        "INSERT INTO bastion_sessions (id, user_id, username, session_type, cols, rows, cast_path, command_index, duration_ms, event_count, started_at)
                         VALUES (?1, ?2, ?3, 'web-pty', ?4, ?5, ?6, '[]', 0, 0, ?7)",
                    )
                    .bind(&session_id)
                    .bind(&owner_user_id)
                    .bind(&username)
                    .bind(cols as i64)
                    .bind(rows as i64)
                    .bind(&cast_path_str)
                    .bind(&started_at_iso)
                    .execute(&db_rec)
                    .await;

                    let handle = Arc::new(PtySessionHandle {
                        owner_user_id,
                        master: Mutex::new(pair.master),
                        writer: Mutex::new(writer),
                        active_socket: Mutex::new(Some(socket.clone())),
                        output_buffer: Mutex::new(Vec::with_capacity(8192)),
                        total_offset: Mutex::new(0),
                        exited: Mutex::new(None),
                        recorder: Arc::clone(&recorder),
                    });
                    sessions.insert(session_id.clone(), Arc::clone(&handle));

                    let _ = socket.emit("terminal:created", &json!({ "sessionId": session_id, "tabId": tab_id }));

                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
                    let (exit_tx, exit_rx) = tokio::sync::oneshot::channel::<u32>();
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = reader.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if tx.blocking_send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        let code = child.wait().map(|st| st.exit_code()).unwrap_or(0);
                        let _ = exit_tx.send(code);
                    });

                    let sid_out = session_id.clone();
                    let sessions_exit = Arc::clone(&sessions);
                    let handle_out = Arc::clone(&handle);
                    let db_exit = db_rec.clone();
                    tokio::spawn(async move {
                        while let Some(bytes) = rx.recv().await {
                            let new_offset = {
                                let mut buf_guard = handle_out.output_buffer.lock().unwrap_or_else(|e| e.into_inner());
                                buf_guard.extend_from_slice(&bytes);
                                if buf_guard.len() > MAX_TERMINAL_SCROLLBACK_BYTES {
                                    let excess = buf_guard.len() - MAX_TERMINAL_SCROLLBACK_BYTES;
                                    buf_guard.drain(0..excess);
                                }
                                let mut off_guard = handle_out.total_offset.lock().unwrap_or_else(|e| e.into_inner());
                                *off_guard += bytes.len();
                                *off_guard
                            };

                            let text = String::from_utf8_lossy(&bytes).into_owned();
                            handle_out.recorder.record_output(&text);

                            let target_sock = handle_out
                                .active_socket
                                .lock()
                                .ok()
                                .and_then(|g| g.clone());
                            if let Some(sock) = target_sock {
                                if sock
                                    .emit(
                                        "terminal:data",
                                        &json!({ "sessionId": sid_out, "data": text, "offset": new_offset }),
                                    )
                                    .is_err()
                                {
                                    // Clear stale socket so PTY continues running and buffering for re-attach
                                    if let Ok(mut g) = handle_out.active_socket.lock() {
                                        if g.as_ref().is_some_and(|cur| cur.id == sock.id) {
                                            *g = None;
                                        }
                                    }
                                }
                            }
                        }
                        let exit_code = exit_rx.await.unwrap_or(0);
                        let (dur_ms, evs, cmds_json) = handle_out.recorder.finish_metadata();
                        let ended_at = chrono::Utc::now().to_rfc3339();
                        let _ = sqlx::query(
                            "UPDATE bastion_sessions SET duration_ms = ?1, event_count = ?2, command_index = ?3, ended_at = ?4 WHERE id = ?5",
                        )
                        .bind(dur_ms)
                        .bind(evs)
                        .bind(&cmds_json)
                        .bind(&ended_at)
                        .bind(&sid_out)
                        .execute(&db_exit)
                        .await;
                        if let Ok(mut ex) = handle_out.exited.lock() {
                            *ex = Some(exit_code);
                        }
                        let target_sock = handle_out
                            .active_socket
                            .lock()
                            .ok()
                            .and_then(|g| g.clone());
                        if let Some(sock) = target_sock {
                            let _ = sock.emit(
                                "terminal:exit",
                                &json!({ "sessionId": sid_out, "exitCode": exit_code }),
                            );
                        }
                        sessions_exit.remove(&sid_out);
                    });
                }
            });

            let sessions_attach = Arc::clone(&sessions);
            let owner_attach = owner_id.clone();
            socket.on("terminal:attach", move |socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_attach);
                let owner_id = owner_attach.clone();
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(handle) = sessions.get(sid) {
                        if handle.owner_user_id == owner_id {
                            if let Ok(mut sock_guard) = handle.active_socket.lock() {
                                *sock_guard = Some(socket.clone());
                            }
                            if let (Some(cols), Some(rows)) = (
                                payload.get("cols").and_then(|v| v.as_u64()),
                                payload.get("rows").and_then(|v| v.as_u64()),
                            ) {
                                if let Ok(m) = handle.master.lock() {
                                    let _ = m.resize(PtySize {
                                        rows: rows.clamp(5, 200) as u16,
                                        cols: cols.clamp(10, 500) as u16,
                                        pixel_width: 0,
                                        pixel_height: 0,
                                    });
                                }
                            }
                            let last_offset = payload
                                .get("lastOffset")
                                .and_then(|v| v.as_u64())
                                .unwrap_or(0) as usize;
                            let (missed_output, current_offset) = {
                                let buf_guard = handle.output_buffer.lock().unwrap_or_else(|e| e.into_inner());
                                let off_guard = handle.total_offset.lock().unwrap_or_else(|e| e.into_inner());
                                let total = *off_guard;
                                let buf_start = total.saturating_sub(buf_guard.len());
                                let start_in_buf = last_offset.saturating_sub(buf_start).min(buf_guard.len());
                                let missed = String::from_utf8_lossy(&buf_guard[start_in_buf..]).into_owned();
                                (missed, total)
                            };
                            let _ = socket.emit(
                                "terminal:attached",
                                &json!({
                                    "sessionId": sid,
                                    "missedOutput": missed_output,
                                    "offset": current_offset,
                                }),
                            );
                            if let Some(code) = handle.exited.lock().ok().and_then(|g| *g) {
                                let _ = socket.emit(
                                    "terminal:exit",
                                    &json!({ "sessionId": sid, "exitCode": code }),
                                );
                            }
                        } else {
                            let _ = socket.emit("terminal:error", &json!({
                                "code": "FORBIDDEN",
                                "sessionId": sid,
                                "message": "Forbidden: session belongs to another user"
                            }));
                        }
                    } else {
                        let _ = socket.emit("terminal:error", &json!({
                            "code": "SESSION_NOT_FOUND",
                            "sessionId": sid,
                            "message": "Session not found"
                        }));
                    }
                }
            });

            let sessions_in = Arc::clone(&sessions);
            let owner_in = owner_id.clone();
            socket.on("terminal:input", move |_socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_in);
                let owner_id = owner_in.clone();
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    let data = payload.get("data").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(handle) = sessions.get(sid) {
                        if handle.owner_user_id == owner_id {
                            handle.recorder.record_input(data);
                            if let Ok(mut w) = handle.writer.lock() {
                                let _ = w.write_all(data.as_bytes());
                                let _ = w.flush();
                            }
                        }
                    }
                }
            });

            let sessions_resize = Arc::clone(&sessions);
            let owner_resize = owner_id.clone();
            socket.on("terminal:resize", move |_socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_resize);
                let owner_id = owner_resize.clone();
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    let cols = payload.get("cols").and_then(|v| v.as_u64()).unwrap_or(80).clamp(10, 500) as u16;
                    let rows = payload.get("rows").and_then(|v| v.as_u64()).unwrap_or(24).clamp(5, 200) as u16;
                    if let Some(handle) = sessions.get(sid) {
                        if handle.owner_user_id == owner_id {
                            if let Ok(m) = handle.master.lock() {
                                let _ = m.resize(PtySize {
                                    rows,
                                    cols,
                                    pixel_width: 0,
                                    pixel_height: 0,
                                });
                            }
                        }
                    }
                }
            });

            let sessions_kill = Arc::clone(&sessions);
            let owner_kill = owner_id.clone();
            socket.on("terminal:kill", move |_socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_kill);
                let owner_id = owner_kill.clone();
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    let is_owner = sessions
                        .get(sid)
                        .map(|h| h.owner_user_id == owner_id)
                        .unwrap_or(false);
                    if is_owner {
                        sessions.remove(sid);
                    }
                }
            });

            socket.on("terminal:ping", move |socket: SocketRef| async move {
                let _ = socket.emit("terminal:pong", &json!({}));
            });
        }
    });

    let secret_notif = app_secret.clone();
    let db_notif = db.clone();
    io.ns("/notifications", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_notif.clone();
        let db = db_notif.clone();
        async move {
            if authenticate_socket(&socket, auth.as_ref(), &db, &secret)
                .await
                .is_none()
            {
                let _ = socket.disconnect();
            }
        }
    });

    let secret_docker = app_secret;
    let db_docker = db;
    io.ns("/docker", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_docker.clone();
        let db = db_docker.clone();
        async move {
            if authenticate_socket(&socket, auth.as_ref(), &db, &secret)
                .await
                .is_none()
            {
                let _ = socket.disconnect();
            }
        }
    });

    // Bridge ProcessRunner events -> Socket.IO 'process:state' for LP.ProcessModal
    let io_proc = io.clone();
    let mut rx = processes.subscribe();
    tokio::spawn(async move {
        while let Ok(state) = rx.recv().await {
            let _ = io_proc.emit("process:state", &state).await;
        }
    });

    // Periodic live system telemetry -> '/monitor' namespace (paused when 0 clients connected)
    let io_mon = io;
    let mon_clients_loop = Arc::clone(&mon_clients);
    tokio::spawn(async move {
        let mut sys = System::new_with_specifics(
            sysinfo::RefreshKind::nothing()
                .with_cpu(sysinfo::CpuRefreshKind::everything())
                .with_memory(sysinfo::MemoryRefreshKind::everything()),
        );
        let mut nets = sysinfo::Networks::new_with_refreshed_list();
        let mut disks = sysinfo::Disks::new_with_refreshed_list();
        let mut last_tick = std::time::Instant::now();
        let mut tick_count: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            if mon_clients_loop.load(std::sync::atomic::Ordering::Relaxed) == 0 {
                last_tick = std::time::Instant::now();
                continue;
            }
            let dt = last_tick.elapsed().as_secs_f64().max(0.2);
            last_tick = std::time::Instant::now();
            let refresh_disks = tick_count.is_multiple_of(5);
            tick_count = tick_count.wrapping_add(1);
            let payload = sample_realtime_payload(&mut sys, &mut nets, &mut disks, refresh_disks, dt);
            if let Some(ns) = io_mon.of("/monitor") {
                let _ = ns.emit("metrics", &payload).await;
            }
            if let Some(ns) = io_mon.of("/monitor") {
                let _ = ns.emit("monitor:stats", &payload).await;
            }
        }
    });

    layer
}
