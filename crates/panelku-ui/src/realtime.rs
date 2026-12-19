use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use dashmap::DashMap;
use portable_pty::{native_pty_system, CommandBuilder, MasterPty, PtySize};
use serde_json::{json, Value};
use socketioxide::extract::{Data, SocketRef};
use socketioxide::layer::SocketIoLayer;
use socketioxide::SocketIo;
use sysinfo::System;
use tokio::sync::mpsc;
use uuid::Uuid;

use panelku_auth::jwt::verify_token;
use panelku_core::ProcessRunner;

struct PtySessionHandle {
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
}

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

fn validate_socket_jwt(socket: &SocketRef, auth: Option<&Value>, app_secret: &str) -> bool {
    let Some(token) = extract_token(socket, auth) else {
        return false;
    };
    verify_token(app_secret, &token)
        .map(|claims| claims.token_type == "access")
        .unwrap_or(false)
}

fn sample_realtime_payload(
    sys: &mut System,
    nets: &mut sysinfo::Networks,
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

    let disks_info = sysinfo::Disks::new_with_refreshed_list();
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

pub fn init_socketio(processes: ProcessRunner, app_secret: String) -> SocketIoLayer {
    let (layer, io) = SocketIo::new_layer();
    let pty_sessions: Arc<DashMap<String, Arc<PtySessionHandle>>> = Arc::new(DashMap::new());

    let secret_root = app_secret.clone();
    io.ns("/", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_root.clone();
        async move {
            if !validate_socket_jwt(&socket, auth.as_ref(), &secret) {
                let _ = socket.disconnect();
                return;
            }
            tracing::debug!(id = %socket.id, "Socket.IO connected on /");
        }
    });

    let secret_mon = app_secret.clone();
    io.ns("/monitor", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_mon.clone();
        async move {
            if !validate_socket_jwt(&socket, auth.as_ref(), &secret) {
                let _ = socket.disconnect();
                return;
            }
            socket.on("request:metrics", |socket: SocketRef| async move {
                let payload = tokio::task::spawn_blocking(|| {
                    let mut sys = System::new_all();
                    let mut nets = sysinfo::Networks::new_with_refreshed_list();
                    std::thread::sleep(Duration::from_millis(200));
                    sample_realtime_payload(&mut sys, &mut nets, 0.2)
                })
                .await;
                if let Ok(p) = payload {
                    let _ = socket.emit("metrics", &p);
                }
            });
        }
    });

    let secret_term = app_secret.clone();
    let sessions_ns = Arc::clone(&pty_sessions);
    io.ns("/terminal", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_term.clone();
        let sessions = Arc::clone(&sessions_ns);
        async move {
            if !validate_socket_jwt(&socket, auth.as_ref(), &secret) {
                let _ = socket.disconnect();
                return;
            }

            socket.on("terminal:ping", |socket: SocketRef| async move {
                let _ = socket.emit("terminal:pong", &json!({}));
            });

            let sessions_create = Arc::clone(&sessions);
            socket.on("terminal:create", move |socket: SocketRef, Data(payload): Data<Option<Value>>| {
                let sessions = Arc::clone(&sessions_create);
                async move {
                    let cols = payload
                        .as_ref()
                        .and_then(|v| v.get("cols"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(80) as u16;
                    let rows = payload
                        .as_ref()
                        .and_then(|v| v.get("rows"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(24) as u16;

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

                    let mut cmd = if cfg!(windows) {
                        CommandBuilder::new("powershell.exe")
                    } else {
                        let req_user = payload
                            .as_ref()
                            .and_then(|v| v.get("osUser"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|u| !u.is_empty() && *u != "root" && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'));
                        let env_user = std::env::var("PANELKU_TERMINAL_USER").ok();
                        let target_user = req_user.or_else(|| {
                            env_user
                                .as_deref()
                                .map(str::trim)
                                .filter(|u| !u.is_empty() && *u != "root")
                        });
                        if let Some(os_user) = target_user {
                            let mut c = CommandBuilder::new("su");
                            c.args(["-", os_user]);
                            c
                        } else {
                            // Never auto-login as root; require OS login prompt
                            CommandBuilder::new("/bin/login")
                        }
                    };
                    cmd.env("TERM", "xterm-256color");
                    cmd.env("COLORTERM", "truecolor");
                    if let Some(cwd) = payload
                        .as_ref()
                        .and_then(|v| v.get("cwd"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        cmd.cwd(cwd);
                    }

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

                    let session_id = Uuid::new_v4().to_string();
                    let handle = Arc::new(PtySessionHandle {
                        master: Mutex::new(pair.master),
                        writer: Mutex::new(writer),
                    });
                    sessions.insert(session_id.clone(), handle);

                    let _ = socket.emit("terminal:created", &json!({ "sessionId": session_id }));

                    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(64);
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
                        let _ = child.wait();
                    });

                    let sid_out = session_id.clone();
                    let sock_out = socket.clone();
                    let sessions_exit = Arc::clone(&sessions);
                    tokio::spawn(async move {
                        while let Some(bytes) = rx.recv().await {
                            let text = String::from_utf8_lossy(&bytes).into_owned();
                            if sock_out
                                .emit("terminal:data", &json!({ "sessionId": sid_out, "data": text }))
                                .is_err()
                            {
                                break;
                            }
                        }
                        sessions_exit.remove(&sid_out);
                        let _ = sock_out.emit("terminal:exit", &json!({ "sessionId": sid_out }));
                    });
                }
            });

            let sessions_attach = Arc::clone(&sessions);
            socket.on("terminal:attach", move |socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_attach);
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    if sessions.contains_key(sid) {
                        let _ = socket.emit("terminal:attached", &json!({ "sessionId": sid }));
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
            socket.on("terminal:input", move |_socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_in);
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    let data = payload.get("data").and_then(|v| v.as_str()).unwrap_or("");
                    if let Some(handle) = sessions.get(sid) {
                        if let Ok(mut w) = handle.writer.lock() {
                            let _ = w.write_all(data.as_bytes());
                            let _ = w.flush();
                        }
                    }
                }
            });

            let sessions_resize = Arc::clone(&sessions);
            socket.on("terminal:resize", move |_socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_resize);
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    let cols = payload.get("cols").and_then(|v| v.as_u64()).unwrap_or(80) as u16;
                    let rows = payload.get("rows").and_then(|v| v.as_u64()).unwrap_or(24) as u16;
                    if let Some(handle) = sessions.get(sid) {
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
            });

            let sessions_kill = Arc::clone(&sessions);
            socket.on("terminal:kill", move |_socket: SocketRef, Data(payload): Data<Value>| {
                let sessions = Arc::clone(&sessions_kill);
                async move {
                    let sid = payload.get("sessionId").and_then(|v| v.as_str()).unwrap_or("");
                    sessions.remove(sid);
                }
            });

            socket.on("terminal:ping", move |socket: SocketRef| async move {
                let _ = socket.emit("terminal:pong", &json!({}));
            });
        }
    });

    let secret_notif = app_secret.clone();
    io.ns("/notifications", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_notif.clone();
        async move {
            if !validate_socket_jwt(&socket, auth.as_ref(), &secret) {
                let _ = socket.disconnect();
            }
        }
    });

    let secret_docker = app_secret;
    io.ns("/docker", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_docker.clone();
        async move {
            if !validate_socket_jwt(&socket, auth.as_ref(), &secret) {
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

    // Periodic live system telemetry -> '/monitor' namespace
    let io_mon = io;
    tokio::spawn(async move {
        let mut sys = System::new_all();
        let mut nets = sysinfo::Networks::new_with_refreshed_list();
        let mut last_tick = std::time::Instant::now();
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let dt = last_tick.elapsed().as_secs_f64().max(0.2);
            last_tick = std::time::Instant::now();
            let payload = sample_realtime_payload(&mut sys, &mut nets, dt);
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
