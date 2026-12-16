use std::time::Duration;

use serde_json::{json, Value};
use socketioxide::extract::{Data, SocketRef};
use socketioxide::layer::SocketIoLayer;
use socketioxide::SocketIo;
use sysinfo::System;

use panelku_auth::jwt::verify_token;
use panelku_core::ProcessRunner;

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

pub fn init_socketio(processes: ProcessRunner, app_secret: String) -> SocketIoLayer {
    let (layer, io) = SocketIo::new_layer();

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
            }
        }
    });

    let secret_term = app_secret.clone();
    io.ns("/terminal", move |socket: SocketRef, Data(auth): Data<Option<Value>>| {
        let secret = secret_term.clone();
        async move {
            if !validate_socket_jwt(&socket, auth.as_ref(), &secret) {
                let _ = socket.disconnect();
            }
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
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            sys.refresh_cpu_all();
            sys.refresh_memory();
            let payload = json!({
                "cpuUsage": sys.global_cpu_usage(),
                "memUsed": sys.used_memory(),
                "memTotal": sys.total_memory(),
                "uptime": System::uptime(),
            });
            if let Some(ns) = io_mon.of("/monitor") {
                let _ = ns.emit("monitor:stats", &payload).await;
            }
        }
    });

    layer
}
