use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::Query;
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use panelku_auth::{verify_token, AuthUser};
use panelku_core::response::ok;
use panelku_core::AppError;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use serde::Deserialize;
use serde_json::json;
use std::io::{Read, Write};
use tokio::sync::mpsc;

use axum::extract::State;
use crate::router::OpsCtx;

#[derive(Deserialize)]
pub struct WsAuthQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
struct ResizeMsg {
    #[serde(rename = "type")]
    kind: String,
    cols: Option<u16>,
    rows: Option<u16>,
}

pub async fn list_sessions(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    Ok(ok(json!({ "active": true, "engine": "portable-pty", "sessions": [] }), "Terminal ready"))
}

pub async fn create_session(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "execute")?;
    let id = uuid::Uuid::new_v4().to_string();
    Ok(ok(json!({ "id": id, "status": "created" }), "Terminal session created"))
}

pub async fn delete_session(
    user: AuthUser,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "execute")?;
    Ok(ok(json!({ "id": id, "closed": true }), "Terminal session closed"))
}

pub async fn get_stats(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    Ok(ok(json!({ "activeSessions": 0, "recordings": 0 }), "Terminal stats retrieved"))
}

pub async fn list_recordings(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    Ok(ok(json!({ "recordings": [] }), "Terminal recordings retrieved"))
}

pub async fn get_recording(
    user: AuthUser,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    Err::<(), AppError>(AppError::NotFound(format!("Recording {id} not found")))
}

pub async fn copilot_stub(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    axum::Json(body): axum::Json<serde_json::Value>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "execute")?;
    let prompt = body["prompt"]
        .as_str()
        .or_else(|| body["command"].as_str())
        .or_else(|| body["query"].as_str())
        .unwrap_or("")
        .trim();
    if prompt.is_empty() {
        return Err(AppError::BadRequest("Prompt or command is required".into()));
    }
    let reply = panelku_core::ai::ask_user_ai(
        &ctx.db,
        &ctx.vault,
        &user.id,
        "You are a Linux terminal copilot. If asked to generate a command, return the exact safe shell command and a 1-line explanation. If asked to explain a command, explain clearly.",
        prompt,
    )
    .await?;
    Ok(ok(
        json!({ "suggestion": reply, "explanation": reply }),
        "Copilot response",
    ))
}

pub async fn terminal_ws(
    State(ctx): State<OpsCtx>,
    Query(q): Query<WsAuthQuery>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, AppError> {
    let token = q.token.ok_or_else(|| AppError::Unauthorized("WebSocket token required".into()))?;
    let claims = verify_token(&ctx.app_secret, &token)
        .map_err(|_| AppError::Unauthorized("Invalid WebSocket token".into()))?;
    if claims.token_type != "access" {
        return Err(AppError::Unauthorized("Invalid token type".into()));
    }

    Ok(ws.on_upgrade(handle_pty_socket))
}

async fn handle_pty_socket(socket: WebSocket) {
    let pty_system = native_pty_system();
    let Ok(pair) = pty_system.openpty(PtySize {
        rows: 24,
        cols: 80,
        pixel_width: 0,
        pixel_height: 0,
    }) else {
        return;
    };

    let mut cmd = if cfg!(windows) {
        CommandBuilder::new("powershell.exe")
    } else if let Ok(os_user) = std::env::var("PANELKU_TERMINAL_USER") {
        let u = os_user.trim();
        if !u.is_empty() && u != "root" && u.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            let mut c = CommandBuilder::new("su");
            c.args(["-", u]);
            c
        } else {
            CommandBuilder::new("/bin/login")
        }
    } else {
        CommandBuilder::new("/bin/login")
    };
    cmd.env("TERM", "xterm-256color");
    let Ok(mut child) = pair.slave.spawn_command(cmd) else {
        return;
    };
    drop(pair.slave);

    let Ok(mut reader) = pair.master.try_clone_reader() else {
        return;
    };
    let Ok(mut writer) = pair.master.take_writer() else {
        return;
    };

    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);

    // Blocking reader thread -> async channel
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let send_task = tokio::spawn(async move {
        while let Some(bytes) = out_rx.recv().await {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if ws_tx.send(Message::Text(text.into())).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(txt) => {
                if let Ok(resize) = serde_json::from_str::<ResizeMsg>(&txt) {
                    if resize.kind == "resize" {
                        let _ = pair.master.resize(PtySize {
                            rows: resize.rows.unwrap_or(24),
                            cols: resize.cols.unwrap_or(80),
                            pixel_width: 0,
                            pixel_height: 0,
                        });
                        continue;
                    }
                }
                let _ = writer.write_all(txt.as_bytes());
                let _ = writer.flush();
            }
            Message::Binary(bin) => {
                let _ = writer.write_all(&bin);
                let _ = writer.flush();
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    let _ = child.kill();
    send_task.abort();
}
