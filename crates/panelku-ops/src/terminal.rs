use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::Query;
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use panelku_auth::AuthUser;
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
    pub ticket: Option<String>,
}

static WS_TICKETS: std::sync::OnceLock<
    std::sync::Mutex<std::collections::HashMap<String, (String, String, std::time::Instant)>>,
> = std::sync::OnceLock::new();

fn ws_ticket_store(
) -> &'static std::sync::Mutex<std::collections::HashMap<String, (String, String, std::time::Instant)>>
{
    WS_TICKETS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Issue a single-use, 30-second WebSocket ticket authenticated via JWT or `X-API-Key`
/// so mobile/CLI clients never pass long-lived API keys in WebSocket query strings.
pub async fn issue_ws_ticket(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "execute")?;
    let ticket = format!("wst_{}", uuid::Uuid::new_v4().simple());
    if let Ok(mut map) = ws_ticket_store().lock() {
        let ttl = std::time::Duration::from_secs(30);
        map.retain(|_, (_, _, ts)| ts.elapsed() < ttl);
        map.insert(
            ticket.clone(),
            (user.id.clone(), user.username.clone(), std::time::Instant::now()),
        );
    }
    Ok(ok(
        json!({ "ticket": ticket, "expiresInSeconds": 30 }),
        "WebSocket ticket issued",
    ))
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

pub async fn get_stats(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'terminal_recordings_index'")
            .fetch_optional(&ctx.db)
            .await?;
    let count = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Vec<serde_json::Value>>(&s).ok())
        .map(|v| v.len())
        .unwrap_or(0);
    Ok(ok(json!({ "activeSessions": 0, "recordings": count }), "Terminal stats retrieved"))
}

pub async fn list_recordings(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'terminal_recordings_index'")
            .fetch_optional(&ctx.db)
            .await?;
    let recordings: Vec<serde_json::Value> = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    Ok(ok(json!({ "recordings": recordings }), "Terminal recordings retrieved"))
}

pub async fn get_recording(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    let clean = id.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(AppError::BadRequest("Invalid recording id".into()));
    }
    let path = ctx.storage_dir.join("recordings").join(format!("{clean}.cast.enc"));
    let enc = tokio::fs::read_to_string(&path)
        .await
        .map_err(|_| AppError::NotFound(format!("Recording {clean} not found")))?;
    let cast = ctx.vault.decrypt(enc.trim())?;
    Ok(ok(
        json!({ "id": clean, "format": "asciicast-v2", "cast": cast }),
        "Terminal recording retrieved",
    ))
}

pub async fn copilot_assist(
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
    let (user_id, username) = if let Some(ticket) =
        q.ticket.as_deref().map(str::trim).filter(|s| !s.is_empty())
    {
        let mut map = ws_ticket_store()
            .lock()
            .map_err(|_| AppError::Internal("Ticket store unavailable".into()))?;
        let ttl = std::time::Duration::from_secs(30);
        map.retain(|_, (_, _, ts)| ts.elapsed() < ttl);
        let (uid, uname, _) = map
            .remove(ticket)
            .ok_or_else(|| AppError::Unauthorized("Invalid or expired WebSocket ticket".into()))?;
        (uid, uname)
    } else {
        let token = q
            .token
            .ok_or_else(|| AppError::Unauthorized("WebSocket token or ticket required".into()))?;
        let auth_user =
            panelku_auth::rbac::authenticate_jwt_user(&ctx.db, &ctx.app_secret, &token).await?;
        auth_user.require_permission("terminal", "execute")?;
        (auth_user.id, auth_user.username)
    };

    Ok(ws.on_upgrade(move |socket| handle_pty_socket(socket, ctx, user_id, username)))
}

async fn handle_pty_socket(
    socket: WebSocket,
    ctx: OpsCtx,
    user_id: String,
    username: String,
) {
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
            let mut c = CommandBuilder::new("sh");
            c.args([
                "-c",
                "if su --help 2>&1 | grep -q -- --pty; then exec su -P - \"$1\"; else exec su - \"$1\"; fi",
                "_",
                u,
            ]);
            c
        } else {
            let mut c = CommandBuilder::new("su");
            c.args([
                "-s",
                "/bin/sh",
                "nobody",
                "-c",
                "printf 'PanelKu OS Login (non-root user)\\nUsername: '; read -r u; case \"$u\" in ''|root|*[!a-zA-Z0-9_-]*) echo 'Login root langsung dinonaktifkan. Masukkan username Linux non-root lalu gunakan sudo.'; exit 1;; esac; if su --help 2>&1 | grep -q -- --pty; then exec su -P - \"$u\"; else exec su - \"$u\"; fi",
            ]);
            c
        }
    } else {
        let mut c = CommandBuilder::new("su");
        c.args([
            "-s",
            "/bin/sh",
            "nobody",
            "-c",
            "printf 'PanelKu OS Login (non-root user)\\nUsername: '; read -r u; case \"$u\" in ''|root|*[!a-zA-Z0-9_-]*) echo 'Login root langsung dinonaktifkan. Masukkan username Linux non-root lalu gunakan sudo.'; exit 1;; esac; if su --help 2>&1 | grep -q -- --pty; then exec su -P - \"$u\"; else exec su - \"$u\"; fi",
        ]);
        c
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

    let session_id = uuid::Uuid::new_v4().to_string();
    let started_instant = std::time::Instant::now();
    let started_iso = chrono::Utc::now().to_rfc3339();
    let header_line = format!(
        "{{\"version\":2,\"width\":80,\"height\":24,\"timestamp\":{},\"title\":\"PanelKu Bastion ({})\"}}\n",
        chrono::Utc::now().timestamp(),
        username.replace(['"', '\\'], "")
    );
    let cast_buf = std::sync::Arc::new(std::sync::Mutex::new(header_line));
    let cast_buf_writer = std::sync::Arc::clone(&cast_buf);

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
            let elapsed = started_instant.elapsed().as_secs_f64();
            if let Ok(mut guard) = cast_buf_writer.lock() {
                if guard.len() < 2 * 1024 * 1024 {
                    if let Ok(line_json) = serde_json::to_string(&json!([elapsed, "o", text])) {
                        guard.push_str(&line_json);
                        guard.push('\n');
                    }
                }
            }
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

    let cast_content = cast_buf
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    if cast_content.lines().count() > 1 {
        let rec_dir = ctx.storage_dir.join("recordings");
        if tokio::fs::create_dir_all(&rec_dir).await.is_ok() {
            if let Ok(encrypted) = ctx.vault.encrypt(&cast_content) {
                let rec_path = rec_dir.join(format!("{session_id}.cast.enc"));
                if tokio::fs::write(&rec_path, encrypted.as_bytes()).await.is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &rec_path,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                    let duration_secs = started_instant.elapsed().as_secs();
                    let row: Option<(Option<String>,)> = sqlx::query_as(
                        "SELECT value FROM settings WHERE key = 'terminal_recordings_index'",
                    )
                    .fetch_optional(&ctx.db)
                    .await
                    .ok()
                    .flatten();
                    let mut index: Vec<serde_json::Value> = row
                        .and_then(|(v,)| v)
                        .and_then(|s| serde_json::from_str(&s).ok())
                        .unwrap_or_default();
                    index.insert(
                        0,
                        json!({
                            "id": session_id,
                            "userId": user_id,
                            "username": username,
                            "startedAt": started_iso,
                            "durationSecs": duration_secs,
                            "sizeBytes": cast_content.len(),
                            "format": "asciicast-v2",
                            "encrypted": true,
                        }),
                    );
                    index.truncate(100);
                    let now = chrono::Utc::now().to_rfc3339();
                    let _ = sqlx::query(
                        "INSERT INTO settings (id, key, value, type, group_name, created_at, updated_at)
                         VALUES (?1, 'terminal_recordings_index', ?2, 'json', 'terminal', ?3, ?3)
                         ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    )
                    .bind(uuid::Uuid::new_v4().to_string())
                    .bind(serde_json::to_string(&index).unwrap_or_else(|_| "[]".into()))
                    .bind(&now)
                    .execute(&ctx.db)
                    .await;
                }
            }
        }
    }
}
