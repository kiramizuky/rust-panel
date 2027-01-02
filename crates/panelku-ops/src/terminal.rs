use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use futures_util::{SinkExt, StreamExt};
use panelku_auth::AuthUser;
use panelku_core::response::ok;
use panelku_core::AppError;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use serde::Deserialize;
use serde_json::json;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;

use crate::router::OpsCtx;

const MAX_SCROLLBACK_BYTES: usize = 128 * 1024;
const DETACHED_SESSION_TTL: Duration = Duration::from_secs(30 * 60);
const EXITED_SESSION_TTL: Duration = Duration::from_secs(120);
const WS_PING_INTERVAL: Duration = Duration::from_secs(20);

#[derive(Deserialize)]
pub struct WsAuthQuery {
    pub token: Option<String>,
    pub ticket: Option<String>,
    #[serde(rename = "sessionId")]
    pub session_id: Option<String>,
}

#[derive(Deserialize)]
struct ControlMsg {
    #[serde(rename = "type")]
    kind: String,
    cols: Option<u16>,
    rows: Option<u16>,
}

struct PersistentPtySession {
    id: String,
    owner_user_id: String,
    username: String,
    started_instant: Instant,
    started_iso: String,
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    scrollback: Mutex<VecDeque<u8>>,
    cast_buf: Arc<Mutex<String>>,
    tx: broadcast::Sender<Vec<u8>>,
    detached_at: Mutex<Option<Instant>>,
    exited: AtomicBool,
    exited_at: Mutex<Option<Instant>>,
}

static WS_TICKETS: OnceLock<Mutex<HashMap<String, (String, String, Instant)>>> = OnceLock::new();
static PERSISTENT_PTY_SESSIONS: OnceLock<Mutex<HashMap<String, Arc<PersistentPtySession>>>> =
    OnceLock::new();

fn ws_ticket_store() -> &'static Mutex<HashMap<String, (String, String, Instant)>> {
    WS_TICKETS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn session_store() -> &'static Mutex<HashMap<String, Arc<PersistentPtySession>>> {
    PERSISTENT_PTY_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn sanitize_session_id(raw: Option<&str>) -> String {
    if let Some(s) = raw.map(str::trim) {
        if (8..=64).contains(&s.len())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return s.to_string();
        }
    }
    uuid::Uuid::new_v4().to_string()
}

fn cleanup_expired_sessions() {
    let expired: Vec<Arc<PersistentPtySession>> = {
        let Ok(mut map) = session_store().lock() else {
            return;
        };
        let mut to_remove = Vec::new();
        for (id, sess) in map.iter() {
            let is_exited = sess.exited.load(Ordering::Relaxed);
            if is_exited {
                let expired_exit = sess
                    .exited_at
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .map(|t| t.elapsed() > EXITED_SESSION_TTL)
                    .unwrap_or(false);
                if expired_exit {
                    to_remove.push(id.clone());
                }
            } else {
                let expired_detached = sess
                    .detached_at
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .map(|t| t.elapsed() > DETACHED_SESSION_TTL)
                    .unwrap_or(false);
                if expired_detached {
                    to_remove.push(id.clone());
                }
            }
        }
        to_remove
            .into_iter()
            .filter_map(|id| map.remove(&id))
            .collect()
    };

    for sess in expired {
        sess.exited.store(true, Ordering::Relaxed);
        if let Ok(mut child) = sess.child.lock() {
            let _ = child.kill();
        }
    }
}

async fn save_recording(
    ctx: &OpsCtx,
    session_id: &str,
    user_id: &str,
    username: &str,
    started_iso: &str,
    duration_secs: u64,
    cast_content: &str,
) {
    if cast_content.lines().count() <= 1 {
        return;
    }
    let rec_dir = ctx.storage_dir.join("recordings");
    if tokio::fs::create_dir_all(&rec_dir).await.is_ok() {
        if let Ok(encrypted) = ctx.vault.encrypt(cast_content) {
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

/// Issue a single-use, 30-second WebSocket ticket authenticated via JWT or `X-API-Key`
/// so mobile/CLI clients never pass long-lived API keys in WebSocket query strings.
pub async fn issue_ws_ticket(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "execute")?;
    let ticket = format!("wst_{}", uuid::Uuid::new_v4().simple());
    if let Ok(mut map) = ws_ticket_store().lock() {
        let ttl = Duration::from_secs(30);
        map.retain(|_, (_, _, ts)| ts.elapsed() < ttl);
        map.insert(
            ticket.clone(),
            (user.id.clone(), user.username.clone(), Instant::now()),
        );
    }
    Ok(ok(
        json!({ "ticket": ticket, "expiresInSeconds": 30 }),
        "WebSocket ticket issued",
    ))
}

pub async fn list_sessions(user: AuthUser) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    cleanup_expired_sessions();
    let sessions: Vec<serde_json::Value> = session_store()
        .lock()
        .map(|map| {
            map.values()
                .filter(|s| s.owner_user_id == user.id && !s.exited.load(Ordering::Relaxed))
                .map(|s| {
                    let detached = s.detached_at.lock().ok().and_then(|g| *g).is_some();
                    json!({
                        "id": s.id,
                        "username": s.username,
                        "startedAt": s.started_iso,
                        "uptimeSecs": s.started_instant.elapsed().as_secs(),
                        "detached": detached,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(ok(
        json!({ "active": true, "engine": "portable-pty", "sessions": sessions }),
        "Terminal ready",
    ))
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
    let removed = session_store().lock().ok().and_then(|mut map| {
        if let Some(sess) = map.get(&id) {
            if sess.owner_user_id == user.id {
                return map.remove(&id);
            }
        }
        None
    });
    if let Some(sess) = removed {
        sess.exited.store(true, Ordering::Relaxed);
        if let Ok(mut child) = sess.child.lock() {
            let _ = child.kill();
        }
    }
    Ok(ok(json!({ "id": id, "closed": true }), "Terminal session closed"))
}

pub async fn get_stats(
    user: AuthUser,
    State(ctx): State<OpsCtx>,
) -> Result<impl IntoResponse, AppError> {
    user.require_permission("terminal", "read")?;
    cleanup_expired_sessions();
    let active_sessions = session_store()
        .lock()
        .map(|map| {
            map.values()
                .filter(|s| s.owner_user_id == user.id && !s.exited.load(Ordering::Relaxed))
                .count()
        })
        .unwrap_or(0);
    let row: Option<(Option<String>,)> =
        sqlx::query_as("SELECT value FROM settings WHERE key = 'terminal_recordings_index'")
            .fetch_optional(&ctx.db)
            .await?;
    let count = row
        .and_then(|(v,)| v)
        .and_then(|s| serde_json::from_str::<Vec<serde_json::Value>>(&s).ok())
        .map(|v| v.len())
        .unwrap_or(0);
    Ok(ok(
        json!({ "activeSessions": active_sessions, "recordings": count }),
        "Terminal stats retrieved",
    ))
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
        let ttl = Duration::from_secs(30);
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

    let requested_session_id = sanitize_session_id(q.session_id.as_deref());
    Ok(ws.on_upgrade(move |socket| {
        handle_pty_socket(socket, ctx, user_id, username, requested_session_id)
    }))
}

fn spawn_persistent_pty(
    ctx: OpsCtx,
    session_id: String,
    user_id: String,
    username: String,
) -> Option<Arc<PersistentPtySession>> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: 32,
            cols: 90,
            pixel_width: 0,
            pixel_height: 0,
        })
        .ok()?;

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

    let child = pair.slave.spawn_command(cmd).ok()?;
    drop(pair.slave);

    let mut reader = pair.master.try_clone_reader().ok()?;
    let writer = pair.master.take_writer().ok()?;

    let started_instant = Instant::now();
    let started_iso = chrono::Utc::now().to_rfc3339();
    let header_line = format!(
        "{{\"version\":2,\"width\":90,\"height\":32,\"timestamp\":{},\"title\":\"PanelKu Bastion ({})\"}}\n",
        chrono::Utc::now().timestamp(),
        username.replace(['"', '\\'], "")
    );
    let cast_buf = Arc::new(Mutex::new(header_line));
    let (tx, _) = broadcast::channel::<Vec<u8>>(128);

    let session = Arc::new(PersistentPtySession {
        id: session_id.clone(),
        owner_user_id: user_id.clone(),
        username: username.clone(),
        started_instant,
        started_iso: started_iso.clone(),
        master: Mutex::new(pair.master),
        writer: Mutex::new(writer),
        child: Mutex::new(child),
        scrollback: Mutex::new(VecDeque::with_capacity(MAX_SCROLLBACK_BYTES)),
        cast_buf: Arc::clone(&cast_buf),
        tx,
        detached_at: Mutex::new(None),
        exited: AtomicBool::new(false),
        exited_at: Mutex::new(None),
    });

    if let Ok(mut map) = session_store().lock() {
        map.insert(session_id.clone(), Arc::clone(&session));
    }

    let sess_reader = Arc::clone(&session);
    let handle = tokio::runtime::Handle::current();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = reader.read(&mut buf) {
            if n == 0 {
                break;
            }
            let chunk = buf[..n].to_vec();
            if let Ok(mut sb) = sess_reader.scrollback.lock() {
                for b in &chunk {
                    sb.push_back(*b);
                }
                while sb.len() > MAX_SCROLLBACK_BYTES {
                    sb.pop_front();
                }
            }
            let elapsed = sess_reader.started_instant.elapsed().as_secs_f64();
            if let Ok(mut guard) = sess_reader.cast_buf.lock() {
                if guard.len() < 2 * 1024 * 1024 {
                    let text = String::from_utf8_lossy(&chunk);
                    if let Ok(line_json) = serde_json::to_string(&json!([elapsed, "o", text])) {
                        guard.push_str(&line_json);
                        guard.push('\n');
                    }
                }
            }
            let _ = sess_reader.tx.send(chunk);
        }

        sess_reader.exited.store(true, Ordering::Relaxed);
        if let Ok(mut ea) = sess_reader.exited_at.lock() {
            *ea = Some(Instant::now());
        }
        let duration_secs = sess_reader.started_instant.elapsed().as_secs();
        let cast_content = sess_reader
            .cast_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        if let Ok(mut map) = session_store().lock() {
            map.remove(&session_id);
        }
        handle.spawn(async move {
            save_recording(
                &ctx,
                &session_id,
                &user_id,
                &username,
                &started_iso,
                duration_secs,
                &cast_content,
            )
            .await;
        });
    });

    Some(session)
}

async fn handle_pty_socket(
    socket: WebSocket,
    ctx: OpsCtx,
    user_id: String,
    username: String,
    session_id: String,
) {
    cleanup_expired_sessions();

    // Try reattaching to an existing live session owned by this user.
    let existing: Option<Arc<PersistentPtySession>> = session_store().lock().ok().and_then(|map| {
        map.get(&session_id)
            .filter(|s| s.owner_user_id == user_id && !s.exited.load(Ordering::Relaxed))
            .cloned()
    });

    let (session, is_resume) = if let Some(sess) = existing {
        if let Ok(mut d) = sess.detached_at.lock() {
            *d = None;
        }
        (sess, true)
    } else {
        let Some(sess) = spawn_persistent_pty(ctx, session_id.clone(), user_id, username) else {
            return;
        };
        (sess, false)
    };

    let mut rx = session.tx.subscribe();
    let replay_text = if is_resume {
        session.scrollback.lock().ok().and_then(|sb| {
            if sb.is_empty() {
                None
            } else {
                let bytes: Vec<u8> = sb.iter().copied().collect();
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
        })
    } else {
        None
    };

    let (mut ws_tx, mut ws_rx) = socket.split();

    if let Some(text) = replay_text {
        if ws_tx.send(Message::Text(text.into())).await.is_err() {
            if let Ok(mut d) = session.detached_at.lock() {
                *d = Some(Instant::now());
            }
            return;
        }
    }

    let send_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
        ping_interval.tick().await;
        loop {
            tokio::select! {
                _ = ping_interval.tick() => {
                    if ws_tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
                msg = rx.recv() => {
                    match msg {
                        Ok(bytes) => {
                            let text = String::from_utf8_lossy(&bytes).into_owned();
                            if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    let mut explicit_terminate = false;
    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(txt) => {
                if let Ok(ctrl) = serde_json::from_str::<ControlMsg>(&txt) {
                    if ctrl.kind == "resize" {
                        if let Ok(master) = session.master.lock() {
                            let _ = master.resize(PtySize {
                                rows: ctrl.rows.unwrap_or(32),
                                cols: ctrl.cols.unwrap_or(90),
                                pixel_width: 0,
                                pixel_height: 0,
                            });
                        }
                        continue;
                    }
                    if ctrl.kind == "terminate" {
                        explicit_terminate = true;
                        break;
                    }
                }
                if let Ok(mut writer) = session.writer.lock() {
                    let _ = writer.write_all(txt.as_bytes());
                    let _ = writer.flush();
                }
            }
            Message::Binary(bin) => {
                if let Ok(mut writer) = session.writer.lock() {
                    let _ = writer.write_all(&bin);
                    let _ = writer.flush();
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    send_task.abort();

    if explicit_terminate {
        session.exited.store(true, Ordering::Relaxed);
        if let Ok(mut map) = session_store().lock() {
            map.remove(&session.id);
        }
        if let Ok(mut child) = session.child.lock() {
            let _ = child.kill();
        }
    } else if !session.exited.load(Ordering::Relaxed) {
        // Keep the PTY alive across screen-off / Doze / brief network drops!
        if let Ok(mut d) = session.detached_at.lock() {
            *d = Some(Instant::now());
        }
    }
}
