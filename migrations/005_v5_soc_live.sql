-- PanelKu v5.0 Fase 3: SOC & Blue Team Live Experience
-- SSH Bastion / Web PTY Session Replay (asciinema v2) & Visual Custom Sigma Rules

CREATE TABLE IF NOT EXISTS bastion_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    username TEXT NOT NULL,
    session_type TEXT NOT NULL DEFAULT 'web-pty',
    cols INTEGER NOT NULL DEFAULT 80,
    rows INTEGER NOT NULL DEFAULT 24,
    cast_path TEXT NOT NULL,
    command_index TEXT NOT NULL DEFAULT '[]',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    event_count INTEGER NOT NULL DEFAULT 0,
    started_at TEXT NOT NULL,
    ended_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_bastion_sessions_started ON bastion_sessions(started_at DESC);

CREATE TABLE IF NOT EXISTS custom_sigma_rules (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    log_source TEXT NOT NULL DEFAULT 'all',
    match_mode TEXT NOT NULL DEFAULT 'any',
    keywords_json TEXT NOT NULL DEFAULT '[]',
    pattern TEXT NOT NULL DEFAULT '',
    mitre_tactic TEXT NOT NULL DEFAULT '',
    mitre_technique TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_hit_at TEXT,
    created_by TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_custom_sigma_enabled ON custom_sigma_rules(enabled, created_at DESC);
