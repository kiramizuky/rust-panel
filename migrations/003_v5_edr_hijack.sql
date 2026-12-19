-- PanelKu v5: Anti-Ransomware Real-Time EDR (V3) & Anti-Hijacking Zero-Trust (V4)

CREATE TABLE IF NOT EXISTS edr_canaries (
    id TEXT PRIMARY KEY,
    directory TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'armed',
    auto_kill INTEGER NOT NULL DEFAULT 1,
    last_checked_at TEXT,
    triggered_at TEXT,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_edr_canaries_file_path ON edr_canaries(file_path);

CREATE TABLE IF NOT EXISTS edr_incidents (
    id TEXT PRIMARY KEY,
    incident_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    target_path TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    entropy_score REAL,
    action_taken TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edr_incidents_status_created ON edr_incidents(status, created_at DESC);

CREATE TABLE IF NOT EXISTS ssh_ca_certs (
    id TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    key_id TEXT NOT NULL,
    public_key_fp TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ssh_ca_certs_created ON ssh_ca_certs(created_at DESC);

CREATE TABLE IF NOT EXISTS hijack_monitors (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    baseline_json TEXT NOT NULL DEFAULT '{}',
    last_state_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'ok',
    last_checked_at TEXT,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_hijack_monitors_kind_target ON hijack_monitors(kind, target);
