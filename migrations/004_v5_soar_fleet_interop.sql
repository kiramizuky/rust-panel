-- PanelKu v5: SOAR Playbooks & Incident Cases (V5) + Fleet Mesh & Enterprise Interop (V6)

CREATE TABLE IF NOT EXISTS soar_playbooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    trigger_type TEXT NOT NULL,
    condition_json TEXT NOT NULL DEFAULT '{}',
    actions_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    run_count INTEGER NOT NULL DEFAULT 0,
    last_run_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS soar_cases (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    status TEXT NOT NULL DEFAULT 'new',
    assignee TEXT,
    linked_alert_id TEXT,
    mitre_technique TEXT,
    src_ip TEXT,
    notes_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_soar_cases_status_updated ON soar_cases(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS fleet_mesh_bans (
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    cidr TEXT NOT NULL DEFAULT '',
    reason TEXT,
    origin_node TEXT NOT NULL DEFAULT 'controller',
    propagated_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_fleet_mesh_ip_cidr ON fleet_mesh_bans(ip, cidr);

CREATE TABLE IF NOT EXISTS interop_sinks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    sink_type TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'ecs',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sent_at TEXT,
    last_status TEXT,
    created_at TEXT NOT NULL
);
