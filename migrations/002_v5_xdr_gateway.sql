-- PanelKu v5: Unified XDR/SIEM & Anti-DDoS Edge Gateway Schema

CREATE TABLE IF NOT EXISTS xdr_events (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    source TEXT NOT NULL,
    decoder TEXT NOT NULL,
    rule_id TEXT,
    rule_level INTEGER NOT NULL DEFAULT 0,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    src_ip TEXT,
    username TEXT,
    summary TEXT NOT NULL,
    raw_log TEXT NOT NULL,
    fields_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_xdr_events_fingerprint ON xdr_events(fingerprint);
CREATE INDEX IF NOT EXISTS idx_xdr_events_created_at ON xdr_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xdr_events_src_ip ON xdr_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_xdr_events_mitre ON xdr_events(mitre_technique);
CREATE INDEX IF NOT EXISTS idx_xdr_events_level ON xdr_events(rule_level);

CREATE TABLE IF NOT EXISTS xdr_alerts (
    id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    level INTEGER NOT NULL,
    mitre_tactic TEXT,
    mitre_technique TEXT,
    src_ip TEXT,
    event_count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'open',
    evidence_json TEXT NOT NULL DEFAULT '[]',
    active_response TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_xdr_alerts_status ON xdr_alerts(status);
CREATE INDEX IF NOT EXISTS idx_xdr_alerts_created_at ON xdr_alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_xdr_alerts_rule_ip ON xdr_alerts(rule_id, src_ip);

CREATE TABLE IF NOT EXISTS gateway_threat_feeds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'cidr_txt',
    enabled INTEGER NOT NULL DEFAULT 0,
    entry_count INTEGER NOT NULL DEFAULT 0,
    last_sync_at TEXT,
    last_status TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_blocked_ips (
    id TEXT PRIMARY KEY,
    ip TEXT NOT NULL DEFAULT '',
    cidr TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL,
    reason TEXT,
    expires_at TEXT,
    synced_nft INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_gateway_blocked_ip_cidr ON gateway_blocked_ips(ip, cidr);
CREATE INDEX IF NOT EXISTS idx_gateway_blocked_expires ON gateway_blocked_ips(expires_at);
