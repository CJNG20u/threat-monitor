-- xLab Threat Monitor schema v1
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    ip_address TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    country_name TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    latitude REAL NOT NULL DEFAULT 0,
    longitude REAL NOT NULL DEFAULT 0,
    firewall_backend TEXT NOT NULL DEFAULT 'nftables',
    enable_caddy INTEGER NOT NULL DEFAULT 1,
    enable_ssh INTEGER NOT NULL DEFAULT 1,
    mtls_enabled INTEGER NOT NULL DEFAULT 0,
    agent_status TEXT NOT NULL DEFAULT 'disconnected',
    agent_version TEXT NOT NULL DEFAULT '',
    last_heartbeat_ms INTEGER,
    cpu_usage REAL NOT NULL DEFAULT 0,
    ram_usage REAL NOT NULL DEFAULT 0,
    disk_usage REAL NOT NULL DEFAULT 0,
    uptime_seconds INTEGER NOT NULL DEFAULT 0,
    os TEXT NOT NULL DEFAULT '',
    kernel TEXT NOT NULL DEFAULT '',
    caddy_status TEXT NOT NULL DEFAULT 'inactive',
    firewall_status TEXT NOT NULL DEFAULT 'inactive',
    ssh_status TEXT NOT NULL DEFAULT 'inactive',
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_credentials (
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('enrollment', 'agent')),
    token_prefix TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER,
    last_used_at_ms INTEGER,
    revoked_at_ms INTEGER,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_agent_credentials_server
    ON agent_credentials (server_id, kind, revoked_at_ms);
CREATE INDEX IF NOT EXISTS idx_agent_credentials_hash
    ON agent_credentials (token_hash);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    server_id TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    source TEXT NOT NULL,
    classification TEXT NOT NULL,
    action TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    source_port INTEGER,
    destination_ip TEXT,
    destination_port INTEGER,
    protocol TEXT NOT NULL DEFAULT 'TCP',
    domain TEXT,
    http_method TEXT,
    http_path TEXT,
    http_status INTEGER,
    response_time_ms REAL,
    response_size INTEGER,
    username TEXT,
    auth_method TEXT,
    firewall_engine TEXT,
    rule_id TEXT,
    user_agent TEXT,
    tls_version TEXT,
    tls_cipher TEXT,
    auth_outcome TEXT,
    policy_reason TEXT,
    log_evidence TEXT,
    raw_log_summary TEXT NOT NULL DEFAULT '',
    country_code TEXT NOT NULL DEFAULT '',
    iso_numeric TEXT NOT NULL DEFAULT '',
    country_name TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    latitude REAL,
    longitude REAL,
    asn TEXT NOT NULL DEFAULT '',
    isp TEXT NOT NULL DEFAULT '',
    organization TEXT NOT NULL DEFAULT '',
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_server_ts ON events (server_id, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events (source, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_source_ip_ts ON events (source_ip, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_class_ts ON events (classification, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_country_ts ON events (country_code, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_port_ts ON events (destination_port, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_domain_ts ON events (domain, ts_ms DESC);
CREATE INDEX IF NOT EXISTS idx_events_server_source_ts ON events (server_id, source, ts_ms DESC);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);
