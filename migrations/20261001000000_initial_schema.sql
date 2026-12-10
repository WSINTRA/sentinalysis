-- Sentinel v2 consolidated schema.
--
-- Five tables: services, log_entries, system_metrics, agents, api_keys.
-- The api_keys row is the single source of truth for identity and
-- permissions (the wire protocol carries no identity fields); `key_id` is
-- a public, indexed lookup prefix that avoids argon2-hashing against
-- every row on each request.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Services (nginx vhosts, plain log-file sources, etc.).
CREATE TABLE services (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name TEXT NOT NULL UNIQUE,
    unit_type TEXT NOT NULL,
    log_paths TEXT[],
    virtual_host TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Log entries (parsed, filtered, and classified by the daemon before
-- being forwarded; stored as-is by the hub).
CREATE TABLE log_entries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    service_id UUID REFERENCES services(id) ON DELETE SET NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL,
    raw_line TEXT,
    client_ip TEXT,
    request_path TEXT,
    status_code SMALLINT,
    response_time_ms BIGINT,
    is_noise BOOLEAN NOT NULL DEFAULT FALSE,
    noise_reason TEXT,
    threat_level TEXT NOT NULL DEFAULT 'none',
    threat_categories TEXT[] NOT NULL DEFAULT '{}',
    source_host TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_log_entries_service_id ON log_entries(service_id);
CREATE INDEX idx_log_entries_timestamp ON log_entries(timestamp DESC);
CREATE INDEX idx_log_entries_level ON log_entries(level);
CREATE INDEX idx_log_entries_is_noise ON log_entries(is_noise) WHERE is_noise = FALSE;
CREATE INDEX idx_log_entries_threat_level
    ON log_entries(threat_level) WHERE threat_level <> 'none';
CREATE INDEX idx_log_entries_source_host
    ON log_entries(source_host) WHERE source_host IS NOT NULL;

-- System metrics (one row per agent sample; `host` comes from the key row).
CREATE TABLE system_metrics (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    timestamp TIMESTAMPTZ NOT NULL,
    cpu_usage_percent DOUBLE PRECISION NOT NULL,
    memory_used_bytes BIGINT NOT NULL,
    memory_total_bytes BIGINT NOT NULL,
    disk_used_bytes BIGINT NOT NULL,
    disk_total_bytes BIGINT NOT NULL,
    load_avg_1m DOUBLE PRECISION NOT NULL,
    load_avg_5m DOUBLE PRECISION NOT NULL,
    network_rx_bytes BIGINT NOT NULL,
    network_tx_bytes BIGINT NOT NULL,
    host TEXT
);

CREATE INDEX idx_system_metrics_timestamp ON system_metrics(timestamp DESC);
CREATE INDEX idx_system_metrics_host
    ON system_metrics(host, timestamp DESC) WHERE host IS NOT NULL;

-- Connected agents. Identity originates from api_keys (the key row
-- carries the trusted agent_id/hostname).
CREATE TABLE agents (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- API keys: identity + permissions. The raw key is printed once at
-- creation and stored only as an argon2 hash.
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name TEXT NOT NULL UNIQUE,
    hash TEXT NOT NULL,
    permissions TEXT[] NOT NULL DEFAULT '{}',
    key_id TEXT NOT NULL UNIQUE,
    agent_id TEXT,
    hostname TEXT,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);

CREATE INDEX idx_api_keys_key_id ON api_keys(key_id) WHERE revoked_at IS NULL;
