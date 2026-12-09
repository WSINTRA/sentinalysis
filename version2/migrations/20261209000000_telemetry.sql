-- App telemetry (beacons from web apps, relayed by a daemon).
--
-- Separate from log_entries on purpose: log_entries hold the monitored
-- sites' request logs (client IPs, paths, raw lines) for security; this
-- table holds anonymous product telemetry. There is no IP or user-agent
-- column here, and nothing joins the two.

-- Which apps a daemon key may relay beacons for. Empty = none. The app
-- name in a beacon is data (which page it came from), not caller
-- identity; the key row decides what the caller may send.
ALTER TABLE api_keys ADD COLUMN telemetry_apps TEXT[] NOT NULL DEFAULT '{}';

CREATE TABLE telemetry_events (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    app TEXT NOT NULL,
    -- The relaying daemon (from the key row, never from the wire).
    agent_id TEXT NOT NULL,
    session TEXT NOT NULL,
    seq BIGINT,
    idx INTEGER NOT NULL,
    name TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    app_version TEXT NOT NULL,
    -- Same-day visitor hash (daemon's in-memory daily salt); unlinkable
    -- across days. NULL when unknown.
    visitor TEXT,
    browser TEXT NOT NULL,
    os TEXT NOT NULL,
    bot BOOLEAN NOT NULL DEFAULT FALSE,
    measures JSONB NOT NULL DEFAULT '{}',
    labels JSONB NOT NULL DEFAULT '{}',
    CONSTRAINT chk_telemetry_app CHECK (app ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
    CONSTRAINT chk_telemetry_name CHECK (name ~ '^[a-z][a-z0-9_.:-]{0,31}$'),
    CONSTRAINT chk_telemetry_visitor CHECK (visitor IS NULL OR visitor ~ '^[0-9a-f]{16}$')
);

CREATE INDEX idx_telemetry_app_ts ON telemetry_events(app, timestamp DESC);
CREATE INDEX idx_telemetry_app_name_ts ON telemetry_events(app, name, timestamp DESC);
CREATE INDEX idx_telemetry_ts ON telemetry_events(timestamp);
-- A retried beacon (same session, batch seq and position) is stored once.
CREATE UNIQUE INDEX idx_telemetry_dedupe
    ON telemetry_events(app, session, seq, idx) WHERE seq IS NOT NULL;
