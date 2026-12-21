-- Dashboard read paths: every log query is scoped by host or by service
-- and ordered newest first, so the composite indexes replace the
-- single-column ones they extend.

CREATE INDEX idx_log_entries_host_ts
    ON log_entries(source_host, timestamp DESC) WHERE source_host IS NOT NULL;
CREATE INDEX idx_log_entries_service_ts
    ON log_entries(service_id, timestamp DESC);

DROP INDEX IF EXISTS idx_log_entries_source_host;
DROP INDEX IF EXISTS idx_log_entries_service_id;
