//! Persistence and read queries for `log_entries`.
//!
//! The scanner flushes batches through [`LogEntryRepository::insert_batch`],
//! which issues one multi-row `INSERT` per batch regardless of batch size.
//! The read side serves the dashboard's log browser and its per-service
//! summaries; every query is bounded by a time window.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::postgres::Postgres;
use sqlx::{PgPool, QueryBuilder};
use uuid::Uuid;

use crate::db::models::InsertLogEntry;
use crate::error::SentinelError;

const INSERT_PREFIX: &str = "INSERT INTO log_entries (service_id, timestamp, level, message, raw_line, client_ip, request_path, status_code, response_time_ms, is_noise, noise_reason, threat_level, threat_categories, source_host)";

/// The entry columns the read API returns, with the resolved service name
/// and kind. Shared by the browser and the security summary's latest list.
macro_rules! entry_select {
    () => {
        "SELECT e.id, e.timestamp, e.source_host AS host, s.name AS service, \
         s.unit_type AS unit_type, e.level, e.message, e.raw_line, e.client_ip, \
         e.request_path, e.status_code, e.response_time_ms, e.is_noise, e.noise_reason, \
         e.threat_level, e.threat_categories \
         FROM log_entries e LEFT JOIN services s ON s.id = e.service_id"
    };
}

/// One log entry as the read API shows it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LogEntryRow {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    /// Reporting host (`source_host`); `None` for unattributed rows.
    pub host: Option<String>,
    /// Service name (vhost, container, log file); `None` when unresolved.
    pub service: Option<String>,
    /// Service kind (`services.unit_type`), e.g. `nginx-vhost`.
    pub unit_type: Option<String>,
    pub level: String,
    pub message: String,
    pub raw_line: Option<String>,
    pub client_ip: Option<String>,
    pub request_path: Option<String>,
    pub status_code: Option<i16>,
    pub response_time_ms: Option<i64>,
    pub is_noise: bool,
    pub noise_reason: Option<String>,
    pub threat_level: String,
    pub threat_categories: Vec<String>,
}

/// Which noise rows a log query keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NoiseScope {
    /// Non-noise rows only (the default).
    #[default]
    Exclude,
    /// Noise rows only.
    Only,
    /// Both noise and non-noise rows.
    Include,
}

/// Threat filter for the log browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThreatFilter {
    /// Any classified threat (`threat_level <> 'none'`).
    Any,
    /// One exact level (`none`, `low`, `medium`, `high`, `critical`).
    Level(String),
}

/// Filters for the log browser (`GET /api/v1/logs`).
#[derive(Debug, Clone)]
pub struct LogFilter {
    /// `services.unit_type` (`nginx-vhost`, `docker-container`, `system-log`).
    pub unit_type: Option<String>,
    pub host: Option<String>,
    pub service: Option<String>,
    pub level: Option<String>,
    pub threat: Option<ThreatFilter>,
    /// Status class `1..=5` (100s .. 500s).
    pub status_class: Option<i16>,
    pub noise: NoiseScope,
    /// Only security events (a classified threat or a security-level entry).
    pub security_only: bool,
    /// Substring searched in `message`, `raw_line` and `request_path`.
    pub search: Option<String>,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// Keyset cursor: only rows strictly older than `(timestamp, id)`.
    pub before: Option<(DateTime<Utc>, Uuid)>,
}

/// Headline numbers for one nginx vhost over a window.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct NginxSummary {
    /// Non-noise requests.
    pub requests: i64,
    pub noise: i64,
    pub unique_client_ips: i64,
    pub status_2xx: i64,
    pub status_3xx: i64,
    pub status_4xx: i64,
    pub status_5xx: i64,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    /// Entries with a classified threat level.
    pub threats: i64,
}

/// One bucket of the vhost traffic chart.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct TrafficBucket {
    pub at: DateTime<Utc>,
    pub requests: i64,
    /// Non-noise 5xx requests.
    pub errors: i64,
    pub noise: i64,
}

/// A request path with its non-noise request and 5xx counts.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PathStat {
    pub path: String,
    pub requests: i64,
    pub errors: i64,
}

/// A client address with its non-noise request, 5xx and threat counts.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ClientStat {
    pub client_ip: String,
    pub requests: i64,
    pub errors: i64,
    pub threats: i64,
}

/// A noise reason with how many entries carried it.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ReasonStat {
    pub reason: String,
    pub count: i64,
}

/// The vhost summary document (`GET /api/v1/nginx/{host}/{service}/summary`).
#[derive(Debug, Clone, Serialize)]
pub struct NginxDetail {
    pub host: String,
    pub service: String,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub bucket_seconds: i64,
    pub summary: NginxSummary,
    pub traffic: Vec<TrafficBucket>,
    pub top_paths: Vec<PathStat>,
    pub top_clients: Vec<ClientStat>,
    pub noise_reasons: Vec<ReasonStat>,
}

/// One nginx vhost (per reporting host) with its window totals.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct VhostStat {
    pub host: String,
    pub service: String,
    /// Non-noise requests.
    pub requests: i64,
    /// Non-noise 5xx requests.
    pub errors: i64,
    pub noise: i64,
    pub unique_client_ips: i64,
    pub p95_ms: Option<f64>,
    pub threats: i64,
    pub last_at: DateTime<Utc>,
}

/// One Docker container (per reporting host) with its window totals.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ContainerStat {
    pub host: String,
    pub service: String,
    pub lines: i64,
    /// Lines at `error` level (stderr).
    pub errors: i64,
    pub last_at: DateTime<Utc>,
}

/// Security events per stored threat level.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LevelCount {
    pub level: String,
    pub count: i64,
}

/// Security events per threat category.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct CategoryCount {
    pub category: String,
    pub count: i64,
}

/// A client address with its security event count.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SourceStat {
    pub client_ip: String,
    pub events: i64,
}

/// The security summary document (`GET /api/v1/security/summary`).
#[derive(Debug, Clone, Serialize)]
pub struct SecuritySummary {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// Total events matching the security predicate.
    pub events: i64,
    pub by_level: Vec<LevelCount>,
    pub by_category: Vec<CategoryCount>,
    pub top_sources: Vec<SourceStat>,
    pub latest: Vec<LogEntryRow>,
}

/// The nginx summary predicate: one vhost on one host, `$3`/`$4` window.
macro_rules! nginx_scope {
    () => {
        "s.unit_type = 'nginx-vhost' AND e.source_host = $1 AND s.name = $2 \
         AND e.timestamp >= $3 AND e.timestamp < $4"
    };
}

const NGINX_SUMMARY: &str = concat!(
    "SELECT count(*) FILTER (WHERE NOT e.is_noise) AS requests,
            count(*) FILTER (WHERE e.is_noise) AS noise,
            count(DISTINCT e.client_ip) FILTER (WHERE NOT e.is_noise) AS unique_client_ips,
            count(*) FILTER (WHERE NOT e.is_noise AND e.status_code BETWEEN 200 AND 299)
                AS status_2xx,
            count(*) FILTER (WHERE NOT e.is_noise AND e.status_code BETWEEN 300 AND 399)
                AS status_3xx,
            count(*) FILTER (WHERE NOT e.is_noise AND e.status_code BETWEEN 400 AND 499)
                AS status_4xx,
            count(*) FILTER (WHERE NOT e.is_noise AND e.status_code BETWEEN 500 AND 599)
                AS status_5xx,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY e.response_time_ms)
                FILTER (WHERE NOT e.is_noise AND e.response_time_ms IS NOT NULL) AS p50_ms,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY e.response_time_ms)
                FILTER (WHERE NOT e.is_noise AND e.response_time_ms IS NOT NULL) AS p95_ms,
            percentile_cont(0.99) WITHIN GROUP (ORDER BY e.response_time_ms)
                FILTER (WHERE NOT e.is_noise AND e.response_time_ms IS NOT NULL) AS p99_ms,
            count(*) FILTER (WHERE e.threat_level <> 'none') AS threats
     FROM log_entries e JOIN services s ON s.id = e.service_id WHERE ",
    nginx_scope!()
);

/// `$5` is the bucket width in seconds.
const NGINX_TRAFFIC: &str = concat!(
    "SELECT to_timestamp(FLOOR(EXTRACT(EPOCH FROM e.timestamp) / $5::float8) * $5::float8) AS at,
            count(*) FILTER (WHERE NOT e.is_noise) AS requests,
            count(*) FILTER (WHERE NOT e.is_noise AND e.status_code >= 500) AS errors,
            count(*) FILTER (WHERE e.is_noise) AS noise
     FROM log_entries e JOIN services s ON s.id = e.service_id WHERE ",
    nginx_scope!(),
    " GROUP BY 1 ORDER BY 1 LIMIT 400"
);

const NGINX_TOP_PATHS: &str = concat!(
    "SELECT e.request_path AS path, count(*) AS requests,
            count(*) FILTER (WHERE e.status_code >= 500) AS errors
     FROM log_entries e JOIN services s ON s.id = e.service_id WHERE ",
    nginx_scope!(),
    " AND NOT e.is_noise AND e.request_path IS NOT NULL
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20"
);

const NGINX_TOP_CLIENTS: &str = concat!(
    "SELECT e.client_ip AS client_ip, count(*) AS requests,
            count(*) FILTER (WHERE e.status_code >= 500) AS errors,
            count(*) FILTER (WHERE e.threat_level <> 'none') AS threats
     FROM log_entries e JOIN services s ON s.id = e.service_id WHERE ",
    nginx_scope!(),
    " AND NOT e.is_noise AND e.client_ip IS NOT NULL
     GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20"
);

const NGINX_NOISE_REASONS: &str = concat!(
    "SELECT coalesce(e.noise_reason, '?') AS reason, count(*) AS count
     FROM log_entries e JOIN services s ON s.id = e.service_id WHERE ",
    nginx_scope!(),
    " AND e.is_noise GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20"
);

const VHOST_STATS: &str = "SELECT e.source_host AS host, s.name AS service,
            count(*) FILTER (WHERE NOT e.is_noise) AS requests,
            count(*) FILTER (WHERE NOT e.is_noise AND e.status_code >= 500) AS errors,
            count(*) FILTER (WHERE e.is_noise) AS noise,
            count(DISTINCT e.client_ip) FILTER (WHERE NOT e.is_noise) AS unique_client_ips,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY e.response_time_ms)
                FILTER (WHERE NOT e.is_noise AND e.response_time_ms IS NOT NULL) AS p95_ms,
            count(*) FILTER (WHERE e.threat_level <> 'none') AS threats,
            max(e.timestamp) AS last_at
     FROM log_entries e JOIN services s ON s.id = e.service_id
     WHERE s.unit_type = 'nginx-vhost' AND e.source_host IS NOT NULL
       AND e.timestamp >= $1 AND e.timestamp < $2
     GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT 200";

const CONTAINER_STATS: &str = "SELECT e.source_host AS host, s.name AS service,
            count(*) AS lines,
            count(*) FILTER (WHERE e.level = 'error') AS errors,
            max(e.timestamp) AS last_at
     FROM log_entries e JOIN services s ON s.id = e.service_id
     WHERE s.unit_type = 'docker-container' AND e.source_host IS NOT NULL
       AND e.timestamp >= $1 AND e.timestamp < $2
     GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT 200";

/// `$1` host (nullable), `$2` service (nullable), `$3`/`$4` window. A
/// security event is a classified threat or a security-level entry
/// (scanner paths and SSH failures land there with no threat level).
macro_rules! security_scope {
    () => {
        "e.timestamp >= $3 AND e.timestamp < $4 \
         AND ($1::text IS NULL OR e.source_host = $1) \
         AND ($2::text IS NULL OR s.name = $2) \
         AND (e.threat_level <> 'none' OR e.level = 'security')"
    };
}

const SECURITY_BY_LEVEL: &str = concat!(
    "SELECT e.threat_level AS level, count(*) AS count
     FROM log_entries e LEFT JOIN services s ON s.id = e.service_id WHERE ",
    security_scope!(),
    " GROUP BY 1 ORDER BY 2 DESC, 1"
);

const SECURITY_BY_CATEGORY: &str = concat!(
    "SELECT c AS category, count(*) AS count
     FROM log_entries e LEFT JOIN services s ON s.id = e.service_id
     CROSS JOIN LATERAL unnest(e.threat_categories) AS c WHERE ",
    security_scope!(),
    " GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20"
);

const SECURITY_TOP_SOURCES: &str = concat!(
    "SELECT e.client_ip AS client_ip, count(*) AS events
     FROM log_entries e LEFT JOIN services s ON s.id = e.service_id WHERE ",
    security_scope!(),
    " AND e.client_ip IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20"
);

const SECURITY_LATEST: &str = concat!(
    entry_select!(),
    " WHERE ",
    security_scope!(),
    " ORDER BY e.timestamp DESC, e.id DESC LIMIT 15"
);

/// Persistence for `log_entries`.
#[derive(Clone)]
pub struct LogEntryRepository {
    pool: PgPool,
}

impl LogEntryRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Insert a batch of entries in a single multi-row `INSERT`.
    pub async fn insert_batch(&self, entries: &[InsertLogEntry]) -> Result<usize, SentinelError> {
        if entries.is_empty() {
            return Ok(0);
        }

        let result = build_insert_query(entries)
            .build()
            .execute(&self.pool)
            .await?;

        // The DB reports one affected row per inserted entry; clamp
        // rather than assume the target pointer width.
        Ok(usize::try_from(result.rows_affected()).unwrap_or(usize::MAX))
    }

    /// Entries matching `filter`, newest first, at most `limit` rows.
    ///
    /// # Errors
    /// Database failure.
    pub async fn list(
        &self,
        filter: &LogFilter,
        limit: i64,
    ) -> Result<Vec<LogEntryRow>, SentinelError> {
        Ok(build_list_query(filter, limit)
            .build_query_as::<LogEntryRow>()
            .fetch_all(&self.pool)
            .await?)
    }

    /// The vhost summary document: headline numbers, traffic buckets, top
    /// paths and client addresses, and the noise breakdown.
    ///
    /// # Errors
    /// Database failure.
    pub async fn nginx_detail(
        &self,
        host: &str,
        service: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        bucket_seconds: i64,
    ) -> Result<NginxDetail, SentinelError> {
        let (summary, traffic, top_paths, top_clients, noise_reasons) = tokio::try_join!(
            self.nginx_summary(host, service, from, to),
            self.nginx_traffic(host, service, from, to, bucket_seconds),
            self.nginx_top_paths(host, service, from, to),
            self.nginx_top_clients(host, service, from, to),
            self.nginx_noise_reasons(host, service, from, to),
        )?;
        Ok(NginxDetail {
            host: host.to_string(),
            service: service.to_string(),
            from,
            to,
            bucket_seconds,
            summary,
            traffic,
            top_paths,
            top_clients,
            noise_reasons,
        })
    }

    async fn nginx_summary(
        &self,
        host: &str,
        service: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<NginxSummary, SentinelError> {
        Ok(sqlx::query_as::<_, NginxSummary>(NGINX_SUMMARY)
            .bind(host)
            .bind(service)
            .bind(from)
            .bind(to)
            .fetch_one(&self.pool)
            .await?)
    }

    async fn nginx_traffic(
        &self,
        host: &str,
        service: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        bucket_seconds: i64,
    ) -> Result<Vec<TrafficBucket>, SentinelError> {
        Ok(sqlx::query_as::<_, TrafficBucket>(NGINX_TRAFFIC)
            .bind(host)
            .bind(service)
            .bind(from)
            .bind(to)
            .bind(bucket_seconds)
            .fetch_all(&self.pool)
            .await?)
    }

    async fn nginx_top_paths(
        &self,
        host: &str,
        service: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<PathStat>, SentinelError> {
        Ok(sqlx::query_as::<_, PathStat>(NGINX_TOP_PATHS)
            .bind(host)
            .bind(service)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?)
    }

    async fn nginx_top_clients(
        &self,
        host: &str,
        service: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<ClientStat>, SentinelError> {
        Ok(sqlx::query_as::<_, ClientStat>(NGINX_TOP_CLIENTS)
            .bind(host)
            .bind(service)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?)
    }

    async fn nginx_noise_reasons(
        &self,
        host: &str,
        service: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<ReasonStat>, SentinelError> {
        Ok(sqlx::query_as::<_, ReasonStat>(NGINX_NOISE_REASONS)
            .bind(host)
            .bind(service)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Every nginx vhost seen in `[from, to)`, busiest first.
    ///
    /// # Errors
    /// Database failure.
    pub async fn vhost_stats(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<VhostStat>, SentinelError> {
        Ok(sqlx::query_as::<_, VhostStat>(VHOST_STATS)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Every Docker container seen in `[from, to)`, busiest first.
    ///
    /// # Errors
    /// Database failure.
    pub async fn container_stats(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<ContainerStat>, SentinelError> {
        Ok(sqlx::query_as::<_, ContainerStat>(CONTAINER_STATS)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Security events in `[from, to)`, optionally narrowed to one host
    /// and/or service: counts by level and category, top source addresses
    /// and the latest events.
    ///
    /// # Errors
    /// Database failure.
    pub async fn security_summary(
        &self,
        host: Option<&str>,
        service: Option<&str>,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<SecuritySummary, SentinelError> {
        let (by_level, by_category, top_sources, latest) = tokio::try_join!(
            self.security_rows::<LevelCount>(SECURITY_BY_LEVEL, host, service, from, to),
            self.security_rows::<CategoryCount>(SECURITY_BY_CATEGORY, host, service, from, to),
            self.security_rows::<SourceStat>(SECURITY_TOP_SOURCES, host, service, from, to),
            self.security_rows::<LogEntryRow>(SECURITY_LATEST, host, service, from, to),
        )?;
        let events = by_level.iter().map(|row| row.count).sum();
        Ok(SecuritySummary {
            from,
            to,
            events,
            by_level,
            by_category,
            top_sources,
            latest,
        })
    }

    async fn security_rows<T>(
        &self,
        sql: &str,
        host: Option<&str>,
        service: Option<&str>,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<T>, SentinelError>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin,
    {
        Ok(sqlx::query_as::<_, T>(sql)
            .bind(host)
            .bind(service)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?)
    }
}

/// Builds the log browser query: the shared select, the filter clauses in a
/// fixed order, newest first, `limit` rows.
#[must_use]
pub fn build_list_query(filter: &LogFilter, limit: i64) -> QueryBuilder<'static, Postgres> {
    let mut q = QueryBuilder::new(entry_select!());
    q.push(" WHERE e.timestamp >= ").push_bind(filter.from);
    q.push(" AND e.timestamp < ").push_bind(filter.to);
    if let Some(unit_type) = &filter.unit_type {
        q.push(" AND s.unit_type = ").push_bind(unit_type.clone());
    }
    if let Some(host) = &filter.host {
        q.push(" AND e.source_host = ").push_bind(host.clone());
    }
    if let Some(service) = &filter.service {
        q.push(" AND s.name = ").push_bind(service.clone());
    }
    if let Some(level) = &filter.level {
        q.push(" AND e.level = ").push_bind(level.clone());
    }
    match &filter.threat {
        Some(ThreatFilter::Any) => {
            q.push(" AND e.threat_level <> 'none'");
        }
        Some(ThreatFilter::Level(level)) => {
            q.push(" AND e.threat_level = ").push_bind(level.clone());
        }
        None => {}
    }
    if let Some(class) = filter.status_class {
        q.push(" AND e.status_code >= ").push_bind(class * 100);
        q.push(" AND e.status_code < ").push_bind((class + 1) * 100);
    }
    match filter.noise {
        NoiseScope::Exclude => {
            q.push(" AND NOT e.is_noise");
        }
        NoiseScope::Only => {
            q.push(" AND e.is_noise");
        }
        NoiseScope::Include => {}
    }
    if filter.security_only {
        q.push(" AND (e.threat_level <> 'none' OR e.level = 'security')");
    }
    if let Some(search) = &filter.search {
        q.push(" AND (strpos(e.message, ")
            .push_bind(search.clone())
            .push(") > 0 OR strpos(coalesce(e.raw_line, ''), ")
            .push_bind(search.clone())
            .push(") > 0 OR strpos(coalesce(e.request_path, ''), ")
            .push_bind(search.clone())
            .push(") > 0)");
    }
    if let Some((ts, id)) = filter.before {
        q.push(" AND (e.timestamp, e.id) < (")
            .push_bind(ts)
            .push(", ")
            .push_bind(id)
            .push(")");
    }
    q.push(" ORDER BY e.timestamp DESC, e.id DESC LIMIT ")
        .push_bind(limit);
    q
}

/// Build the multi-row insert. One set of 14 bind placeholders per entry,
/// so a batch of N entries is a single round-trip.
pub(crate) fn build_insert_query(entries: &[InsertLogEntry]) -> QueryBuilder<'_, Postgres> {
    let mut query = QueryBuilder::new(INSERT_PREFIX);

    // `push_values` supplies the `VALUES` keyword and the `), (` between
    // tuples; `push_bind` separates the columns within a tuple.
    query.push_values(entries.iter(), |mut q, entry| {
        q.push_bind(entry.service_id)
            .push_bind(entry.timestamp)
            .push_bind(&entry.level)
            .push_bind(&entry.message)
            .push_bind(entry.raw_line.as_deref())
            .push_bind(entry.client_ip.as_deref())
            .push_bind(entry.request_path.as_deref())
            .push_bind(entry.status_code)
            .push_bind(entry.response_time_ms)
            .push_bind(entry.is_noise)
            .push_bind(entry.noise_reason.as_deref())
            .push_bind(&entry.threat_level)
            .push_bind(&entry.threat_categories)
            .push_bind(entry.source_host.as_deref());
    });

    query
}

/// Deletes every log entry older than the retention window. Each statement
/// removes at most [`crate::db::PRUNE_BATCH`] rows, so no long lock on a
/// small database; the statement repeats until a pass deletes fewer, so one
/// run clears the whole backlog however large. Returns rows deleted. Free
/// function: the hub's retention loop uses it without holding a repository
/// instance.
///
/// # Errors
/// Database failure.
pub async fn prune_log_entries(pool: &PgPool, keep_days: u32) -> Result<u64, SentinelError> {
    let mut deleted_total = 0;
    loop {
        let deleted = sqlx::query(
            r"DELETE FROM log_entries
              WHERE id IN (
                  SELECT id FROM log_entries
                  WHERE timestamp < NOW() - make_interval(days => $1)
                  LIMIT $2
              )",
        )
        .bind(keep_days.cast_signed())
        .bind(crate::db::PRUNE_BATCH.cast_signed())
        .execute(pool)
        .await?
        .rows_affected();
        deleted_total += deleted;
        if deleted < crate::db::PRUNE_BATCH {
            return Ok(deleted_total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use sqlx::Execute;

    fn sample_entry(i: u64) -> InsertLogEntry {
        InsertLogEntry {
            service_id: None,
            timestamp: Utc::now(),
            level: "info".to_string(),
            message: format!("entry {i}"),
            raw_line: Some(format!("raw {i}")),
            client_ip: None,
            request_path: None,
            status_code: None,
            response_time_ms: None,
            is_noise: false,
            noise_reason: None,
            threat_level: "none".to_string(),
            threat_categories: vec![],
            source_host: None,
        }
    }

    #[tokio::test]
    async fn test_log_entry_repository_creation() {
        let pool = PgPool::connect_lazy("postgresql://test:test@localhost/test").unwrap();
        let repo = LogEntryRepository::new(pool);
        let _ = &repo;
    }

    #[tokio::test]
    async fn test_insert_batch_empty_returns_zero() {
        let pool = PgPool::connect_lazy("postgresql://test:test@localhost/test").unwrap();
        let repo = LogEntryRepository::new(pool);
        let entries: Vec<InsertLogEntry> = vec![];

        let result = repo.insert_batch(&entries).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);
    }

    /// The SQL shape is inspectable without a database: 14 binds per
    /// entry, numbered sequentially in one statement.
    #[test]
    fn test_build_insert_query_one_statement_per_batch() {
        let sql_one = build_insert_query(&[sample_entry(0)])
            .build()
            .sql()
            .to_string();
        assert!(sql_one.contains("$14"), "14 binds for one entry: {sql_one}");
        assert!(!sql_one.contains("$15"));

        let sql_two = build_insert_query(&[sample_entry(0), sample_entry(1)])
            .build()
            .sql()
            .to_string();
        assert!(
            sql_two.contains("$28"),
            "28 binds for two entries: {sql_two}"
        );
        assert!(!sql_two.contains("$29"));
        // One INSERT, not N.
        assert_eq!(sql_two.matches("INSERT INTO").count(), 1);
    }

    fn window() -> (DateTime<Utc>, DateTime<Utc>) {
        let now = Utc::now();
        (now - chrono::Duration::days(1), now)
    }

    fn base_filter() -> LogFilter {
        let (from, to) = window();
        LogFilter {
            unit_type: None,
            host: None,
            service: None,
            level: None,
            threat: None,
            status_class: None,
            noise: NoiseScope::Exclude,
            security_only: false,
            search: None,
            from,
            to,
            before: None,
        }
    }

    #[test]
    fn test_list_query_defaults_to_non_noise_newest_first() {
        let sql = build_list_query(&base_filter(), 100)
            .build()
            .sql()
            .to_string();
        assert!(sql.contains("FROM log_entries e LEFT JOIN services s ON s.id = e.service_id"));
        assert!(sql.contains("WHERE e.timestamp >= $1 AND e.timestamp < $2"));
        assert!(sql.contains("AND NOT e.is_noise"));
        assert!(
            sql.ends_with("ORDER BY e.timestamp DESC, e.id DESC LIMIT $3"),
            "{sql}"
        );
    }

    #[test]
    fn test_list_query_applies_every_filter_in_a_fixed_order() {
        let (from, to) = window();
        let filter = LogFilter {
            unit_type: Some("nginx-vhost".into()),
            host: Some("web-01".into()),
            service: Some("shop.example.com".into()),
            level: Some("warn".into()),
            threat: Some(ThreatFilter::Any),
            status_class: Some(5),
            noise: NoiseScope::Include,
            security_only: false,
            search: Some("login".into()),
            from,
            to,
            before: Some((from, Uuid::new_v4())),
        };
        let sql = build_list_query(&filter, 50).build().sql().to_string();
        assert!(sql.contains("s.unit_type = $3"));
        assert!(sql.contains("e.source_host = $4"));
        assert!(sql.contains("s.name = $5"));
        assert!(sql.contains("e.level = $6"));
        assert!(sql.contains("e.threat_level <> 'none'"));
        assert!(sql.contains("e.status_code >= $7 AND e.status_code < $8"));
        assert!(
            !sql.contains("AND NOT e.is_noise") && !sql.contains("AND e.is_noise"),
            "Include adds no noise clause: {sql}"
        );
        assert_eq!(sql.matches("strpos(").count(), 3);
        assert!(sql.contains("(e.timestamp, e.id) < ($12, $13)"), "{sql}");
        assert!(
            sql.ends_with("ORDER BY e.timestamp DESC, e.id DESC LIMIT $14"),
            "{sql}"
        );
    }

    #[test]
    fn test_list_query_security_only_matches_classified_and_security_level() {
        let mut filter = base_filter();
        filter.security_only = true;
        let sql = build_list_query(&filter, 10).build().sql().to_string();
        assert!(
            sql.contains("AND (e.threat_level <> 'none' OR e.level = 'security')"),
            "{sql}"
        );
    }

    #[test]
    fn test_list_query_noise_only_and_level_threat() {
        let mut filter = base_filter();
        filter.noise = NoiseScope::Only;
        filter.threat = Some(ThreatFilter::Level("high".into()));
        let sql = build_list_query(&filter, 10).build().sql().to_string();
        assert!(sql.contains("AND e.is_noise"));
        assert!(!sql.contains("NOT e.is_noise"));
        assert!(sql.contains("e.threat_level = $3"));
    }

    #[test]
    fn test_nginx_summary_queries_scope_by_host_service_and_window() {
        for sql in [
            NGINX_SUMMARY,
            NGINX_TRAFFIC,
            NGINX_TOP_PATHS,
            NGINX_TOP_CLIENTS,
            NGINX_NOISE_REASONS,
        ] {
            assert!(
                sql.contains("s.unit_type = 'nginx-vhost' AND e.source_host = $1 AND s.name = $2"),
                "{sql}"
            );
            assert!(
                sql.contains("e.timestamp >= $3 AND e.timestamp < $4"),
                "{sql}"
            );
        }
        assert!(NGINX_SUMMARY.contains("FILTER (WHERE NOT e.is_noise) AS requests"));
    }

    #[test]
    fn test_security_queries_apply_predicate_and_optional_scope() {
        for sql in [
            SECURITY_BY_LEVEL,
            SECURITY_BY_CATEGORY,
            SECURITY_TOP_SOURCES,
            SECURITY_LATEST,
        ] {
            assert!(
                sql.contains("(e.threat_level <> 'none' OR e.level = 'security')"),
                "{sql}"
            );
            assert!(
                sql.contains("($1::text IS NULL OR e.source_host = $1)"),
                "{sql}"
            );
            assert!(sql.contains("($2::text IS NULL OR s.name = $2)"), "{sql}");
            assert!(
                sql.contains("e.timestamp >= $3 AND e.timestamp < $4"),
                "{sql}"
            );
        }
    }

    #[test]
    fn test_service_stat_queries_scope_kind_and_window() {
        assert!(VHOST_STATS.contains("s.unit_type = 'nginx-vhost'"));
        assert!(VHOST_STATS.contains("e.timestamp >= $1 AND e.timestamp < $2"));
        assert!(VHOST_STATS.contains("GROUP BY 1, 2"));
        assert!(CONTAINER_STATS.contains("s.unit_type = 'docker-container'"));
        assert!(CONTAINER_STATS.contains("count(*) FILTER (WHERE e.level = 'error') AS errors"));
        assert!(CONTAINER_STATS.contains("e.timestamp >= $1 AND e.timestamp < $2"));
    }
}
