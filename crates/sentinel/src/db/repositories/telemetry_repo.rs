//! Storage and read models for app telemetry (`telemetry_events`).
//!
//! Kept apart from `log_entries`: no IP or user-agent column exists here,
//! and no query joins the two tables. All insight queries skip bot-flagged
//! events unless a field says otherwise.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, QueryBuilder};
use uuid::Uuid;

use crate::error::SentinelError;

/// One event to store; `agent_id` comes from the key row.
#[derive(Debug, Clone, PartialEq)]
pub struct InsertTelemetryEvent {
    pub app: String,
    pub agent_id: String,
    pub session: String,
    pub seq: Option<i64>,
    pub idx: i32,
    pub name: String,
    pub timestamp: DateTime<Utc>,
    pub app_version: String,
    pub visitor: Option<String>,
    pub browser: String,
    pub os: String,
    pub bot: bool,
    pub measures: BTreeMap<String, f64>,
    pub labels: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct TelemetryRepository {
    pool: PgPool,
}

/// Rows per INSERT statement (15 binds each, well under the 65535 limit).
const INSERT_CHUNK: usize = 500;

impl TelemetryRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Stores events; a duplicate `(app, session, seq, idx)` is skipped.
    /// Returns the number of rows actually inserted.
    ///
    /// # Errors
    /// Database failure.
    pub async fn insert_batch(
        &self,
        events: &[InsertTelemetryEvent],
    ) -> Result<u64, SentinelError> {
        let mut inserted = 0;
        for chunk in events.chunks(INSERT_CHUNK) {
            inserted += build_insert_query(chunk)
                .build()
                .execute(&self.pool)
                .await?
                .rows_affected();
        }
        Ok(inserted)
    }

    /// Deletes every event older than `keep_days`, in batches of at most
    /// [`crate::db::PRUNE_BATCH`] rows until a pass deletes fewer.
    ///
    /// # Errors
    /// Database failure.
    pub async fn prune(&self, keep_days: u32) -> Result<u64, SentinelError> {
        let mut total = 0;
        loop {
            let deleted = sqlx::query(
                r"DELETE FROM telemetry_events
                  WHERE id IN (
                      SELECT id FROM telemetry_events
                      WHERE timestamp < NOW() - make_interval(days => $1)
                      LIMIT $2
                  )",
            )
            .bind(keep_days.cast_signed())
            .bind(crate::db::PRUNE_BATCH.cast_signed())
            .execute(&self.pool)
            .await?
            .rows_affected();
            total += deleted;
            if deleted < crate::db::PRUNE_BATCH {
                return Ok(total);
            }
        }
    }

    /// The apps with any events, for the dashboard's picker.
    ///
    /// # Errors
    /// Database failure.
    pub async fn apps(&self) -> Result<Vec<String>, SentinelError> {
        Ok(
            sqlx::query_scalar("SELECT DISTINCT app FROM telemetry_events ORDER BY app")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// The insights for `app` over `[from, to)`.
    ///
    /// # Errors
    /// Database failure.
    pub async fn insights(
        &self,
        app: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Insights, SentinelError> {
        let q = Window { app, from, to };
        Ok(Insights {
            app: app.to_string(),
            from,
            to,
            totals: self.totals(&q).await?,
            daily: q.rows(&self.pool, DAILY).await?,
            sources: q.rows(&self.pool, SOURCES).await?,
            events: q.rows(&self.pool, EVENTS).await?,
            measures: q.rows(&self.pool, MEASURES).await?,
            errors: q.rows(&self.pool, ERRORS).await?,
            versions: q.rows(&self.pool, VERSIONS).await?,
            platforms: q.rows(&self.pool, PLATFORMS).await?,
            outcomes: q.rows(&self.pool, OUTCOMES).await?,
            milestones: q.rows(&self.pool, MILESTONES).await?,
        })
    }

    async fn totals(&self, q: &Window<'_>) -> Result<Totals, SentinelError> {
        Ok(sqlx::query_as::<_, Totals>(TOTALS)
            .bind(q.app)
            .bind(q.from)
            .bind(q.to)
            .fetch_one(&self.pool)
            .await?)
    }

    /// The most recent raw events for `app` in `[from, to)`, newest first:
    /// whole stored rows, every label and measure included, bots flagged
    /// rather than filtered. `name` narrows to one event kind; `limit`
    /// bounds the page.
    ///
    /// # Errors
    /// Database failure.
    pub async fn recent_events(
        &self,
        app: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        name: Option<&str>,
        limit: i64,
    ) -> Result<Vec<TelemetryEventRow>, SentinelError> {
        Ok(sqlx::query_as::<_, TelemetryEventRow>(RECENT_EVENTS)
            .bind(app)
            .bind(from)
            .bind(to)
            .bind(name)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?)
    }
}

fn build_insert_query(events: &[InsertTelemetryEvent]) -> QueryBuilder<'_, Postgres> {
    let mut query = QueryBuilder::new(
        "INSERT INTO telemetry_events (app, agent_id, session, seq, idx, name, timestamp, \
         app_version, visitor, browser, os, bot, measures, labels) ",
    );
    query.push_values(events, |mut q, e| {
        q.push_bind(&e.app)
            .push_bind(&e.agent_id)
            .push_bind(&e.session)
            .push_bind(e.seq)
            .push_bind(e.idx)
            .push_bind(&e.name)
            .push_bind(e.timestamp)
            .push_bind(&e.app_version)
            .push_bind(e.visitor.as_deref())
            .push_bind(&e.browser)
            .push_bind(&e.os)
            .push_bind(e.bot)
            .push_bind(Json(&e.measures))
            .push_bind(Json(&e.labels));
    });
    query.push(" ON CONFLICT (app, session, seq, idx) WHERE seq IS NOT NULL DO NOTHING");
    query
}

struct Window<'a> {
    app: &'a str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
}

impl Window<'_> {
    async fn rows<T>(&self, pool: &PgPool, sql: &str) -> Result<Vec<T>, SentinelError>
    where
        T: for<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> + Send + Unpin,
    {
        Ok(sqlx::query_as::<_, T>(sql)
            .bind(self.app)
            .bind(self.from)
            .bind(self.to)
            .fetch_all(pool)
            .await?)
    }
}

/// Every query filters on these three binds.
macro_rules! scope {
    () => {
        "app = $1 AND timestamp >= $2 AND timestamp < $3"
    };
}

const TOTALS: &str = concat!(
    "SELECT count(*) FILTER (WHERE NOT bot) AS events,
            count(DISTINCT session) FILTER (WHERE NOT bot) AS sessions,
            count(DISTINCT (visitor, timestamp::date)) FILTER (WHERE NOT bot AND visitor IS NOT NULL)
                AS visitor_days,
            count(DISTINCT session) FILTER (WHERE bot) AS bot_sessions,
            count(DISTINCT session) FILTER (WHERE NOT bot AND name = 'play') AS played_sessions
     FROM telemetry_events WHERE ",
    scope!()
);

const DAILY: &str = concat!(
    "SELECT (timestamp AT TIME ZONE 'UTC')::date AS day,
            count(DISTINCT session) AS sessions,
            count(DISTINCT visitor) AS visitors,
            count(DISTINCT session) FILTER (WHERE name = 'play') AS played,
            count(*) AS events
     FROM telemetry_events WHERE NOT bot AND ",
    scope!(),
    " GROUP BY 1 ORDER BY 1"
);

/// Attribution from the `start` event's `src` block (`TELEMETRY_PLAN` §1).
const SOURCES: &str = concat!(
    "SELECT coalesce(nullif(labels->>'src.s', ''), nullif(labels->>'src.ref', ''), 'direct') AS source,
            coalesce(labels->>'src.c', '') AS campaign,
            count(DISTINCT session) AS sessions,
            count(DISTINCT visitor) AS visitors
     FROM telemetry_events WHERE NOT bot AND name = 'start' AND ",
    scope!(),
    " GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 50"
);

const EVENTS: &str = concat!(
    "SELECT name, count(*) AS events, count(DISTINCT session) AS sessions
     FROM telemetry_events WHERE NOT bot AND ",
    scope!(),
    " GROUP BY 1 ORDER BY 2 DESC LIMIT 100"
);

/// Percentiles of every numeric field per event kind (load phases
/// `load/ms.*`, frame rate `tick/fps.*`, play time `end/play_s`, ...).
const MEASURES: &str = concat!(
    "SELECT e.name, m.key AS measure, count(*) AS n,
            percentile_cont(0.5) WITHIN GROUP (ORDER BY (m.value #>> '{}')::float8) AS p50,
            percentile_cont(0.75) WITHIN GROUP (ORDER BY (m.value #>> '{}')::float8) AS p75,
            percentile_cont(0.9) WITHIN GROUP (ORDER BY (m.value #>> '{}')::float8) AS p90,
            percentile_cont(0.95) WITHIN GROUP (ORDER BY (m.value #>> '{}')::float8) AS p95
     FROM telemetry_events e, jsonb_each(e.measures) m
     WHERE NOT e.bot AND jsonb_typeof(m.value) = 'number' AND e.",
    scope!(),
    " GROUP BY 1, 2 ORDER BY 1, 2 LIMIT 200"
);

/// `err` events by fingerprint (or message when there is none).
const ERRORS: &str = concat!(
    "SELECT coalesce(labels->>'fp', left(labels->>'msg', 80), '?') AS fingerprint,
            coalesce(max(labels->>'kind'), '') AS kind,
            coalesce(max(labels->>'msg'), '') AS message,
            count(*) AS events,
            count(DISTINCT session) AS sessions,
            max(app_version) AS last_version,
            max(timestamp) AS last_seen
     FROM telemetry_events WHERE NOT bot AND name = 'err' AND ",
    scope!(),
    " GROUP BY 1 ORDER BY 5 DESC, 4 DESC LIMIT 25"
);

const VERSIONS: &str = concat!(
    "SELECT app_version AS version, count(DISTINCT session) AS sessions,
            min(timestamp) AS first_seen, max(timestamp) AS last_seen
     FROM telemetry_events WHERE NOT bot AND ",
    scope!(),
    " GROUP BY 1 ORDER BY 4 DESC LIMIT 20"
);

const PLATFORMS: &str = concat!(
    "SELECT browser, os, count(DISTINCT session) AS sessions
     FROM telemetry_events WHERE NOT bot AND ",
    scope!(),
    " GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 30"
);

/// `gpu` and `load` results: did WebGPU work, did the game load.
const OUTCOMES: &str = concat!(
    "SELECT name, coalesce(labels->>'ok', '?') AS outcome,
            coalesce(labels->>'why', '') AS why,
            count(DISTINCT session) AS sessions
     FROM telemetry_events WHERE NOT bot AND name IN ('gpu', 'load') AND ",
    scope!(),
    " GROUP BY 1, 2, 3 ORDER BY 1, 4 DESC LIMIT 50"
);

/// `ms` milestones (`TELEMETRY_PLAN` §1: `m` = kind, `id` = which).
const MILESTONES: &str = concat!(
    "SELECT coalesce(labels->>'m', '?') AS kind, coalesce(labels->>'id', '?') AS id,
            count(DISTINCT session) AS sessions
     FROM telemetry_events WHERE NOT bot AND name = 'ms' AND ",
    scope!(),
    " GROUP BY 1, 2 ORDER BY 3 DESC LIMIT 100"
);

/// The raw event browser: whole rows for one app and window, newest
/// first. Bots are kept and flagged (this is diagnostics, not insight);
/// `$4` is an optional event-name filter, `$5` the page size.
const RECENT_EVENTS: &str = concat!(
    "SELECT id, timestamp, name, session, seq, idx, app_version, visitor, browser, os, bot,
            labels, measures
     FROM telemetry_events WHERE ",
    scope!(),
    " AND ($4::text IS NULL OR name = $4)
     ORDER BY timestamp DESC, id DESC
     LIMIT $5"
);

/// The whole insights document (`GET /api/v1/telemetry/insights`).
#[derive(Debug, Clone, Serialize)]
pub struct Insights {
    pub app: String,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub totals: Totals,
    pub daily: Vec<DailyRow>,
    pub sources: Vec<SourceRow>,
    pub events: Vec<EventRow>,
    pub measures: Vec<MeasureRow>,
    pub errors: Vec<ErrorRow>,
    pub versions: Vec<VersionRow>,
    pub platforms: Vec<PlatformRow>,
    pub outcomes: Vec<OutcomeRow>,
    pub milestones: Vec<MilestoneRow>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Totals {
    pub events: i64,
    pub sessions: i64,
    /// Sum over days of that day's unique visitors (hashes do not link
    /// across days, so there is no "unique over the window").
    pub visitor_days: i64,
    pub bot_sessions: i64,
    pub played_sessions: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DailyRow {
    pub day: NaiveDate,
    pub sessions: i64,
    pub visitors: i64,
    pub played: i64,
    pub events: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SourceRow {
    pub source: String,
    pub campaign: String,
    pub sessions: i64,
    pub visitors: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct EventRow {
    pub name: String,
    pub events: i64,
    pub sessions: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct MeasureRow {
    pub name: String,
    pub measure: String,
    pub n: i64,
    pub p50: Option<f64>,
    pub p75: Option<f64>,
    pub p90: Option<f64>,
    pub p95: Option<f64>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct ErrorRow {
    pub fingerprint: String,
    pub kind: String,
    pub message: String,
    pub events: i64,
    pub sessions: i64,
    pub last_version: Option<String>,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct VersionRow {
    pub version: String,
    pub sessions: i64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PlatformRow {
    pub browser: String,
    pub os: String,
    pub sessions: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct OutcomeRow {
    pub name: String,
    pub outcome: String,
    pub why: String,
    pub sessions: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct MilestoneRow {
    pub kind: String,
    pub id: String,
    pub sessions: i64,
}

/// One stored event as the read API shows it: the whole raw payload,
/// every label and measure the page sent.
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct TelemetryEventRow {
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub name: String,
    pub session: String,
    pub seq: Option<i64>,
    pub idx: i32,
    pub app_version: String,
    pub visitor: Option<String>,
    pub browser: String,
    pub os: String,
    pub bot: bool,
    pub labels: Json<BTreeMap<String, String>>,
    pub measures: Json<BTreeMap<String, f64>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Execute;

    fn event(i: i32) -> InsertTelemetryEvent {
        InsertTelemetryEvent {
            app: "demo-game".into(),
            agent_id: "vps1".into(),
            session: "q7Z2mX0bYk4uTn1a".into(),
            seq: Some(0),
            idx: i,
            name: "tick".into(),
            timestamp: Utc::now(),
            app_version: "beta1".into(),
            visitor: None,
            browser: "chrome".into(),
            os: "ios".into(),
            bot: false,
            measures: BTreeMap::new(),
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn test_insert_query_dedupes_on_session_seq_idx() {
        let events = [event(0), event(1)];
        let mut q = build_insert_query(&events);
        let sql = q.build().sql().to_string();
        assert!(
            sql.ends_with("ON CONFLICT (app, session, seq, idx) WHERE seq IS NOT NULL DO NOTHING")
        );
        assert_eq!(sql.matches('$').count(), 28);
    }

    #[test]
    fn test_insights_queries_scope_and_skip_bots() {
        for sql in [
            DAILY, SOURCES, EVENTS, MEASURES, ERRORS, VERSIONS, PLATFORMS, OUTCOMES, MILESTONES,
        ] {
            assert!(
                sql.contains("app = $1 AND timestamp >= $2 AND timestamp < $3"),
                "{sql}"
            );
            assert!(
                sql.contains("NOT bot") || sql.contains("NOT e.bot"),
                "{sql}"
            );
            // Every grouped query must group: a missing GROUP BY is a parse
            // error the database only reports when the endpoint runs.
            assert!(sql.contains("GROUP BY"), "{sql}");
        }
    }

    #[test]
    fn test_recent_events_is_scoped_bounded_and_keeps_bots() {
        assert!(
            RECENT_EVENTS.contains("app = $1 AND timestamp >= $2 AND timestamp < $3"),
            "{RECENT_EVENTS}"
        );
        assert!(
            RECENT_EVENTS.contains("($4::text IS NULL OR name = $4)"),
            "{RECENT_EVENTS}"
        );
        assert!(RECENT_EVENTS.ends_with("LIMIT $5"), "{RECENT_EVENTS}");
        assert!(
            !RECENT_EVENTS.contains("NOT bot"),
            "the raw browser shows bots, flagged: {RECENT_EVENTS}"
        );
    }
}
