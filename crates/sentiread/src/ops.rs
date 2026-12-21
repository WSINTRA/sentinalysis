//! Operational read endpoints (`read:ops`): hosts and metrics, nginx and
//! Docker logs, the security summary and the log browser.
//!
//! Every handler validates its parameters before touching the database and
//! answers with JSON in the stored (`snake_case`) shape. Windows are UTC and
//! bounded; the log browser pages by keyset cursor.

use std::collections::HashMap;

use actix_web::{HttpRequest, HttpResponse, web};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use sentinel::db::repositories::agent_repo::ONLINE_WINDOW_SECS;
use sentinel::db::repositories::log_entry_repo::{
    LogEntryRow, LogFilter, NoiseScope, ThreatFilter,
};
use sentinel::db::repositories::system_metric_repo::LatestMetric;
use sentinel_auth::Permission;
use serde::{Deserialize, Serialize};

use crate::http::{HttpState, bad_request, internal, require, secure};
use crate::query;

/// How recent a telemetry event must be for its daemon to count as
/// relaying telemetry (`telemetry_active`).
const TELEMETRY_ACTIVE_MINUTES: i64 = 15;
/// Default page size of the log browser.
const DEFAULT_LIMIT: i64 = 100;
/// Largest page size of the log browser.
const MAX_LIMIT: i64 = 500;
/// Host metrics ranges: `(name, span seconds, bucket seconds)`.
const METRIC_RANGES: [(&str, i64, i64); 4] = [
    ("1h", 3_600, 60),
    ("6h", 21_600, 300),
    ("24h", 86_400, 1_200),
    ("7d", 604_800, 7_200),
];
/// Candidate chart bucket widths, coarsest last.
const BUCKET_STEPS: [i64; 9] = [60, 300, 600, 1_800, 3_600, 7_200, 21_600, 43_200, 86_400];

/// `?days=7`, or `?from=2026-12-01&to=2026-12-07` (UTC dates, `to`
/// inclusive). Default 1 day, at most [`query::MAX_OPS_DAYS`].
#[derive(Debug, Deserialize)]
pub(crate) struct WindowQuery {
    days: Option<i64>,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
}

impl WindowQuery {
    fn resolve(&self, now: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
        query::window(self.days, self.from, self.to, 1, query::MAX_OPS_DAYS, now)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct MetricsQuery {
    range: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecurityQuery {
    days: Option<i64>,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    host: Option<String>,
    service: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct LogsQuery {
    kind: Option<String>,
    host: Option<String>,
    service: Option<String>,
    level: Option<String>,
    threat: Option<String>,
    status: Option<i16>,
    noise: Option<String>,
    security: Option<bool>,
    q: Option<String>,
    days: Option<i64>,
    from: Option<NaiveDate>,
    to: Option<NaiveDate>,
    before: Option<String>,
    limit: Option<i64>,
}

/// One daemon with its liveness and its newest metric point.
#[derive(Debug, Serialize)]
struct HostRow {
    agent_id: String,
    hostname: String,
    online: bool,
    first_seen_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
    telemetry_active: bool,
    metrics: Option<HostMetrics>,
}

/// The newest metric point of a host, as the overview shows it.
#[derive(Debug, Serialize)]
struct HostMetrics {
    timestamp: DateTime<Utc>,
    cpu_usage_percent: f64,
    memory_used_bytes: i64,
    memory_total_bytes: i64,
    disk_used_bytes: i64,
    disk_total_bytes: i64,
    load_avg_1m: f64,
    load_avg_5m: f64,
}

impl From<LatestMetric> for HostMetrics {
    fn from(m: LatestMetric) -> Self {
        Self {
            timestamp: m.timestamp,
            cpu_usage_percent: m.cpu_usage_percent,
            memory_used_bytes: m.memory_used_bytes,
            memory_total_bytes: m.memory_total_bytes,
            disk_used_bytes: m.disk_used_bytes,
            disk_total_bytes: m.disk_total_bytes,
            load_avg_1m: m.load_avg_1m,
            load_avg_5m: m.load_avg_5m,
        }
    }
}

/// The log browser's answer: one page of entries, newest first, and the
/// cursor for the next (older) page when there may be more.
#[derive(Debug, Serialize)]
struct LogsResponse {
    entries: Vec<LogEntryRow>,
    next_before: Option<String>,
}

/// Trims a query value and treats an empty string as absent.
fn clean(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Applies a validator to an optional query value.
fn validated(
    value: Option<String>,
    check: fn(&str) -> Result<String, String>,
) -> Result<Option<String>, String> {
    match clean(value) {
        Some(v) => check(&v).map(Some),
        None => Ok(None),
    }
}

/// A chart bucket width giving roughly 48 buckets over `span`.
#[must_use]
fn bucket_seconds_for(span: Duration) -> i64 {
    let target = span.num_seconds().max(1) / 48;
    BUCKET_STEPS
        .iter()
        .copied()
        .find(|&step| step >= target)
        .unwrap_or(86_400)
}

/// `GET /api/v1/hosts` — every daemon with its online state, latest
/// metrics and whether it relayed telemetry recently.
pub(crate) async fn hosts(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let now = Utc::now();
    let since = now - Duration::minutes(TELEMETRY_ACTIVE_MINUTES);
    let (agents, metrics, active) = match tokio::try_join!(
        state.agents.list_with_status(ONLINE_WINDOW_SECS),
        state.metrics.latest_per_host(),
        state.agents.telemetry_active_agents(since),
    ) {
        Ok(joined) => joined,
        Err(e) => return internal(&e),
    };
    let mut by_host: HashMap<String, HostMetrics> = metrics
        .into_iter()
        .map(|m| (m.host.clone(), HostMetrics::from(m)))
        .collect();
    let rows: Vec<HostRow> = agents
        .into_iter()
        .map(|a| HostRow {
            telemetry_active: active.iter().any(|id| id == &a.agent_id),
            metrics: by_host.remove(&a.hostname),
            agent_id: a.agent_id,
            hostname: a.hostname,
            online: a.online,
            first_seen_at: a.first_seen_at,
            last_seen_at: a.last_seen_at,
        })
        .collect();
    secure(HttpResponse::Ok()).json(serde_json::json!({ "now": now, "hosts": rows }))
}

/// `GET /api/v1/hosts/{host}/metrics?range=24h` — downsampled series for
/// one host (`1h`, `6h`, `24h` or `7d`).
pub(crate) async fn host_metrics(
    req: HttpRequest,
    path: web::Path<String>,
    query: web::Query<MetricsQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let host = match query::host(&path) {
        Ok(h) => h,
        Err(e) => return bad_request(&e),
    };
    let range = clean(query.range.clone()).unwrap_or_else(|| "24h".to_string());
    let Some(&(name, span, bucket)) = METRIC_RANGES.iter().find(|(n, _, _)| *n == range) else {
        return bad_request("range must be one of 1h, 6h, 24h, 7d");
    };
    let to = Utc::now();
    let from = to - Duration::seconds(span);
    let points = match state.metrics.series(&host, from, to, bucket).await {
        Ok(p) => p,
        Err(e) => return internal(&e),
    };
    secure(HttpResponse::Ok()).json(serde_json::json!({
        "host": host,
        "range": name,
        "from": from,
        "to": to,
        "bucket_seconds": bucket,
        "points": points,
    }))
}

/// `GET /api/v1/nginx/services?days=1` — every nginx vhost with its
/// window totals.
pub(crate) async fn nginx_services(
    req: HttpRequest,
    query: web::Query<WindowQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let (from, to) = match query.resolve(Utc::now()) {
        Ok(w) => w,
        Err(e) => return bad_request(&e),
    };
    match state.logs.vhost_stats(from, to).await {
        Ok(services) => secure(HttpResponse::Ok()).json(serde_json::json!({
            "from": from,
            "to": to,
            "services": services,
        })),
        Err(e) => internal(&e),
    }
}

/// `GET /api/v1/nginx/{host}/{service}/summary?days=1` — one vhost's
/// headline numbers, traffic buckets, top paths and clients, noise
/// breakdown.
pub(crate) async fn nginx_summary(
    req: HttpRequest,
    path: web::Path<(String, String)>,
    query: web::Query<WindowQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let (host, service) = path.into_inner();
    let host = match query::host(&host) {
        Ok(h) => h,
        Err(e) => return bad_request(&e),
    };
    let service = match query::service(&service) {
        Ok(s) => s,
        Err(e) => return bad_request(&e),
    };
    let (from, to) = match query.resolve(Utc::now()) {
        Ok(w) => w,
        Err(e) => return bad_request(&e),
    };
    let bucket = bucket_seconds_for(to - from);
    match state
        .logs
        .nginx_detail(&host, &service, from, to, bucket)
        .await
    {
        Ok(detail) => secure(HttpResponse::Ok()).json(detail),
        Err(e) => internal(&e),
    }
}

/// `GET /api/v1/docker/containers?days=1` — every Docker container with its
/// window totals.
pub(crate) async fn docker_containers(
    req: HttpRequest,
    query: web::Query<WindowQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let (from, to) = match query.resolve(Utc::now()) {
        Ok(w) => w,
        Err(e) => return bad_request(&e),
    };
    match state.logs.container_stats(from, to).await {
        Ok(containers) => secure(HttpResponse::Ok()).json(serde_json::json!({
            "from": from,
            "to": to,
            "containers": containers,
        })),
        Err(e) => internal(&e),
    }
}

/// `GET /api/v1/security/summary?days=1&host=&service=` — security events
/// by level and category, top source addresses, latest events.
pub(crate) async fn security_summary(
    req: HttpRequest,
    query: web::Query<SecurityQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let (from, to) = match query::window(
        query.days,
        query.from,
        query.to,
        1,
        query::MAX_OPS_DAYS,
        Utc::now(),
    ) {
        Ok(w) => w,
        Err(e) => return bad_request(&e),
    };
    let host = match validated(query.host.clone(), query::host) {
        Ok(h) => h,
        Err(e) => return bad_request(&e),
    };
    let service = match validated(query.service.clone(), query::service) {
        Ok(s) => s,
        Err(e) => return bad_request(&e),
    };
    match state
        .logs
        .security_summary(host.as_deref(), service.as_deref(), from, to)
        .await
    {
        Ok(summary) => secure(HttpResponse::Ok()).json(summary),
        Err(e) => internal(&e),
    }
}

/// Validates the log browser query into a [`LogFilter`] and a page size.
fn parse_logs_query(q: &LogsQuery, now: DateTime<Utc>) -> Result<(LogFilter, i64), String> {
    let (from, to) = query::window(q.days, q.from, q.to, 1, query::MAX_OPS_DAYS, now)?;
    let unit_type = match clean(q.kind.clone()).as_deref() {
        None => None,
        Some("nginx") => Some("nginx-vhost".to_string()),
        Some("docker") => Some("docker-container".to_string()),
        Some("system") => Some("system-log".to_string()),
        Some(_) => return Err("kind must be nginx, docker or system".into()),
    };
    let host = validated(q.host.clone(), query::host)?;
    let service = validated(q.service.clone(), query::service)?;
    let level = validated(q.level.clone(), query::level)?;
    let threat = match clean(q.threat.clone()) {
        None => None,
        Some(t) if t == "any" => Some(ThreatFilter::Any),
        Some(t) => Some(ThreatFilter::Level(query::threat_level(&t)?)),
    };
    let status_class = match q.status {
        None => None,
        Some(class) if (1..=5).contains(&class) => Some(class),
        Some(_) => return Err("status must be 1..=5 (the status class)".into()),
    };
    let noise = match clean(q.noise.clone()).as_deref() {
        None | Some("exclude") => NoiseScope::Exclude,
        Some("include") => NoiseScope::Include,
        Some("only") => NoiseScope::Only,
        Some(_) => return Err("noise must be exclude, include or only".into()),
    };
    let search = match clean(q.q.clone()) {
        None => None,
        Some(text) => {
            if to - from > Duration::days(query::MAX_SEARCH_DAYS) {
                return Err(format!(
                    "a text search spans at most {} days",
                    query::MAX_SEARCH_DAYS
                ));
            }
            Some(query::search(&text)?)
        }
    };
    let before = match clean(q.before.clone()) {
        None => None,
        Some(cursor) => Some(query::decode_cursor(&cursor)?),
    };
    let limit = q.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit) {
        return Err(format!("limit must be 1..={MAX_LIMIT}"));
    }
    Ok((
        LogFilter {
            unit_type,
            host,
            service,
            level,
            threat,
            status_class,
            noise,
            security_only: q.security.unwrap_or(false),
            search,
            from,
            to,
            before,
        },
        limit,
    ))
}

/// `GET /api/v1/logs` — the log browser: filter by kind, host, service,
/// level, threat, status class, noise and a search string; page with
/// `before`.
pub(crate) async fn logs(
    req: HttpRequest,
    query: web::Query<LogsQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Err(resp) = require(&req, &state, Permission::ReadOps).await {
        return resp;
    }
    let (filter, limit) = match parse_logs_query(&query, Utc::now()) {
        Ok(parsed) => parsed,
        Err(e) => return bad_request(&e),
    };
    let entries = match state.logs.list(&filter, limit).await {
        Ok(rows) => rows,
        Err(e) => return internal(&e),
    };
    let next_before = if entries.len() as i64 == limit {
        entries
            .last()
            .map(|e| query::encode_cursor(e.timestamp, e.id))
    } else {
        None
    };
    secure(HttpResponse::Ok()).json(LogsResponse {
        entries,
        next_before,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap()
    }

    fn base_logs_query() -> LogsQuery {
        LogsQuery {
            kind: None,
            host: None,
            service: None,
            level: None,
            threat: None,
            status: None,
            noise: None,
            security: None,
            q: None,
            days: None,
            from: None,
            to: None,
            before: None,
            limit: None,
        }
    }

    #[test]
    fn test_bucket_seconds_for_keeps_buckets_under_sixty() {
        assert_eq!(bucket_seconds_for(Duration::hours(1)), 300);
        assert_eq!(bucket_seconds_for(Duration::hours(24)), 1_800);
        assert_eq!(bucket_seconds_for(Duration::days(7)), 21_600);
        assert_eq!(bucket_seconds_for(Duration::days(30)), 86_400);
    }

    #[test]
    fn test_parse_logs_query_defaults() {
        let (filter, limit) = parse_logs_query(&base_logs_query(), now()).unwrap();
        assert_eq!(limit, DEFAULT_LIMIT);
        assert_eq!(filter.noise, NoiseScope::Exclude);
        assert!(filter.unit_type.is_none());
        assert!(filter.threat.is_none());
        assert!(filter.before.is_none());
        assert_eq!(filter.from, now() - Duration::days(1));
        assert_eq!(filter.to, now());
    }

    #[test]
    fn test_parse_logs_query_maps_every_filter() {
        let q = LogsQuery {
            kind: Some("nginx".into()),
            host: Some("web-01".into()),
            service: Some("shop.example.com".into()),
            level: Some("security".into()),
            threat: Some("any".into()),
            status: Some(5),
            noise: Some("include".into()),
            security: Some(true),
            q: Some("login".into()),
            days: Some(7),
            from: None,
            to: None,
            before: None,
            limit: Some(50),
        };
        let (filter, limit) = parse_logs_query(&q, now()).unwrap();
        assert_eq!(limit, 50);
        assert_eq!(filter.unit_type.as_deref(), Some("nginx-vhost"));
        assert_eq!(filter.host.as_deref(), Some("web-01"));
        assert_eq!(filter.service.as_deref(), Some("shop.example.com"));
        assert_eq!(filter.level.as_deref(), Some("security"));
        assert_eq!(filter.threat, Some(ThreatFilter::Any));
        assert_eq!(filter.status_class, Some(5));
        assert_eq!(filter.noise, NoiseScope::Include);
        assert!(filter.security_only);
        assert_eq!(filter.search.as_deref(), Some("login"));
    }

    #[test]
    fn test_parse_logs_query_refuses_bad_values() {
        let bad: Vec<fn(&mut LogsQuery)> = vec![
            |q| q.kind = Some("apache".into()),
            |q| q.level = Some("LOUD".into()),
            |q| q.threat = Some("extreme".into()),
            |q| q.status = Some(9),
            |q| q.noise = Some("maybe".into()),
            |q| q.limit = Some(0),
            |q| q.limit = Some(MAX_LIMIT + 1),
            |q| q.host = Some("bad\nhost".into()),
            |q| q.service = Some("a b".into()),
            |q| q.before = Some("garbage".into()),
            |q| q.q = Some("x".repeat(201)),
        ];
        for (i, mutate) in bad.into_iter().enumerate() {
            let mut q = base_logs_query();
            mutate(&mut q);
            assert!(parse_logs_query(&q, now()).is_err(), "case {i}");
        }
    }

    #[test]
    fn test_parse_logs_query_treats_blank_optional_values_as_absent() {
        let mut q = base_logs_query();
        q.kind = Some("  ".into());
        q.host = Some(String::new());
        q.q = Some("   ".into());
        let (filter, _) = parse_logs_query(&q, now()).unwrap();
        assert!(filter.unit_type.is_none());
        assert!(filter.host.is_none());
        assert!(filter.search.is_none());
    }

    #[test]
    fn test_parse_logs_query_limits_search_window() {
        let mut q = base_logs_query();
        q.q = Some("login".into());
        q.days = Some(7);
        assert!(parse_logs_query(&q, now()).is_ok());
        q.days = Some(8);
        let err = parse_logs_query(&q, now()).unwrap_err();
        assert!(err.contains("7 days"), "{err}");
    }

    #[test]
    fn test_parse_logs_query_decodes_cursor_and_threat_level() {
        let ts = Utc.timestamp_millis_opt(1_800_000_000_000).unwrap();
        let id = uuid::Uuid::new_v4();
        let mut q = base_logs_query();
        q.before = Some(query::encode_cursor(ts, id));
        q.threat = Some("high".into());
        let (filter, _) = parse_logs_query(&q, now()).unwrap();
        assert_eq!(filter.before, Some((ts, id)));
        assert_eq!(filter.threat, Some(ThreatFilter::Level("high".to_string())));
    }
}
