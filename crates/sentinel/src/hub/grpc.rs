//! The gRPC ingestion service (`sentinel.v1.Ingest`).
//!
//! Authentication happens in-handler: metadata key + per-connection rate
//! budget are checked before any expensive work. The authenticated
//! [`Principal`] provides the trusted identity — handlers never read
//! identity from the message (there are no identity fields in the
//! protocol).

use std::sync::Arc;

use chrono::{TimeZone, Utc};
use tonic::{Request, Response, Status};

use crate::db::models::InsertLogEntry;
use crate::db::models::InsertService;
use crate::db::repositories::agent_repo::AgentRepository;
use crate::db::repositories::api_key_repo::ApiKeyRepository;
use crate::db::repositories::log_entry_repo::LogEntryRepository;
use crate::db::repositories::service_repo::ServiceRepository;
use crate::db::repositories::system_metric_repo::{InsertSystemMetric, SystemMetricRepository};
use crate::db::repositories::telemetry_repo::{InsertTelemetryEvent, TelemetryRepository};
use crate::hub::pb::ingest_server::Ingest;
use crate::hub::pb::{
    Ack, LogLine, LogsRequest, MetricPoint, MetricsRequest, ParsedLogEntry, TelemetryEvent,
    TelemetryRequest,
};
use crate::hub::telemetry_stats::TelemetryStats;
use crate::hub::validate;
use crate::wire;
use sentinel_auth::{AuthError, AuthService, Denied, Permission, Principal};

/// The gRPC ingestion service. Cheap to clone; shares the auth cache.
#[derive(Clone)]
pub struct IngestService {
    auth: AuthService,
    agents: AgentRepository,
    metrics: SystemMetricRepository,
    logs: LogEntryRepository,
    services: ServiceRepository,
    telemetry: TelemetryRepository,
    stats: TelemetryStats,
}

impl IngestService {
    /// Builds the service from the shared pool.
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self {
            auth: AuthService::new(Arc::new(ApiKeyRepository::new(pool.clone()))),
            agents: AgentRepository::new(pool.clone()),
            metrics: SystemMetricRepository::new(pool.clone()),
            logs: LogEntryRepository::new(pool.clone()),
            services: ServiceRepository::new(pool.clone()),
            telemetry: TelemetryRepository::new(pool),
            stats: TelemetryStats::new(),
        }
    }

    /// Shares telemetry counters with the HTTP status endpoint.
    #[must_use]
    pub fn with_stats(mut self, stats: TelemetryStats) -> Self {
        self.stats = stats;
        self
    }

    /// Uses `auth` instead of building its own authenticator. The hub
    /// builds them up front so it can sweep their rate limiters.
    #[must_use]
    pub fn with_auth(mut self, auth: AuthService) -> Self {
        self.auth = auth;
        self
    }

    /// Authenticates the request: extracts `x-api-key` metadata, applies
    /// the per-IP attempt budget, then verifies the key.
    // `tonic::Status` is the required error type of the handler trait.
    #[allow(unknown_lints, clippy::result_large_err)]
    async fn authorize(
        &self,
        request: &Request<impl std::fmt::Debug>,
    ) -> Result<Principal, Status> {
        let raw_key = request
            .metadata()
            .get("x-api-key")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| Status::unauthenticated("missing x-api-key metadata"))?;

        let ip = request
            .remote_addr()
            .map_or_else(|| "unknown".to_string(), |addr| addr.ip().to_string());
        if let Err(e) = self.auth.check_ip_budget(&ip) {
            return Err(auth_status(&e, &ip));
        }

        match self.auth.authenticate(raw_key).await {
            Ok(principal) => Ok(principal),
            Err(e) => Err(auth_status(&e, &ip)),
        }
    }
}

/// Maps a [`Denied`] to the gRPC status sent to the caller. A free
/// function, not `From`: `Denied` now lives in `sentinel-auth`, so the
/// orphan rule forbids the impl here.
fn denied_status(denied: Denied) -> Status {
    Status::permission_denied(denied.to_string())
}

/// Maps an [`AuthError`] to a gRPC status, logging failures for the audit trail.
fn auth_status(error: &AuthError, ip: &str) -> Status {
    // Audit log for failures (success is not logged to avoid noise).
    if !matches!(error, AuthError::Storage(_)) {
        tracing::warn!(ip, "gRPC auth failure: {error}");
    }
    match error {
        AuthError::Malformed | AuthError::UnknownKey | AuthError::BadSignature => {
            Status::unauthenticated(error.to_string())
        }
        AuthError::RateLimited => Status::resource_exhausted(error.to_string()),
        AuthError::Storage(message) => {
            Status::internal(format!("authentication storage failure: {message}"))
        }
    }
}

/// Converts proto milliseconds to a UTC timestamp.
fn ts_from_ms(ms: i64) -> chrono::DateTime<Utc> {
    Utc.timestamp_millis_opt(ms)
        .single()
        .unwrap_or_else(Utc::now)
}

/// A free-text field cut to the most the hub keeps, with a `…` marker.
fn clamp_field(value: &str, max_bytes: usize) -> String {
    let clamped = crate::wire::clamp_utf8(value, max_bytes);
    if clamped.len() < value.len() {
        tracing::debug!(
            field_bytes = value.len(),
            max_bytes,
            "clamped an overlong optional field"
        );
    }
    clamped
}

/// Validates a metric point; returns the DB-ready struct or a reject reason.
fn validate_point(point: &MetricPoint, hostname: &str) -> Result<InsertSystemMetric, String> {
    let timestamp = ts_from_ms(point.timestamp_ms);
    validate::timestamp(timestamp, Utc::now())?;

    let finite = |value: f64, name: &str| -> Result<f64, String> {
        if value.is_finite() && value >= 0.0 {
            Ok(value)
        } else {
            Err(format!("{name} must be a finite non-negative number"))
        }
    };

    Ok(InsertSystemMetric {
        host: Some(hostname.to_string()),
        timestamp,
        cpu_usage_percent: finite(point.cpu_percent, "cpu_percent")?,
        memory_used_bytes: point.mem_used_bytes.min(i64::MAX as u64) as i64,
        memory_total_bytes: point.mem_total_bytes.min(i64::MAX as u64) as i64,
        disk_used_bytes: point.disk_used_bytes.min(i64::MAX as u64) as i64,
        disk_total_bytes: point.disk_total_bytes.min(i64::MAX as u64) as i64,
        load_avg_1m: finite(point.load_1m, "load_1m")?,
        load_avg_5m: finite(point.load_5m, "load_5m")?,
        network_rx_bytes: point.net_rx_bytes_total.min(i64::MAX as u64) as i64,
        network_tx_bytes: point.net_tx_bytes_total.min(i64::MAX as u64) as i64,
    })
}

/// Converts a proto log line to a DB-ready entry; `Err` for invalid lines
/// (counted and reported, never silently dropped).
fn validate_log_line(line: &LogLine, hostname: &str) -> Result<InsertLogEntry, String> {
    validate::container(&line.container)?;
    validate::stream(&line.stream)?;
    let timestamp = ts_from_ms(line.timestamp_ms);
    validate::timestamp(timestamp, Utc::now())?;
    let message = validate::sanitize_message(&line.message);

    // stderr lines carry an error level; stdout is info.
    let level = if line.stream == "stderr" {
        "error"
    } else {
        "info"
    };

    Ok(InsertLogEntry {
        service_id: None, // resolved below by container name
        timestamp,
        level: level.into(),
        message: message.clone(),
        raw_line: Some(message),
        client_ip: None,
        request_path: None,
        status_code: None,
        response_time_ms: None,
        is_noise: false,
        noise_reason: None,
        threat_level: "none".into(),
        threat_categories: vec![],
        source_host: Some(hostname.into()),
    })
}

/// A parsed entry ready for storage, plus the service identity the agent
/// resolved locally (the hub owns the `services` rows).
struct ParsedIngest {
    entry: InsertLogEntry,
    service_name: String,
    service_unit_type: String,
    virtual_host: Option<String>,
}

/// Converts an agent-parsed entry to a DB-ready record. The entry is
/// already classified by the agent's pipeline: the hub validates shapes
/// and bounds only, never re-parses or re-classifies (AGENTS.md).
fn validate_parsed_entry(parsed: &ParsedLogEntry, hostname: &str) -> Result<ParsedIngest, String> {
    let timestamp = ts_from_ms(parsed.timestamp_ms);
    validate::timestamp(timestamp, Utc::now())?;
    validate::level(&parsed.level)?;
    validate::threat_level(&parsed.threat_level)?;
    validate::threat_categories(&parsed.threat_categories)?;
    let message = validate::sanitize_message(&parsed.message);
    let raw_line = parsed.raw_line.as_deref().map(validate::sanitize_message);
    // Overlong optional fields are clamped, not refused: dropping the whole
    // entry would let a long URL hide a classified attack.
    let request_path = parsed
        .request_path
        .as_deref()
        .map(|path| clamp_field(path, validate::MAX_PATH_LEN));
    let noise_reason = parsed
        .noise_reason
        .as_deref()
        .map(|reason| clamp_field(reason, validate::MAX_SHORT_TEXT_LEN));
    if let Some(ip) = &parsed.client_ip {
        validate::client_ip(ip)?;
    }
    if let Some(path) = &request_path {
        validate::request_path(path)?;
    }
    if let Some(reason) = &noise_reason {
        validate::short_text(reason, "noise_reason")?;
    }
    let status_code = parsed.status_code.unwrap_or(0);
    if !(0..=599).contains(&status_code) {
        return Err(format!("status_code {status_code} out of range"));
    }
    if parsed.response_time_ms.is_some_and(|ms| ms < 0) {
        return Err("response_time_ms must be non-negative".to_string());
    }
    if parsed.service_name.is_empty() || parsed.service_unit_type.is_empty() {
        return Err("parsed entries must carry a service identity".to_string());
    }
    validate::service_name(&parsed.service_name)?;
    validate::unit_type(&parsed.service_unit_type)?;
    if let Some(vhost) = &parsed.virtual_host {
        validate::service_name(vhost)?;
    }

    Ok(ParsedIngest {
        entry: InsertLogEntry {
            service_id: None, // resolved below by service name
            timestamp,
            level: parsed.level.clone(),
            message,
            raw_line,
            client_ip: parsed.client_ip.clone(),
            request_path,
            status_code: if status_code == 0 {
                None // proto3 sentinel: 0 means "unset"
            } else {
                i16::try_from(status_code).ok()
            },
            response_time_ms: parsed.response_time_ms,
            is_noise: parsed.is_noise,
            noise_reason,
            threat_level: parsed.threat_level.clone(),
            threat_categories: parsed.threat_categories.clone(),
            source_host: Some(hostname.into()),
        },
        service_name: parsed.service_name.clone(),
        service_unit_type: parsed.service_unit_type.clone(),
        virtual_host: parsed.virtual_host.clone(),
    })
}

/// Checks a relayed event and maps it to a row; `agent_id` comes from the
/// key row.
pub fn validate_telemetry_event(
    event: &TelemetryEvent,
    agent_id: &str,
    now: chrono::DateTime<Utc>,
) -> Result<InsertTelemetryEvent, String> {
    validate::telemetry_event(event, now)?;
    Ok(InsertTelemetryEvent {
        app: event.app.clone(),
        agent_id: agent_id.to_string(),
        session: event.session.clone(),
        seq: event.seq.map(i64::from),
        idx: i32::try_from(event.idx).map_err(|_| "bad idx")?,
        name: event.name.clone(),
        timestamp: Utc
            .timestamp_millis_opt(event.timestamp_ms)
            .single()
            .ok_or("bad timestamp")?,
        app_version: event.app_version.clone(),
        visitor: event.visitor.clone(),
        browser: event.browser.clone(),
        os: event.os.clone(),
        bot: event.bot,
        measures: event.measures.clone().into_iter().collect(),
        labels: event.labels.clone().into_iter().collect(),
    })
}

#[tonic::async_trait]
impl Ingest for IngestService {
    async fn send_metrics(
        &self,
        request: Request<MetricsRequest>,
    ) -> Result<Response<Ack>, Status> {
        let principal = self.authorize(&request).await?;

        principal
            .require(Permission::IngestMetrics)
            .map_err(denied_status)?;
        let (agent_id, hostname) = principal.bound_agent().map_err(denied_status)?;

        let point = request
            .into_inner()
            .point
            .ok_or_else(|| Status::invalid_argument("missing metric point"))?;
        let metric = validate_point(&point, hostname).map_err(Status::invalid_argument)?;

        self.agents
            .upsert_seen(agent_id, hostname)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;
        self.metrics
            .insert(&metric)
            .await
            .map_err(|e| Status::internal(e.to_string()))?;

        Ok(Response::new(Ack {
            accepted: true,
            count: 1,
        }))
    }

    async fn send_logs(&self, request: Request<LogsRequest>) -> Result<Response<Ack>, Status> {
        let principal = self.authorize(&request).await?;

        principal
            .require(Permission::IngestLogs)
            .map_err(denied_status)?;
        let (_agent_id, hostname) = principal.bound_agent().map_err(denied_status)?;

        let req = request.into_inner();
        let total = req.lines.len() + req.parsed_lines.len();
        if total > wire::MAX_LINES_PER_REQUEST {
            return Err(Status::invalid_argument(format!(
                "batch exceeds {} lines",
                wire::MAX_LINES_PER_REQUEST
            )));
        }

        // Resolve (and create) one service row per source — containers for
        // raw Docker lines, and the agent-side vhost/filename identity for
        // parsed entries. Both mirror how the local daemon resolves
        // sources; the agent has no database, so IDs stay hub-local.
        let mut service_cache: std::collections::HashMap<(String, String), Option<uuid::Uuid>> =
            std::collections::HashMap::new();
        let mut entries = Vec::with_capacity(total);
        let mut rejected: usize = 0;

        for line in &req.lines {
            match validate_log_line(line, hostname) {
                Ok(mut entry) => {
                    let key = ("docker-container".to_string(), line.container.clone());
                    let resolved = if let Some(&cached) = service_cache.get(&key) {
                        cached
                    } else {
                        let created = self
                            .services
                            .get_or_create(&InsertService {
                                name: key.1.clone(),
                                unit_type: key.0.clone(),
                                log_paths: None,
                                virtual_host: None,
                            })
                            .await
                            .ok();
                        service_cache.insert(key, created);
                        created
                    };
                    entry.service_id = resolved;
                    entries.push(entry);
                }
                Err(reason) => {
                    rejected += 1;
                    tracing::debug!(reason, "rejected log line from {hostname}");
                }
            }
        }

        for parsed in &req.parsed_lines {
            match validate_parsed_entry(parsed, hostname) {
                Ok(mut ingest) => {
                    let key = (
                        ingest.service_unit_type.clone(),
                        ingest.service_name.clone(),
                    );
                    let resolved = if let Some(&cached) = service_cache.get(&key) {
                        cached
                    } else {
                        let created = self
                            .services
                            .get_or_create(&InsertService {
                                name: key.1.clone(),
                                unit_type: key.0.clone(),
                                log_paths: None,
                                virtual_host: ingest.virtual_host.clone(),
                            })
                            .await
                            .ok();
                        service_cache.insert(key, created);
                        created
                    };
                    ingest.entry.service_id = resolved;
                    entries.push(ingest.entry);
                }
                Err(reason) => {
                    rejected += 1;
                    tracing::debug!(reason, "rejected parsed entry from {hostname}");
                }
            }
        }

        if !entries.is_empty() {
            self.logs
                .insert_batch(&entries)
                .await
                .map_err(|e| Status::internal(e.to_string()))?;
        }

        tracing::debug!(
            hostname,
            accepted = entries.len(),
            rejected,
            "logs ingested"
        );
        Ok(Response::new(Ack {
            accepted: true,
            count: u32::try_from(entries.len()).unwrap_or(u32::MAX),
        }))
    }

    async fn send_telemetry(
        &self,
        request: Request<TelemetryRequest>,
    ) -> Result<Response<Ack>, Status> {
        let principal = self.authorize(&request).await?;

        let agent_id = match principal
            .require(Permission::IngestTelemetry)
            .and_then(|()| principal.bound_agent_id())
        {
            Ok(agent_id) => agent_id,
            Err(denied) => {
                self.stats.reject("permission", 1);
                return Err(denied_status(denied));
            }
        };

        let req = request.into_inner();
        if req.events.len() > wire::MAX_TELEMETRY_EVENTS {
            self.stats.reject("batch_too_large", 1);
            return Err(Status::invalid_argument(format!(
                "batch exceeds {} events",
                wire::MAX_TELEMETRY_EVENTS
            )));
        }

        let now = Utc::now();
        let mut rows = Vec::with_capacity(req.events.len());
        let (mut not_allowed, mut invalid) = (0u64, 0u64);
        for event in &req.events {
            if !principal.may_relay(&event.app) {
                not_allowed += 1;
                continue;
            }
            match validate_telemetry_event(event, agent_id, now) {
                Ok(row) => rows.push(row),
                Err(reason) => {
                    invalid += 1;
                    tracing::debug!(reason, agent_id, "rejected telemetry event");
                }
            }
        }
        if not_allowed > 0 {
            tracing::warn!(
                agent_id,
                events = not_allowed,
                "telemetry for an app not on this key's allowlist (hub-key allow-telemetry)"
            );
        }
        self.stats.reject("app_not_allowed", not_allowed);
        self.stats.reject("invalid", invalid);

        let stored = if rows.is_empty() {
            0
        } else {
            self.telemetry
                .insert_batch(&rows)
                .await
                .map_err(|e| Status::internal(e.to_string()))?
        };
        let duplicates = (rows.len() as u64).saturating_sub(stored);
        self.stats
            .forwarded(agent_id, now, stored, duplicates, req.edge.as_ref());

        tracing::debug!(
            agent_id,
            stored,
            duplicates,
            not_allowed,
            invalid,
            "telemetry ingested"
        );
        Ok(Response::new(Ack {
            accepted: true,
            count: u32::try_from(stored).unwrap_or(u32::MAX),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed_entry() -> ParsedLogEntry {
        ParsedLogEntry {
            timestamp_ms: Utc::now().timestamp_millis(),
            level: "security".into(),
            message: "GET /users?id=1 UNION SELECT".into(),
            raw_line: Some("192.0.2.1 - - [...] \"GET ...\"".into()),
            client_ip: Some("203.0.113.9".into()),
            request_path: Some("/users?id=1 UNION SELECT".into()),
            status_code: Some(400),
            response_time_ms: Some(12),
            is_noise: false,
            noise_reason: None,
            threat_level: "high".into(),
            threat_categories: vec!["sql-injection".into()],
            service_name: "api.example.com".into(),
            service_unit_type: "nginx-vhost".into(),
            virtual_host: Some("api.example.com".into()),
        }
    }

    #[test]
    fn test_validate_parsed_entry_maps_all_fields() {
        let ingest = validate_parsed_entry(&parsed_entry(), "vps1").unwrap();
        let e = &ingest.entry;
        assert_eq!(e.level, "security");
        assert_eq!(e.threat_level, "high");
        assert_eq!(e.threat_categories, vec!["sql-injection"]);
        assert_eq!(e.status_code, Some(400));
        assert_eq!(e.response_time_ms, Some(12));
        assert_eq!(e.client_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(e.source_host.as_deref(), Some("vps1"));
        assert!(e.raw_line.is_some());
        assert_eq!(ingest.service_name, "api.example.com");
        assert_eq!(ingest.service_unit_type, "nginx-vhost");
        assert_eq!(ingest.virtual_host.as_deref(), Some("api.example.com"));
    }

    #[test]
    fn test_validate_parsed_entry_rejects_bad_vocabularies() {
        let mut e = parsed_entry();
        e.level = "apocalyptic".into();
        assert!(validate_parsed_entry(&e, "h").is_err());

        let mut e = parsed_entry();
        e.threat_level = "catastrophic".into();
        assert!(validate_parsed_entry(&e, "h").is_err());

        let mut e = parsed_entry();
        e.client_ip = Some("not-an-ip".into());
        assert!(validate_parsed_entry(&e, "h").is_err());
    }

    #[test]
    fn test_validate_parsed_entry_rejects_bad_service_identity() {
        let mut e = parsed_entry();
        e.service_name = String::new();
        assert!(validate_parsed_entry(&e, "h").is_err());

        let mut e = parsed_entry();
        e.service_name = "../etc/passwd".into();
        assert!(validate_parsed_entry(&e, "h").is_err());

        let mut e = parsed_entry();
        e.service_unit_type = "NGINX VHOST".into();
        assert!(validate_parsed_entry(&e, "h").is_err());
    }

    #[test]
    fn test_validate_parsed_entry_rejects_far_future_timestamp() {
        let mut e = parsed_entry();
        e.timestamp_ms = (Utc::now() + chrono::Duration::hours(2)).timestamp_millis();
        assert!(validate_parsed_entry(&e, "h").is_err());
    }

    /// An old or buggy daemon may send more than the hub keeps. The entry
    /// survives with the field clamped: refusing it would let a long URL
    /// or user agent hide a classified attack.
    #[test]
    fn test_validate_parsed_entry_clamps_overlong_optional_fields() {
        let mut e = parsed_entry();
        e.request_path = Some(format!("/users?id=1 {}", "x".repeat(3000)));
        e.noise_reason = Some(format!("bot: {}", "x".repeat(300)));
        let ingest = validate_parsed_entry(&e, "h").unwrap();
        let path = ingest.entry.request_path.unwrap();
        assert!(path.starts_with("/users?id=1 "));
        assert!(path.ends_with('…'));
        assert!(path.len() <= validate::MAX_PATH_LEN);
        let reason = ingest.entry.noise_reason.unwrap();
        assert!(reason.ends_with('…'));
        assert!(reason.len() <= validate::MAX_SHORT_TEXT_LEN);
        assert_eq!(ingest.entry.threat_level, "high");
    }

    #[test]
    fn test_validate_parsed_entry_rejects_out_of_range_status() {
        let mut e = parsed_entry();
        e.status_code = Some(999);
        assert!(validate_parsed_entry(&e, "h").is_err());
        let mut e = parsed_entry();
        e.status_code = Some(0);
        // 0 means "unset" and maps to None.
        let ingest = validate_parsed_entry(&e, "h").unwrap();
        assert_eq!(ingest.entry.status_code, None);
    }

    #[test]
    fn test_validate_log_line_sets_source_host() {
        let line = LogLine {
            timestamp_ms: Utc::now().timestamp_millis(),
            container: "app".into(),
            stream: "stdout".into(),
            message: "hello".into(),
        };
        let e = validate_log_line(&line, "vps2").unwrap();
        assert_eq!(e.source_host.as_deref(), Some("vps2"));
        assert_eq!(e.level, "info");
    }

    fn telemetry_event() -> TelemetryEvent {
        TelemetryEvent {
            app: "demo-game".into(),
            session: "q7Z2mX0bYk4uTn1a".into(),
            seq: Some(3),
            idx: 1,
            name: "load".into(),
            timestamp_ms: Utc::now().timestamp_millis(),
            app_version: "beta1".into(),
            visitor: Some("0123456789abcdef".into()),
            browser: "chrome".into(),
            os: "ios".into(),
            bot: false,
            measures: [("ms.assets".to_string(), 9100.0)].into(),
            labels: [("ok".to_string(), "true".to_string())].into(),
        }
    }

    #[test]
    fn test_validate_telemetry_event_maps_fields_and_binds_agent() {
        let row = validate_telemetry_event(&telemetry_event(), "vps1", Utc::now()).unwrap();
        assert_eq!(row.agent_id, "vps1");
        assert_eq!((row.seq, row.idx), (Some(3), 1));
        assert_eq!(row.labels["ok"], "true");
        assert!((row.measures["ms.assets"] - 9100.0).abs() < f64::EPSILON);
    }

    #[test]
    fn test_validate_telemetry_event_rejects_bad_relays() {
        let now = Utc::now();
        let cases: Vec<fn(&mut TelemetryEvent)> = vec![
            |e| e.app = "Bad App".into(),
            |e| e.session = "x".into(),
            |e| e.name = "Load".into(),
            |e| e.visitor = Some("203.0.113.7".into()),
            |e| e.browser = "Mozilla/5.0 (X11)".into(),
            |e| e.app_version = String::new(),
            |e| e.timestamp_ms = 0,
            |e| {
                e.measures.insert("x".into(), f64::NAN);
            },
            |e| {
                e.labels.insert("msg".into(), "x".repeat(201));
            },
        ];
        for (i, mutate) in cases.into_iter().enumerate() {
            let mut e = telemetry_event();
            mutate(&mut e);
            assert!(
                validate_telemetry_event(&e, "vps1", now).is_err(),
                "case {i}"
            );
        }
    }
}
