//! The daemon's local beacon route for app telemetry.
//!
//! nginx on the app's own server proxies the page's same-origin
//! `POST /api/beacon` here (`POST /v1/telemetry/{app}` on 127.0.0.1), with
//! `X-Real-IP`. For each beacon this route:
//!
//! 1. knows the app and accepts only its configured `Origin`s;
//! 2. refuses bodies over `max_body_bytes`, and more than `rate_per_minute`
//!    beacons per client address (the address is a key in an in-memory
//!    rate limiter, nothing more);
//! 3. flags bots (user-agent markers, or the page's `wd: true` for
//!    `navigator.webdriver`) instead of dropping them;
//! 4. derives the same-day visitor hash from the address and the coarse
//!    browser/OS families, then **drops the address and the user agent**;
//! 5. validates the envelope and buffers the events for the hub.
//!
//! A forward task sends the buffer to the hub with `SendTelemetry` on a
//! fixed cadence, re-queueing a failed batch (bounded, oldest dropped).
//!
//! Nothing here logs an address, a user agent or a body. This route never
//! sees the tailed nginx logs, and the log pipeline never sees this salt.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use actix_web::http::StatusCode;
use actix_web::{HttpRequest, HttpResponse, web};
use chrono::Utc;
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use serde_json::Value;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::config::BeaconConfig;
use crate::daemon::HubClient;
use crate::daemon::batcher::BoundedBatcher;
use crate::error::SentinelError;
use crate::hub::pb::{EdgeStats, TelemetryEvent, TelemetryRequest};
use crate::telemetry::envelope::{
    BeaconEvent, EdgeContext, Limits, parse_envelope, validate_envelope,
};
use crate::telemetry::ua::classify;
use crate::telemetry::visitor::DaySalt;

/// Shared by the actix workers and the forward task.
pub struct BeaconState {
    apps: HashMap<String, Vec<String>>,
    max_body: usize,
    trust_x_real_ip: bool,
    limits: Limits,
    salt: Mutex<DaySalt>,
    limiter: RateLimiter<IpAddr, DashMapStateStore<IpAddr>, DefaultClock>,
    buffer: Mutex<BoundedBatcher<TelemetryEvent>>,
    counters: Mutex<EdgeStats>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl BeaconState {
    /// Builds the route state from config (validate the config first).
    #[must_use]
    pub fn new(config: &BeaconConfig) -> Self {
        let per_minute = NonZeroU32::new(config.rate_per_minute).unwrap_or(NonZeroU32::MIN);
        Self {
            apps: config
                .apps
                .iter()
                .map(|a| (a.name.clone(), a.origins.clone()))
                .collect(),
            max_body: config.max_body_bytes,
            trust_x_real_ip: config.trust_x_real_ip,
            limits: Limits::default(),
            salt: Mutex::new(DaySalt::new(Utc::now())),
            limiter: RateLimiter::keyed(Quota::per_minute(per_minute)),
            buffer: Mutex::new(BoundedBatcher::new(config.buffer_max)),
            counters: Mutex::new(EdgeStats::default()),
        }
    }

    fn refuse(&self, reason: &str, status: StatusCode) -> HttpResponse {
        *lock(&self.counters)
            .refused
            .entry(reason.to_string())
            .or_default() += 1;
        HttpResponse::build(status)
            .content_type("text/plain")
            .body(reason.to_string())
    }

    /// Events waiting for the hub.
    #[must_use]
    pub fn buffered(&self) -> usize {
        lock(&self.buffer).len()
    }

    /// Takes up to `n` buffered events.
    pub fn drain(&self, n: usize) -> Vec<TelemetryEvent> {
        lock(&self.buffer).drain(n)
    }

    /// Takes the counters since the last successful report.
    pub fn take_edge_stats(&self) -> EdgeStats {
        let mut stats = std::mem::take(&mut *lock(&self.counters));
        stats.buffer_dropped += lock(&self.buffer).take_dropped();
        stats
    }

    /// Puts back a batch and its counters after a failed send.
    pub fn restore(&self, events: Vec<TelemetryEvent>, stats: EdgeStats) {
        lock(&self.buffer).requeue_front(events);
        let mut c = lock(&self.counters);
        c.beacons_accepted += stats.beacons_accepted;
        c.events_accepted += stats.events_accepted;
        c.buffer_dropped += stats.buffer_dropped;
        for (k, v) in stats.refused {
            *c.refused.entry(k).or_default() += v;
        }
        for (k, v) in stats.dropped {
            *c.dropped.entry(k).or_default() += v;
        }
    }

    fn count_dropped(&self, reason: &str, n: u64) {
        *lock(&self.counters)
            .dropped
            .entry(reason.to_string())
            .or_default() += n;
    }

    /// Forgets rate-limit state for quiet addresses (bounded memory).
    pub fn retain_recent(&self) {
        self.limiter.retain_recent();
    }
}

/// Registers the route (and a health probe for nginx/systemd checks).
pub fn configure(cfg: &mut web::ServiceConfig, state: web::Data<BeaconState>) {
    cfg.app_data(state)
        .route("/v1/telemetry/{app}", web::post().to(beacon))
        .route(
            "/healthz",
            web::get().to(|| async { HttpResponse::Ok().body("ok") }),
        );
}

/// The client address: `X-Real-IP` from nginx when trusted, else the peer.
fn client_ip(req: &HttpRequest, trust_x_real_ip: bool) -> Option<IpAddr> {
    let header = trust_x_real_ip
        .then(|| req.headers().get("x-real-ip"))
        .flatten()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok());
    header.or_else(|| req.peer_addr().map(|a| a.ip()))
}

async fn beacon(
    req: HttpRequest,
    path: web::Path<String>,
    mut body: web::Payload,
    state: web::Data<BeaconState>,
) -> HttpResponse {
    let app = path.into_inner();
    let Some(origins) = state.apps.get(&app) else {
        return state.refuse("unknown_app", StatusCode::NOT_FOUND);
    };
    let origin = req.headers().get("origin").and_then(|v| v.to_str().ok());
    if !origin.is_some_and(|o| origins.iter().any(|a| a == o)) {
        return state.refuse("origin", StatusCode::FORBIDDEN);
    }
    let declared = req
        .headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    if declared.is_some_and(|n| n > state.max_body) {
        return state.refuse("too_large", StatusCode::PAYLOAD_TOO_LARGE);
    }
    let Some(ip) = client_ip(&req, state.trust_x_real_ip) else {
        return state.refuse("no_address", StatusCode::BAD_REQUEST);
    };
    if state.limiter.check_key(&ip).is_err() {
        return state.refuse("rate", StatusCode::TOO_MANY_REQUESTS);
    }

    let mut bytes = web::BytesMut::new();
    while let Some(chunk) = body.next().await {
        let Ok(chunk) = chunk else {
            return state.refuse("bad_body", StatusCode::BAD_REQUEST);
        };
        if bytes.len() + chunk.len() > state.max_body {
            return state.refuse("too_large", StatusCode::PAYLOAD_TOO_LARGE);
        }
        bytes.extend_from_slice(&chunk);
    }

    // The user agent is read here, reduced to two family names and a flag,
    // and never kept.
    let ua = classify(
        req.headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok()),
    );
    let envelope = match parse_envelope(&bytes) {
        Ok(envelope) => envelope,
        Err(why) => return state.refuse(why.as_str(), StatusCode::BAD_REQUEST),
    };
    let webdriver = envelope
        .evs
        .iter()
        .any(|e| e.get("wd").and_then(Value::as_bool) == Some(true));
    let bot = ua.is_bot || webdriver;
    let now = Utc::now();
    // The address goes into the day-salted HMAC and is dropped with `ip`.
    let visitor = (!bot).then(|| lock(&state.salt).visitor(now, ip, ua.browser, ua.os, &app));
    let ctx = EdgeContext {
        app: &app,
        received_ms: now.timestamp_millis(),
        visitor: visitor.as_deref(),
        browser: ua.browser,
        os: ua.os,
        bot,
    };
    let validated = match validate_envelope(envelope, &ctx, &state.limits) {
        Ok(v) => v,
        Err(why) => return state.refuse(why.as_str(), StatusCode::BAD_REQUEST),
    };

    {
        let mut c = lock(&state.counters);
        c.beacons_accepted += 1;
        c.events_accepted += validated.events.len() as u64;
        for why in &validated.dropped {
            *c.dropped.entry(why.as_str().to_string()).or_default() += 1;
        }
    }
    let mut buffer = lock(&state.buffer);
    for event in validated.events {
        buffer.push(to_wire(event));
    }
    HttpResponse::NoContent().finish()
}

/// A validated event as sent to the hub.
#[must_use]
pub fn to_wire(e: BeaconEvent) -> TelemetryEvent {
    TelemetryEvent {
        app: e.app,
        session: e.session,
        seq: e.seq,
        idx: e.idx,
        name: e.name,
        timestamp_ms: e.timestamp_ms,
        app_version: e.app_version,
        visitor: e.visitor,
        browser: e.browser,
        os: e.os,
        bot: e.bot,
        measures: e.measures.into_iter().collect(),
        labels: e.labels.into_iter().collect(),
    }
}

/// Why a batch did not reach the hub. The text is for logs only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendError {
    /// Worth retrying: the hub was unreachable, busy or failed.
    Transient(String),
    /// The hub refused the batch as invalid or not allowed: retrying
    /// cannot help.
    Rejected(String),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transient(why) | Self::Rejected(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for SendError {}

/// Where forwarded batches go (the hub client; a fake in tests).
pub trait TelemetrySink {
    /// Sends one batch.
    fn send(
        &self,
        request: TelemetryRequest,
    ) -> impl std::future::Future<Output = Result<(), SendError>> + Send;
}

impl TelemetrySink for HubClient {
    async fn send(&self, request: TelemetryRequest) -> Result<(), SendError> {
        self.send_telemetry(request)
            .await
            .map_err(|status| send_error(&status))
    }
}

/// Maps a gRPC status to a [`SendError`]: an invalid batch or a key that
/// may not relay it is rejected, anything else is transient.
fn send_error(status: &tonic::Status) -> SendError {
    let why = format!("{:?}: {}", status.code(), status.message());
    match status.code() {
        tonic::Code::InvalidArgument | tonic::Code::PermissionDenied => SendError::Rejected(why),
        _ => SendError::Transient(why),
    }
}

/// What one forward attempt did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flushed {
    Nothing,
    Sent(usize),
    /// Transient failure: the batch is back in the buffer.
    Requeued(usize),
    /// The hub refused the batch as invalid or not allowed: dropped.
    Refused(usize),
}

/// Sends up to `batch_size` buffered events with the counters. With no
/// event waiting it still sends the counters if any moved, so a site whose
/// every beacon is refused (a wrong origin, say) shows on the dashboard.
pub async fn flush_once(
    state: &BeaconState,
    sink: &impl TelemetrySink,
    batch_size: usize,
) -> Flushed {
    let events = state.drain(batch_size);
    let n = events.len();
    let edge = state.take_edge_stats();
    if n == 0 && edge == EdgeStats::default() {
        return Flushed::Nothing;
    }
    let request = TelemetryRequest {
        events,
        edge: Some(edge.clone()),
    };
    match sink.send(request.clone()).await {
        Ok(()) => Flushed::Sent(n),
        Err(SendError::Rejected(why)) => {
            tracing::warn!(
                events = n,
                error = %why,
                "hub refused telemetry batch; dropped (check the key's telemetry apps)"
            );
            state.restore(Vec::new(), edge);
            if n > 0 {
                state.count_dropped("hub_refused", n as u64);
            }
            Flushed::Refused(n)
        }
        Err(SendError::Transient(why)) => {
            tracing::warn!(events = n, error = %why, "telemetry send failed; will retry");
            state.restore(request.events, edge);
            Flushed::Requeued(n)
        }
    }
}

/// Starts the beacon route (its own actix thread) and the forward task.
/// The returned handle finishes after the final flush on `cancel`.
///
/// # Errors
/// `ConfigError` for a bad config; `IoError`-style errors when the listen
/// address cannot be bound.
pub fn spawn(
    config: &BeaconConfig,
    client: &HubClient,
    cancel: &CancellationToken,
    flush_timeout: Duration,
) -> Result<tokio::task::JoinHandle<()>, SentinelError> {
    let addr = config.validate()?;
    let listener = std::net::TcpListener::bind(addr).map_err(|e| {
        SentinelError::ConfigError(format!("cannot bind daemon.telemetry.listen {addr}: {e}"))
    })?;
    let state = web::Data::new(BeaconState::new(config));
    spawn_server(listener, state.clone(), cancel.clone());
    tracing::info!(%addr, apps = config.apps.len(), "telemetry beacon route listening");

    let client = client.clone();
    let cancel = cancel.clone();
    let every = Duration::from_secs(config.flush_interval_secs.max(1));
    let batch_size = config.batch_size;
    Ok(tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = tick.tick() => {
                    flush_once(&state, &client, batch_size).await;
                    state.retain_recent();
                }
            }
        }
        let last = async {
            while state.buffered() > 0 {
                if !matches!(
                    flush_once(&state, &client, batch_size).await,
                    Flushed::Sent(_)
                ) {
                    break;
                }
            }
        };
        if tokio::time::timeout(flush_timeout, last).await.is_err() || state.buffered() > 0 {
            tracing::warn!(
                buffered = state.buffered(),
                "telemetry events lost at shutdown"
            );
        }
    }))
}

fn spawn_server(
    listener: std::net::TcpListener,
    state: web::Data<BeaconState>,
    cancel: CancellationToken,
) {
    let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
    tokio::task::spawn_blocking(move || {
        let result = actix_web::rt::System::new().block_on(async move {
            let server = actix_web::HttpServer::new(move || {
                let state = state.clone();
                actix_web::App::new().configure(move |cfg| configure(cfg, state))
            })
            .workers(1)
            .disable_signals()
            .listen(listener)?
            .run();
            let _ = handle_tx.send(server.handle());
            server.await
        });
        if let Err(e) = result {
            tracing::error!("telemetry beacon route failed: {e}");
        }
    });
    tokio::spawn(async move {
        if let Ok(handle) = handle_rx.await {
            cancel.cancelled().await;
            handle.stop(true).await;
        }
    });
}

/// Counters as a plain map (for tests and logs).
#[must_use]
pub fn refused_counts(state: &BeaconState) -> BTreeMap<String, u64> {
    lock(&state.counters)
        .refused
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_invalid_or_forbidden_batches_are_rejected_the_rest_retried() {
        for code in [tonic::Code::InvalidArgument, tonic::Code::PermissionDenied] {
            assert!(matches!(
                send_error(&tonic::Status::new(code, "no")),
                SendError::Rejected(_)
            ));
        }
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::Unauthenticated,
            tonic::Code::ResourceExhausted,
            tonic::Code::Internal,
            tonic::Code::DeadlineExceeded,
        ] {
            assert!(matches!(
                send_error(&tonic::Status::new(code, "later")),
                SendError::Transient(_)
            ));
        }
        assert_eq!(
            send_error(&tonic::Status::permission_denied(
                "key lacks ingest:telemetry"
            ))
            .to_string(),
            "PermissionDenied: key lacks ingest:telemetry"
        );
    }
}
