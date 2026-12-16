//! Sentinel daemon: tails local log files and forwards parsed entries,
//! system metrics, and Docker container logs to the hub over gRPC.
//!
//! The daemon is a stateless forwarder with no local database: its
//! identity is its API key, and the hub derives `agent_id`/`hostname`
//! from the key row (nothing identity-shaped crosses the wire). Host
//! logs are parsed, filtered, and classified locally; the hub only stores
//! them. Runs as a hardened non-root systemd service.

pub mod batcher;
pub mod beacon;
pub mod docker_logs;
pub mod logs;
pub mod metrics;

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::config::{Config, DaemonConfig};
use crate::error::SentinelError;
use crate::hub::pb::ingest_client::IngestClient;
use crate::hub::pb::{LogLine, LogsRequest, MetricPoint, MetricsRequest, TelemetryRequest};
use crate::wire;
use batcher::{BoundedBatcher, PendingLine};

/// Runs the daemon until SIGINT/SIGTERM.
///
/// # Errors
/// Config errors; runtime failures are logged and handled by reconnect
/// logic.
pub async fn run(config: Config) -> Result<(), SentinelError> {
    let daemon = &config.daemon;
    if !daemon.enabled {
        return Err(SentinelError::ConfigError(
            "daemon mode requested but daemon.enabled is false in the config".into(),
        ));
    }
    let api_key = resolve_api_key(daemon)?;

    let cancel = CancellationToken::new();
    // Installed before connecting so Ctrl-C/SIGTERM also stops the
    // connect-retry loop while the hub is unreachable.
    spawn_signal_handler(cancel.clone());

    let mut client_config = daemon.clone();
    client_config.api_key = api_key;
    let client = HubClient::connect(&client_config, &cancel).await?;

    // Host-log forwarding: tail → parse → filter → classify locally,
    // then ship structured entries to the hub.
    let log_task = if daemon.logs_enabled {
        Some(logs::spawn_log_forwarding(&config, &client, &cancel)?)
    } else {
        None
    };

    // App telemetry: the local beacon route plus its forward task.
    let beacon_task = if daemon.telemetry.enabled {
        Some(beacon::spawn(
            &daemon.telemetry,
            &client,
            &cancel,
            Duration::from_secs(daemon.flush_timeout_secs.max(1)),
        )?)
    } else {
        None
    };

    let mut batcher = BoundedBatcher::new(daemon.log_buffer_max);
    let mut log_rx = spawn_docker_source(daemon, &cancel);

    let mut metrics_interval =
        tokio::time::interval(Duration::from_secs(daemon.metrics_interval_secs.max(1)));
    let mut flush_interval =
        tokio::time::interval(Duration::from_secs(daemon.log_flush_interval_secs.max(1)));
    let mut collector = metrics::SystemMetricsCollector::new();
    // Cleared once the Docker channel closes (no containers, or the tail
    // ended) so the select arm is disabled instead of busy-looping.
    let mut docker_open = true;
    // Set after a Docker send fails for a while: until then, new lines are
    // buffered but not retried, so a hub outage costs at most one attempt
    // per flush interval instead of one per line.
    let mut log_backoff_until: Option<Instant> = None;
    let log_backoff = Duration::from_secs(daemon.log_flush_interval_secs.max(1));

    loop {
        tokio::select! {
            () = cancel.cancelled() => {
                shutdown(&client, &mut batcher, daemon.flush_timeout_secs).await;
                if let Some(task) = log_task {
                    // The scanner flushes its final batch on cancel; give it
                    // the same deadline as the Docker buffer.
                    let deadline = Duration::from_secs(daemon.flush_timeout_secs.max(1));
                    if tokio::time::timeout(deadline, task).await.is_err() {
                        tracing::warn!("log forwarding final flush deadline hit");
                    }
                }
                if let Some(task) = beacon_task {
                    // Bounded by its own flush deadline.
                    let _ = task.await;
                }
                return Ok(());
            }
            _ = metrics_interval.tick() => {
                let point = metric_point(&collector.collect());
                if let Err(e) = client.send_metrics(point).await {
                    tracing::warn!("metrics send failed: {e}");
                }
            }
            _ = flush_interval.tick() => {
                flush_with_backoff(
                    &client,
                    &mut batcher,
                    daemon.log_batch_size,
                    log_backoff,
                    &mut log_backoff_until,
                )
                .await;
            }
            line = log_rx.recv(), if docker_open => {
                let Some(line) = line else {
                    // Channel closed: disable this arm; metrics, flush and
                    // shutdown keep running.
                    docker_open = false;
                    continue;
                };
                batcher.push(PendingLine {
                    timestamp_ms: line.timestamp_ms,
                    container: line.container.clone(),
                    stream: line.stream.clone(),
                    message: line.message.clone(),
                });
                if batcher.len() >= daemon.log_batch_size
                    && log_backoff_until.is_none_or(|until| Instant::now() >= until)
                {
                    flush_with_backoff(
                        &client,
                        &mut batcher,
                        daemon.log_batch_size,
                        log_backoff,
                        &mut log_backoff_until,
                    )
                    .await;
                }
            }
        }
    }
}

/// The wire form of one host sample.
fn metric_point(sample: &metrics::CollectedMetrics) -> MetricPoint {
    MetricPoint {
        timestamp_ms: sample.timestamp_ms,
        cpu_percent: f64::from(sample.cpu_percent),
        mem_used_bytes: sample.mem_used_bytes,
        mem_total_bytes: sample.mem_total_bytes,
        disk_used_bytes: sample.disk_used_bytes,
        disk_total_bytes: sample.disk_total_bytes,
        load_1m: sample.load_1m,
        load_5m: sample.load_5m,
        net_rx_bytes_total: sample.net_rx_bytes_total,
        net_tx_bytes_total: sample.net_tx_bytes_total,
    }
}

/// Cancels `cancel` on SIGINT or SIGTERM.
fn spawn_signal_handler(cancel: CancellationToken) {
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
            tracing::error!("failed to install SIGTERM handler");
            return;
        };
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        tracing::info!("shutdown signal received");
        cancel.cancel();
    });
}

/// Starts tailing the configured containers (discovered once, at startup)
/// and returns the channel their lines arrive on. It is closed at once when
/// discovery fails: the daemon keeps running and logs the reason.
fn spawn_docker_source(
    daemon: &DaemonConfig,
    cancel: &CancellationToken,
) -> tokio::sync::mpsc::Receiver<docker_logs::DockerLogLine> {
    let (log_tx, log_rx) = tokio::sync::mpsc::channel(1024);
    match docker_logs::tail_containers(
        std::path::Path::new(docker_logs::DEFAULT_DOCKER_ROOT),
        &daemon.containers,
        cancel,
    ) {
        Ok(sync_rx) => {
            // The sync notify receiver is bridged into the tokio channel by
            // a pump task.
            tokio::spawn(async move {
                let mut sync_rx = sync_rx;
                while let Some(line) = sync_rx.recv().await {
                    if log_tx.send(line).await.is_err() {
                        return;
                    }
                }
            });
        }
        Err(e) => tracing::warn!("docker log discovery failed: {e}"),
    }
    log_rx
}

/// Whether the hub refused a request in a way a retry cannot fix: an
/// invalid batch, or a key that may not send it.
#[must_use]
pub fn is_permanent(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::InvalidArgument | tonic::Code::PermissionDenied
    )
}

/// The wire form of one buffered Docker line.
fn to_log_line(pending: &PendingLine) -> LogLine {
    LogLine {
        timestamp_ms: pending.timestamp_ms,
        container: pending.container.clone(),
        stream: pending.stream.clone(),
        message: pending.message.clone(),
    }
}

/// Sends lines already taken from the buffer. Returns `false` when a
/// transient failure put them back at the front; a batch the hub refuses
/// for good is dropped and logged.
async fn send_taken(
    client: &HubClient,
    batcher: &mut BoundedBatcher,
    pending: Vec<PendingLine>,
) -> bool {
    let count = pending.len();
    let lines: Vec<LogLine> = pending.iter().map(to_log_line).collect();
    let delivered = match client.send_logs(lines).await {
        Ok(()) => true,
        Err(status) if is_permanent(&status) => {
            tracing::error!(
                lines = count,
                error = %status,
                "hub refused Docker log batch; dropped"
            );
            true
        }
        Err(e) => {
            tracing::warn!("logs send failed: {e}");
            batcher.requeue_front(pending);
            false
        }
    };
    let dropped = batcher.take_dropped();
    if dropped > 0 {
        tracing::warn!(dropped, "agent dropped oldest log lines (hub unreachable)");
    }
    delivered
}

/// Flushes up to `max_lines` buffered Docker lines, never more than
/// [`wire::MAX_BATCH_BYTES`] of messages in one request.
async fn flush(client: &HubClient, batcher: &mut BoundedBatcher, max_lines: usize) -> bool {
    if batcher.is_empty() {
        return true;
    }
    let pending = batcher.drain_within(max_lines.max(1), wire::MAX_BATCH_BYTES, |line| {
        line.message.len()
    });
    send_taken(client, batcher, pending).await
}

/// Runs one flush and remembers a transient failure in `backoff_until`, so
/// the size-triggered flushes pause for one flush interval after it.
async fn flush_with_backoff(
    client: &HubClient,
    batcher: &mut BoundedBatcher,
    max_lines: usize,
    backoff: Duration,
    backoff_until: &mut Option<Instant>,
) {
    if flush(client, batcher, max_lines).await {
        *backoff_until = None;
    } else {
        *backoff_until = Some(Instant::now() + backoff);
    }
}

/// Final flush with a deadline, in request-sized chunks; leftover drops
/// are counted and logged.
async fn shutdown(client: &HubClient, batcher: &mut BoundedBatcher, timeout_secs: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
    // `Some(why)` when lines are left behind.
    let leftover = loop {
        if batcher.is_empty() {
            break None;
        }
        let pending =
            batcher.drain_within(wire::MAX_LINES_PER_REQUEST, wire::MAX_BATCH_BYTES, |line| {
                line.message.len()
            });
        let taken = pending.len();
        match tokio::time::timeout_at(deadline, send_taken(client, batcher, pending)).await {
            Ok(true) => {}
            // A hub that just failed: retrying at once would only spend budget.
            Ok(false) => break Some("the last send failed"),
            Err(_) => {
                tracing::warn!(
                    lines = taken,
                    "final flush deadline hit; lines in flight dropped"
                );
                break Some("the final flush deadline passed");
            }
        }
    };
    if let Some(why) = leftover {
        tracing::warn!(
            buffered = batcher.len(),
            why,
            "buffered Docker lines dropped at shutdown"
        );
    }
    let remaining = batcher.take_dropped();
    let total = batcher.total_dropped();
    tracing::info!(
        dropped_now = remaining,
        total_dropped = total,
        "agent shutdown"
    );
}

/// Resolve the daemon's raw API key: inline config first, then the file
/// named by `SENTINEL_API_KEY_FILE` (trailing whitespace trimmed).
///
/// # Errors
/// `ConfigError` when neither source yields a key, or the key file
/// cannot be read.
fn resolve_api_key(daemon: &DaemonConfig) -> Result<String, SentinelError> {
    if !daemon.api_key.is_empty() {
        return Ok(daemon.api_key.clone());
    }
    let path = match std::env::var("SENTINEL_API_KEY_FILE") {
        Ok(path) if !path.is_empty() => path,
        _ => {
            return Err(SentinelError::ConfigError(
                "daemon.api_key (or SENTINEL_API_KEY_FILE) is required in daemon mode".into(),
            ));
        }
    };
    read_api_key_file(&path)
}

/// Reads and trims the raw key from `path`.
///
/// # Errors
/// `ConfigError` on read failure or an empty file.
fn read_api_key_file(path: &str) -> Result<String, SentinelError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        SentinelError::ConfigError(format!(
            "failed to read SENTINEL_API_KEY_FILE '{path}': {e}"
        ))
    })?;
    let key = raw.trim().to_string();
    if key.is_empty() {
        return Err(SentinelError::ConfigError(format!(
            "SENTINEL_API_KEY_FILE '{path}' is empty"
        )));
    }
    Ok(key)
}

/// Builds the hub endpoint: `https://` plus a TLS config (OS trust store,
/// optional extra CA and verification name) when TLS is on, otherwise
/// plaintext — which is refused for anything but loopback/Tailscale.
///
/// # Errors
/// `ConfigError` for an unparseable address, an unreadable `ca_cert`, an
/// invalid TLS setup, or plaintext to a public hub.
pub fn build_endpoint(daemon: &DaemonConfig) -> Result<tonic::transport::Endpoint, SentinelError> {
    daemon.validate_transport_security()?;
    let bare = daemon
        .hub_addr
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let tls = daemon.tls_enabled();
    let scheme = if tls { "https" } else { "http" };
    let mut endpoint = tonic::transport::Endpoint::from_shared(format!("{scheme}://{bare}"))
        .map_err(|e| {
            SentinelError::ConfigError(format!("invalid hub_addr '{}': {e}", daemon.hub_addr))
        })?
        .connect_timeout(Duration::from_secs(daemon.connect_timeout_secs.max(1)))
        .timeout(Duration::from_secs(daemon.request_timeout_secs.max(1)))
        .tcp_nodelay(true);

    if tls {
        let mut tls_config = tonic::transport::ClientTlsConfig::new().with_native_roots();
        if let Some(path) = &daemon.tls.ca_cert {
            let pem = std::fs::read_to_string(path).map_err(|e| {
                SentinelError::ConfigError(format!(
                    "failed to read daemon.tls.ca_cert '{}': {e}",
                    path.display()
                ))
            })?;
            tls_config = tls_config.ca_certificate(tonic::transport::Certificate::from_pem(pem));
        }
        if let Some(name) = &daemon.tls.server_name {
            tls_config = tls_config.domain_name(name.clone());
        }
        endpoint = endpoint
            .tls_config(tls_config)
            .map_err(|e| SentinelError::ConfigError(format!("invalid daemon TLS config: {e}")))?;
    }
    Ok(endpoint)
}

/// gRPC client with `x-api-key` auth on every call. Cheap to clone
/// (shared inner client), so sinks can hold their own handle.
#[derive(Clone)]
pub struct HubClient {
    client: Arc<tokio::sync::Mutex<IngestClient<tonic::transport::Channel>>>,
    api_key: Arc<String>,
}

impl HubClient {
    /// Connects with retry + exponential backoff until the hub is
    /// reachable or `cancel` fires.
    ///
    /// # Errors
    /// Config error when the hub address is unparseable; returns Ok even
    /// while disconnected (call sites handle per-call errors).
    pub async fn connect(
        daemon: &DaemonConfig,
        cancel: &CancellationToken,
    ) -> Result<Self, SentinelError> {
        let endpoint = build_endpoint(daemon)?;

        let mut backoff = 1u64;
        let channel = loop {
            if cancel.is_cancelled() {
                return Err(SentinelError::ServiceError(
                    "cancelled during connect".into(),
                ));
            }
            match endpoint.connect().await {
                Ok(channel) => break channel,
                Err(e) => {
                    tracing::warn!(hub_addr = %daemon.hub_addr, backoff_secs = backoff, "hub connect failed: {e}");
                    tokio::select! {
                        () = cancel.cancelled() => {
                            return Err(SentinelError::ServiceError("cancelled during connect".into()));
                        }
                        () = tokio::time::sleep(Duration::from_secs(backoff)) => {
                            backoff = (backoff * 2).min(60);
                        }
                    }
                }
            }
        };

        Ok(Self {
            client: Arc::new(tokio::sync::Mutex::new(IngestClient::new(channel))),
            api_key: Arc::new(daemon.api_key.clone()),
        })
    }

    /// Sends one metric sample.
    ///
    /// # Errors
    /// gRPC failure.
    // tonic::Status is a fixed-size type imposed by the client API; the
    // lint's boxing suggestion would only complicate call sites.
    #[allow(unknown_lints, clippy::result_large_err)]
    pub async fn send_metrics(&self, point: MetricPoint) -> Result<(), tonic::Status> {
        let request = self.decorate(MetricsRequest { point: Some(point) });
        let mut client = self.client.lock().await;
        client.send_metrics(request).await.map(|_| ())
    }

    /// Sends a batch of raw Docker log lines.
    ///
    /// # Errors
    /// gRPC failure.
    #[allow(unknown_lints, clippy::result_large_err)]
    pub async fn send_logs(&self, lines: Vec<LogLine>) -> Result<(), tonic::Status> {
        self.send_logs_request(LogsRequest {
            lines,
            parsed_lines: vec![],
        })
        .await
    }

    /// Sends a fully built ingestion request (used by the parsed-log
    /// sink in `daemon::logs`).
    ///
    /// # Errors
    /// gRPC failure.
    #[allow(unknown_lints, clippy::result_large_err)]
    pub async fn send_logs_request(&self, request: LogsRequest) -> Result<(), tonic::Status> {
        let request = self.decorate(request);
        let mut client = self.client.lock().await;
        client.send_logs(request).await.map(|_| ())
    }

    /// Sends a batch of relayed app-telemetry events.
    ///
    /// # Errors
    /// gRPC failure.
    #[allow(unknown_lints, clippy::result_large_err)]
    pub async fn send_telemetry(&self, request: TelemetryRequest) -> Result<(), tonic::Status> {
        let request = self.decorate(request);
        let mut client = self.client.lock().await;
        client.send_telemetry(request).await.map(|_| ())
    }

    /// Attaches the `x-api-key` metadata to a request.
    fn decorate<T>(&self, message: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        request.metadata_mut().insert(
            "x-api-key",
            self.api_key.as_str().parse().expect("valid metadata"),
        );
        request
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_is_permanent_only_for_refusals_a_retry_cannot_fix() {
        for code in [tonic::Code::InvalidArgument, tonic::Code::PermissionDenied] {
            assert!(is_permanent(&tonic::Status::new(code, "refused")));
        }
        for code in [
            tonic::Code::Unavailable,
            tonic::Code::Unauthenticated,
            tonic::Code::ResourceExhausted,
            tonic::Code::Internal,
            tonic::Code::DeadlineExceeded,
            tonic::Code::Unknown,
        ] {
            assert!(!is_permanent(&tonic::Status::new(code, "later")));
        }
    }

    #[test]
    fn test_read_api_key_file_trims_whitespace() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "snt_abc123\n").unwrap();
        assert_eq!(
            read_api_key_file(file.path().to_str().unwrap()).unwrap(),
            "snt_abc123"
        );
    }

    #[test]
    fn test_read_api_key_file_rejects_empty() {
        let mut file = NamedTempFile::new().unwrap();
        write!(file, "   ").unwrap();
        assert!(read_api_key_file(file.path().to_str().unwrap()).is_err());
    }

    #[test]
    fn test_read_api_key_file_missing_is_config_error() {
        let err = read_api_key_file("/nonexistent/agent.key").unwrap_err();
        assert!(matches!(err, SentinelError::ConfigError(_)));
    }

    #[test]
    fn test_resolve_api_key_prefers_inline_config() {
        let daemon = DaemonConfig {
            api_key: "snt_inline".into(),
            ..DaemonConfig::default()
        };
        assert_eq!(resolve_api_key(&daemon).unwrap(), "snt_inline");
    }
}
