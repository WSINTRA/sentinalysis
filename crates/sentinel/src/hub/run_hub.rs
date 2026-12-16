//! Hub startup: migrations, gRPC server, retention, signals.

use std::net::SocketAddr;
use std::sync::Arc;

use sqlx::PgPool;
use tokio_util::sync::CancellationToken;
use tonic::transport::{Identity, ServerTlsConfig};

use crate::db::repositories::api_key_repo::ApiKeyRepository;
use crate::db::repositories::telemetry_repo::TelemetryRepository;
use crate::error::SentinelError;
use crate::hub::grpc::IngestService;
use crate::hub::http::{self, HttpState};
use crate::hub::pb::ingest_server::IngestServer;
use crate::hub::retention;
use crate::hub::telemetry_stats::TelemetryStats;
use sentinel_auth::AuthService;

/// Runs the hub until SIGINT/SIGTERM.
///
/// # Errors
/// Config or database failures, TLS misconfiguration, bind failures.
pub async fn run(pool: PgPool, config: crate::config::Config) -> Result<(), SentinelError> {
    let hub = &config.hub;
    if !hub.enabled {
        return Err(SentinelError::ConfigError(
            "hub mode requested but hub.enabled is false in the config".into(),
        ));
    }
    hub.validate_bind_security()?;
    hub.validate_tls()?;
    if hub.http.enabled {
        hub.http.validate_bind_security()?;
    }
    // Load the certificate before touching the database or the network so
    // a bad cert fails startup instead of silently serving plaintext.
    let tls = load_server_tls(&hub.tls)?;
    run_migrations(&pool).await?;

    let cancel = CancellationToken::new();

    // Two authenticators with separate caches and attempt budgets: dashboard
    // use never spends a daemon's. Built here so their rate limiters can be
    // swept for addresses that have gone quiet.
    let grpc_auth = AuthService::new(Arc::new(ApiKeyRepository::new(pool.clone())));
    let http_auth = AuthService::new(Arc::new(ApiKeyRepository::new(pool.clone())));
    let limiter_task = tokio::spawn(sweep_limiters(
        grpc_auth.clone(),
        http_auth.clone(),
        cancel.clone(),
    ));

    // gRPC ingestion server.
    let grpc_addr = resolve_addr(&hub.grpc_host, hub.grpc_port)?;
    let stats = TelemetryStats::new();
    let grpc_service = IngestServer::new(
        IngestService::new(pool.clone())
            .with_auth(grpc_auth)
            .with_stats(stats.clone()),
    );
    let grpc_task = spawn_grpc(grpc_addr, grpc_service, tls, cancel.clone())?;

    // Telemetry read API + dashboard (loopback; nginx terminates TLS).
    let http_task = if hub.http.enabled {
        let addr = resolve_addr(&hub.http.host, hub.http.port)?;
        let http_state = Arc::new(HttpState {
            auth: http_auth,
            telemetry: TelemetryRepository::new(pool.clone()),
            stats,
        });
        let task = http::spawn(addr, http_state, cancel.clone())?;
        tracing::info!(http = %addr, public_url = hub.http.public_url.as_deref().unwrap_or("-"), "hub HTTP listening");
        Some(task)
    } else {
        None
    };

    // Daily retention prune.
    let retention_task = tokio::spawn(retention::run(pool.clone(), hub.clone(), cancel.clone()));

    tracing::info!(grpc = %grpc_addr, tls = hub.tls.enabled, "hub listening");

    // Wait for SIGINT/SIGTERM, then cancel all tasks.
    tokio::select! {
        () = wait_for_shutdown() => {}
        () = cancel.cancelled() => {}
    }
    cancel.cancel();
    tracing::info!("hub shutting down");

    // Await task ends; individual task errors are logged, not fatal.
    let mut tasks = vec![
        ("grpc", grpc_task),
        ("retention", retention_task),
        ("limiters", limiter_task),
    ];
    if let Some(task) = http_task {
        tasks.push(("http", task));
    }
    for (name, task) in tasks {
        if let Err(join_error) = task.await {
            tracing::warn!(task = name, "hub task join failed: {join_error}");
        }
    }
    Ok(())
}

/// How often the authentication rate limiters forget quiet addresses.
const LIMITER_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Forgets rate-limit state for addresses that have gone quiet. Without it
/// an unauthenticated caller rotating source addresses would grow the
/// hub's memory for as long as it keeps sending.
async fn sweep_limiters(grpc_auth: AuthService, http_auth: AuthService, cancel: CancellationToken) {
    let mut interval = tokio::time::interval(LIMITER_SWEEP_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            _ = interval.tick() => {
                grpc_auth.retain_recent();
                http_auth.retain_recent();
            }
        }
    }
}

/// Applies all migrations so a fresh Postgres is usable without manual
/// setup.
///
/// # Errors
/// Database or migration failure.
pub async fn run_migrations(pool: &PgPool) -> Result<(), SentinelError> {
    sqlx::migrate!("../../migrations")
        .run(pool)
        .await
        .map_err(|e| SentinelError::DatabaseError(sqlx::Error::from(e)))
}

fn resolve_addr(host: &str, port: u16) -> Result<SocketAddr, SentinelError> {
    use std::net::ToSocketAddrs;
    (host, port)
        .to_socket_addrs()
        .map_err(|e| SentinelError::ConfigError(format!("invalid hub address {host}:{port}: {e}")))?
        .next()
        .ok_or_else(|| SentinelError::ConfigError(format!("hub address {host}:{port} unresolved")))
}

/// SIGINT + SIGTERM, same pattern as the daemon.
async fn wait_for_shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
    tokio::select! {
        _ = sigterm.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

/// Reads the PEM certificate chain and private key named by `tls`.
/// Returns `None` when TLS is disabled.
///
/// # Errors
/// `ConfigError` when a file cannot be read or is empty.
pub fn load_server_tls(
    tls: &crate::config::TlsConfig,
) -> Result<Option<ServerTlsConfig>, SentinelError> {
    if !tls.enabled {
        return Ok(None);
    }
    let read = |what: &str, path: &std::path::Path| -> Result<String, SentinelError> {
        let pem = std::fs::read_to_string(path).map_err(|e| {
            SentinelError::ConfigError(format!(
                "failed to read hub.tls.{what} '{}': {e}",
                path.display()
            ))
        })?;
        if !pem.contains("-----BEGIN") {
            return Err(SentinelError::ConfigError(format!(
                "hub.tls.{what} '{}' is not PEM encoded",
                path.display()
            )));
        }
        Ok(pem)
    };
    let cert = read("cert", &tls.cert)?;
    let key = read("key", &tls.key)?;
    Ok(Some(
        ServerTlsConfig::new().identity(Identity::from_pem(cert, key)),
    ))
}

/// Spawns the tonic server; it stops serving when `cancel` fires. With
/// `tls` set the listener only accepts TLS connections.
///
/// # Errors
/// `ConfigError` when the TLS settings are rejected by the TLS stack.
fn spawn_grpc(
    addr: SocketAddr,
    service: IngestServer<IngestService>,
    tls: Option<ServerTlsConfig>,
    cancel: CancellationToken,
) -> Result<tokio::task::JoinHandle<()>, SentinelError> {
    let mut builder = tonic::transport::Server::builder();
    if let Some(tls) = tls {
        builder = builder
            .tls_config(tls)
            .map_err(|e| SentinelError::ConfigError(format!("invalid hub TLS config: {e}")))?;
    }
    let server = builder.add_service(service);
    Ok(tokio::spawn(async move {
        if let Err(e) = server.serve_with_shutdown(addr, cancel.cancelled()).await {
            tracing::error!("gRPC server failed: {e}");
        }
    }))
}
