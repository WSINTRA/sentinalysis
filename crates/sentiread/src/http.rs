//! The read service's HTTP side: the dashboard's API.
//!
//! Bound to loopback by default; nginx terminates TLS for the public name
//! and proxies here. Every route but `/api/v1/health` needs an API key,
//! given as `X-API-KEY`, `Authorization: Bearer`, or as the password of
//! HTTP Basic. The key row decides what the caller may see: a
//! `read:telemetry` key reads exactly the apps on its allowlist (empty =
//! none), and a `read:ops` key reads the operational data (hosts and
//! metrics, nginx and Docker logs, security events). Authentication runs
//! through its own [`AuthService`].

use std::sync::Arc;

use actix_web::http::header;
use actix_web::{HttpRequest, HttpResponse, web};
use base64::Engine as _;
use chrono::Utc;
use sentinel::db::repositories::agent_repo::AgentRepository;
use sentinel::db::repositories::log_entry_repo::LogEntryRepository;
use sentinel::db::repositories::system_metric_repo::SystemMetricRepository;
use sentinel::db::repositories::telemetry_repo::TelemetryRepository;
use sentinel_auth::{AuthError, AuthService, Permission, Principal};

use crate::query::{EventsQuery, InsightsQuery};

/// What the handlers share.
pub struct HttpState {
    pub auth: AuthService,
    pub telemetry: TelemetryRepository,
    pub logs: LogEntryRepository,
    pub metrics: SystemMetricRepository,
    pub agents: AgentRepository,
}

impl HttpState {
    /// Builds the state from the pool: auth over the read-only key store,
    /// queries over the repositories the dashboard reads.
    #[must_use]
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self {
            auth: AuthService::new(Arc::new(crate::store::ReadKeyStore::new(pool.clone()))),
            telemetry: TelemetryRepository::new(pool.clone()),
            logs: LogEntryRepository::new(pool.clone()),
            metrics: SystemMetricRepository::new(pool.clone()),
            agents: AgentRepository::new(pool),
        }
    }
}

/// Registers every route.
pub fn configure(cfg: &mut web::ServiceConfig, state: web::Data<HttpState>) {
    cfg.app_data(state)
        .route("/api/v1/health", web::get().to(health))
        .route("/api/v1/status", web::get().to(status))
        .route("/api/v1/telemetry/apps", web::get().to(apps))
        .route("/api/v1/telemetry/insights", web::get().to(insights))
        .route("/api/v1/telemetry/events", web::get().to(events))
        .route("/api/v1/hosts", web::get().to(crate::ops::hosts))
        .route(
            "/api/v1/hosts/{host}/metrics",
            web::get().to(crate::ops::host_metrics),
        )
        .route(
            "/api/v1/nginx/services",
            web::get().to(crate::ops::nginx_services),
        )
        .route(
            "/api/v1/nginx/{host}/{service}/summary",
            web::get().to(crate::ops::nginx_summary),
        )
        .route(
            "/api/v1/docker/containers",
            web::get().to(crate::ops::docker_containers),
        )
        .route(
            "/api/v1/security/summary",
            web::get().to(crate::ops::security_summary),
        )
        .route("/api/v1/logs", web::get().to(crate::ops::logs));
}

const SECURITY_HEADERS: [(&str, &str); 6] = [
    (
        "content-security-policy",
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
         connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'",
    ),
    // Honoured by browsers only on the HTTPS connection nginx terminates in
    // front; harmless on the loopback plain-HTTP hop.
    ("strict-transport-security", "max-age=31536000"),
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
];

/// Adds the security headers to a response builder.
pub(crate) fn secure(
    mut builder: actix_web::HttpResponseBuilder,
) -> actix_web::HttpResponseBuilder {
    for h in SECURITY_HEADERS {
        builder.insert_header(h);
    }
    builder
}

/// A 400 with a message for a bad parameter.
pub(crate) fn bad_request(message: &str) -> HttpResponse {
    secure(HttpResponse::BadRequest()).json(serde_json::json!({ "error": message }))
}

/// The raw key from `X-API-KEY`, `Bearer`, or the Basic password.
fn presented_key(req: &HttpRequest) -> Option<String> {
    let headers = req.headers();
    if let Some(v) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
        return Some(v.trim().to_string());
    }
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if let Some(token) = auth.strip_prefix("Bearer ") {
        return Some(token.trim().to_string());
    }
    let encoded = auth.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    text.split_once(':').map(|(_, pass)| pass.to_string())
}

/// The caller's address for the attempt budget: nginx's `X-Real-IP` when
/// the peer is the local proxy, else the peer.
fn caller_ip(req: &HttpRequest) -> String {
    let peer = req.peer_addr().map(|a| a.ip());
    if peer.is_some_and(|ip| ip.is_loopback())
        && let Some(real) = req
            .headers()
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<std::net::IpAddr>().ok())
    {
        return real.to_string();
    }
    peer.map_or_else(|| "unknown".into(), |ip| ip.to_string())
}

fn unauthorized(message: &str) -> HttpResponse {
    secure(HttpResponse::Unauthorized())
        .insert_header((
            header::WWW_AUTHENTICATE,
            "Basic realm=\"sentiread\", charset=\"UTF-8\"",
        ))
        .json(serde_json::json!({ "error": message }))
}

/// Authenticates the caller: any active key. `Ok` is the authenticated
/// principal, `Err` the refusal to send. The `Err` is a full response by
/// design — handlers return it unchanged.
#[allow(clippy::result_large_err)]
pub(crate) async fn authenticate(
    req: &HttpRequest,
    state: &HttpState,
) -> Result<Principal, HttpResponse> {
    let Some(key) = presented_key(req) else {
        return Err(unauthorized("an API key is required"));
    };
    let ip = caller_ip(req);
    if state.auth.check_ip_budget(&ip).is_err() {
        return Err(secure(HttpResponse::TooManyRequests())
            .json(serde_json::json!({ "error": "too many attempts" })));
    }
    match state.auth.authenticate(&key).await {
        Ok(principal) => Ok(principal),
        Err(AuthError::Storage(e)) => {
            tracing::error!("read-service auth storage failure: {e}");
            Err(secure(HttpResponse::InternalServerError())
                .json(serde_json::json!({ "error": "storage" })))
        }
        Err(AuthError::RateLimited) => Err(secure(HttpResponse::TooManyRequests())
            .json(serde_json::json!({ "error": "too many attempts" }))),
        Err(e) => {
            tracing::warn!(ip, "read-service auth failure: {e}");
            Err(unauthorized("invalid key"))
        }
    }
}

/// Authenticates the caller and requires `permission`.
#[allow(clippy::result_large_err)]
pub(crate) async fn require(
    req: &HttpRequest,
    state: &HttpState,
    permission: Permission,
) -> Result<Principal, HttpResponse> {
    let principal = authenticate(req, state).await?;
    if let Err(denied) = principal.require(permission) {
        return Err(secure(HttpResponse::Forbidden())
            .json(serde_json::json!({ "error": denied.to_string() })));
    }
    Ok(principal)
}

async fn health() -> HttpResponse {
    secure(HttpResponse::Ok()).json(serde_json::json!({ "status": "ok" }))
}

/// Service status: clock, version and the key's read permissions. The
/// dashboard's unlock screen calls this to verify a key and learn which
/// sections it may open.
async fn status(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    let principal = match authenticate(&req, &state).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    secure(HttpResponse::Ok()).json(serde_json::json!({
        "now": Utc::now(),
        "version": env!("CARGO_PKG_VERSION"),
        "permissions": principal.read_permissions(),
    }))
}

/// The apps this key may read — exactly its allowlist, empty when the key
/// carries none. Never the whole table: app names are not public.
async fn apps(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    let principal = match require(&req, &state, Permission::ReadTelemetry).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    secure(HttpResponse::Ok()).json(principal.read_apps())
}

/// `?app=demo-game&days=7`, or `?app=…&from=2026-12-01&to=2026-12-08`
/// (UTC dates, `to` inclusive). An app outside the key's allowlist is 403.
async fn insights(
    req: HttpRequest,
    query: web::Query<InsightsQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    let principal = match require(&req, &state, Permission::ReadTelemetry).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let (from, to) = match query.window(Utc::now()) {
        Ok(w) => w,
        Err(e) => return bad_request(&e),
    };
    if !principal.may_read(&query.app) {
        return secure(HttpResponse::Forbidden())
            .json(serde_json::json!({ "error": "key cannot read this app" }));
    }
    match state.telemetry.insights(&query.app, from, to).await {
        Ok(insights) => secure(HttpResponse::Ok()).json(insights),
        Err(e) => internal(&e),
    }
}

/// `?app=demo-game&days=7[&name=read][&limit=200]`: the most recent raw
/// events, newest first, with every stored label and measure. Bots are
/// included and flagged. An app outside the key's allowlist is 403.
async fn events(
    req: HttpRequest,
    query: web::Query<EventsQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    let principal = match require(&req, &state, Permission::ReadTelemetry).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let (from, to, name, limit) = match query.window(Utc::now()) {
        Ok(w) => w,
        Err(e) => return bad_request(&e),
    };
    if !principal.may_read(&query.app) {
        return secure(HttpResponse::Forbidden())
            .json(serde_json::json!({ "error": "key cannot read this app" }));
    }
    match state
        .telemetry
        .recent_events(&query.app, from, to, name.as_deref(), limit)
        .await
    {
        Ok(rows) => secure(HttpResponse::Ok()).json(rows),
        Err(e) => internal(&e),
    }
}

/// A failed query: logged with context, the caller gets a generic 500.
pub(crate) fn internal(e: &sentinel::error::SentinelError) -> HttpResponse {
    tracing::error!("read query failed: {e}");
    secure(HttpResponse::InternalServerError()).json(serde_json::json!({ "error": "query failed" }))
}

/// Starts the HTTP server on its own thread (actix owns its runtime);
/// it stops when `cancel` fires.
///
/// # Errors
/// `ConfigError` when the address cannot be bound.
pub fn spawn(
    addr: std::net::SocketAddr,
    state: Arc<HttpState>,
    cancel: tokio_util::sync::CancellationToken,
) -> Result<tokio::task::JoinHandle<()>, sentinel::error::SentinelError> {
    let listener = std::net::TcpListener::bind(addr).map_err(|e| {
        sentinel::error::SentinelError::ConfigError(format!("cannot bind {addr}: {e}"))
    })?;
    let state = web::Data::from(state);
    let (handle_tx, handle_rx) = tokio::sync::oneshot::channel();
    let task = tokio::task::spawn_blocking(move || {
        let result = actix_web::rt::System::new().block_on(async move {
            let server = actix_web::HttpServer::new(move || {
                let state = state.clone();
                actix_web::App::new().configure(move |cfg| configure(cfg, state))
            })
            .workers(2)
            .disable_signals()
            .listen(listener)?
            .run();
            let _ = handle_tx.send(server.handle());
            server.await
        });
        if let Err(e) = result {
            tracing::error!("sentiread HTTP server failed: {e}");
        }
    });
    tokio::spawn(async move {
        if let Ok(handle) = handle_rx.await {
            cancel.cancelled().await;
            handle.stop(true).await;
        }
    });
    Ok(task)
}
