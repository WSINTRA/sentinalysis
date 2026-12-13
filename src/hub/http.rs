//! The hub's HTTP side: the telemetry read API and the dashboard.
//!
//! Bound to loopback by default; nginx terminates TLS for the public name
//! (`sentinalysis.formasimplex.com`) and proxies here. Every route but
//! `/api/v1/health` needs a `read:telemetry` key, given as `X-API-KEY`,
//! `Authorization: Bearer`, or as the password of HTTP Basic (so a browser
//! can open the dashboard). Authentication runs through its own
//! [`AuthService`] so dashboard use never spends a daemon's gRPC budget.

use std::sync::Arc;

use actix_web::http::header;
use actix_web::{HttpRequest, HttpResponse, web};
use base64::Engine as _;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::Deserialize;

use crate::db::repositories::telemetry_repo::TelemetryRepository;
use crate::hub::auth::{AuthError, AuthService, Permission};
use crate::hub::telemetry_stats::TelemetryStats;

/// Longest window the insights endpoint serves.
pub const MAX_DAYS: i64 = 366;

/// What the handlers share.
pub struct HttpState {
    pub auth: AuthService,
    pub telemetry: TelemetryRepository,
    pub stats: TelemetryStats,
}

/// Registers every route.
pub fn configure(cfg: &mut web::ServiceConfig, state: web::Data<HttpState>) {
    cfg.app_data(state)
        .route("/api/v1/health", web::get().to(health))
        .route("/api/v1/telemetry/apps", web::get().to(apps))
        .route("/api/v1/telemetry/insights", web::get().to(insights))
        .route("/api/v1/hub/status", web::get().to(status))
        .route("/dashboard", web::get().to(dashboard))
        .route("/dashboard.js", web::get().to(dashboard_js))
        .route(
            "/",
            web::get().to(|| async {
                HttpResponse::Found()
                    .insert_header((header::LOCATION, "/dashboard"))
                    .finish()
            }),
        );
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

fn secure(mut builder: actix_web::HttpResponseBuilder) -> actix_web::HttpResponseBuilder {
    for h in SECURITY_HEADERS {
        builder.insert_header(h);
    }
    builder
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
            "Basic realm=\"sentinalysis\", charset=\"UTF-8\"",
        ))
        .json(serde_json::json!({ "error": message }))
}

/// Checks the caller holds `read:telemetry`; `Some` is the refusal to send.
async fn refuse_unless_reader(req: &HttpRequest, state: &HttpState) -> Option<HttpResponse> {
    let Some(key) = presented_key(req) else {
        return Some(unauthorized("a read:telemetry key is required"));
    };
    let ip = caller_ip(req);
    if state.auth.check_ip_budget(&ip).is_err() {
        return Some(
            secure(HttpResponse::TooManyRequests())
                .json(serde_json::json!({ "error": "too many attempts" })),
        );
    }
    match state.auth.authenticate(&key).await {
        Ok(principal) if principal.require(Permission::ReadTelemetry).is_ok() => None,
        Ok(_) => Some(
            secure(HttpResponse::Forbidden())
                .json(serde_json::json!({ "error": "key lacks read:telemetry" })),
        ),
        Err(AuthError::Storage(e)) => {
            tracing::error!("HTTP auth storage failure: {e}");
            Some(
                secure(HttpResponse::InternalServerError())
                    .json(serde_json::json!({ "error": "storage" })),
            )
        }
        Err(AuthError::RateLimited) => Some(
            secure(HttpResponse::TooManyRequests())
                .json(serde_json::json!({ "error": "too many attempts" })),
        ),
        Err(e) => {
            tracing::warn!(ip, "HTTP auth failure: {e}");
            Some(unauthorized("invalid key"))
        }
    }
}

async fn health() -> HttpResponse {
    secure(HttpResponse::Ok()).json(serde_json::json!({ "status": "ok" }))
}

async fn apps(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    if let Some(resp) = refuse_unless_reader(&req, &state).await {
        return resp;
    }
    match state.telemetry.apps().await {
        Ok(apps) => secure(HttpResponse::Ok()).json(apps),
        Err(e) => internal(&e),
    }
}

/// `?app=choreagry&days=7`, or `?app=…&from=2026-12-01&to=2026-12-08`
/// (UTC dates, `to` inclusive).
#[derive(Debug, Deserialize)]
pub struct InsightsQuery {
    pub app: String,
    pub days: Option<i64>,
    pub from: Option<NaiveDate>,
    pub to: Option<NaiveDate>,
}

impl InsightsQuery {
    /// The `[from, to)` window, or why it is refused.
    ///
    /// # Errors
    /// A message for a bad app or window.
    pub fn window(&self, now: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>), String> {
        crate::telemetry::validate_app_name(&self.app)?;
        let (from, to) = match (self.from, self.to, self.days) {
            (Some(from), Some(to), None) => (
                from.and_time(chrono::NaiveTime::MIN).and_utc(),
                (to + Duration::days(1))
                    .and_time(chrono::NaiveTime::MIN)
                    .and_utc(),
            ),
            (None, None, days) => {
                let days = days.unwrap_or(7);
                if !(1..=MAX_DAYS).contains(&days) {
                    return Err(format!("days must be 1..={MAX_DAYS}"));
                }
                (now - Duration::days(days), now)
            }
            _ => return Err("give either days, or both from and to".into()),
        };
        if from >= to || to - from > Duration::days(MAX_DAYS) {
            return Err(format!(
                "window must be 1..={MAX_DAYS} days, from before to"
            ));
        }
        Ok((from, to))
    }
}

async fn insights(
    req: HttpRequest,
    query: web::Query<InsightsQuery>,
    state: web::Data<HttpState>,
) -> HttpResponse {
    if let Some(resp) = refuse_unless_reader(&req, &state).await {
        return resp;
    }
    let (from, to) = match query.window(Utc::now()) {
        Ok(w) => w,
        Err(e) => {
            return secure(HttpResponse::BadRequest()).json(serde_json::json!({ "error": e }));
        }
    };
    match state.telemetry.insights(&query.app, from, to).await {
        Ok(insights) => secure(HttpResponse::Ok()).json(insights),
        Err(e) => internal(&e),
    }
}

async fn status(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    if let Some(resp) = refuse_unless_reader(&req, &state).await {
        return resp;
    }
    secure(HttpResponse::Ok()).json(serde_json::json!({
        "now": Utc::now(),
        "version": env!("CARGO_PKG_VERSION"),
        "telemetry": state.stats.snapshot(),
    }))
}

async fn dashboard(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    if let Some(resp) = refuse_unless_reader(&req, &state).await {
        return resp;
    }
    secure(HttpResponse::Ok())
        .content_type("text/html; charset=utf-8")
        .body(include_str!("dashboard/index.html"))
}

async fn dashboard_js(req: HttpRequest, state: web::Data<HttpState>) -> HttpResponse {
    if let Some(resp) = refuse_unless_reader(&req, &state).await {
        return resp;
    }
    secure(HttpResponse::Ok())
        .content_type("text/javascript; charset=utf-8")
        .body(include_str!("dashboard/dashboard.js"))
}

fn internal(e: &crate::error::SentinelError) -> HttpResponse {
    tracing::error!("telemetry query failed: {e}");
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
) -> Result<tokio::task::JoinHandle<()>, crate::error::SentinelError> {
    let listener = std::net::TcpListener::bind(addr).map_err(|e| {
        crate::error::SentinelError::ConfigError(format!("cannot bind hub.http {addr}: {e}"))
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
            tracing::error!("hub HTTP server failed: {e}");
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn q(days: Option<i64>, from: Option<&str>, to: Option<&str>) -> InsightsQuery {
        InsightsQuery {
            app: "choreagry".into(),
            days,
            from: from.map(|d| d.parse().unwrap()),
            to: to.map(|d| d.parse().unwrap()),
        }
    }

    #[test]
    fn test_window_days_and_dates() {
        let now = Utc.with_ymd_and_hms(2026, 12, 9, 12, 0, 0).unwrap();
        let (from, to) = q(None, None, None).window(now).unwrap();
        assert_eq!((to - from).num_days(), 7);
        let (from, to) = q(None, Some("2026-12-01"), Some("2026-12-01"))
            .window(now)
            .unwrap();
        assert_eq!((to - from).num_hours(), 24);
        assert!(q(Some(0), None, None).window(now).is_err());
        assert!(q(Some(400), None, None).window(now).is_err());
        assert!(q(Some(3), Some("2026-12-01"), None).window(now).is_err());
        assert!(
            q(None, Some("2026-12-05"), Some("2026-12-01"))
                .window(now)
                .is_err()
        );
        let mut bad = q(None, None, None);
        bad.app = "Bad App".into();
        assert!(bad.window(now).is_err());
    }
}
