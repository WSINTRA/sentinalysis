//! The daemon's beacon route end to end (actix test service, no network):
//! validation, privacy (no address or user agent leaves the route), bot
//! flagging, rate limiting, and the forward path's retry semantics.

use std::sync::Mutex;

use actix_web::http::StatusCode;
use actix_web::{App, test, web};
use serde_json::{Value, json};

use sentinel::config::{BeaconAppConfig, BeaconConfig};
use sentinel::daemon::beacon::{
    BeaconState, Flushed, SendError, TelemetrySink, configure, flush_once, refused_counts,
};
use sentinel::hub::pb::{TelemetryEvent, TelemetryRequest};

const ORIGIN: &str = "https://game.example.com";
const SAFARI: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1";
const IP: &str = "203.0.113.77";

fn config() -> BeaconConfig {
    BeaconConfig {
        enabled: true,
        apps: vec![BeaconAppConfig {
            name: "demo-game".into(),
            origins: vec![ORIGIN.into()],
        }],
        rate_per_minute: 5,
        ..BeaconConfig::default()
    }
}

fn envelope(evs: &Value) -> Value {
    json!({ "v": 1, "sid": "q7Z2mX0bYk4uTn1a", "seq": 0, "ver": "beta1+a1b2c3d", "t": 5000, "evs": evs })
}

fn start() -> Value {
    envelope(&json!([
        { "k": "start", "t": 412, "dpr": 3, "src": { "s": "instagram", "c": "launch" } },
        { "k": "gpu", "t": 1830, "ok": "ok", "vendor": "apple" }
    ]))
}

fn post(body: &Value) -> test::TestRequest {
    test::TestRequest::post()
        .uri("/v1/telemetry/demo-game")
        .insert_header(("origin", ORIGIN))
        .insert_header(("user-agent", SAFARI))
        .insert_header(("x-real-ip", IP))
        .insert_header(("content-type", "text/plain;charset=UTF-8"))
        .set_payload(body.to_string())
}

macro_rules! service {
    ($state:expr) => {
        test::init_service(App::new().configure(|cfg| configure(cfg, $state.clone()))).await
    };
}

#[actix_web::test]
async fn test_valid_beacon_buffers_events_without_address_or_user_agent() {
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);

    let resp = test::call_service(&app, post(&start()).to_request()).await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let events = state.drain(100);
    assert_eq!(events.len(), 2);
    let e = &events[0];
    assert_eq!((e.app.as_str(), e.name.as_str()), ("demo-game", "start"));
    assert_eq!(
        (e.browser.as_str(), e.os.as_str(), e.bot),
        ("safari", "ios", false)
    );
    assert_eq!(e.labels["src.s"], "instagram");
    assert_eq!(e.visitor.as_deref().map(str::len), Some(16));
    assert_eq!(e.visitor, events[1].visitor);

    // Nothing that leaves the route carries the address or the UA string.
    let wire = format!("{events:?}");
    assert!(!wire.contains(IP), "{wire}");
    assert!(!wire.contains("Mozilla"), "{wire}");
    assert!(!wire.contains("AppleWebKit"), "{wire}");
}

#[actix_web::test]
async fn test_visitor_follows_x_real_ip_not_the_proxy() {
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);
    for ip in [IP, IP, "198.51.100.9"] {
        let req = post(&start())
            .insert_header(("x-real-ip", ip))
            .peer_addr("127.0.0.1:50000".parse().unwrap());
        assert_eq!(
            test::call_service(&app, req.to_request()).await.status(),
            StatusCode::NO_CONTENT
        );
    }
    let visitors: Vec<_> = state
        .drain(100)
        .into_iter()
        .step_by(2)
        .map(|e| e.visitor.unwrap())
        .collect();
    assert_eq!(visitors[0], visitors[1]);
    assert_ne!(visitors[0], visitors[2]);
}

#[actix_web::test]
async fn test_refusals_by_reason() {
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);

    let cases: Vec<(test::TestRequest, StatusCode)> = vec![
        (
            post(&start()).uri("/v1/telemetry/other"),
            StatusCode::NOT_FOUND,
        ),
        (
            post(&start()).insert_header(("origin", "https://evil.example")),
            StatusCode::FORBIDDEN,
        ),
        (
            test::TestRequest::post()
                .uri("/v1/telemetry/demo-game")
                .insert_header(("x-real-ip", "198.51.100.1"))
                .set_payload(start().to_string()),
            StatusCode::FORBIDDEN,
        ),
        (
            post(&json!({ "pad": "x".repeat(9000) })).insert_header(("x-real-ip", "198.51.100.2")),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            post(&json!("nope")).insert_header(("x-real-ip", "198.51.100.3")),
            StatusCode::BAD_REQUEST,
        ),
        (
            post(&json!({ "v": 1, "sid": "x", "evs": [] }))
                .insert_header(("x-real-ip", "198.51.100.4")),
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (i, (req, want)) in cases.into_iter().enumerate() {
        let resp = test::call_service(&app, req.to_request()).await;
        assert_eq!(resp.status(), want, "case {i}");
    }
    assert_eq!(state.buffered(), 0);
    let refused = refused_counts(&state);
    for reason in [
        "unknown_app",
        "origin",
        "too_large",
        "bad_json",
        "bad_session",
    ] {
        assert!(refused.contains_key(reason), "{reason}: {refused:?}");
    }
    assert_eq!(refused["origin"], 2);
}

#[actix_web::test]
async fn test_rate_limited_per_address() {
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);
    let mut statuses = Vec::new();
    for _ in 0..7 {
        statuses.push(
            test::call_service(&app, post(&start()).to_request())
                .await
                .status(),
        );
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::NO_CONTENT)
            .count(),
        5
    );
    assert_eq!(statuses[6], StatusCode::TOO_MANY_REQUESTS);
    // Another address is unaffected.
    let other = post(&start()).insert_header(("x-real-ip", "198.51.100.20"));
    assert_eq!(
        test::call_service(&app, other.to_request()).await.status(),
        StatusCode::NO_CONTENT
    );
}

#[actix_web::test]
async fn test_bots_flagged_not_dropped_and_get_no_visitor() {
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);

    let crawler =
        post(&start()).insert_header(("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)"));
    assert_eq!(
        test::call_service(&app, crawler.to_request())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let webdriver = post(&envelope(&json!([{ "k": "start", "t": 1, "wd": true }])));
    assert_eq!(
        test::call_service(&app, webdriver.to_request())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );

    let events = state.drain(100);
    assert_eq!(events.len(), 3);
    assert!(events.iter().all(|e| e.bot && e.visitor.is_none()));
}

// ---- forwarding ----

struct FakeHub {
    reply: Result<(), SendError>,
    seen: Mutex<Vec<TelemetryRequest>>,
}

impl TelemetrySink for FakeHub {
    fn send(
        &self,
        request: TelemetryRequest,
    ) -> impl std::future::Future<Output = Result<(), SendError>> + Send {
        self.seen.lock().unwrap().push(request);
        std::future::ready(self.reply.clone())
    }
}

fn hub(reply: Result<(), SendError>) -> FakeHub {
    FakeHub {
        reply,
        seen: Mutex::new(Vec::new()),
    }
}

async fn filled_state() -> web::Data<BeaconState> {
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);
    assert_eq!(
        test::call_service(&app, post(&start()).to_request())
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let bad = post(&json!("x")).insert_header(("x-real-ip", "198.51.100.30"));
    test::call_service(&app, bad.to_request()).await;
    state
}

#[actix_web::test]
async fn test_flush_sends_events_with_edge_counters_once() {
    let state = filled_state().await;
    let fake = hub(Ok(()));
    assert_eq!(flush_once(&state, &fake, 500).await, Flushed::Sent(2));
    assert_eq!(flush_once(&state, &fake, 500).await, Flushed::Nothing);
    let seen = fake.seen.lock().unwrap();
    let edge = seen[0].edge.clone().unwrap();
    assert_eq!((edge.beacons_accepted, edge.events_accepted), (1, 2));
    assert_eq!(edge.refused["bad_json"], 1);
}

#[actix_web::test]
async fn test_flush_reports_refusals_when_no_event_waits() {
    // Every beacon refused (a misconfigured origin): the counters must still
    // reach the hub, or its counters never show the fault.
    let state = web::Data::new(BeaconState::new(&config()));
    let app = service!(state);
    let req = post(&start()).insert_header(("origin", "https://evil.example"));
    assert_eq!(
        test::call_service(&app, req.to_request()).await.status(),
        StatusCode::FORBIDDEN
    );
    let fake = hub(Ok(()));
    assert_eq!(flush_once(&state, &fake, 500).await, Flushed::Sent(0));
    assert_eq!(flush_once(&state, &fake, 500).await, Flushed::Nothing);
    let seen = fake.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].events.is_empty());
    assert_eq!(seen[0].edge.clone().unwrap().refused["origin"], 1);
}

#[actix_web::test]
async fn test_flush_requeues_on_transient_failure() {
    let state = filled_state().await;
    assert_eq!(
        flush_once(&state, &hub(Err(SendError::Transient("fake".into()))), 500).await,
        Flushed::Requeued(2)
    );
    assert_eq!(state.buffered(), 2);
    let fake = hub(Ok(()));
    assert_eq!(flush_once(&state, &fake, 500).await, Flushed::Sent(2));
    // Counters from the failed attempt were kept for the next report.
    let edge = fake.seen.lock().unwrap()[0].edge.clone().unwrap();
    assert_eq!(edge.beacons_accepted, 1);
    let names: Vec<String> = fake.seen.lock().unwrap()[0]
        .events
        .iter()
        .map(|e: &TelemetryEvent| e.name.clone())
        .collect();
    assert_eq!(names, ["start", "gpu"]);
}

#[actix_web::test]
async fn test_flush_drops_batch_the_hub_refuses() {
    let state = filled_state().await;
    let refused = flush_once(&state, &hub(Err(SendError::Rejected("fake".into()))), 500).await;
    assert_eq!(refused, Flushed::Refused(2));
    assert_eq!(state.buffered(), 0);
    let edge = state.take_edge_stats();
    assert_eq!(edge.dropped["hub_refused"], 2);
}

#[actix_web::test]
async fn test_beacon_config_refuses_public_listen() {
    let mut c = config();
    assert!(c.validate().is_ok());
    c.listen = "0.0.0.0:9100".into();
    assert!(c.validate().is_err());
    c.listen = "127.0.0.1:9100".into();
    c.apps[0].origins = vec!["game.example.com".into()];
    assert!(c.validate().is_err());
    c.apps.clear();
    assert!(c.validate().is_err());
}

#[actix_web::test]
async fn test_example_config_excludes_demo_game_logs_and_validates() {
    // The example config lives at the workspace root, not in the crate.
    let path = format!("{}/../../config.example.yaml", env!("CARGO_MANIFEST_DIR"));
    let config = sentinel::config::Config::load(&path).unwrap();
    let watch = &config.log_watching;
    assert!(
        watch
            .exclude_files
            .iter()
            .any(|p| p == "game.example.com-*")
    );
    assert!(watch.exclude_vhosts.iter().any(|v| v == "game.example.com"));
    let mut beacon = config.daemon.telemetry.clone();
    assert!(!beacon.enabled, "off unless asked for");
    beacon.enabled = true;
    assert!(beacon.validate().is_ok());
    assert!(config.hub.validate_bind_security().is_ok());
    assert!(config.hub.validate_tls().is_ok());
}
