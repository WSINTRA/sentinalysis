//! The hub's read API and dashboard refuse callers without a valid key,
//! before any database work (the pool here never connects).

use std::sync::Arc;

use actix_web::http::StatusCode;
use actix_web::{App, test, web};
use sentinel_auth::AuthService;

use sentinel::db::repositories::api_key_repo::ApiKeyRepository;
use sentinel::db::repositories::telemetry_repo::TelemetryRepository;
use sentinel::hub::http::{HttpState, configure};
use sentinel::hub::telemetry_stats::TelemetryStats;

fn state() -> web::Data<HttpState> {
    let pool = sqlx::PgPool::connect_lazy("postgresql://nobody@127.0.0.1:1/none").unwrap();
    web::Data::new(HttpState {
        auth: AuthService::new(Arc::new(ApiKeyRepository::new(pool.clone()))),
        telemetry: TelemetryRepository::new(pool),
        stats: TelemetryStats::new(),
    })
}

#[actix_web::test]
async fn test_health_is_public() {
    let s = state();
    let app = test::init_service(App::new().configure(|c| configure(c, s.clone()))).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::get().uri("/api/v1/health").to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("strict-transport-security").unwrap(),
        "max-age=31536000"
    );
}

#[actix_web::test]
async fn test_every_read_route_needs_a_key() {
    let s = state();
    let app = test::init_service(App::new().configure(|c| configure(c, s.clone()))).await;
    for uri in [
        "/dashboard",
        "/dashboard.js",
        "/api/v1/telemetry/apps",
        "/api/v1/telemetry/insights?app=demo-game&days=7",
        "/api/v1/hub/status",
    ] {
        let resp = test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri}");
        let challenge = resp
            .headers()
            .get("www-authenticate")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(challenge.starts_with("Basic realm="), "{uri}");
    }
}

#[actix_web::test]
async fn test_malformed_keys_refused_in_every_form() {
    let s = state();
    let app = test::init_service(App::new().configure(|c| configure(c, s.clone()))).await;
    let basic = format!(
        "Basic {}",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, "me:not-a-key")
    );
    for (name, value) in [
        ("x-api-key", "nope".to_string()),
        ("authorization", "Bearer nope".to_string()),
        ("authorization", basic),
    ] {
        let req = test::TestRequest::get()
            .uri("/api/v1/hub/status")
            .insert_header((name, value.as_str()))
            .peer_addr("198.51.100.1:4000".parse().unwrap());
        let resp = test::call_service(&app, req.to_request()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{name}: {value}");
    }
}

#[actix_web::test]
async fn test_attempt_budget_per_caller_behind_nginx() {
    let s = state();
    let app = test::init_service(App::new().configure(|c| configure(c, s.clone()))).await;
    let call = |ip: &'static str| {
        test::TestRequest::get()
            .uri("/api/v1/hub/status")
            .insert_header(("x-api-key", "nope"))
            .insert_header(("x-real-ip", ip))
            .peer_addr("127.0.0.1:4000".parse().unwrap())
            .to_request()
    };
    let mut last = StatusCode::OK;
    for _ in 0..25 {
        last = test::call_service(&app, call("203.0.113.50"))
            .await
            .status();
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    // Another address behind the same proxy has its own budget.
    assert_eq!(
        test::call_service(&app, call("203.0.113.51"))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[actix_web::test]
async fn test_hub_http_refuses_public_bind() {
    let mut http = sentinel::config::HubHttpConfig::default();
    assert!(http.validate_bind_security().is_ok());
    http.host = "0.0.0.0".into();
    assert!(http.validate_bind_security().is_err());
    http.host = "203.0.113.10".into();
    assert!(http.validate_bind_security().is_err());
    http.host = "100.101.102.103".into();
    assert!(http.validate_bind_security().is_ok());
}
