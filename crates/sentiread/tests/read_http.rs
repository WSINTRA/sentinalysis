//! The read service's per-app scoping, without a database: a fake key
//! store serves fixed rows, and the pool never connects. The 403 gate runs
//! before any query, so a scoped key's refusal is observable; its allowed
//! app would reach the (unreachable) pool and fail as 500.

use std::sync::Arc;

use actix_web::http::StatusCode;
use actix_web::{App, test, web};
use sentinel_auth::{ApiKeyRow, AuthService, BoxFuture, KeyStore, Permission, StoreError};
use uuid::Uuid;

use sentiread::http::{HttpState, configure};

/// A key store with fixed rows, so authentication runs without a database.
struct FakeStore {
    rows: Vec<ApiKeyRow>,
}

impl KeyStore for FakeStore {
    fn find_active_by_key_id<'s>(
        &'s self,
        key_id: &'s str,
    ) -> BoxFuture<'s, Result<Option<ApiKeyRow>, StoreError>> {
        Box::pin(async move { Ok(self.rows.iter().find(|r| r.key_id == key_id).cloned()) })
    }

    fn touch_last_used(&self, _id: Uuid) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// A stored reader key scoped to `apps`.
fn reader_key(name: &str, apps: &[&str]) -> (String, ApiKeyRow) {
    let (raw, key_id) = sentinel_auth::generate_key();
    let row = ApiKeyRow {
        id: Uuid::new_v4(),
        name: name.into(),
        hash: sentinel_auth::hash_key(&raw).unwrap(),
        permissions: vec![Permission::ReadTelemetry.as_str().into()],
        key_id,
        agent_id: None,
        hostname: None,
        telemetry_apps: apps.iter().map(ToString::to_string).collect(),
        created_at: chrono::Utc::now(),
        last_used_at: None,
        revoked_at: None,
    };
    (raw, row)
}

fn state(rows: Vec<ApiKeyRow>) -> web::Data<HttpState> {
    let pool = sqlx::PgPool::connect_lazy("postgresql://nobody@127.0.0.1:1/none").unwrap();
    web::Data::new(HttpState {
        auth: AuthService::new(Arc::new(FakeStore { rows })),
        telemetry: sentinel::db::repositories::telemetry_repo::TelemetryRepository::new(pool),
    })
}

#[actix_web::test]
async fn test_health_is_public() {
    let s = state(Vec::new());
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::get().uri("/api/v1/health").to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-frame-options").unwrap(), "DENY");
}

#[actix_web::test]
async fn test_every_read_route_needs_a_key() {
    let s = state(Vec::new());
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    for uri in [
        "/api/v1/telemetry/apps",
        "/api/v1/telemetry/insights?app=demo-game&days=7",
        "/api/v1/status",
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
async fn test_key_without_read_permission_is_forbidden() {
    let (raw, mut row) = reader_key("ingest-only", &["demo-game"]);
    row.permissions = vec![Permission::IngestLogs.as_str().into()];
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/telemetry/apps")
            .insert_header(("x-api-key", raw.as_str()))
            .peer_addr("198.51.100.1:4000".parse().unwrap())
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_apps_endpoint_returns_only_the_key_allowlist() {
    let (raw, row) = reader_key("client", &["demo-game", "other-app"]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/telemetry/apps")
            .insert_header(("x-api-key", raw.as_str()))
            .peer_addr("198.51.100.1:4000".parse().unwrap())
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Vec<String> = test::read_body_json(resp).await;
    assert_eq!(body, vec!["demo-game".to_string(), "other-app".to_string()]);
}

#[actix_web::test]
async fn test_empty_allowlist_sees_no_apps() {
    let (raw, row) = reader_key("nobody", &[]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/telemetry/apps")
            .insert_header(("x-api-key", raw.as_str()))
            .peer_addr("198.51.100.1:4000".parse().unwrap())
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Vec<String> = test::read_body_json(resp).await;
    assert!(body.is_empty());
}

#[actix_web::test]
async fn test_insights_outside_allowlist_is_forbidden_before_any_query() {
    // The pool never connects: a 403 proves the scoping gate ran first,
    // and a 500 for the allowed app proves it passed the gate.
    let (raw, row) = reader_key("client", &["demo-game"]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let get = |uri: &str| {
        test::TestRequest::get()
            .uri(uri)
            .insert_header(("x-api-key", raw.as_str()))
            .peer_addr("198.51.100.1:4000".parse().unwrap())
            .to_request()
    };
    let foreign =
        test::call_service(&app, get("/api/v1/telemetry/insights?app=other&days=7")).await;
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let own =
        test::call_service(&app, get("/api/v1/telemetry/insights?app=demo-game&days=7")).await;
    assert_eq!(own.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[actix_web::test]
async fn test_insights_bad_window_is_bad_request() {
    let (raw, row) = reader_key("client", &["demo-game"]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/v1/telemetry/insights?app=demo-game&days=999")
            .insert_header(("x-api-key", raw.as_str()))
            .peer_addr("198.51.100.1:4000".parse().unwrap())
            .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
