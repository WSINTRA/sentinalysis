//! The read service's auth and scoping, without a database: a fake key
//! store serves fixed rows, and the pool never connects. The permission and
//! validation gates run before any query, so their refusals are observable;
//! an allowed request reaches the (unreachable) pool and fails as 500.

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

/// A stored reader key scoped to `apps` with `permissions`.
fn reader_key(name: &str, apps: &[&str], permissions: &[Permission]) -> (String, ApiKeyRow) {
    let (raw, key_id) = sentinel_auth::generate_key();
    let row = ApiKeyRow {
        id: Uuid::new_v4(),
        name: name.into(),
        hash: sentinel_auth::hash_key(&raw).unwrap(),
        permissions: permissions.iter().map(|p| p.as_str().to_string()).collect(),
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
        telemetry: sentinel::db::repositories::telemetry_repo::TelemetryRepository::new(
            pool.clone(),
        ),
        logs: sentinel::db::repositories::log_entry_repo::LogEntryRepository::new(pool.clone()),
        metrics: sentinel::db::repositories::system_metric_repo::SystemMetricRepository::new(
            pool.clone(),
        ),
        agents: sentinel::db::repositories::agent_repo::AgentRepository::new(pool),
    })
}

const OPS_ROUTES: [&str; 7] = [
    "/api/v1/hosts",
    "/api/v1/hosts/web-01/metrics",
    "/api/v1/nginx/services",
    "/api/v1/nginx/web-01/shop.example.com/summary",
    "/api/v1/docker/containers",
    "/api/v1/security/summary",
    "/api/v1/logs",
];

fn get(uri: &str, key: &str) -> actix_web::test::TestRequest {
    test::TestRequest::get()
        .uri(uri)
        .insert_header(("x-api-key", key))
        .peer_addr("198.51.100.1:4000".parse().unwrap())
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
    let mut routes = vec![
        "/api/v1/status",
        "/api/v1/telemetry/apps",
        "/api/v1/telemetry/insights?app=demo-game&days=7",
    ];
    routes.extend(OPS_ROUTES);
    for uri in routes {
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
    let (raw, mut row) = reader_key("ingest-only", &["demo-game"], &[]);
    row.permissions = vec![Permission::IngestLogs.as_str().into()];
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(&app, get("/api/v1/telemetry/apps", &raw).to_request()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_apps_endpoint_returns_only_the_key_allowlist() {
    let (raw, row) = reader_key(
        "client",
        &["demo-game", "other-app"],
        &[Permission::ReadTelemetry],
    );
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(&app, get("/api/v1/telemetry/apps", &raw).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Vec<String> = test::read_body_json(resp).await;
    assert_eq!(body, vec!["demo-game".to_string(), "other-app".to_string()]);
}

#[actix_web::test]
async fn test_empty_allowlist_sees_no_apps() {
    let (raw, row) = reader_key("nobody", &[], &[Permission::ReadTelemetry]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(&app, get("/api/v1/telemetry/apps", &raw).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Vec<String> = test::read_body_json(resp).await;
    assert!(body.is_empty());
}

#[actix_web::test]
async fn test_insights_outside_allowlist_is_forbidden_before_any_query() {
    // The pool never connects: a 403 proves the scoping gate ran first,
    // and a 500 for the allowed app proves it passed the gate.
    let (raw, row) = reader_key("client", &["demo-game"], &[Permission::ReadTelemetry]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let foreign = test::call_service(
        &app,
        get("/api/v1/telemetry/insights?app=other&days=7", &raw).to_request(),
    )
    .await;
    assert_eq!(foreign.status(), StatusCode::FORBIDDEN);
    let own = test::call_service(
        &app,
        get("/api/v1/telemetry/insights?app=demo-game&days=7", &raw).to_request(),
    )
    .await;
    assert_eq!(own.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[actix_web::test]
async fn test_insights_bad_window_is_bad_request() {
    let (raw, row) = reader_key("client", &["demo-game"], &[Permission::ReadTelemetry]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    let resp = test::call_service(
        &app,
        get("/api/v1/telemetry/insights?app=demo-game&days=999", &raw).to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn test_status_reports_the_keys_read_permissions() {
    let (raw, row) = reader_key(
        "operator",
        &["demo-game"],
        &[Permission::ReadTelemetry, Permission::ReadOps],
    );
    let (ops_only, ops_row) = reader_key("ops", &[], &[Permission::ReadOps]);
    let (daemon, daemon_row) = reader_key("daemon", &[], &[]);
    let s = state(vec![row, ops_row, daemon_row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;

    let resp = test::call_service(&app, get("/api/v1/status", &raw).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["permissions"],
        serde_json::json!(["read:telemetry", "read:ops"])
    );

    let resp = test::call_service(&app, get("/api/v1/status", &ops_only).to_request()).await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["permissions"], serde_json::json!(["read:ops"]));

    // A daemon key authenticates but carries no read permission: the gate
    // shows it as not a reader key.
    let resp = test::call_service(&app, get("/api/v1/status", &daemon).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["permissions"], serde_json::json!([]));
}

#[actix_web::test]
async fn test_ops_routes_refuse_a_telemetry_only_key() {
    let (raw, row) = reader_key("client", &["demo-game"], &[Permission::ReadTelemetry]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    for uri in OPS_ROUTES {
        let resp = test::call_service(&app, get(uri, &raw).to_request()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{uri}");
    }
    // The telemetry route still works for it.
    let resp = test::call_service(&app, get("/api/v1/telemetry/apps", &raw).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[actix_web::test]
async fn test_ops_routes_pass_the_gate_with_an_ops_key() {
    // The pool never connects: a 500 proves the gate and validation passed.
    let (raw, row) = reader_key("operator", &[], &[Permission::ReadOps]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    for uri in OPS_ROUTES {
        let resp = test::call_service(&app, get(uri, &raw).to_request()).await;
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR, "{uri}");
    }
    // An ops key does not open the telemetry routes.
    let resp = test::call_service(&app, get("/api/v1/telemetry/apps", &raw).to_request()).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[actix_web::test]
async fn test_ops_bad_parameters_are_refused_before_any_query() {
    let (raw, row) = reader_key("operator", &[], &[Permission::ReadOps]);
    let s = state(vec![row]);
    let app = test::init_service(App::new().configure(|c| configure(c, s))).await;
    for uri in [
        "/api/v1/hosts/web-01/metrics?range=2h",
        "/api/v1/nginx/services?days=99",
        "/api/v1/nginx/web-01/shop.example.com/summary?days=0",
        "/api/v1/docker/containers?from=2026-12-05&to=2026-12-01",
        "/api/v1/security/summary?days=31",
        "/api/v1/logs?kind=apache",
        "/api/v1/logs?level=LOUD",
        "/api/v1/logs?q=login&days=30",
        "/api/v1/logs?before=garbage",
        "/api/v1/logs?limit=1000",
        "/api/v1/logs?noise=maybe",
        "/api/v1/logs?status=9",
    ] {
        let resp = test::call_service(&app, get(uri, &raw).to_request()).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{uri}");
    }
}
