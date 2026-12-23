//! The read service against a real Postgres: per-app scoping for
//! `read:telemetry` keys (a key sees only its apps in `/apps`, gets
//! insights for them and is refused for any other), and the `read:ops`
//! endpoints over seeded logs, metrics and agents. Runs only when
//! `SENTINEL_TEST_DATABASE_URL` names a disposable database (migrations
//! are applied to it), e.g.
//! `SENTINEL_TEST_DATABASE_URL=postgresql://localhost/sentinel_test`.

use std::collections::BTreeMap;

use actix_web::http::StatusCode;
use actix_web::{App, test, web};
use chrono::{Duration, Utc};

use sentinel::db::models::InsertLogEntry;
use sentinel::db::models::InsertService;
use sentinel::db::repositories::agent_repo::AgentRepository;
use sentinel::db::repositories::api_key_repo::{ApiKeyRepository, InsertApiKey};
use sentinel::db::repositories::log_entry_repo::LogEntryRepository;
use sentinel::db::repositories::service_repo::ServiceRepository;
use sentinel::db::repositories::system_metric_repo::{InsertSystemMetric, SystemMetricRepository};
use sentinel::db::repositories::telemetry_repo::{InsertTelemetryEvent, TelemetryRepository};
use sentinel_auth::{generate_key, hash_key};

async fn pool() -> Option<sqlx::PgPool> {
    let url = std::env::var("SENTINEL_TEST_DATABASE_URL").ok()?;
    let pool = sentinel::db::pool::create_pool(&url)
        .await
        .expect("test database");
    sentinel::hub::run_hub::run_migrations(&pool)
        .await
        .expect("migrations");
    Some(pool)
}

/// A unique app name per run so runs never see each other's rows.
fn unique_app(tag: &str) -> String {
    format!(
        "t{}-{tag}",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    )
}

async fn reader_key(pool: &sqlx::PgPool, permissions: &[&str], apps: &[String]) -> String {
    let (raw, key_id) = generate_key();
    ApiKeyRepository::new(pool.clone())
        .create(&InsertApiKey {
            name: format!("read-{key_id}"),
            hash: hash_key(&raw).unwrap(),
            permissions: permissions.iter().map(|p| (*p).to_string()).collect(),
            key_id,
            agent_id: None,
            hostname: None,
            telemetry_apps: apps.to_vec(),
        })
        .await
        .unwrap();
    raw
}

async fn seed(pool: &sqlx::PgPool, app: &str) {
    TelemetryRepository::new(pool.clone())
        .insert_batch(&[InsertTelemetryEvent {
            app: app.into(),
            agent_id: "pg-agent".into(),
            session: "q7Z2mX0bYk4uTn1a".into(),
            seq: Some(0),
            idx: 0,
            name: "start".into(),
            timestamp: Utc::now(),
            app_version: "beta1".into(),
            visitor: Some("0123456789abcdef".into()),
            browser: "safari".into(),
            os: "ios".into(),
            bot: false,
            measures: BTreeMap::new(),
            labels: BTreeMap::new(),
        }])
        .await
        .unwrap();
}

#[actix_web::test]
async fn test_scoped_reader_sees_only_its_app() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let mine = unique_app("mine");
    let theirs = unique_app("theirs");
    seed(&pool, &mine).await;
    seed(&pool, &theirs).await;

    let key = reader_key(&pool, &["read:telemetry"], std::slice::from_ref(&mine)).await;
    let state = web::Data::new(sentiread::http::HttpState::new(pool.clone()));
    let svc =
        test::init_service(App::new().configure(|c| sentiread::http::configure(c, state.clone())))
            .await;
    let get = |uri: &str| {
        test::TestRequest::get()
            .uri(uri)
            .insert_header(("x-api-key", key.as_str()))
            .peer_addr("198.51.100.7:4000".parse().unwrap())
            .to_request()
    };

    // The picker lists exactly the key's allowlist, not the table.
    let resp = test::call_service(&svc, get("/api/v1/telemetry/apps")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let apps: Vec<String> = test::read_body_json(resp).await;
    assert_eq!(apps, vec![mine.clone()]);

    // Insights for the own app succeed...
    let uri = format!("/api/v1/telemetry/insights?app={mine}&days=7");
    assert_eq!(
        test::call_service(&svc, get(&uri)).await.status(),
        StatusCode::OK
    );
    // ...and a foreign app is refused.
    let uri = format!("/api/v1/telemetry/insights?app={theirs}&days=7");
    assert_eq!(
        test::call_service(&svc, get(&uri)).await.status(),
        StatusCode::FORBIDDEN
    );

    sqlx::query("DELETE FROM api_keys WHERE name = $1")
        .bind(format!("read-{}", &key[4..12]))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM telemetry_events WHERE app = $1 OR app = $2")
        .bind(&mine)
        .bind(&theirs)
        .execute(&pool)
        .await
        .unwrap();
}

#[actix_web::test]
async fn test_unscoped_reader_sees_no_apps_and_no_insights() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let key = reader_key(&pool, &["read:telemetry"], &[]).await;
    let state = web::Data::new(sentiread::http::HttpState::new(pool.clone()));
    let svc =
        test::init_service(App::new().configure(|c| sentiread::http::configure(c, state.clone())))
            .await;
    let get = |uri: &str| {
        test::TestRequest::get()
            .uri(uri)
            .insert_header(("x-api-key", key.as_str()))
            .peer_addr("198.51.100.7:4000".parse().unwrap())
            .to_request()
    };

    let resp = test::call_service(&svc, get("/api/v1/telemetry/apps")).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let apps: Vec<String> = test::read_body_json(resp).await;
    assert!(apps.is_empty());

    let uri = "/api/v1/telemetry/insights?app=anything&days=7";
    assert_eq!(
        test::call_service(&svc, get(uri)).await.status(),
        StatusCode::FORBIDDEN
    );

    sqlx::query("DELETE FROM api_keys WHERE name = $1")
        .bind(format!("read-{}", &key[4..12]))
        .execute(&pool)
        .await
        .unwrap();
}

#[actix_web::test]
async fn test_raw_events_round_trip_filters_and_scoping() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let app = unique_app("raw");
    let foreign = unique_app("other");
    let now = Utc::now();
    let mut labels = BTreeMap::new();
    labels.insert("page".to_string(), "blog/how-we-build".to_string());
    labels.insert("via".to_string(), "twitter".to_string());
    let mut measures = BTreeMap::new();
    measures.insert("ms".to_string(), 4123.0);
    TelemetryRepository::new(pool.clone())
        .insert_batch(&[
            InsertTelemetryEvent {
                app: app.clone(),
                agent_id: "pg-agent".into(),
                session: "q7Z2mX0bYk4uTn1a".into(),
                seq: Some(0),
                idx: 0,
                name: "start".into(),
                timestamp: now - Duration::seconds(60),
                app_version: "beta1".into(),
                visitor: None,
                browser: "safari".into(),
                os: "ios".into(),
                bot: true,
                measures: BTreeMap::new(),
                labels: BTreeMap::new(),
            },
            InsertTelemetryEvent {
                app: app.clone(),
                agent_id: "pg-agent".into(),
                session: "q7Z2mX0bYk4uTn1a".into(),
                seq: Some(0),
                idx: 1,
                name: "read".into(),
                timestamp: now,
                app_version: "beta1".into(),
                visitor: Some("0123456789abcdef".into()),
                browser: "chrome".into(),
                os: "ios".into(),
                bot: false,
                measures,
                labels,
            },
        ])
        .await
        .unwrap();

    let key = reader_key(&pool, &["read:telemetry"], std::slice::from_ref(&app)).await;
    let state = web::Data::new(sentiread::http::HttpState::new(pool.clone()));
    let svc =
        test::init_service(App::new().configure(|c| sentiread::http::configure(c, state.clone())))
            .await;
    let get = |uri: &str| {
        test::TestRequest::get()
            .uri(uri)
            .insert_header(("x-api-key", key.as_str()))
            .peer_addr("198.51.100.7:4000".parse().unwrap())
            .to_request()
    };

    // The whole window: newest first, bots included and flagged, the raw
    // labels and measures round-trip.
    let uri = format!("/api/v1/telemetry/events?app={app}&days=7");
    let resp = test::call_service(&svc, get(&uri)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let rows: Vec<serde_json::Value> = test::read_body_json(resp).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["name"], "read");
    assert_eq!(rows[0]["labels"]["page"], "blog/how-we-build");
    assert_eq!(rows[0]["labels"]["via"], "twitter");
    assert_eq!(rows[0]["measures"]["ms"], 4123.0);
    assert_eq!(rows[0]["bot"], false);
    assert_eq!(rows[0]["session"], "q7Z2mX0bYk4uTn1a");
    assert_eq!(rows[1]["name"], "start");
    assert_eq!(rows[1]["bot"], true);

    // The name filter, the page size and the window bounds.
    let uri = format!("/api/v1/telemetry/events?app={app}&days=7&name=read");
    let rows: Vec<serde_json::Value> =
        test::read_body_json(test::call_service(&svc, get(&uri)).await).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "read");
    let uri = format!("/api/v1/telemetry/events?app={app}&days=7&limit=1");
    let rows: Vec<serde_json::Value> =
        test::read_body_json(test::call_service(&svc, get(&uri)).await).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], "read");
    let uri = format!("/api/v1/telemetry/events?app={app}&days=7&name=Read");
    assert_eq!(
        test::call_service(&svc, get(&uri)).await.status(),
        StatusCode::BAD_REQUEST
    );
    let uri = format!("/api/v1/telemetry/events?app={app}&days=7&limit=0");
    assert_eq!(
        test::call_service(&svc, get(&uri)).await.status(),
        StatusCode::BAD_REQUEST
    );

    // A foreign app is refused.
    let uri = format!("/api/v1/telemetry/events?app={foreign}&days=7");
    assert_eq!(
        test::call_service(&svc, get(&uri)).await.status(),
        StatusCode::FORBIDDEN
    );

    sqlx::query("DELETE FROM api_keys WHERE name = $1")
        .bind(format!("read-{}", &key[4..12]))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM telemetry_events WHERE app = $1 OR app = $2")
        .bind(&app)
        .bind(&foreign)
        .execute(&pool)
        .await
        .unwrap();
}

/// A GET request with the key from a test caller address.
macro_rules! get {
    ($uri:expr, $key:expr) => {
        test::TestRequest::get()
            .uri($uri)
            .insert_header(("x-api-key", $key.as_str()))
            .peer_addr("198.51.100.7:4000".parse().unwrap())
            .to_request()
    };
}

/// Calls `uri` with the key, asserts 200 and reads the JSON body.
macro_rules! get_json {
    ($svc:expr, $uri:expr, $key:expr) => {{
        let resp = test::call_service(&$svc, get!(&$uri, &$key)).await;
        assert_eq!(resp.status(), StatusCode::OK, "{}", $uri);
        test::read_body_json::<serde_json::Value, _>(resp).await
    }};
}

#[actix_web::test]
async fn test_insights_and_ops_require_their_permissions() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let telemetry = reader_key(&pool, &["read:telemetry"], &["demo-game".to_string()]).await;
    let ingest = reader_key(&pool, &["ingest:telemetry"], &["demo-game".to_string()]).await;
    let ops = reader_key(&pool, &["read:ops"], &[]).await;
    let state = web::Data::new(sentiread::http::HttpState::new(pool.clone()));
    let svc =
        test::init_service(App::new().configure(|c| sentiread::http::configure(c, state.clone())))
            .await;

    // A telemetry key reads its app's insights, is refused for other apps
    // and for the operational routes.
    let resp = test::call_service(
        &svc,
        get!(
            "/api/v1/telemetry/insights?app=demo-game&days=7",
            &telemetry
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = test::call_service(
        &svc,
        get!("/api/v1/telemetry/insights?app=other&days=7", &telemetry),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let resp = test::call_service(&svc, get!("/api/v1/hosts", &telemetry)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // An ingest-only key reads no telemetry insights.
    let resp = test::call_service(
        &svc,
        get!("/api/v1/telemetry/insights?app=demo-game&days=7", &ingest),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // An ops key reads the operational routes and no telemetry app.
    let resp = test::call_service(&svc, get!("/api/v1/hosts", &ops)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let resp = test::call_service(&svc, get!("/api/v1/telemetry/apps", &ops)).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // A bad window is refused before any query.
    let resp = test::call_service(
        &svc,
        get!(
            "/api/v1/telemetry/insights?app=demo-game&days=999",
            &telemetry
        ),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    for key in [&telemetry, &ingest, &ops] {
        sqlx::query("DELETE FROM api_keys WHERE name = $1")
            .bind(format!("read-{}", &key[4..12]))
            .execute(&pool)
            .await
            .unwrap();
    }
}

/// A clean nginx-style entry; tests mutate the fields they care about.
fn base_entry(host: &str, service_id: uuid::Uuid, at: chrono::DateTime<Utc>) -> InsertLogEntry {
    InsertLogEntry {
        service_id: Some(service_id),
        timestamp: at,
        level: "info".into(),
        message: "GET / 200".into(),
        raw_line: Some("raw line".into()),
        client_ip: Some("203.0.113.1".into()),
        request_path: Some("/".into()),
        status_code: Some(200),
        response_time_ms: Some(50),
        is_noise: false,
        noise_reason: None,
        threat_level: "none".into(),
        threat_categories: vec![],
        source_host: Some(host.into()),
    }
}

#[actix_web::test]
async fn test_ops_endpoints_over_seeded_logs_metrics_and_agents() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let tag = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let host_a = format!("a{tag}.example.com");
    let host_b = format!("b{tag}.example.com");
    let vhost = format!("shop-{tag}.example.com");
    let container = format!("app-{tag}");
    let now = Utc::now();

    let services = ServiceRepository::new(pool.clone());
    let vhost_id = services
        .get_or_create(&InsertService {
            name: vhost.clone(),
            unit_type: "nginx-vhost".into(),
            log_paths: None,
            virtual_host: Some(vhost.clone()),
        })
        .await
        .unwrap();
    let container_id = services
        .get_or_create(&InsertService {
            name: container.clone(),
            unit_type: "docker-container".into(),
            log_paths: None,
            virtual_host: None,
        })
        .await
        .unwrap();

    // Host A, the vhost: two 200s, one 500, one noise health check, one
    // classified threat. Host B reports the same vhost name once. Host A's
    // container has one info and one error line.
    let mut e1 = base_entry(&host_a, vhost_id, now - Duration::seconds(60));
    e1.response_time_ms = Some(100);
    let mut e2 = base_entry(&host_a, vhost_id, now - Duration::seconds(50));
    e2.request_path = Some("/about".into());
    e2.message = "GET /about 200".into();
    e2.client_ip = Some("203.0.113.2".into());
    e2.response_time_ms = Some(200);
    let mut e3 = base_entry(&host_a, vhost_id, now - Duration::seconds(40));
    e3.request_path = Some("/boom".into());
    e3.message = "GET /boom 500".into();
    e3.status_code = Some(500);
    e3.level = "error".into();
    e3.response_time_ms = Some(300);
    let mut e4 = base_entry(&host_a, vhost_id, now - Duration::seconds(30));
    e4.request_path = Some("/health".into());
    e4.message = "GET /health 200".into();
    e4.client_ip = Some("203.0.113.3".into());
    e4.is_noise = true;
    e4.noise_reason = Some("health check".into());
    e4.raw_line = None;
    let mut e5 = base_entry(&host_a, vhost_id, now - Duration::seconds(20));
    e5.request_path = Some("/users?id=1".into());
    e5.message = "GET /users?id=1 400".into();
    e5.client_ip = Some("203.0.113.9".into());
    e5.status_code = Some(400);
    e5.level = "security".into();
    e5.threat_level = "high".into();
    e5.threat_categories = vec!["sql-injection".into()];
    let mut e6 = base_entry(&host_b, vhost_id, now - Duration::seconds(10));
    e6.client_ip = Some("198.51.100.7".into());
    let mut d1 = base_entry(&host_a, container_id, now - Duration::seconds(25));
    d1.message = "server started".into();
    d1.raw_line = Some("server started".into());
    d1.client_ip = None;
    d1.request_path = None;
    d1.status_code = None;
    d1.response_time_ms = None;
    let mut d2 = base_entry(&host_a, container_id, now - Duration::seconds(15));
    d2.message = "panic: oh no".into();
    d2.raw_line = Some("panic: oh no".into());
    d2.level = "error".into();
    d2.client_ip = None;
    d2.request_path = None;
    d2.status_code = None;
    d2.response_time_ms = None;

    LogEntryRepository::new(pool.clone())
        .insert_batch(&[e1, e2, e3, e4, e5, e6, d1, d2])
        .await
        .unwrap();

    let agents = AgentRepository::new(pool.clone());
    agents.upsert_seen("agent-a", &host_a).await.unwrap();
    SystemMetricRepository::new(pool.clone())
        .insert(&InsertSystemMetric {
            host: Some(host_a.clone()),
            timestamp: now - Duration::seconds(30),
            cpu_usage_percent: 12.5,
            memory_used_bytes: 100,
            memory_total_bytes: 200,
            disk_used_bytes: 10,
            disk_total_bytes: 20,
            load_avg_1m: 0.5,
            load_avg_5m: 0.25,
            network_rx_bytes: 1_000,
            network_tx_bytes: 2_000,
        })
        .await
        .unwrap();

    let key = reader_key(&pool, &["read:ops"], &[]).await;
    let state = web::Data::new(sentiread::http::HttpState::new(pool.clone()));
    let svc =
        test::init_service(App::new().configure(|c| sentiread::http::configure(c, state.clone())))
            .await;

    // Hosts: online via the agent row, latest metrics attached.
    let body = get_json!(svc, "/api/v1/hosts", key);
    let hosts = body["hosts"].as_array().unwrap();
    let host = hosts
        .iter()
        .find(|h| h["hostname"] == host_a.as_str())
        .expect("host A listed");
    assert_eq!(host["agent_id"], "agent-a");
    assert_eq!(host["online"], true);
    assert_eq!(host["telemetry_active"], false);
    assert_eq!(host["metrics"]["cpu_usage_percent"], 12.5);

    // Host metrics series.
    let uri = format!("/api/v1/hosts/{host_a}/metrics?range=1h");
    let body = get_json!(svc, uri, key);
    assert_eq!(body["bucket_seconds"], 60);
    assert_eq!(body["points"].as_array().unwrap().len(), 1);
    assert_eq!(body["points"][0]["cpu_percent"], 12.5);

    // Per-vhost stats: one row per (host, vhost).
    let body = get_json!(svc, "/api/v1/nginx/services?days=1", key);
    let mine: Vec<&serde_json::Value> = body["services"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["service"] == vhost.as_str())
        .collect();
    assert_eq!(mine.len(), 2);
    let a = mine.iter().find(|s| s["host"] == host_a.as_str()).unwrap();
    assert_eq!(a["requests"], 4);
    assert_eq!(a["errors"], 1);
    assert_eq!(a["noise"], 1);
    assert_eq!(a["unique_client_ips"], 3);
    assert_eq!(a["threats"], 1);
    let b = mine.iter().find(|s| s["host"] == host_b.as_str()).unwrap();
    assert_eq!(b["requests"], 1);

    // Vhost summary is scoped to its host and service.
    let uri = format!("/api/v1/nginx/{host_a}/{vhost}/summary?days=1");
    let body = get_json!(svc, uri, key);
    assert_eq!(body["summary"]["requests"], 4);
    assert_eq!(body["summary"]["noise"], 1);
    assert_eq!(body["summary"]["status_2xx"], 2);
    assert_eq!(body["summary"]["status_4xx"], 1);
    assert_eq!(body["summary"]["status_5xx"], 1);
    assert_eq!(body["summary"]["unique_client_ips"], 3);
    assert_eq!(body["summary"]["threats"], 1);
    assert!(body["summary"]["p50_ms"].is_number());
    assert_eq!(body["top_paths"][0]["path"], "/");
    assert_eq!(body["top_paths"].as_array().unwrap().len(), 4);
    assert_eq!(body["top_clients"].as_array().unwrap().len(), 3);
    assert_eq!(body["noise_reasons"][0]["reason"], "health check");
    assert_eq!(body["noise_reasons"][0]["count"], 1);
    assert!(!body["traffic"].as_array().unwrap().is_empty());

    // Containers: lines and error count per container.
    let body = get_json!(svc, "/api/v1/docker/containers?days=1", key);
    let c = body["containers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["service"] == container.as_str())
        .expect("container listed");
    assert_eq!(c["host"], host_a.as_str());
    assert_eq!(c["lines"], 2);
    assert_eq!(c["errors"], 1);

    // Log browser: newest first, keyset cursor, filters.
    let base = format!("/api/v1/logs?kind=nginx&host={host_a}&service={vhost}&days=1");
    let body = get_json!(svc, format!("{base}&limit=2"), key);
    let entries = body["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["threat_level"], "high");
    assert_eq!(entries[1]["status_code"], 500);
    let cursor = body["next_before"].as_str().unwrap().to_string();
    let body = get_json!(svc, format!("{base}&limit=2&before={cursor}"), key);
    assert_eq!(body["entries"].as_array().unwrap().len(), 2);
    let cursor = body["next_before"].as_str().unwrap().to_string();
    let body = get_json!(svc, format!("{base}&limit=2&before={cursor}"), key);
    assert!(body["entries"].as_array().unwrap().is_empty());
    assert!(body["next_before"].is_null());

    let body = get_json!(svc, format!("{base}&noise=only&q=health"), key);
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);
    assert_eq!(body["entries"][0]["noise_reason"], "health check");
    let body = get_json!(svc, format!("{base}&threat=any"), key);
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);
    let body = get_json!(svc, format!("{base}&status=5"), key);
    assert_eq!(body["entries"].as_array().unwrap().len(), 1);
    assert_eq!(body["entries"][0]["status_code"], 500);

    // Security summary: only the classified threat, scoped to host A.
    let body = get_json!(
        svc,
        format!("/api/v1/security/summary?days=1&host={host_a}"),
        key
    );
    assert_eq!(body["events"], 1);
    assert_eq!(body["by_level"][0]["level"], "high");
    assert_eq!(body["by_category"][0]["category"], "sql-injection");
    assert_eq!(body["top_sources"][0]["client_ip"], "203.0.113.9");
    assert_eq!(body["latest"].as_array().unwrap().len(), 1);

    sqlx::query("DELETE FROM log_entries WHERE source_host = $1 OR source_host = $2")
        .bind(&host_a)
        .bind(&host_b)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM services WHERE id = $1 OR id = $2")
        .bind(vhost_id)
        .bind(container_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM agents WHERE agent_id = $1")
        .bind("agent-a")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM system_metrics WHERE host = $1")
        .bind(&host_a)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM api_keys WHERE name = $1")
        .bind(format!("read-{}", &key[4..12]))
        .execute(&pool)
        .await
        .unwrap();
}
