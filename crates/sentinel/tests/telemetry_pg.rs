//! App telemetry against a real Postgres: gRPC ingest with the key's app
//! allowlist, dedupe, insights, retention, and the read API with a reader
//! key. Runs only when `SENTINEL_TEST_DATABASE_URL` names a disposable
//! database (migrations are applied to it), e.g.
//! `SENTINEL_TEST_DATABASE_URL=postgresql://localhost/sentinel_test`.

use std::collections::HashMap;

use actix_web::http::StatusCode;
use actix_web::{App, test, web};
use chrono::{Duration, Utc};
use tonic::Request;

use sentinel::db::repositories::api_key_repo::{ApiKeyRepository, InsertApiKey};
use sentinel::db::repositories::telemetry_repo::{InsertTelemetryEvent, TelemetryRepository};
use sentinel::hub::grpc::IngestService;
use sentinel::hub::http::{HttpState, configure};
use sentinel::hub::pb::ingest_server::Ingest;
use sentinel::hub::pb::{TelemetryEvent, TelemetryRequest};
use sentinel::hub::telemetry_stats::TelemetryStats;
use sentinel_auth::{AuthService, generate_key, hash_key};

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

/// A unique app name per run so runs and tests never see each other's rows.
fn unique_app(tag: &str) -> String {
    format!(
        "t{}-{tag}",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    )
}

async fn key(
    pool: &sqlx::PgPool,
    permissions: &[&str],
    agent: Option<&str>,
    apps: &[String],
) -> String {
    let (raw, key_id) = generate_key();
    ApiKeyRepository::new(pool.clone())
        .create(&InsertApiKey {
            name: format!("test-{key_id}"),
            hash: hash_key(&raw).unwrap(),
            permissions: permissions.iter().map(|p| (*p).to_string()).collect(),
            key_id,
            agent_id: agent.map(str::to_string),
            hostname: agent.map(str::to_string),
            telemetry_apps: apps.to_vec(),
        })
        .await
        .unwrap();
    raw
}

fn event(app: &str, session: &str, seq: u32, idx: u32, name: &str) -> TelemetryEvent {
    TelemetryEvent {
        app: app.into(),
        session: session.into(),
        seq: Some(seq),
        idx,
        name: name.into(),
        timestamp_ms: Utc::now().timestamp_millis() - 1000,
        app_version: "beta1+a1b2c3d".into(),
        visitor: Some("0123456789abcdef".into()),
        browser: "safari".into(),
        os: "ios".into(),
        bot: false,
        measures: HashMap::new(),
        labels: HashMap::new(),
    }
}

fn call(raw_key: &str, events: Vec<TelemetryEvent>) -> Request<TelemetryRequest> {
    let mut req = Request::new(TelemetryRequest { events, edge: None });
    req.metadata_mut()
        .insert("x-api-key", raw_key.parse().unwrap());
    req
}

#[tokio::test]
async fn test_ingest_allowlist_dedupe_and_insights() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let app = unique_app("game");
    let other = unique_app("other");
    let daemon_key = key(
        &pool,
        &["ingest:metrics", "ingest:logs", "ingest:telemetry"],
        Some("pg-agent"),
        std::slice::from_ref(&app),
    )
    .await;
    let stats = TelemetryStats::new();
    let ingest = IngestService::new(pool.clone()).with_stats(stats.clone());

    let mut start = event(&app, "sessionAAAA1", 0, 0, "start");
    start.labels.insert("src.s".into(), "instagram".into());
    start.labels.insert("src.c".into(), "launch".into());
    let mut load = event(&app, "sessionAAAA1", 0, 1, "load");
    load.labels.insert("ok".into(), "true".into());
    load.measures.insert("ms.assets".into(), 9000.0);
    let mut err = event(&app, "sessionAAAA1", 1, 0, "err");
    err.labels.insert("fp".into(), "9f3c21aa".into());
    err.labels
        .insert("msg".into(), "<script>alert(1)</script>".into());
    let mut bot = event(&app, "sessionBOT001", 0, 0, "start");
    bot.bot = true;
    bot.visitor = None;
    let foreign = event(&other, "sessionCCCC1", 0, 0, "start");
    let batch = vec![start, load, err, bot, foreign];

    let ack = ingest
        .send_telemetry(call(&daemon_key, batch.clone()))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ack.count, 4, "the other app is not on the key");
    let again = ingest
        .send_telemetry(call(&daemon_key, batch))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.count, 0, "a retried batch is stored once");
    let snap = stats.snapshot();
    assert_eq!(snap.rejected["app_not_allowed"], 2);
    assert_eq!(snap.duplicates, 4);
    assert!(snap.agents["pg-agent"].last_forward.is_some());

    // Keys without the grant are refused.
    let logs_only = key(
        &pool,
        &["ingest:logs"],
        Some("pg-agent"),
        std::slice::from_ref(&app),
    )
    .await;
    let denied = ingest
        .send_telemetry(call(
            &logs_only,
            vec![event(&app, "sessionDDDD1", 0, 0, "start")],
        ))
        .await;
    assert_eq!(denied.unwrap_err().code(), tonic::Code::PermissionDenied);

    let repo = TelemetryRepository::new(pool.clone());
    let now = Utc::now();
    let ins = repo
        .insights(&app, now - Duration::days(1), now + Duration::minutes(1))
        .await
        .unwrap();
    assert_eq!(ins.totals.sessions, 1);
    assert_eq!(ins.totals.visitor_days, 1);
    assert_eq!(ins.totals.bot_sessions, 1);
    assert_eq!(ins.totals.events, 3);
    assert_eq!(
        (
            ins.sources[0].source.as_str(),
            ins.sources[0].campaign.as_str()
        ),
        ("instagram", "launch")
    );
    let assets = ins
        .measures
        .iter()
        .find(|m| m.name == "load" && m.measure == "ms.assets")
        .unwrap();
    assert_eq!((assets.n, assets.p50), (1, Some(9000.0)));
    assert_eq!(ins.errors[0].fingerprint, "9f3c21aa");
    assert_eq!(ins.versions[0].version, "beta1+a1b2c3d");
    assert_eq!(ins.outcomes[0].outcome, "true");
    assert_eq!(ins.daily.len(), 1);
    assert!(repo.apps().await.unwrap().contains(&app));
    assert!(!repo.apps().await.unwrap().contains(&other));
}

#[tokio::test]
async fn test_retention_prunes_old_telemetry_only() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let app = unique_app("prune");
    let repo = TelemetryRepository::new(pool.clone());
    let row = |days_ago: i64, idx: i32| InsertTelemetryEvent {
        app: app.clone(),
        agent_id: "pg-agent".into(),
        session: "sessionPRUNE".into(),
        seq: Some(0),
        idx,
        name: "tick".into(),
        timestamp: Utc::now() - Duration::days(days_ago),
        app_version: "beta1".into(),
        visitor: None,
        browser: "chrome".into(),
        os: "windows".into(),
        bot: false,
        measures: [("fps.p50".to_string(), 58.0)].into(),
        labels: std::collections::BTreeMap::new(),
    };
    assert_eq!(
        repo.insert_batch(&[row(100, 0), row(1, 1)]).await.unwrap(),
        2
    );
    repo.prune(90).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM telemetry_events WHERE app = $1")
        .bind(&app)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 1);
}

#[actix_web::test]
async fn test_read_api_with_reader_key() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let reader = key(&pool, &["read:telemetry"], None, &[]).await;
    let ingest_only = key(&pool, &["ingest:telemetry"], Some("pg-agent"), &[]).await;
    let state = web::Data::new(HttpState {
        auth: AuthService::new(std::sync::Arc::new(ApiKeyRepository::new(pool.clone()))),
        telemetry: TelemetryRepository::new(pool.clone()),
        stats: TelemetryStats::new(),
    });
    let svc = test::init_service(App::new().configure(|c| configure(c, state.clone()))).await;
    let get = |uri: &str, key: &str| {
        test::TestRequest::get()
            .uri(uri)
            .insert_header(("x-api-key", key))
            .peer_addr("198.51.100.7:4000".parse().unwrap())
            .to_request()
    };
    let uri = "/api/v1/telemetry/insights?app=demo-game&days=7";
    assert_eq!(
        test::call_service(&svc, get(uri, &reader)).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        test::call_service(&svc, get(uri, &ingest_only))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let basic = format!(
        "Basic {}",
        base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("me:{reader}")
        )
    );
    let page = test::TestRequest::get()
        .uri("/dashboard")
        .insert_header(("authorization", basic.as_str()))
        .peer_addr("198.51.100.7:4000".parse().unwrap())
        .to_request();
    let resp = test::call_service(&svc, page).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("content-security-policy").is_some());
    let bad = get("/api/v1/telemetry/insights?app=demo-game&days=999", &reader);
    assert_eq!(
        test::call_service(&svc, bad).await.status(),
        StatusCode::BAD_REQUEST
    );
}
