//! The read service's per-app scoping against a real Postgres: a reader
//! key scoped to one app sees only that app in `/apps`, gets insights for
//! it, and is refused for any other. Runs only when
//! `SENTINEL_TEST_DATABASE_URL` names a disposable database (migrations
//! are applied to it), e.g.
//! `SENTINEL_TEST_DATABASE_URL=postgresql://localhost/sentinel_test`.

use std::collections::BTreeMap;

use actix_web::http::StatusCode;
use actix_web::{App, test, web};
use chrono::Utc;

use sentinel::db::repositories::api_key_repo::{ApiKeyRepository, InsertApiKey};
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

async fn reader_key(pool: &sqlx::PgPool, apps: &[String]) -> String {
    let (raw, key_id) = generate_key();
    ApiKeyRepository::new(pool.clone())
        .create(&InsertApiKey {
            name: format!("read-{key_id}"),
            hash: hash_key(&raw).unwrap(),
            permissions: vec!["read:telemetry".into()],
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

    let key = reader_key(&pool, std::slice::from_ref(&mine)).await;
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
    let key = reader_key(&pool, &[]).await;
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
