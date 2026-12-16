//! Key rotation against a real Postgres, through the `hub-key` code path:
//! a second key for the same agent can be created while the first is still
//! active, and revoking the old one leaves the new one working. Runs only
//! when `SENTINEL_TEST_DATABASE_URL` names a disposable database
//! (migrations are applied to it), e.g.
//! `SENTINEL_TEST_DATABASE_URL=postgresql://localhost/sentinel_test`.

use sentinel_auth::{AuthError, AuthService};

use sentinel::db::pool::create_pool;
use sentinel::db::repositories::api_key_repo::ApiKeyRepository;
use sentinel::hub::keys_cli::{HubKeyAction, run as run_hub_key};

struct TestDatabase {
    url: String,
    pool: sqlx::PgPool,
}

async fn database() -> Option<TestDatabase> {
    let url = std::env::var("SENTINEL_TEST_DATABASE_URL").ok()?;
    let pool = create_pool(&url).await.expect("test database");
    sentinel::hub::run_hub::run_migrations(&pool)
        .await
        .expect("migrations");
    Some(TestDatabase { url, pool })
}

#[tokio::test]
async fn test_second_key_for_the_same_agent_can_be_created_and_rotated() {
    let Some(db) = database().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    // A unique agent per run, so runs never see each other's keys.
    let agent = format!(
        "rotate-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    );
    let repo = ApiKeyRepository::new(db.pool.clone());

    // Rotation: create the replacement before revoking the old key.
    for _ in 0..2 {
        run_hub_key(
            HubKeyAction::Create {
                agent: agent.clone(),
                hostname: None,
                telemetry_apps: vec![],
            },
            &db.url,
        )
        .await
        .expect("a second key for the same agent is created");
    }

    let mut keys: Vec<String> = repo
        .list()
        .await
        .unwrap()
        .into_iter()
        .filter(|k| k.agent_id.as_deref() == Some(agent.as_str()))
        .map(|k| k.key_id)
        .collect();
    keys.sort();
    assert_eq!(keys.len(), 2, "both keys exist for the agent");

    run_hub_key(
        HubKeyAction::Revoke {
            key_id: keys[0].clone(),
        },
        &db.url,
    )
    .await
    .unwrap();

    let remaining = repo
        .list()
        .await
        .unwrap()
        .into_iter()
        .filter(|k| k.agent_id.as_deref() == Some(agent.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(remaining.len(), 2, "revoking keeps the row");
    assert_eq!(
        remaining.iter().filter(|k| k.revoked_at.is_some()).count(),
        1,
        "exactly one key is revoked"
    );
    assert!(
        repo.find_active_by_key_id(&keys[1])
            .await
            .unwrap()
            .is_some(),
        "the replacement key is active"
    );

    // Clean up this run's rows.
    sqlx::query("DELETE FROM api_keys WHERE agent_id = $1")
        .bind(&agent)
        .execute(&db.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_revoked_key_stops_authenticating_once_the_cache_forgets_it() {
    let Some(db) = database().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    let (raw, key_id) = sentinel_auth::generate_key();
    ApiKeyRepository::new(db.pool.clone())
        .create(&sentinel::db::repositories::api_key_repo::InsertApiKey {
            name: format!("revoke-{key_id}"),
            hash: sentinel_auth::hash_key(&raw).unwrap(),
            permissions: vec!["ingest:logs".into()],
            key_id: key_id.clone(),
            agent_id: Some(format!("revoke-{key_id}")),
            hostname: Some(format!("revoke-{key_id}")),
            telemetry_apps: vec![],
        })
        .await
        .unwrap();
    let service = AuthService::new(std::sync::Arc::new(ApiKeyRepository::new(db.pool.clone())));
    service.authenticate(&raw).await.expect("active key");

    run_hub_key(
        HubKeyAction::Revoke {
            key_id: key_id.clone(),
        },
        &db.url,
    )
    .await
    .unwrap();

    // The other process revoked it; this process's cache forgets it on
    // request (or after its TTL).
    service.invalidate(&key_id).await;
    assert!(matches!(
        service.authenticate(&raw).await,
        Err(AuthError::UnknownKey)
    ));

    sqlx::query("DELETE FROM api_keys WHERE key_id = $1")
        .bind(&key_id)
        .execute(&db.pool)
        .await
        .unwrap();
}
