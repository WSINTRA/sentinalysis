//! The log and metric retention prunes against a real Postgres: one call
//! removes the whole backlog, not only the first batch. Runs only when
//! `SENTINEL_TEST_DATABASE_URL` names a disposable database (migrations are
//! applied to it), e.g.
//! `SENTINEL_TEST_DATABASE_URL=postgresql://localhost/sentinel_test`.

use sentinel::db::pool::create_pool;
use sentinel::db::repositories::log_entry_repo::prune_log_entries;
use sentinel::db::repositories::system_metric_repo::SystemMetricRepository;

/// One more expired row than a single prune statement deletes.
const ROWS: i64 = 10_500;

/// The column each test table has for naming the reporting host.
const LOG_MARKER: &str = "source_host";
const METRIC_MARKER: &str = "host";

async fn pool() -> Option<sqlx::PgPool> {
    let url = std::env::var("SENTINEL_TEST_DATABASE_URL").ok()?;
    let pool = create_pool(&url).await.expect("test database");
    sentinel::hub::run_hub::run_migrations(&pool)
        .await
        .expect("migrations");
    Some(pool)
}

/// Rows of this test still in `table` (both identifiers are constants here).
async fn rows_left(pool: &sqlx::PgPool, table: &str, marker: &str) -> i64 {
    let sql = format!("SELECT count(*) FROM {table} WHERE {marker} = 'prune-test'");
    sqlx::query_scalar(&sql).fetch_one(pool).await.unwrap()
}

async fn clear(pool: &sqlx::PgPool, table: &str, marker: &str) {
    let sql = format!("DELETE FROM {table} WHERE {marker} = 'prune-test'");
    sqlx::query(&sql).execute(pool).await.unwrap();
}

#[tokio::test]
async fn test_prune_log_entries_removes_more_than_one_batch() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    clear(&pool, "log_entries", LOG_MARKER).await;
    sqlx::query(
        "INSERT INTO log_entries (timestamp, level, message, source_host)
         SELECT NOW() - make_interval(days => 40), 'info', 'old', 'prune-test'
         FROM generate_series(1, $1)",
    )
    .bind(ROWS)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO log_entries (timestamp, level, message, source_host)
         VALUES (NOW(), 'info', 'fresh', 'prune-test')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let deleted = prune_log_entries(&pool, 30).await.unwrap();

    assert_eq!(deleted, ROWS as u64);
    assert_eq!(rows_left(&pool, "log_entries", LOG_MARKER).await, 1);
    clear(&pool, "log_entries", LOG_MARKER).await;
}

#[tokio::test]
async fn test_prune_system_metrics_removes_more_than_one_batch() {
    let Some(pool) = pool().await else {
        eprintln!("SENTINEL_TEST_DATABASE_URL not set; skipping");
        return;
    };
    clear(&pool, "system_metrics", METRIC_MARKER).await;
    sqlx::query(
        "INSERT INTO system_metrics (timestamp, cpu_usage_percent, memory_used_bytes,
                                    memory_total_bytes, disk_used_bytes, disk_total_bytes,
                                    load_avg_1m, load_avg_5m, network_rx_bytes,
                                    network_tx_bytes, host)
         SELECT NOW() - make_interval(days => 40), 0, 0, 0, 0, 0, 0, 0, 0, 0, 'prune-test'
         FROM generate_series(1, $1)",
    )
    .bind(ROWS)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO system_metrics (timestamp, cpu_usage_percent, memory_used_bytes,
                                    memory_total_bytes, disk_used_bytes, disk_total_bytes,
                                    load_avg_1m, load_avg_5m, network_rx_bytes,
                                    network_tx_bytes, host)
         VALUES (NOW(), 0, 0, 0, 0, 0, 0, 0, 0, 0, 'prune-test')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let deleted = SystemMetricRepository::new(pool.clone())
        .prune(30)
        .await
        .unwrap();

    assert_eq!(deleted, ROWS as u64);
    assert_eq!(rows_left(&pool, "system_metrics", METRIC_MARKER).await, 1);
    clear(&pool, "system_metrics", METRIC_MARKER).await;
}
