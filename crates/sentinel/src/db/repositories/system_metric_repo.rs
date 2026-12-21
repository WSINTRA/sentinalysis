//! Repository for agent-reported system metrics.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgPool;

use crate::error::SentinelError;

/// A stored metric point.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SystemMetricRow {
    pub id: uuid::Uuid,
    pub timestamp: DateTime<Utc>,
    pub cpu_usage_percent: f64,
    pub memory_used_bytes: i64,
    pub memory_total_bytes: i64,
    pub disk_used_bytes: i64,
    pub disk_total_bytes: i64,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub network_rx_bytes: i64,
    pub network_tx_bytes: i64,
}

/// A validated metric point ready for insert (trusted boundary from the
/// gRPC handler).
#[derive(Debug, Clone)]
pub struct InsertSystemMetric {
    /// Reporting agent hostname (from the authenticated key row).
    pub host: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub cpu_usage_percent: f64,
    pub memory_used_bytes: i64,
    pub memory_total_bytes: i64,
    pub disk_used_bytes: i64,
    pub disk_total_bytes: i64,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub network_rx_bytes: i64,
    pub network_tx_bytes: i64,
}

/// A downsampled point for the host charts: averages per bucket, and the
/// network counters as bytes per second over the samples in the bucket
/// (`None` when the bucket holds a single sample).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct MetricSeriesPoint {
    pub at: DateTime<Utc>,
    pub cpu_percent: f64,
    pub mem_used_bytes: f64,
    pub mem_total_bytes: f64,
    pub disk_used_bytes: f64,
    pub disk_total_bytes: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub net_rx_bytes_per_s: Option<f64>,
    pub net_tx_bytes_per_s: Option<f64>,
}

/// The newest metric point of one host ("current" dashboard cards).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct LatestMetric {
    pub host: String,
    pub timestamp: DateTime<Utc>,
    pub cpu_usage_percent: f64,
    pub memory_used_bytes: i64,
    pub memory_total_bytes: i64,
    pub disk_used_bytes: i64,
    pub disk_total_bytes: i64,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
}

#[derive(Clone)]
pub struct SystemMetricRepository {
    pool: PgPool,
}

impl SystemMetricRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Inserts one validated metric point.
    ///
    /// # Errors
    /// Database failure.
    pub async fn insert(&self, metric: &InsertSystemMetric) -> Result<(), SentinelError> {
        sqlx::query(
            r"INSERT INTO system_metrics
                  (host, timestamp, cpu_usage_percent, memory_used_bytes, memory_total_bytes,
                   disk_used_bytes, disk_total_bytes, load_avg_1m, load_avg_5m,
                   network_rx_bytes, network_tx_bytes)
              VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(metric.host.as_deref())
        .bind(metric.timestamp)
        .bind(metric.cpu_usage_percent)
        .bind(metric.memory_used_bytes)
        .bind(metric.memory_total_bytes)
        .bind(metric.disk_used_bytes)
        .bind(metric.disk_total_bytes)
        .bind(metric.load_avg_1m)
        .bind(metric.load_avg_5m)
        .bind(metric.network_rx_bytes)
        .bind(metric.network_tx_bytes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Downsampled series for one host over `[from, to)`: averages per
    /// `bucket_seconds` bucket (epoch-floored, so any width works), oldest
    /// first. Network counters are cumulative totals, so each bucket reports
    /// the rate in bytes per second between its first and last sample
    /// (clamped at zero when a counter reset), and `None` for a bucket with
    /// a single sample.
    ///
    /// # Errors
    /// Database failure.
    pub async fn series(
        &self,
        host: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        bucket_seconds: i64,
    ) -> Result<Vec<MetricSeriesPoint>, SentinelError> {
        let rows = sqlx::query_as::<_, MetricSeriesPoint>(
            r"SELECT to_timestamp(FLOOR(EXTRACT(EPOCH FROM timestamp) / $1::float8) * $1::float8)
                        AS at,
                      AVG(cpu_usage_percent)::float8 AS cpu_percent,
                      AVG(memory_used_bytes)::float8 AS mem_used_bytes,
                      AVG(memory_total_bytes)::float8 AS mem_total_bytes,
                      AVG(disk_used_bytes)::float8 AS disk_used_bytes,
                      AVG(disk_total_bytes)::float8 AS disk_total_bytes,
                      AVG(load_avg_1m)::float8 AS load_1m,
                      AVG(load_avg_5m)::float8 AS load_5m,
                      CASE WHEN MAX(timestamp) > MIN(timestamp) THEN
                          GREATEST(MAX(network_rx_bytes) - MIN(network_rx_bytes), 0)::float8
                          / EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp)))::float8
                      END AS net_rx_bytes_per_s,
                      CASE WHEN MAX(timestamp) > MIN(timestamp) THEN
                          GREATEST(MAX(network_tx_bytes) - MIN(network_tx_bytes), 0)::float8
                          / EXTRACT(EPOCH FROM (MAX(timestamp) - MIN(timestamp)))::float8
                      END AS net_tx_bytes_per_s
               FROM system_metrics
               WHERE host = $2 AND timestamp >= $3 AND timestamp < $4
               GROUP BY 1
               ORDER BY 1
               LIMIT 400",
        )
        .bind(bucket_seconds)
        .bind(host)
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// The newest metric point of every host that has reported.
    ///
    /// # Errors
    /// Database failure.
    pub async fn latest_per_host(&self) -> Result<Vec<LatestMetric>, SentinelError> {
        let rows = sqlx::query_as::<_, LatestMetric>(
            r"SELECT DISTINCT ON (host)
                      host, timestamp, cpu_usage_percent, memory_used_bytes,
                      memory_total_bytes, disk_used_bytes, disk_total_bytes,
                      load_avg_1m, load_avg_5m
               FROM system_metrics
               WHERE host IS NOT NULL
               ORDER BY host, timestamp DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    /// Deletes every metric older than the retention window, in batches of
    /// at most [`crate::db::PRUNE_BATCH`] rows until a pass deletes fewer.
    /// Returns rows deleted.
    ///
    /// # Errors
    /// Database failure.
    pub async fn prune(&self, keep_days: u32) -> Result<u64, SentinelError> {
        let mut deleted_total = 0;
        loop {
            let deleted = sqlx::query(
                r"DELETE FROM system_metrics
                  WHERE id IN (
                      SELECT id FROM system_metrics
                      WHERE timestamp < NOW() - make_interval(days => $1)
                      LIMIT $2
                  )",
            )
            .bind(keep_days.cast_signed())
            .bind(crate::db::PRUNE_BATCH.cast_signed())
            .execute(&self.pool)
            .await?
            .rows_affected();
            deleted_total += deleted;
            if deleted < crate::db::PRUNE_BATCH {
                return Ok(deleted_total);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn constructs_with_lazy_pool() {
        let pool = PgPool::connect_lazy("postgresql://test:test@localhost/none").unwrap();
        let _ = SystemMetricRepository::new(pool);
    }
}
