//! Repository for hub API keys.
//!
//! The `api_keys` row is the single source of truth for identity and
//! permissions: a key carries the trusted `agent_id`/`hostname`. Lookup
//! goes through the indexed, public `key_id` column so authentication
//! costs one indexed read plus one argon2 verify — never a scan.

use std::future::Future;
use std::pin::Pin;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::SentinelError;

/// A boxed, `Send`, lifetime-bound future, so that [`KeyStore`] can be
/// used as `dyn KeyStore` (the same shape as `LogSink`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Full key row as stored (never exposes the raw secret — only its
/// argon2 `hash`).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ApiKeyRow {
    pub id: Uuid,
    pub name: String,
    pub hash: String,
    pub permissions: Vec<String>,
    pub key_id: String,
    pub agent_id: Option<String>,
    pub hostname: Option<String>,
    /// Apps this key may relay telemetry for (empty = none).
    pub telemetry_apps: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl ApiKeyRow {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// Values for a new key. The caller (CLI) computes the `key_id`, the
/// argon2 `hash`, and the identity binding; the secret is never persisted.
#[derive(Debug, Clone)]
pub struct InsertApiKey {
    pub name: String,
    pub hash: String,
    pub permissions: Vec<String>,
    pub key_id: String,
    pub agent_id: Option<String>,
    pub hostname: Option<String>,
    /// Apps this key may relay telemetry for (empty = none).
    pub telemetry_apps: Vec<String>,
}

/// What the hub's authentication needs from the key store. A trait so the
/// authentication service can be exercised without a database.
pub trait KeyStore: Send + Sync {
    /// The active (non-revoked) key row for `key_id`.
    fn find_active_by_key_id<'s>(
        &'s self,
        key_id: &'s str,
    ) -> BoxFuture<'s, Result<Option<ApiKeyRow>, SentinelError>>;

    /// Records that the key with id `id` was used.
    fn touch_last_used(&self, id: Uuid) -> BoxFuture<'_, Result<(), SentinelError>>;
}

#[derive(Clone)]
pub struct ApiKeyRepository {
    pool: PgPool,
}

impl KeyStore for ApiKeyRepository {
    fn find_active_by_key_id<'s>(
        &'s self,
        key_id: &'s str,
    ) -> BoxFuture<'s, Result<Option<ApiKeyRow>, SentinelError>> {
        Box::pin(async move { ApiKeyRepository::find_active_by_key_id(self, key_id).await })
    }

    fn touch_last_used(&self, id: Uuid) -> BoxFuture<'_, Result<(), SentinelError>> {
        Box::pin(async move { ApiKeyRepository::touch_last_used(self, id).await })
    }
}

impl ApiKeyRepository {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Creates a key.
    ///
    /// # Errors
    /// Database failure.
    pub async fn create(&self, key: &InsertApiKey) -> Result<ApiKeyRow, SentinelError> {
        let row = sqlx::query_as::<_, ApiKeyRow>(
            r"INSERT INTO api_keys
                  (name, hash, permissions, key_id, agent_id, hostname, telemetry_apps)
              VALUES ($1, $2, $3, $4, $5, $6, $7)
              RETURNING id, name, hash, permissions, key_id, agent_id, hostname,
                        telemetry_apps, created_at, last_used_at, revoked_at",
        )
        .bind(&key.name)
        .bind(&key.hash)
        .bind(&key.permissions)
        .bind(&key.key_id)
        .bind(key.agent_id.as_deref())
        .bind(key.hostname.as_deref())
        .bind(&key.telemetry_apps)
        .fetch_one(&self.pool)
        .await?;
        Ok(row)
    }

    /// Fetches the active (non-revoked) key for a `key_id`.
    ///
    /// # Errors
    /// Database failure.
    pub async fn find_active_by_key_id(
        &self,
        key_id: &str,
    ) -> Result<Option<ApiKeyRow>, SentinelError> {
        let row = sqlx::query_as::<_, ApiKeyRow>(
            r"SELECT id, name, hash, permissions, key_id, agent_id, hostname,
                      telemetry_apps, created_at, last_used_at, revoked_at
               FROM api_keys
               WHERE key_id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    /// Updates `last_used_at` for a key.
    ///
    /// # Errors
    /// Database failure.
    pub async fn touch_last_used(&self, id: Uuid) -> Result<(), SentinelError> {
        sqlx::query("UPDATE api_keys SET last_used_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Revokes a key. Returns `false` if it was already revoked or unknown.
    ///
    /// # Errors
    /// Database failure.
    pub async fn revoke(&self, key_id: &str) -> Result<bool, SentinelError> {
        let result = sqlx::query(
            "UPDATE api_keys SET revoked_at = NOW() WHERE key_id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Lets an active agent key relay telemetry for `apps` (replacing its
    /// list) and grants `ingest:telemetry`. Returns `false` when no active
    /// agent key has that `key_id`.
    ///
    /// # Errors
    /// Database failure.
    pub async fn set_telemetry_apps(
        &self,
        key_id: &str,
        apps: &[String],
    ) -> Result<bool, SentinelError> {
        let result = sqlx::query(
            r"UPDATE api_keys
              SET telemetry_apps = $2,
                  permissions = CASE WHEN 'ingest:telemetry' = ANY(permissions)
                                     THEN permissions
                                     ELSE array_append(permissions, 'ingest:telemetry') END
              WHERE key_id = $1 AND revoked_at IS NULL AND agent_id IS NOT NULL",
        )
        .bind(key_id)
        .bind(apps)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Lists keys for management purposes. Never returns the hash.
    ///
    /// # Errors
    /// Database failure.
    pub async fn list(&self) -> Result<Vec<ApiKeySummary>, SentinelError> {
        let rows = sqlx::query_as::<_, ApiKeySummary>(
            r"SELECT key_id, name, agent_id, hostname, permissions, telemetry_apps,
                      created_at, last_used_at, revoked_at
               FROM api_keys ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }
}

/// Management view of a key: metadata only, no secret material.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ApiKeySummary {
    pub key_id: String,
    pub name: String,
    pub agent_id: Option<String>,
    pub hostname: Option<String>,
    pub permissions: Vec<String>,
    pub telemetry_apps: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_active_depends_on_revocation() {
        let base = ApiKeyRow {
            id: Uuid::new_v4(),
            name: "test".into(),
            hash: "hash".into(),
            permissions: vec![],
            telemetry_apps: vec![],
            key_id: "a1b2c3d4".into(),
            agent_id: Some("ecom-01".into()),
            hostname: Some("ecom-vps".into()),
            created_at: Utc::now(),
            last_used_at: None,
            revoked_at: None,
        };
        assert!(base.is_active());

        let mut revoked = base;
        revoked.revoked_at = Some(Utc::now());
        assert!(!revoked.is_active());
    }
}
