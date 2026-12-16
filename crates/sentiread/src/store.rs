//! The read service's key store: one indexed SELECT against `api_keys`.
//!
//! The intended DB role is read-only, so [`KeyStore::touch_last_used`] is
//! a no-op here: usage stamping is the hub's job, and an UPDATE would fail
//! against a read-only role anyway.

use sqlx::PgPool;
use uuid::Uuid;

use sentinel_auth::{ApiKeyRow, BoxFuture, KeyStore, StoreError};

#[derive(Clone)]
pub struct ReadKeyStore {
    pool: PgPool,
}

impl ReadKeyStore {
    #[must_use]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl KeyStore for ReadKeyStore {
    fn find_active_by_key_id<'s>(
        &'s self,
        key_id: &'s str,
    ) -> BoxFuture<'s, Result<Option<ApiKeyRow>, StoreError>> {
        Box::pin(async move {
            sqlx::query_as::<_, ApiKeyRow>(
                r"SELECT id, name, hash, permissions, key_id, agent_id, hostname,
                        telemetry_apps, created_at, last_used_at, revoked_at
                 FROM api_keys WHERE key_id = $1 AND revoked_at IS NULL",
            )
            .bind(key_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| StoreError(e.to_string()))
        })
    }

    /// No-op: the read service's role is read-only; the hub stamps usage.
    fn touch_last_used(&self, _id: Uuid) -> BoxFuture<'_, Result<(), StoreError>> {
        Box::pin(async move { Ok(()) })
    }
}
