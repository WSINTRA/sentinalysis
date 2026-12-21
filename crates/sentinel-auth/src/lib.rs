//! API-key authentication shared by the hub and the read service.
//!
//! Verification path, cheapest steps first, so unauthenticated traffic
//! cannot burn CPU:
//!
//! 1. per-IP attempt rate limit (governor, 20/min) — before any hashing
//! 2. format check `snt_<key_id>_<secret>` — rejects garbage in microseconds
//! 3. cache lookup by a SHA-256 of the **whole presented key** (60s TTL) —
//!    steady-state cost. The cache is never keyed by the public `key_id`:
//!    a cache hit must still mean the caller presented the real secret.
//! 4. indexed DB lookup by `key_id` — one row, no scan
//! 5. argon2 verify — exactly one, only on cache miss
//!
//! The resolved [`Principal`] carries the trusted identity from the
//! key row: nothing about identity ever comes from the wire. The key row
//! shape ([`ApiKeyRow`]) and the [`KeyStore`] trait live here too, so both
//! services verify against the same `api_keys` table with one
//! implementation.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::{Argon2, PasswordHasher};
use base64::Engine;
use chrono::{DateTime, Utc};
use governor::clock::DefaultClock;
use governor::state::keyed::DashMapStateStore;
use governor::{Quota, RateLimiter};
use rand::RngCore;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use std::sync::OnceLock;
use tokio::sync::RwLock;
use uuid::Uuid;

/// A boxed, `Send`, lifetime-bound future, so that [`KeyStore`] can be
/// used as `dyn KeyStore`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Failures of the operations this crate performs against a key store or
/// its hash function. The message carries the context from the caller.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct StoreError(pub String);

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
    /// Apps this key may relay or read telemetry for (empty = none).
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

/// What an authentication service needs from the key store. A trait so the
/// service can be exercised without a database.
pub trait KeyStore: Send + Sync {
    /// The active (non-revoked) key row for `key_id`.
    fn find_active_by_key_id<'s>(
        &'s self,
        key_id: &'s str,
    ) -> BoxFuture<'s, Result<Option<ApiKeyRow>, StoreError>>;

    /// Records that the key with id `id` was used.
    fn touch_last_used(&self, id: Uuid) -> BoxFuture<'_, Result<(), StoreError>>;
}

/// API-key wire format: `snt_<8 hex>_<43 base64url>`.
pub const KEY_PREFIX: &str = "snt_";
const KEY_ID_LEN: usize = 8;
const SECRET_LEN: usize = 43;

/// Cache capacity; keys beyond this evict oldest (FIFO — fine at this scale).
const CACHE_MAX_ENTRIES: usize = 1000;
/// How long a verified principal is trusted without re-running argon2.
const CACHE_TTL: Duration = Duration::new(60, 0);
/// Per-IP authentication attempt budget (applied before any hashing).
const MAX_AUTH_ATTEMPTS_PER_MINUTE: u32 = 20;

fn key_format_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(
            r"^{KEY_PREFIX}[0-9a-f]{{{KEY_ID_LEN}}}_[A-Za-z0-9_-]{{{SECRET_LEN}}}$"
        ))
        .expect("valid regex")
    })
}

/// Permissions a key can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Permission {
    IngestMetrics,
    IngestLogs,
    /// Relay app telemetry (only for the apps on the key row).
    IngestTelemetry,
    /// Read app telemetry insights, scoped to the apps on the key row.
    ReadTelemetry,
    /// Read operational data: logs, host metrics and agents (the
    /// dashboard's hosts, logs and security sections).
    ReadOps,
}

impl Permission {
    /// The `permissions[]` wire value stored in `api_keys`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IngestMetrics => "ingest:metrics",
            Self::IngestLogs => "ingest:logs",
            Self::IngestTelemetry => "ingest:telemetry",
            Self::ReadTelemetry => "read:telemetry",
            Self::ReadOps => "read:ops",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ingest:metrics" => Some(Self::IngestMetrics),
            "ingest:logs" => Some(Self::IngestLogs),
            "ingest:telemetry" => Some(Self::IngestTelemetry),
            "read:telemetry" => Some(Self::ReadTelemetry),
            "read:ops" => Some(Self::ReadOps),
            _ => None,
        }
    }
}

/// The authenticated caller: permissions plus the trusted identity from the
/// key row. Client-supplied identity fields are never part of this. Built
/// only from a key row; callers ask it questions instead of reading fields.
#[derive(Debug, Clone)]
pub struct Principal {
    key_id: String,
    permissions: HashSet<Permission>,
    /// Present only for agent keys.
    agent_id: Option<String>,
    /// Present only for agent keys (trusted hostname, set at key creation).
    hostname: Option<String>,
    /// Apps this key may relay or read telemetry for (empty = none).
    telemetry_apps: Vec<String>,
}

/// Why an authenticated key may not do what it asked. The `Display` text
/// is the message sent to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    /// The key lacks this permission.
    Missing(Permission),
    /// The call needs an agent key and this one is not bound to an agent.
    NotAnAgent,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(permission) => write!(f, "key lacks {}", permission.as_str()),
            Self::NotAnAgent => f.write_str(
                "this key is not bound to an agent; agent keys are required for ingestion",
            ),
        }
    }
}

impl std::error::Error for Denied {}

impl Principal {
    /// The key's public id (`snt_<key_id>_...`).
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Requires a permission.
    ///
    /// # Errors
    /// [`Denied::Missing`] when the key lacks it.
    pub fn require(&self, permission: Permission) -> Result<(), Denied> {
        if self.permissions.contains(&permission) {
            Ok(())
        } else {
            Err(Denied::Missing(permission))
        }
    }

    /// The agent this key is bound to: `(agent_id, hostname)`, both from
    /// the key row.
    ///
    /// # Errors
    /// [`Denied::NotAnAgent`] for a key without an agent and hostname.
    pub fn bound_agent(&self) -> Result<(&str, &str), Denied> {
        match (&self.agent_id, &self.hostname) {
            (Some(agent_id), Some(hostname)) => Ok((agent_id, hostname)),
            _ => Err(Denied::NotAnAgent),
        }
    }

    /// The agent id this key is bound to (the hostname is not needed).
    ///
    /// # Errors
    /// [`Denied::NotAnAgent`] for a key without an agent.
    pub fn bound_agent_id(&self) -> Result<&str, Denied> {
        self.agent_id.as_deref().ok_or(Denied::NotAnAgent)
    }

    /// True when this key may relay telemetry for `app` (it is on the key
    /// row's allowlist). The `ingest:telemetry` permission is separate.
    #[must_use]
    pub fn may_relay(&self, app: &str) -> bool {
        self.telemetry_apps.iter().any(|a| a == app)
    }

    /// True when this key may read telemetry for `app` (same allowlist as
    /// [`Principal::may_relay`]: the key row decides, empty = none).
    #[must_use]
    pub fn may_read(&self, app: &str) -> bool {
        self.may_relay(app)
    }

    /// The apps this key may read telemetry for (empty = none). The read
    /// API serves exactly this list.
    #[must_use]
    pub fn read_apps(&self) -> &[String] {
        &self.telemetry_apps
    }

    /// The read permissions this key holds, as their wire strings, in a
    /// stable order (`read:telemetry`, then `read:ops`). The read API's
    /// status endpoint reports these so a client knows which sections the
    /// key may open.
    #[must_use]
    pub fn read_permissions(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.permissions.contains(&Permission::ReadTelemetry) {
            out.push(Permission::ReadTelemetry.as_str());
        }
        if self.permissions.contains(&Permission::ReadOps) {
            out.push(Permission::ReadOps.as_str());
        }
        out
    }
}

/// Authentication failure kinds, mapped to HTTP/gRPC status by the callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    /// Header missing or not matching the `snt_...` format.
    Malformed,
    /// Format-valid but no active key with that `key_id`.
    UnknownKey,
    /// Key found but the secret did not verify.
    BadSignature,
    /// Per-IP attempt budget exhausted (enforced before argon2).
    RateLimited,
    /// Database failure while authenticating.
    Storage(String),
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => write!(f, "malformed API key"),
            Self::UnknownKey => write!(f, "unknown API key"),
            Self::BadSignature => write!(f, "invalid API key"),
            Self::RateLimited => write!(f, "too many authentication attempts"),
            Self::Storage(msg) => write!(f, "authentication storage failure: {msg}"),
        }
    }
}

struct CacheEntry {
    /// The public id of the cached key, so `invalidate` can find it.
    key_id: String,
    principal: Principal,
    inserted_at: Instant,
}

/// A small bounded FIFO cache, keyed by [`cache_key`]: at this deployment's
/// scale (a handful of keys) ordered-map eviction is sufficient and
/// dependency-free.
struct VerifiedCache {
    map: std::collections::HashMap<String, CacheEntry>,
    order: std::collections::VecDeque<String>,
}

impl VerifiedCache {
    fn new() -> Self {
        Self {
            map: std::collections::HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    fn get(&self, cache_key: &str) -> Option<&Principal> {
        let entry = self.map.get(cache_key)?;
        if entry.inserted_at.elapsed() > CACHE_TTL {
            return None; // expired; cleaned up on insert
        }
        Some(&entry.principal)
    }

    fn insert(&mut self, cache_key: String, key_id: String, principal: Principal) {
        if !self.order.contains(&cache_key) {
            self.order.push_back(cache_key.clone());
        }
        self.map.insert(
            cache_key,
            CacheEntry {
                key_id,
                principal,
                inserted_at: Instant::now(),
            },
        );
        // Purge expired entries opportunistically, then enforce capacity.
        self.order.retain(|k| {
            let keep = self
                .map
                .get(k)
                .is_some_and(|e| e.inserted_at.elapsed() <= CACHE_TTL);
            if !keep {
                self.map.remove(k);
            }
            keep
        });
        while self.order.len() > CACHE_MAX_ENTRIES {
            if let Some(evicted) = self.order.pop_front() {
                self.map.remove(&evicted);
            }
        }
    }

    fn invalidate(&mut self, key_id: &str) {
        self.map.retain(|_, entry| entry.key_id != key_id);
        self.order.retain(|k| self.map.contains_key(k));
    }
}

/// The authentication service. Cheap to clone; shares cache and limiter.
#[derive(Clone)]
pub struct AuthService {
    store: Arc<dyn KeyStore>,
    cache: Arc<RwLock<VerifiedCache>>,
    ip_limiter: Arc<RateLimiter<String, DashMapStateStore<String>, DefaultClock>>,
}

impl AuthService {
    #[must_use]
    pub fn new(store: Arc<dyn KeyStore>) -> Self {
        Self {
            store,
            cache: Arc::new(RwLock::new(VerifiedCache::new())),
            ip_limiter: Arc::new(RateLimiter::keyed(
                Quota::per_minute(NonZeroU32::new(MAX_AUTH_ATTEMPTS_PER_MINUTE).expect("non-zero"))
                    .allow_burst(NonZeroU32::new(MAX_AUTH_ATTEMPTS_PER_MINUTE).expect("non-zero")),
            )),
        }
    }

    /// Forgets every cached principal of the key with this `key_id`, so a
    /// revocation takes effect at once in **this** process. `hub-key revoke`
    /// runs in another process and cannot reach this cache: there a revoked
    /// key keeps working for at most the cache TTL.
    pub async fn invalidate(&self, key_id: &str) {
        self.cache.write().await.invalidate(key_id);
    }

    /// Forgets rate-limit state for addresses that have gone quiet, so a
    /// caller rotating source addresses cannot grow memory without bound.
    /// Meant to be called periodically.
    pub fn retain_recent(&self) {
        self.ip_limiter.retain_recent();
    }

    /// Per-IP budget check; callers apply this **before** parsing the key.
    ///
    /// # Errors
    /// `AuthError::RateLimited` when the IP exceeded its budget.
    pub fn check_ip_budget(&self, ip: &str) -> Result<(), AuthError> {
        self.ip_limiter
            .check_key(&ip.to_string())
            .map_err(|_| AuthError::RateLimited)
    }

    /// Authenticates a raw key string.
    ///
    /// # Errors
    /// `AuthError` variants; storage failures wrap into `AuthError::Storage`.
    pub async fn authenticate(&self, raw_key: &str) -> Result<Principal, AuthError> {
        let key_id = parse_key_id(raw_key).ok_or(AuthError::Malformed)?;
        let cache_key = cache_key(raw_key);

        if let Some(principal) = self.cache.read().await.get(&cache_key) {
            return Ok(principal.clone());
        }

        let row = self
            .store
            .find_active_by_key_id(key_id)
            .await
            .map_err(|e| AuthError::Storage(e.0))?
            .ok_or(AuthError::UnknownKey)?;

        verify_hash(&row.hash, raw_key).map_err(|_| AuthError::BadSignature)?;

        let principal = principal_from_row(&row);
        self.cache
            .write()
            .await
            .insert(cache_key, row.key_id.clone(), principal.clone());
        // Fire-and-forget usage stamping; failure is harmless.
        let store = Arc::clone(&self.store);
        let id = row.id;
        tokio::spawn(async move {
            let _ = store.touch_last_used(id).await;
        });

        Ok(principal)
    }
}

/// The cache key for a raw key: the SHA-256 of the whole presented string.
/// A plain hash is enough because the secret is 256 random bits, so there
/// is nothing to enumerate offline.
fn cache_key(raw_key: &str) -> String {
    hex_encode(&Sha256::digest(raw_key.as_bytes())[..])
}

/// Extracts the `key_id` from a format-valid key.
#[must_use]
pub fn parse_key_id(raw_key: &str) -> Option<&str> {
    if !key_format_re().is_match(raw_key) {
        return None;
    }
    raw_key.get(KEY_PREFIX.len()..KEY_PREFIX.len() + KEY_ID_LEN)
}

/// Cheap pre-check for callers that want to reject garbage without
/// touching the limiter or DB.
#[must_use]
pub fn is_wellformed(raw_key: &str) -> bool {
    key_format_re().is_match(raw_key)
}

fn verify_hash(stored_hash: &str, raw_key: &str) -> Result<(), AuthError> {
    let parsed = PasswordHash::new(stored_hash)
        .map_err(|e| AuthError::Storage(format!("stored hash unparseable: {e}")))?;
    Argon2::default()
        .verify_password(raw_key.as_bytes(), &parsed)
        .map_err(|_| AuthError::BadSignature)
}

fn principal_from_row(row: &ApiKeyRow) -> Principal {
    let permissions = row
        .permissions
        .iter()
        .filter_map(|p| Permission::parse(p))
        .collect::<HashSet<_>>();
    Principal {
        key_id: row.key_id.clone(),
        permissions,
        agent_id: row.agent_id.clone(),
        hostname: row.hostname.clone(),
        telemetry_apps: row.telemetry_apps.clone(),
    }
}

/// Generates a new key: returns `(raw_key, key_id)`. The raw key is shown
/// exactly once; only its argon2 hash and the `key_id` are stored.
#[must_use]
pub fn generate_key() -> (String, String) {
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret_bytes);
    let digest = Sha256::digest(secret.as_bytes());
    let key_id = hex_encode(&digest[..4]);
    (format!("{KEY_PREFIX}{key_id}_{secret}"), key_id)
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Hashes a raw key for storage (argon2id, default OWASP params).
///
/// # Errors
/// [`StoreError`] on hash-generation failure (should not happen).
pub fn hash_key(raw_key: &str) -> Result<String, StoreError> {
    use argon2::password_hash::SaltString;
    use argon2::password_hash::rand_core::OsRng as HashRng;
    let salt = SaltString::generate(&mut HashRng);
    let hash = Argon2::default()
        .hash_password(raw_key.as_bytes(), &salt)
        .map_err(|e| StoreError(format!("argon2 failure: {e}")))?;
    Ok(hash.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- key format ----

    #[test]
    fn generated_key_is_wellformed_and_ids_match() {
        let (raw, key_id) = generate_key();
        assert!(is_wellformed(&raw), "{raw}");
        assert_eq!(parse_key_id(&raw), Some(key_id.as_str()));
        assert_eq!(key_id.len(), 8);
        assert!(raw.starts_with("snt_"));
    }

    #[test]
    fn generated_keys_are_unique() {
        let (a, _) = generate_key();
        let (b, _) = generate_key();
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_keys_rejected_before_anything_expensive() {
        for bad in [
            "",
            "snt_",
            "snt_a1b2c3d4_",
            "snt_ZZZZZZZZ_x",
            "snt_a1b2c3d4_short",
            "bearer snt_a1b2c3d4_x",
            "snt_a1b2c3d4_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "snt_a1b2c3d4_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            "snt_a1b2c3d4_xxx xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ] {
            assert_eq!(parse_key_id(bad), None, "must reject '{bad}'");
        }
    }

    // ---- permissions ----

    #[test]
    fn permission_strings_roundtrip() {
        for p in [
            Permission::IngestMetrics,
            Permission::IngestLogs,
            Permission::IngestTelemetry,
            Permission::ReadTelemetry,
            Permission::ReadOps,
        ] {
            assert_eq!(Permission::parse(p.as_str()), Some(p));
        }
        assert_eq!(Permission::parse("bogus"), None);
        assert_eq!(Permission::ReadOps.as_str(), "read:ops");
    }

    #[test]
    fn principal_read_permissions_lists_only_read_grants_in_order() {
        let mut principal = Principal {
            key_id: "a1b2c3d4".into(),
            permissions: HashSet::from([Permission::IngestLogs]),
            agent_id: None,
            hostname: None,
            telemetry_apps: Vec::new(),
        };
        assert!(principal.read_permissions().is_empty());
        principal.permissions.insert(Permission::ReadOps);
        assert_eq!(principal.read_permissions(), ["read:ops"]);
        principal.permissions.insert(Permission::ReadTelemetry);
        assert_eq!(principal.read_permissions(), ["read:telemetry", "read:ops"]);
    }

    #[test]
    fn principal_require_enforces() {
        let mut principal = Principal {
            key_id: "a1b2c3d4".into(),
            permissions: HashSet::from([Permission::IngestLogs]),
            agent_id: None,
            hostname: None,
            telemetry_apps: Vec::new(),
        };
        assert!(principal.require(Permission::IngestLogs).is_ok());
        assert_eq!(
            principal.require(Permission::IngestMetrics),
            Err(Denied::Missing(Permission::IngestMetrics))
        );
        principal.permissions.clear();
        assert!(principal.require(Permission::IngestLogs).is_err());
        assert_eq!(
            Denied::Missing(Permission::IngestTelemetry).to_string(),
            "key lacks ingest:telemetry"
        );
    }

    #[test]
    fn principal_agent_binding_and_relay_allowlist() {
        let mut principal = Principal {
            key_id: "a1b2c3d4".into(),
            permissions: HashSet::new(),
            agent_id: None,
            hostname: None,
            telemetry_apps: vec!["demo-game".into()],
        };
        assert_eq!(principal.bound_agent(), Err(Denied::NotAnAgent));
        assert_eq!(principal.bound_agent_id(), Err(Denied::NotAnAgent));
        principal.agent_id = Some("vps1".into());
        assert_eq!(principal.bound_agent_id(), Ok("vps1"));
        assert_eq!(principal.bound_agent(), Err(Denied::NotAnAgent));
        principal.hostname = Some("vps1.example".into());
        assert_eq!(principal.bound_agent(), Ok(("vps1", "vps1.example")));
        assert_eq!(
            Denied::NotAnAgent.to_string(),
            "this key is not bound to an agent; agent keys are required for ingestion"
        );
        assert!(principal.may_relay("demo-game"));
        assert!(!principal.may_relay("other"));
        assert!(!principal.may_relay(""));
        assert_eq!(principal.key_id(), "a1b2c3d4");
    }

    #[test]
    fn principal_read_allowlist_matches_relay_allowlist() {
        let principal = Principal {
            key_id: "a1b2c3d4".into(),
            permissions: HashSet::from([Permission::ReadTelemetry]),
            agent_id: None,
            hostname: None,
            telemetry_apps: vec!["demo-game".into()],
        };
        assert!(principal.may_read("demo-game"));
        assert!(!principal.may_read("other"));
        assert!(!principal.may_read(""));
        assert_eq!(principal.read_apps(), ["demo-game".to_string()].as_slice());
    }

    // ---- hashing ----

    #[test]
    fn hash_and_verify_roundtrip() {
        let (raw, _) = generate_key();
        let hash = hash_key(&raw).unwrap();
        assert!(verify_hash(&hash, &raw).is_ok());
        let (other, _) = generate_key();
        assert!(matches!(
            verify_hash(&hash, &other),
            Err(AuthError::BadSignature)
        ));
    }

    #[test]
    fn verify_rejects_unparseable_hash() {
        assert!(matches!(
            verify_hash("not-a-phc-hash", "whatever"),
            Err(AuthError::Storage(_))
        ));
    }

    // ---- IP budget ----

    /// A key store with fixed rows, so authentication runs without a
    /// database.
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

    fn empty_service() -> AuthService {
        AuthService::new(Arc::new(FakeStore { rows: Vec::new() }))
    }

    #[tokio::test]
    async fn ip_budget_blocks_after_limit() {
        let service = empty_service();
        for _ in 0..MAX_AUTH_ATTEMPTS_PER_MINUTE {
            assert!(service.check_ip_budget("10.1.2.3").is_ok());
        }
        assert_eq!(
            service.check_ip_budget("10.1.2.3"),
            Err(AuthError::RateLimited)
        );
        // Other IPs are unaffected.
        assert!(service.check_ip_budget("10.1.2.4").is_ok());
    }

    /// Sweeping the limiter must not free budget that is already spent.
    #[tokio::test]
    async fn test_retain_recent_keeps_spent_budget_spent() {
        let service = empty_service();
        for _ in 0..MAX_AUTH_ATTEMPTS_PER_MINUTE {
            service.check_ip_budget("10.1.2.3").unwrap();
        }

        service.retain_recent();

        assert_eq!(
            service.check_ip_budget("10.1.2.3"),
            Err(AuthError::RateLimited)
        );
    }

    // ---- cache ----

    /// A stored key for `agent`: the raw key and its row.
    fn stored_key(agent: &str) -> (String, ApiKeyRow) {
        let (raw, key_id) = generate_key();
        let row = ApiKeyRow {
            id: uuid::Uuid::new_v4(),
            name: agent.into(),
            hash: hash_key(&raw).unwrap(),
            permissions: vec![Permission::IngestLogs.as_str().into()],
            key_id,
            agent_id: Some(agent.into()),
            hostname: Some(agent.into()),
            telemetry_apps: Vec::new(),
            created_at: chrono::Utc::now(),
            last_used_at: None,
            revoked_at: None,
        };
        (raw, row)
    }

    fn service_with(rows: Vec<ApiKeyRow>) -> AuthService {
        AuthService::new(Arc::new(FakeStore { rows }))
    }

    /// The cache is keyed by the whole key: once a real key is verified, a
    /// different secret carrying the same public `key_id` must not be
    /// served from the cache.
    #[tokio::test]
    async fn test_authenticate_forged_secret_with_cached_key_id_is_rejected() {
        let (raw, row) = stored_key("vps1");
        let service = service_with(vec![row]);
        let principal = service.authenticate(&raw).await.unwrap();
        assert_eq!(principal.bound_agent(), Ok(("vps1", "vps1")));

        let forged = format!(
            "{KEY_PREFIX}{}_{}",
            parse_key_id(&raw).unwrap(),
            "A".repeat(SECRET_LEN)
        );
        assert!(
            is_wellformed(&forged),
            "the forged key passes the format check"
        );
        assert!(matches!(
            service.authenticate(&forged).await,
            Err(AuthError::BadSignature)
        ));

        // The real key still works, from the cache.
        service.authenticate(&raw).await.unwrap();
    }

    #[tokio::test]
    async fn test_authenticate_forged_secret_without_cache_entry_is_rejected() {
        let (raw, row) = stored_key("vps1");
        let service = service_with(vec![row]);
        let mut other = raw.clone();
        let last = other.pop().unwrap();
        other.push(if last == 'B' { 'C' } else { 'B' });
        assert_ne!(other, raw);
        assert!(matches!(
            service.authenticate(&other).await,
            Err(AuthError::BadSignature)
        ));
    }

    #[tokio::test]
    async fn test_invalidate_key_id_removes_only_its_cache_entry() {
        // (raw key, row) for two agents.
        let first = stored_key("vps1");
        let second = stored_key("vps2");
        let service = service_with(vec![first.1, second.1]);
        service.authenticate(&first.0).await.unwrap();
        service.authenticate(&second.0).await.unwrap();
        let (first_cache, second_cache) = (cache_key(&first.0), cache_key(&second.0));
        assert!(service.cache.read().await.get(&first_cache).is_some());

        service.invalidate(parse_key_id(&first.0).unwrap()).await;

        let cache = service.cache.read().await;
        assert!(cache.get(&first_cache).is_none());
        assert!(cache.get(&second_cache).is_some());
    }
}
