//! Postgres persistence layer: connection pool, row models, and the
//! repositories that own all SQL.

/// Rows deleted per statement while pruning: small enough to avoid long
/// locks on a small database. The prunes repeat the statement until a pass
/// deletes fewer, so one run always clears everything past retention.
pub const PRUNE_BATCH: u64 = 10_000;

pub mod models;
pub mod pool;
pub mod repositories;
