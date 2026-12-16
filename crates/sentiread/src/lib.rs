//! `sentiread` — the standalone telemetry read service.
//!
//! A separate binary that reads the same Postgres the hub writes, with
//! its own HTTP surface and its own per-app key scoping: a `read:telemetry`
//! key sees exactly the apps on its `api_keys.telemetry_apps` row (empty =
//! none). It never writes (the intended DB role is read-only), never
//! ingests, and shares no state with the hub beyond the database.

pub mod config;
pub mod http;
pub mod store;
