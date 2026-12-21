//! `sentiread` — the standalone read service and the dashboard's API.
//!
//! A separate binary that reads the same Postgres the hub writes, with its
//! own HTTP surface and per-key scoping: a `read:telemetry` key sees
//! exactly the apps on its `api_keys.telemetry_apps` row (empty = none),
//! and a `read:ops` key sees the operational data the dashboard shows
//! (hosts and metrics, nginx and Docker logs, security events). It never
//! writes (the intended DB role is read-only), never ingests, and shares no
//! state with the hub beyond the database.

pub mod config;
pub mod http;
mod ops;
mod query;
pub mod store;
