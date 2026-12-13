//! App telemetry: anonymous beacons from web apps (a browser game first).
//!
//! The path, end to end:
//!
//! ```text
//! page ──same-origin POST──▶ nginx (the app's server) ──▶ daemon beacon route (127.0.0.1)
//!      origin, size, rate, bot flag, day-salted visitor hash; IP + UA dropped here
//! daemon ──gRPC SendTelemetry (API key; app allowlisted per key)──▶ hub ──▶ Postgres
//! ```
//!
//! This module is the pure part shared by both halves: the app-name rule
//! ([`app`]), the page's envelope and its validation ([`envelope`]), the coarse user-agent classes
//! ([`ua`]) and the visitor hash ([`visitor`]). No type here can hold an
//! IP address or a user-agent string; the visitor hash is the only
//! per-person value, and it cannot be linked across UTC days.

pub mod app;
pub mod envelope;
pub mod ua;
pub mod visitor;

pub use app::validate_app_name;
pub use envelope::{
    BeaconEvent, Dropped, EdgeContext, Limits, Refused, Validated, parse_envelope,
    validate_envelope,
};
