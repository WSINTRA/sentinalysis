//! Sentinel v2: log monitoring and security analysis.
//!
//! The hub is a deployable, passive central server: gRPC ingestion,
//! API-key auth, Postgres storage, retention. Nothing is reported unless
//! a daemon connects. The daemon tails local log files, parses, filters,
//! and classifies every line, and forwards structured entries, system
//! metrics, and Docker logs to the hub over gRPC. See the module docs of
//! [`hub`], [`daemon`], and [`log_scanner`] for the respective halves of
//! the system. [`telemetry`] holds the pure part of app telemetry
//! (beacons from web apps), shared by the daemon's beacon route and the hub.
//! [`wire`] holds the protocol limits both roles agree on.

pub mod config;
pub mod daemon;
pub mod db;
pub mod error;
pub mod hub;
pub mod log_scanner;
pub mod net;
pub mod setup;
pub mod telemetry;
pub mod wire;
