//! Limits of the `sentinel.v1` wire protocol that both roles agree on.
//!
//! The hub refuses requests over these sizes; the daemon sizes its batches
//! to fit. Neither role owns them, so they live here rather than in
//! `hub` or `daemon`.

/// Maximum log lines (raw plus parsed) accepted per `SendLogs` request.
pub const MAX_LINES_PER_REQUEST: usize = 1000;
/// Most events accepted in one `SendTelemetry` call.
pub const MAX_TELEMETRY_EVENTS: usize = 500;
