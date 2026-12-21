//! In-memory telemetry ingest counters.
//!
//! Reset on restart; nothing here is personal (agent ids are the operator's
//! own names for their daemons). The hub's HTTP status endpoint is gone, so
//! nothing reads these at present; they stay until a decision to persist
//! them or remove them together with the wire's edge counters.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::hub::pb::EdgeStats;

/// Counters shared by the hub's tasks.
#[derive(Clone, Default)]
pub struct TelemetryStats {
    inner: Arc<Mutex<Snapshot>>,
}

/// Most distinct reasons kept per counter map.
const MAX_REASONS: usize = 32;

/// Adds an edge counter map to `map`. A daemon sends these keys, so only
/// reasons shaped like the ones this software writes are counted, and at
/// most [`MAX_REASONS`] of them: otherwise a daemon could grow the hub's
/// memory at will. Anything else is ignored and logged.
fn merge_reasons(map: &mut BTreeMap<String, u64>, incoming: &HashMap<String, u64>) {
    for (reason, count) in incoming {
        if !is_reason(reason) || (map.len() >= MAX_REASONS && !map.contains_key(reason)) {
            tracing::debug!(reason, "ignored an unexpected edge counter reason");
            continue;
        }
        *map.entry(reason.clone()).or_default() += count;
    }
}

/// A reason as this software writes it: a short lowercase token
/// (`rate`, `bad_json`, `hub_refused`, …).
fn is_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= 32
        && reason
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// A snapshot of the counters.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    pub started_at: Option<DateTime<Utc>>,
    /// Events stored.
    pub stored: u64,
    /// Events already stored (a retried beacon or batch).
    pub duplicates: u64,
    /// Events or calls refused by the hub, by reason.
    pub rejected: BTreeMap<String, u64>,
    pub agents: BTreeMap<String, AgentStats>,
}

/// One daemon's forwarding, plus the edge counters it reported.
#[derive(Debug, Clone, Default, Serialize)]
pub struct AgentStats {
    pub last_forward: Option<DateTime<Utc>>,
    pub batches: u64,
    pub stored: u64,
    pub edge_beacons_accepted: u64,
    pub edge_events_accepted: u64,
    pub edge_refused: BTreeMap<String, u64>,
    pub edge_dropped: BTreeMap<String, u64>,
    pub edge_buffer_dropped: u64,
}

impl TelemetryStats {
    #[must_use]
    pub fn new() -> Self {
        let stats = Self::default();
        stats.with(|s| s.started_at = Some(Utc::now()));
        stats
    }

    fn with<R>(&self, f: impl FnOnce(&mut Snapshot) -> R) -> R {
        // A poisoned lock only means a panic mid-increment; counters are
        // still usable.
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&mut guard)
    }

    /// Counts `n` refused events (or one refused call) under `reason`.
    pub fn reject(&self, reason: &str, n: u64) {
        if n > 0 {
            self.with(|s| *s.rejected.entry(reason.to_string()).or_default() += n);
        }
    }

    /// Records one forwarded batch from `agent`.
    pub fn forwarded(
        &self,
        agent: &str,
        at: DateTime<Utc>,
        stored: u64,
        duplicates: u64,
        edge: Option<&EdgeStats>,
    ) {
        self.with(|s| {
            s.stored += stored;
            s.duplicates += duplicates;
            let a = s.agents.entry(agent.to_string()).or_default();
            a.last_forward = Some(at);
            a.batches += 1;
            a.stored += stored;
            if let Some(e) = edge {
                a.edge_beacons_accepted += e.beacons_accepted;
                a.edge_events_accepted += e.events_accepted;
                a.edge_buffer_dropped += e.buffer_dropped;
                // The daemon chooses these keys: only the expected shapes
                // are kept, and only so many of them.
                merge_reasons(&mut a.edge_refused, &e.refused);
                merge_reasons(&mut a.edge_dropped, &e.dropped);
            }
        });
    }
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        self.with(|s| s.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_forwarded_accumulates_edge_counters_per_agent() {
        let stats = TelemetryStats::new();
        let edge = EdgeStats {
            beacons_accepted: 3,
            events_accepted: 7,
            refused: [("origin".to_string(), 2)].into(),
            dropped: [("bad_name".to_string(), 1)].into(),
            buffer_dropped: 0,
        };
        stats.forwarded("vps1", Utc::now(), 7, 1, Some(&edge));
        stats.forwarded("vps1", Utc::now(), 2, 0, Some(&edge));
        stats.reject("app_not_allowed", 4);
        let s = stats.snapshot();
        assert_eq!((s.stored, s.duplicates), (9, 1));
        assert_eq!(s.rejected["app_not_allowed"], 4);
        let a = &s.agents["vps1"];
        assert_eq!((a.batches, a.edge_beacons_accepted), (2, 6));
        assert_eq!(a.edge_refused["origin"], 4);
        assert!(a.last_forward.is_some());
    }

    /// A daemon chooses the reason keys it reports. Only tokens shaped like
    /// the real ones are counted, and the maps stay small.
    #[test]
    fn test_edge_reason_maps_ignore_unexpected_keys_and_stay_bounded() {
        let stats = TelemetryStats::new();
        let edge = EdgeStats {
            refused: [
                ("origin".to_string(), 3),
                ("Mozilla/5.0 (compatible; Googlebot)".to_string(), 1),
                ("Upper Case".to_string(), 1),
                (String::new(), 1),
            ]
            .into(),
            dropped: (0..100).map(|i| (format!("dropped{i}"), 1)).collect(),
            ..EdgeStats::default()
        };

        stats.forwarded("vps1", Utc::now(), 0, 0, Some(&edge));

        let a = &stats.snapshot().agents["vps1"];
        assert_eq!(a.edge_refused.len(), 1);
        assert_eq!(a.edge_refused["origin"], 3);
        assert_eq!(a.edge_dropped.len(), 32);
    }
}
