//! In-memory telemetry ingest counters for the hub's status panel.
//!
//! Reset on restart; nothing here is personal (agent ids are the operator's
//! own names for their daemons).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::hub::pb::EdgeStats;

/// Shared, cheap-to-clone counters.
#[derive(Clone, Default)]
pub struct TelemetryStats {
    inner: Arc<Mutex<Snapshot>>,
}

/// What `/api/v1/hub/status` shows.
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
                for (k, v) in &e.refused {
                    *a.edge_refused.entry(k.clone()).or_default() += v;
                }
                for (k, v) in &e.dropped {
                    *a.edge_dropped.entry(k.clone()).or_default() += v;
                }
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
}
