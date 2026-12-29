use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::source::LogSourceId;

/// Opaque session-scoped snapshot identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SnapshotId(pub String);

impl fmt::Display for SnapshotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque identifier for a collapsed trace or template cluster.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ClusterId(pub String);

impl fmt::Display for ClusterId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Opaque identifier for a detected anomaly window.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AnomalyId(pub String);

impl fmt::Display for AnomalyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Memory and ingestion bounds enforced per session (ADR-0002, ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionLimits {
    pub default_window_secs: u64,
    pub default_max_lines: usize,
    pub default_max_bytes: usize,
    pub max_snapshot_memory_bytes: usize,
    pub watch_ring_capacity_events: usize,
    pub watch_ring_max_bytes: usize,
    pub max_auto_sources: usize,
    pub fetch_concurrency: usize,
}

impl Default for SessionLimits {
    fn default() -> Self {
        Self {
            default_window_secs: 900,
            default_max_lines: 10_000,
            default_max_bytes: 16 * 1024 * 1024,
            max_snapshot_memory_bytes: 64 * 1024 * 1024,
            watch_ring_capacity_events: 5_000,
            watch_ring_max_bytes: 8 * 1024 * 1024,
            max_auto_sources: 12,
            fetch_concurrency: 6,
        }
    }
}

fn default_active_streams() -> usize {
    1
}

/// Status returned by `watch_source` and `unwatch_source`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchStatus {
    pub source: LogSourceId,
    pub active: bool,
    #[serde(default = "default_active_streams")]
    pub active_streams: usize,
    pub buffered_events: usize,
    pub buffered_bytes: usize,
    pub dropped_events: u64,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}
