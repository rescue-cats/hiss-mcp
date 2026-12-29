use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::events::{LogEvent, Severity};
use crate::session::{AnomalyId, ClusterId, SnapshotId};
use crate::source::LogSourceId;

/// Origin classification for a parsed stack frame so application frames are prioritized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameOrigin {
    Application,
    Dependency,
    Runtime,
}

/// Single parsed frame within a stack trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackFrame {
    pub index: Option<usize>,
    pub function: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    pub origin: FrameOrigin,
}

/// Structured representation of a multi-line stack trace or error chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackTrace {
    pub dialect: String,
    pub error_type: Option<String>,
    pub headline: String,
    pub caused_by: Vec<String>,
    pub frames: Vec<StackFrame>,
    pub raw_lines: Vec<String>,
}

/// Temporal distribution tag distinguishing incident spikes/novel errors from steady background noise.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemporalPattern {
    Novel,
    Spike,
    Steady,
    #[default]
    Unknown,
}

impl TemporalPattern {
    pub fn badge(self) -> Option<&'static str> {
        match self {
            Self::Novel => Some("NOVEL"),
            Self::Spike => Some("SPIKE"),
            Self::Steady => Some("STEADY"),
            Self::Unknown => None,
        }
    }
}

/// Collapsed group of identical stack traces with occurrence counts and diffs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceCluster {
    pub cluster_id: ClusterId,
    pub fingerprint: String,
    pub dialect: String,
    pub severity: Severity,
    #[serde(default)]
    pub temporal_pattern: TemporalPattern,
    pub headline: String,
    pub caused_by: Vec<String>,
    pub count: usize,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub affected_sources: Vec<LogSourceId>,
    pub sample_trace_ids: Vec<String>,
    pub pruned_frames: Vec<StackFrame>,
    pub full_frames: Vec<StackFrame>,
    pub variable_diffs: BTreeMap<String, Vec<String>>,
    pub sample_event_ids: Vec<u64>,
}

/// Collapsed Drain-style template cluster for repetitive non-stack log lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateCluster {
    pub cluster_id: ClusterId,
    pub template: String,
    pub severity: Severity,
    #[serde(default)]
    pub temporal_pattern: TemporalPattern,
    pub count: usize,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub affected_sources: Vec<LogSourceId>,
    pub sample_message: String,
    pub sample_trace_ids: Vec<String>,
    pub sample_event_ids: Vec<u64>,
}

/// Signal explaining why a time range was flagged as anomalous (ADR-0004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AnomalyReason {
    RateBurst {
        observed_per_bucket: usize,
        baseline_median: f64,
        ratio: f64,
    },
    NovelErrorFingerprint {
        cluster_id: ClusterId,
        headline: String,
    },
    LifecycleFault {
        source: LogSourceId,
        detail: String,
    },
}

/// Detected anomaly time slice across one or more sources.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnomalyWindow {
    pub anomaly_id: AnomalyId,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub peak_timestamp: DateTime<Utc>,
    pub error_count: usize,
    pub warn_count: usize,
    pub reasons: Vec<AnomalyReason>,
    pub affected_sources: Vec<LogSourceId>,
    pub top_cluster_ids: Vec<ClusterId>,
    /// Top cross-service trace IDs active inside this anomaly window (most distinct sources first).
    #[serde(default)]
    pub representative_trace_ids: Vec<String>,
    /// Key WARN+ precursor events in the ~15s immediately preceding `start` (e.g. config reloads, DDL locks).
    #[serde(default)]
    pub precursor_events: Vec<LogEvent>,
}

/// Histogram of normalized event severities.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    pub trace: usize,
    pub debug: usize,
    pub info: usize,
    pub warn: usize,
    pub error: usize,
    pub fatal: usize,
}

impl SeverityCounts {
    pub fn record(&mut self, severity: Severity) {
        match severity {
            Severity::Trace => self.trace += 1,
            Severity::Debug => self.debug += 1,
            Severity::Info => self.info += 1,
            Severity::Warn => self.warn += 1,
            Severity::Error => self.error += 1,
            Severity::Fatal => self.fatal += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.trace + self.debug + self.info + self.warn + self.error + self.fatal
    }
}

/// Primary high-signal output returned by `triage_logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageReport {
    pub snapshot_id: SnapshotId,
    pub generated_at: DateTime<Utc>,
    pub sources: Vec<LogSourceId>,
    #[serde(default)]
    pub scope_note: Option<String>,
    #[serde(default)]
    pub omitted_sources: usize,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub total_raw_lines: usize,
    pub total_events: usize,
    pub suppressed_noise_lines: usize,
    pub truncated_input: bool,
    pub severity_counts: SeverityCounts,
    pub health_alerts: Vec<String>,
    pub anomalies: Vec<AnomalyWindow>,
    pub trace_clusters: Vec<TraceCluster>,
    pub template_clusters: Vec<TemplateCluster>,
}

/// Detailed drill-down output returned by `inspect_cluster`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterInspection {
    pub snapshot_id: SnapshotId,
    pub cluster_id: ClusterId,
    pub trace_cluster: Option<TraceCluster>,
    pub template_cluster: Option<TemplateCluster>,
    pub sample_events: Vec<LogEvent>,
    pub context_before: Vec<LogEvent>,
    pub context_after: Vec<LogEvent>,
}

/// Chronological cross-source request view returned by `slice_by_trace`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceTimeline {
    pub trace_id: String,
    pub sources_searched: Vec<LogSourceId>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub matched_events: Vec<LogEvent>,
    pub context_events: Vec<LogEvent>,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub duration_ms: Option<i64>,
}

/// Focused context view returned by `slice_anomaly`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnomalySlice {
    pub anomaly_id: Option<AnomalyId>,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub reasons: Vec<AnomalyReason>,
    pub suppressed_noise_lines: usize,
    pub trace_clusters: Vec<TraceCluster>,
    pub template_clusters: Vec<TemplateCluster>,
    pub highlighted_events: Vec<LogEvent>,
}

/// Deduplicated search result returned by `search_logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchReport {
    pub query: String,
    pub sources_searched: Vec<LogSourceId>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub total_matches: usize,
    pub suppressed_noise_lines: usize,
    pub trace_clusters: Vec<TraceCluster>,
    pub template_clusters: Vec<TemplateCluster>,
    pub sample_events: Vec<LogEvent>,
}
