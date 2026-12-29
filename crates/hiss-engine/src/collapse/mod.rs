use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use sha2::{Digest, Sha256};

use hiss_domain::{
    AnomalyWindow, ClusterId, DetailLevel, DomainError, FrameOrigin, LogEvent, LogSourceId,
    NoiseConfig, Severity, StackFrame, TemplateCluster, TemporalPattern, TraceCluster,
};

static TRACE_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(trace_?id|request_?id|req_?id|correlation_?id|span_?id|x-request-id)\s*([=:])\s*[A-Za-z0-9_.-]{4,128}",
    )
    .expect("valid trace kv regex")
});

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
        .expect("valid uuid regex")
});

static ISO_TS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
        .expect("valid iso ts regex")
});

static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b").expect("valid ipv4 regex")
});

static HEX_ADDR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b0x[0-9a-fA-F]+\b").expect("valid hex addr regex"));

static LONG_HEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[0-9a-fA-F]{16,}\b").expect("valid long hex regex"));

static NUM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d+(?:\.\d+)?(?:ms|us|ns|s|B|KB|MB|GB|%)?\b").expect("valid num regex")
});

static HEALTHCHECK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:GET|HEAD)\s+/(?:healthz?|readyz?|livez?|metrics|ping|status)\b.*?(?:\b200\b|\b204\b)|kube-probe/|ELB-HealthChecker|healthcheck\s+ok|keepalive",
    )
    .expect("valid healthcheck regex")
});

/// Configurable noise suppressor (ADR-0004).
pub struct NoiseFilter {
    suppress_healthchecks: bool,
    custom_drop: Vec<Regex>,
}

impl NoiseFilter {
    pub fn from_config(config: &NoiseConfig) -> Result<Self, DomainError> {
        let mut custom_drop = Vec::with_capacity(config.custom_drop_patterns.len());
        for pat in &config.custom_drop_patterns {
            let re = Regex::new(pat).map_err(|err| {
                DomainError::Config(format!("invalid noise drop regex `{pat}`: {err}"))
            })?;
            custom_drop.push(re);
        }
        Ok(Self {
            suppress_healthchecks: config.suppress_healthchecks,
            custom_drop,
        })
    }

    pub fn is_noise(&self, event: &LogEvent) -> bool {
        if event.severity >= Severity::Warn || event.stack_trace.is_some() {
            return false;
        }
        if self.suppress_healthchecks && HEALTHCHECK_RE.is_match(&event.message) {
            return true;
        }
        self.custom_drop
            .iter()
            .any(|re| re.is_match(&event.message) || re.is_match(&event.raw))
    }
}

/// Normalize volatile identifiers (trace/request IDs, UUIDs, timestamps, IPs, hex, numbers) into stable placeholders.
pub fn normalize_volatile(input: &str) -> String {
    let s = TRACE_KV_RE.replace_all(input, "$1$2<ID>");
    let s = UUID_RE.replace_all(&s, "<UUID>");
    let s = ISO_TS_RE.replace_all(&s, "<TS>");
    let s = IPV4_RE.replace_all(&s, "<IP>");
    let s = HEX_ADDR_RE.replace_all(&s, "<HEX>");
    let s = LONG_HEX_RE.replace_all(&s, "<HASH>");
    NUM_RE.replace_all(&s, "<N>").into_owned()
}

/// Output of collapsing a batch of normalized events.
#[derive(Debug, Clone)]
pub struct CollapseOutput {
    pub suppressed_noise_lines: usize,
    pub trace_clusters: Vec<TraceCluster>,
    pub template_clusters: Vec<TemplateCluster>,
    pub event_to_cluster: BTreeMap<u64, ClusterId>,
}

/// Collapse identical stack traces and cluster repetitive non-stack lines (ADR-0004).
pub fn collapse_events(
    events: &[LogEvent],
    noise_filter: &NoiseFilter,
    detail: DetailLevel,
) -> CollapseOutput {
    let mut suppressed_noise_lines = 0usize;
    let mut trace_acc: BTreeMap<String, TraceAccumulator> = BTreeMap::new();
    let mut template_acc: BTreeMap<String, TemplateAccumulator> = BTreeMap::new();
    let mut event_to_cluster: BTreeMap<u64, ClusterId> = BTreeMap::new();

    for event in events {
        if noise_filter.is_noise(event) {
            suppressed_noise_lines += 1;
            continue;
        }

        if let Some(st) = &event.stack_trace {
            let fp = compute_trace_fingerprint(st);
            let cluster_id = ClusterId(format!("tc-{fp}"));
            event_to_cluster.insert(event.id, cluster_id.clone());

            let entry = trace_acc
                .entry(fp.clone())
                .or_insert_with(|| TraceAccumulator::new(cluster_id, fp, st, event.severity));
            entry.record(event);
        } else {
            let normalized = normalize_volatile(&event.message);
            let fp = short_hash(&format!("{}|{}", event.severity.as_str(), normalized));
            let cluster_id = ClusterId(format!("tpl-{fp}"));
            event_to_cluster.insert(event.id, cluster_id.clone());

            let entry = template_acc
                .entry(fp)
                .or_insert_with(|| TemplateAccumulator::new(cluster_id, normalized, event));
            entry.record(event);
        }
    }

    let max_inline_frames = detail.max_inline_frames();
    let include_dep_frames = detail.include_dep_frames();
    let mut trace_clusters: Vec<TraceCluster> = trace_acc
        .into_values()
        .map(|acc| acc.finish(max_inline_frames, include_dep_frames))
        .collect();
    trace_clusters.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });

    let mut template_clusters: Vec<TemplateCluster> = template_acc
        .into_values()
        .map(TemplateAccumulator::finish)
        .collect();
    template_clusters.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });

    CollapseOutput {
        suppressed_noise_lines,
        trace_clusters,
        template_clusters,
        event_to_cluster,
    }
}

/// Tag collapsed clusters as `[NOVEL]`, `[SPIKE]`, or `[STEADY]` relative to the observed window
/// and re-rank so novel/spike clusters surface ahead of steady background distractors.
pub fn classify_temporal_patterns(
    events: &[LogEvent],
    anomalies: &[AnomalyWindow],
    trace_clusters: &mut [TraceCluster],
    template_clusters: &mut [TemplateCluster],
) {
    let min_ts = events.iter().filter_map(|e| e.timestamp).min();
    let max_ts = events.iter().filter_map(|e| e.timestamp).max();
    let (Some(min_ts), Some(max_ts)) = (min_ts, max_ts) else {
        return;
    };
    let span_secs = (max_ts - min_ts).num_seconds();
    if span_secs < 30 {
        return;
    }
    let midpoint = min_ts + chrono::TimeDelta::seconds(span_secs / 2);

    let classify = |first: Option<DateTime<Utc>>, last: Option<DateTime<Utc>>| -> TemporalPattern {
        let (Some(first), Some(last)) = (first, last) else {
            return TemporalPattern::Unknown;
        };
        if first >= midpoint {
            return TemporalPattern::Novel;
        }
        let cluster_span = (last - first).num_seconds().max(0);
        let pad = chrono::TimeDelta::seconds(15);
        let overlaps_anomaly = anomalies
            .iter()
            .any(|a| first <= a.end + pad && last >= a.start - pad);
        if overlaps_anomaly && cluster_span <= (span_secs / 4).max(30) {
            return TemporalPattern::Spike;
        }
        if cluster_span >= (span_secs * 2) / 5 {
            return TemporalPattern::Steady;
        }
        TemporalPattern::Unknown
    };

    for tc in trace_clusters.iter_mut() {
        tc.temporal_pattern = classify(tc.first_seen, tc.last_seen);
    }
    for tpl in template_clusters.iter_mut() {
        tpl.temporal_pattern = classify(tpl.first_seen, tpl.last_seen);
    }

    let pattern_rank = |p: TemporalPattern| -> u8 {
        match p {
            TemporalPattern::Novel => 3,
            TemporalPattern::Spike => 2,
            TemporalPattern::Unknown => 1,
            TemporalPattern::Steady => 0,
        }
    };

    trace_clusters.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| pattern_rank(b.temporal_pattern).cmp(&pattern_rank(a.temporal_pattern)))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });
    template_clusters.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| pattern_rank(b.temporal_pattern).cmp(&pattern_rank(a.temporal_pattern)))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.cluster_id.cmp(&b.cluster_id))
    });
}

fn compute_trace_fingerprint(st: &hiss_domain::StackTrace) -> String {
    let mut key = String::new();
    key.push_str(&st.dialect);
    key.push('|');
    key.push_str(&normalize_volatile(&st.headline));

    let app_frames: Vec<&StackFrame> = st
        .frames
        .iter()
        .filter(|f| f.origin == FrameOrigin::Application)
        .take(5)
        .collect();
    let frames_for_fp: Vec<&StackFrame> = if app_frames.is_empty() {
        st.frames.iter().take(5).collect()
    } else {
        app_frames
    };

    for frame in frames_for_fp {
        key.push('|');
        key.push_str(&frame.function);
        if let Some(file) = &frame.file {
            key.push('@');
            key.push_str(file);
        }
    }
    if st.frames.is_empty() {
        for cause in st.caused_by.iter().take(3) {
            key.push('|');
            key.push_str(&normalize_volatile(cause));
        }
    }
    short_hash(&key)
}

fn select_pruned_frames(
    frames: &[StackFrame],
    max_frames: usize,
    include_dep_frames: bool,
) -> Vec<StackFrame> {
    let mut selected: Vec<StackFrame> = frames
        .iter()
        .filter(|f| f.origin == FrameOrigin::Application)
        .take(max_frames)
        .cloned()
        .collect();
    if (include_dep_frames || selected.is_empty()) && selected.len() < max_frames {
        let remaining = max_frames - selected.len();
        selected.extend(
            frames
                .iter()
                .filter(|f| f.origin == FrameOrigin::Dependency)
                .take(remaining)
                .cloned(),
        );
    }
    if selected.is_empty() {
        selected.extend(frames.iter().take(max_frames).cloned());
    }
    selected
}

fn short_hash(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(12);
    for byte in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn update_bounds(
    first: &mut Option<DateTime<Utc>>,
    last: &mut Option<DateTime<Utc>>,
    ts: Option<DateTime<Utc>>,
) {
    let Some(ts) = ts else { return };
    *first = Some(match *first {
        Some(prev) => prev.min(ts),
        None => ts,
    });
    *last = Some(match *last {
        Some(prev) => prev.max(ts),
        None => ts,
    });
}

struct TraceAccumulator {
    cluster_id: ClusterId,
    fingerprint: String,
    dialect: String,
    severity: Severity,
    headline: String,
    caused_by: Vec<String>,
    count: usize,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    sources: BTreeSet<LogSourceId>,
    trace_ids: BTreeSet<String>,
    full_frames: Vec<StackFrame>,
    field_values: BTreeMap<String, BTreeSet<String>>,
    sample_event_ids: Vec<u64>,
}

impl TraceAccumulator {
    fn new(
        cluster_id: ClusterId,
        fingerprint: String,
        st: &hiss_domain::StackTrace,
        severity: Severity,
    ) -> Self {
        Self {
            cluster_id,
            fingerprint,
            dialect: st.dialect.clone(),
            severity,
            headline: st.headline.clone(),
            caused_by: st.caused_by.clone(),
            count: 0,
            first_seen: None,
            last_seen: None,
            sources: BTreeSet::new(),
            trace_ids: BTreeSet::new(),
            full_frames: st.frames.clone(),
            field_values: BTreeMap::new(),
            sample_event_ids: Vec::new(),
        }
    }

    fn record(&mut self, event: &LogEvent) {
        self.count += 1;
        if event.severity > self.severity {
            self.severity = event.severity;
        }
        update_bounds(&mut self.first_seen, &mut self.last_seen, event.timestamp);
        self.sources.insert(event.source.clone());
        if let Some(tid) = &event.trace_id
            && self.trace_ids.len() < 5
        {
            self.trace_ids.insert(tid.clone());
        }
        if self.sample_event_ids.len() < 5 {
            self.sample_event_ids.push(event.id);
        }
        for (k, v) in &event.fields {
            if v.is_empty() || v.len() > 80 {
                continue;
            }
            let set = self.field_values.entry(k.clone()).or_default();
            if set.len() < 6 {
                set.insert(v.clone());
            }
        }
    }

    fn finish(self, max_inline_frames: usize, include_dep_frames: bool) -> TraceCluster {
        let variable_diffs = self
            .field_values
            .into_iter()
            .filter(|(_, vals)| vals.len() > 1)
            .map(|(k, vals)| (k, vals.into_iter().collect()))
            .collect();
        let pruned_frames =
            select_pruned_frames(&self.full_frames, max_inline_frames, include_dep_frames);
        TraceCluster {
            cluster_id: self.cluster_id,
            fingerprint: self.fingerprint,
            dialect: self.dialect,
            severity: self.severity,
            temporal_pattern: TemporalPattern::Unknown,
            headline: self.headline,
            caused_by: self.caused_by,
            count: self.count,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            affected_sources: self.sources.into_iter().collect(),
            sample_trace_ids: self.trace_ids.into_iter().collect(),
            pruned_frames,
            full_frames: self.full_frames,
            variable_diffs,
            sample_event_ids: self.sample_event_ids,
        }
    }
}

struct TemplateAccumulator {
    cluster_id: ClusterId,
    template: String,
    severity: Severity,
    count: usize,
    first_seen: Option<DateTime<Utc>>,
    last_seen: Option<DateTime<Utc>>,
    sources: BTreeSet<LogSourceId>,
    sample_message: String,
    trace_ids: BTreeSet<String>,
    sample_event_ids: Vec<u64>,
}

impl TemplateAccumulator {
    fn new(cluster_id: ClusterId, template: String, first_event: &LogEvent) -> Self {
        Self {
            cluster_id,
            template,
            severity: first_event.severity,
            count: 0,
            first_seen: None,
            last_seen: None,
            sources: BTreeSet::new(),
            sample_message: first_event.message.clone(),
            trace_ids: BTreeSet::new(),
            sample_event_ids: Vec::new(),
        }
    }

    fn record(&mut self, event: &LogEvent) {
        self.count += 1;
        update_bounds(&mut self.first_seen, &mut self.last_seen, event.timestamp);
        self.sources.insert(event.source.clone());
        if let Some(tid) = &event.trace_id
            && self.trace_ids.len() < 5
        {
            self.trace_ids.insert(tid.clone());
        }
        if self.sample_event_ids.len() < 5 {
            self.sample_event_ids.push(event.id);
        }
    }

    fn finish(self) -> TemplateCluster {
        TemplateCluster {
            cluster_id: self.cluster_id,
            template: self.template,
            severity: self.severity,
            temporal_pattern: TemporalPattern::Unknown,
            count: self.count,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            affected_sources: self.sources.into_iter().collect(),
            sample_message: self.sample_message,
            sample_trace_ids: self.trace_ids.into_iter().collect(),
            sample_event_ids: self.sample_event_ids,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{DialectRegistry, LogParser};
    use crate::redact::DefaultSecretRedactor;
    use hiss_domain::{RawLogLine, StreamKind, TraceConfig};
    use std::sync::Arc;

    #[test]
    fn collapses_identical_stack_traces_and_suppresses_healthchecks() {
        let parser = LogParser::new(
            Arc::new(DialectRegistry::with_defaults()),
            Arc::new(DefaultSecretRedactor::default()),
            &TraceConfig::default(),
        )
        .unwrap();
        let src = LogSourceId::docker("api").unwrap();

        let mut raw = Vec::new();
        for n in 0..3 {
            raw.push(RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: "GET /healthz 200 OK".to_owned(),
                metadata: BTreeMap::new(),
            });
            for line in [
                format!("thread 'worker-{n}' panicked at crates/api/src/pay.rs:12:9:"),
                format!("order 550e8400-e29b-41d4-a716-44665544000{n} not found"),
                "stack backtrace:".to_owned(),
                "   0: api::pay::charge".to_owned(),
                "             at ./crates/api/src/pay.rs:12:9".to_owned(),
            ] {
                raw.push(RawLogLine {
                    source: src.clone(),
                    stream: StreamKind::Stderr,
                    timestamp: None,
                    raw: line,
                    metadata: BTreeMap::new(),
                });
            }
        }

        let events = parser.parse_lines(&raw);
        let noise = NoiseFilter::from_config(&NoiseConfig::default()).unwrap();
        let out = collapse_events(&events, &noise, DetailLevel::Balanced);

        assert_eq!(out.suppressed_noise_lines, 3);
        assert_eq!(out.trace_clusters.len(), 1);
        assert_eq!(out.trace_clusters[0].count, 3);
        assert_eq!(out.trace_clusters[0].pruned_frames.len(), 1);
    }

    #[test]
    fn collapses_identical_python_js_and_go_traces_with_volatile_differences() {
        let parser = LogParser::new(
            Arc::new(DialectRegistry::with_defaults()),
            Arc::new(DefaultSecretRedactor::default()),
            &TraceConfig::default(),
        )
        .unwrap();
        let py_src = LogSourceId::docker("py-api").unwrap();
        let js_src = LogSourceId::docker("node-web").unwrap();
        let go_src = LogSourceId::docker("go-pay").unwrap();

        let mut raw = Vec::new();
        for n in 0..3 {
            // Python traceback with volatile order ID
            for line in [
                "Traceback (most recent call last):".to_owned(),
                r#"  File "/usr/local/lib/python3.12/site-packages/uvicorn/main.py", line 10, in run"#.to_owned(),
                "    app()".to_owned(),
                r#"  File "/app/src/orders.py", line 42, in create_order"#.to_owned(),
                "    raise ValueError(f'bad order {id}')".to_owned(),
                format!("ValueError: bad order {n}"),
            ] {
                raw.push(RawLogLine {
                    source: py_src.clone(),
                    stream: StreamKind::Stderr,
                    timestamp: None,
                    raw: line,
                    metadata: BTreeMap::new(),
                });
            }

            // Node/TS V8 stack trace with volatile UUID
            for line in [
                format!("TypeError: failed for user 550e8400-e29b-41d4-a716-44665544000{n}"),
                "    at CheckoutService.pay (/app/dist/checkout.js:55:13)".to_owned(),
                "    at Layer.handle (/app/node_modules/express/lib/router/layer.js:95:5)"
                    .to_owned(),
                "    at processTicks (node:internal/process/task_queues:95:5)".to_owned(),
            ] {
                raw.push(RawLogLine {
                    source: js_src.clone(),
                    stream: StreamKind::Stderr,
                    timestamp: None,
                    raw: line,
                    metadata: BTreeMap::new(),
                });
            }

            // Go panic with different volatile pointer addresses & PC offsets
            for line in [
                "panic: runtime error: invalid memory address or nil pointer dereference"
                    .to_owned(),
                format!("[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x8a4b2{n}]"),
                String::new(),
                format!("goroutine {} [running]:", 10 + n),
                format!(
                    "github.com/acme/pay.(*Service).Charge(0xc0001a200{n}, {{0x123{n}, 0xc0000b401{n}}})"
                ),
                format!("\t/app/internal/pay/service.go:88 +0x14{n}"),
                "net/http.HandlerFunc.ServeHTTP(0xc000123400)".to_owned(),
                "\t/usr/local/go/src/net/http/server.go:2136 +0x29".to_owned(),
            ] {
                raw.push(RawLogLine {
                    source: go_src.clone(),
                    stream: StreamKind::Stderr,
                    timestamp: None,
                    raw: line,
                    metadata: BTreeMap::new(),
                });
            }
        }

        let events = parser.parse_lines(&raw);
        let noise = NoiseFilter::from_config(&NoiseConfig::default()).unwrap();
        let out = collapse_events(&events, &noise, DetailLevel::Compact);

        assert_eq!(out.trace_clusters.len(), 3);
        for tc in &out.trace_clusters {
            assert_eq!(tc.count, 3, "cluster {} should collapse 3x", tc.dialect);
            // Compact mode keeps only Application frames when present.
            assert_eq!(tc.pruned_frames.len(), 1, "dialect {}", tc.dialect);
            assert_eq!(tc.pruned_frames[0].origin, FrameOrigin::Application);
        }

        let dialects: BTreeSet<&str> = out
            .trace_clusters
            .iter()
            .map(|c| c.dialect.as_str())
            .collect();
        assert_eq!(dialects, BTreeSet::from(["python", "javascript", "go"]));
    }

    #[test]
    fn normalizes_inline_trace_ids_into_single_template_cluster() {
        let parser = LogParser::new(
            Arc::new(DialectRegistry::with_defaults()),
            Arc::new(DefaultSecretRedactor::default()),
            &TraceConfig::default(),
        )
        .unwrap();
        let src = LogSourceId::file("api.log").unwrap();
        let raw = vec![
            RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: "2026-12-28T10:00:00Z ERROR payment timed out trace_id=tr-aaa111222 correlation_id=corr-111".to_owned(),
                metadata: BTreeMap::new(),
            },
            RawLogLine {
                source: src,
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: "2026-12-28T10:00:01Z ERROR payment timed out trace_id=tr-bbb333444 correlation_id=corr-222".to_owned(),
                metadata: BTreeMap::new(),
            },
        ];

        let events = parser.parse_lines(&raw);
        let noise = NoiseFilter::from_config(&NoiseConfig::default()).unwrap();
        let out = collapse_events(&events, &noise, DetailLevel::Compact);

        assert_eq!(out.template_clusters.len(), 1);
        assert_eq!(out.template_clusters[0].count, 2);
        assert!(out.template_clusters[0].template.contains("trace_id=<ID>"));
        assert!(
            out.template_clusters[0]
                .template
                .contains("correlation_id=<ID>")
        );
    }
}
