use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};

use hiss_domain::{
    AnomalyId, AnomalyReason, AnomalyWindow, ClusterId, LogEvent, LogSourceId, Severity,
    SourceHealth, TraceCluster,
};

use crate::collapse::normalize_volatile;

/// Detect multi-signal anomaly windows across normalized events (ADR-0004):
/// 1. Rate bursts (median/MAD + burst ratio over adaptive time buckets)
/// 2. Novel high-severity error fingerprints appearing in the latter half of the window
/// 3. Lifecycle faults (`OOMKilled`, restarts, non-zero exit codes, Fatal/panic events)
pub fn detect_anomalies(
    events: &[LogEvent],
    trace_clusters: &[TraceCluster],
    event_to_cluster: &BTreeMap<u64, ClusterId>,
    health_by_source: &[(LogSourceId, SourceHealth)],
) -> Vec<AnomalyWindow> {
    let timestamped: Vec<&LogEvent> = events.iter().filter(|e| e.timestamp.is_some()).collect();
    let mut windows: Vec<AnomalyWindow> = Vec::new();

    if !timestamped.is_empty() {
        let min_ts = timestamped
            .iter()
            .filter_map(|e| e.timestamp)
            .min()
            .unwrap();
        let max_ts = timestamped
            .iter()
            .filter_map(|e| e.timestamp)
            .max()
            .unwrap();
        let span_secs = (max_ts - min_ts).num_seconds().max(1);
        let bucket_secs = if span_secs <= 600 {
            10i64
        } else if span_secs <= 3600 {
            30i64
        } else {
            60i64
        };

        let total_buckets = ((span_secs / bucket_secs) + 1) as usize;
        let mut buckets: BTreeMap<i64, BucketStats> = BTreeMap::new();
        for ev in &timestamped {
            let ts = ev.timestamp.unwrap();
            let idx = (ts - min_ts).num_seconds() / bucket_secs;
            let b = buckets.entry(idx).or_default();
            if ev.severity >= Severity::Error {
                b.error_count += 1;
            } else if ev.severity == Severity::Warn {
                b.warn_count += 1;
            }
            if ev.severity == Severity::Fatal {
                b.has_fatal = true;
            }
            if ev.severity >= Severity::Warn {
                b.sources.insert(ev.source.clone());
                if let Some(cid) = event_to_cluster.get(&ev.id) {
                    *b.cluster_hits.entry(cid.clone()).or_default() += 1;
                }
            }
        }

        // Compute baseline median & MAD of error+warn counts across all buckets in the span.
        let total_buckets_i64 = i64::try_from(total_buckets).unwrap_or(i64::MAX);
        let mut counts: Vec<f64> = (0..total_buckets_i64)
            .map(|idx| {
                buckets
                    .get(&idx)
                    .map_or(0.0, |b| (b.error_count + b.warn_count) as f64)
            })
            .collect();
        let baseline_median = median(&mut counts);
        let mut deviations: Vec<f64> = counts.iter().map(|c| (c - baseline_median).abs()).collect();
        let mad = median(&mut deviations);

        // Identify novel error clusters appearing in the second half of the time window.
        let midpoint = min_ts + TimeDelta::seconds(span_secs / 2);
        let novel_clusters: BTreeMap<i64, Vec<(ClusterId, String)>> = if total_buckets >= 4 {
            let mut map: BTreeMap<i64, Vec<(ClusterId, String)>> = BTreeMap::new();
            for tc in trace_clusters {
                if tc.severity >= Severity::Error
                    && let Some(first) = tc.first_seen
                    && first >= midpoint
                    && (tc.count >= 2 || tc.severity == Severity::Fatal)
                {
                    let idx = (first - min_ts).num_seconds() / bucket_secs;
                    map.entry(idx)
                        .or_default()
                        .push((tc.cluster_id.clone(), tc.headline.clone()));
                }
            }
            map
        } else {
            BTreeMap::new()
        };

        // Flag anomalous buckets and merge contiguous ranges.
        let mut flagged: Vec<(i64, Vec<AnomalyReason>)> = Vec::new();
        for (idx, b) in &buckets {
            let observed = b.error_count + b.warn_count;
            let mut reasons = Vec::new();

            let threshold = (baseline_median + 3.0 * mad.max(1.0))
                .max(baseline_median * 2.5)
                .max(3.0);
            if observed as f64 >= threshold && b.error_count >= 2 {
                let ratio = if baseline_median > 0.0 {
                    observed as f64 / baseline_median
                } else {
                    observed as f64
                };
                reasons.push(AnomalyReason::RateBurst {
                    observed_per_bucket: observed,
                    baseline_median,
                    ratio: (ratio * 10.0).round() / 10.0,
                });
            }

            if let Some(novels) = novel_clusters.get(idx) {
                for (cid, headline) in novels {
                    reasons.push(AnomalyReason::NovelErrorFingerprint {
                        cluster_id: cid.clone(),
                        headline: headline.clone(),
                    });
                }
            }

            if b.has_fatal {
                for src in &b.sources {
                    reasons.push(AnomalyReason::LifecycleFault {
                        source: src.clone(),
                        detail: "fatal error or panic observed".to_owned(),
                    });
                }
            }

            if !reasons.is_empty() {
                flagged.push((*idx, reasons));
            }
        }

        // Merge adjacent flagged buckets into AnomalyWindows.
        let mut merged: Vec<MergedRange> = Vec::new();
        for (idx, reasons) in flagged {
            let stats = &buckets[&idx];
            if let Some(last) = merged.last_mut()
                && idx <= last.end_idx + 1
            {
                last.end_idx = idx;
                last.merge(idx, stats, reasons);
                continue;
            }
            merged.push(MergedRange::new(idx, stats, reasons));
        }

        // Precompute template frequencies across the full window so precursor selection
        // prioritizes rare triggers (e.g. config reload, DDL lock) over steady background warnings.
        let mut global_warn_counts: BTreeMap<(LogSourceId, String), usize> = BTreeMap::new();
        for ev in &timestamped {
            if ev.severity >= Severity::Warn {
                let key = (ev.source.clone(), normalize_volatile(&ev.message));
                *global_warn_counts.entry(key).or_default() += 1;
            }
        }

        for (n, range) in merged.into_iter().enumerate() {
            let start = min_ts + TimeDelta::seconds(range.start_idx * bucket_secs);
            let end = min_ts + TimeDelta::seconds((range.end_idx + 1) * bucket_secs);
            let peak = min_ts + TimeDelta::seconds(range.peak_idx * bucket_secs);
            let mut top_clusters: Vec<(ClusterId, usize)> =
                range.cluster_hits.into_iter().collect();
            top_clusters.sort_by_key(|a| std::cmp::Reverse(a.1));
            let representative_trace_ids =
                select_representative_traces(&timestamped, start, end, 2);
            let precursor_events =
                select_precursor_events(&timestamped, &global_warn_counts, start, 2);
            windows.push(AnomalyWindow {
                anomaly_id: AnomalyId(format!("anom-{:03}", n + 1)),
                start,
                end,
                peak_timestamp: peak,
                error_count: range.error_count,
                warn_count: range.warn_count,
                reasons: range.reasons,
                affected_sources: range.sources.into_iter().collect(),
                top_cluster_ids: top_clusters.into_iter().take(5).map(|(id, _)| id).collect(),
                representative_trace_ids,
                precursor_events,
            });
        }
    }

    // Attach adapter-reported lifecycle faults (OOMKilled, restarts, non-zero exits).
    let now = timestamped
        .iter()
        .filter_map(|e| e.timestamp)
        .max()
        .unwrap_or_else(Utc::now);
    let mut lifecycle_reasons = Vec::new();
    let mut lifecycle_sources = BTreeSet::new();
    for (src, health) in health_by_source {
        if health.has_lifecycle_fault() {
            let mut details = Vec::new();
            if health.oom_killed {
                details.push("OOMKilled".to_owned());
            }
            if health.restart_count > 0 {
                details.push(format!("restarts={}", health.restart_count));
            }
            if let Some(code) = health.exit_code
                && code != 0
            {
                details.push(format!("exit_code={code}"));
            }
            if let Some(summary) = &health.fault_summary {
                details.push(summary.clone());
            }
            lifecycle_sources.insert(src.clone());
            lifecycle_reasons.push(AnomalyReason::LifecycleFault {
                source: src.clone(),
                detail: details.join(", "),
            });
        }
    }

    if !lifecycle_reasons.is_empty() {
        let next_num = windows.len() + 1;
        windows.push(AnomalyWindow {
            anomaly_id: AnomalyId(format!("anom-{next_num:03}")),
            start: now - TimeDelta::seconds(60),
            end: now,
            peak_timestamp: now,
            error_count: 0,
            warn_count: 0,
            reasons: lifecycle_reasons,
            affected_sources: lifecycle_sources.into_iter().collect(),
            top_cluster_ids: Vec::new(),
            representative_trace_ids: Vec::new(),
            precursor_events: Vec::new(),
        });
    }

    windows
}

/// Pick the top `limit` trace IDs active inside `start..end` (±5s), prioritizing traces that
/// span the most distinct sources and include errors/fatals.
fn select_representative_traces(
    timestamped: &[&LogEvent],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    limit: usize,
) -> Vec<String> {
    let pad = TimeDelta::seconds(5);
    let win_start = start - pad;
    let win_end = end + pad;

    let mut stats: BTreeMap<String, (BTreeSet<LogSourceId>, bool, usize)> = BTreeMap::new();
    for ev in timestamped {
        let Some(ts) = ev.timestamp else { continue };
        if ts < win_start || ts > win_end {
            continue;
        }
        let Some(tid) = &ev.trace_id else { continue };
        let entry = stats
            .entry(tid.clone())
            .or_insert_with(|| (BTreeSet::new(), false, 0));
        entry.0.insert(ev.source.clone());
        if ev.severity >= Severity::Error {
            entry.1 = true;
        }
        entry.2 += 1;
    }

    let mut ranked: Vec<(String, usize, bool, usize)> = stats
        .into_iter()
        .filter(|(_, (srcs, has_err, count))| *has_err || srcs.len() >= 2 || *count >= 2)
        .map(|(tid, (srcs, has_err, count))| (tid, srcs.len(), has_err, count))
        .collect();
    ranked.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked
        .into_iter()
        .take(limit)
        .map(|(tid, ..)| tid)
        .collect()
}

/// Select up to `limit` rare `WARN+` precursor events in the 15s immediately preceding `start`
/// (e.g. config hot-reloads, DDL locks) so root triggers appear directly in `triage_logs`.
fn select_precursor_events(
    timestamped: &[&LogEvent],
    global_warn_counts: &BTreeMap<(LogSourceId, String), usize>,
    start: DateTime<Utc>,
    limit: usize,
) -> Vec<LogEvent> {
    let win_start = start - TimeDelta::seconds(15);
    let mut candidates: Vec<&LogEvent> = timestamped
        .iter()
        .copied()
        .filter(|ev| {
            ev.severity >= Severity::Warn
                && ev.timestamp.is_some_and(|ts| ts >= win_start && ts < start)
        })
        .collect();
    candidates.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));

    let mut seen: BTreeSet<(LogSourceId, String)> = BTreeSet::new();
    let mut picked = Vec::new();
    for ev in candidates {
        let key = (ev.source.clone(), normalize_volatile(&ev.message));
        let freq = global_warn_counts.get(&key).copied().unwrap_or(1);
        // Skip steady background warnings that repeat throughout the entire log window.
        if freq > 4 {
            continue;
        }
        if seen.insert(key) {
            picked.push(ev.clone());
            if picked.len() >= limit {
                break;
            }
        }
    }
    picked
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        f64::midpoint(values[mid - 1], values[mid])
    }
}

#[derive(Default)]
struct BucketStats {
    error_count: usize,
    warn_count: usize,
    has_fatal: bool,
    sources: BTreeSet<LogSourceId>,
    cluster_hits: BTreeMap<ClusterId, usize>,
}

struct MergedRange {
    start_idx: i64,
    end_idx: i64,
    peak_idx: i64,
    peak_count: usize,
    error_count: usize,
    warn_count: usize,
    reasons: Vec<AnomalyReason>,
    sources: BTreeSet<LogSourceId>,
    cluster_hits: BTreeMap<ClusterId, usize>,
}

impl MergedRange {
    fn new(idx: i64, stats: &BucketStats, reasons: Vec<AnomalyReason>) -> Self {
        let mut range = Self {
            start_idx: idx,
            end_idx: idx,
            peak_idx: idx,
            peak_count: 0,
            error_count: 0,
            warn_count: 0,
            reasons: Vec::new(),
            sources: BTreeSet::new(),
            cluster_hits: BTreeMap::new(),
        };
        range.merge(idx, stats, reasons);
        range
    }

    fn merge(&mut self, idx: i64, stats: &BucketStats, reasons: Vec<AnomalyReason>) {
        let total = stats.error_count + stats.warn_count;
        if total >= self.peak_count {
            self.peak_count = total;
            self.peak_idx = idx;
        }
        self.error_count += stats.error_count;
        self.warn_count += stats.warn_count;
        for src in &stats.sources {
            self.sources.insert(src.clone());
        }
        for (cid, hits) in &stats.cluster_hits {
            *self.cluster_hits.entry(cid.clone()).or_default() += hits;
        }
        for r in reasons {
            if !self.reasons.contains(&r) {
                self.reasons.push(r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::DateTime;
    use hiss_domain::StreamKind;

    #[test]
    fn detects_error_rate_burst_over_quiet_baseline() {
        let base = DateTime::parse_from_rfc3339("2026-12-27T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let src = LogSourceId::docker("api").unwrap();
        let mut events = Vec::new();
        let mut id = 1u64;

        // 8 quiet buckets (info only)
        for sec in (0..80).step_by(10) {
            events.push(LogEvent {
                id,
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(base + TimeDelta::seconds(sec)),
                severity: Severity::Info,
                message: "ok".to_owned(),
                fields: BTreeMap::new(),
                trace_id: None,
                span_id: None,
                stack_trace: None,
                raw: "ok".to_owned(),
            });
            id += 1;
        }

        // Sudden burst of 6 errors in bucket 8
        for offset in 0..6 {
            events.push(LogEvent {
                id,
                source: src.clone(),
                stream: StreamKind::Stderr,
                timestamp: Some(base + TimeDelta::seconds(80 + offset)),
                severity: Severity::Error,
                message: "db connection lost".to_owned(),
                fields: BTreeMap::new(),
                trace_id: None,
                span_id: None,
                stack_trace: None,
                raw: "db connection lost".to_owned(),
            });
            id += 1;
        }

        let anomalies = detect_anomalies(&events, &[], &BTreeMap::new(), &[]);
        assert_eq!(anomalies.len(), 1);
        assert_eq!(anomalies[0].error_count, 6);
        assert!(matches!(
            anomalies[0].reasons[0],
            AnomalyReason::RateBurst { .. }
        ));
    }
}
