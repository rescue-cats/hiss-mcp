use std::collections::BTreeSet;

use chrono::TimeDelta;

use hiss_domain::{LogEvent, LogSourceId, TraceTimeline};

/// Stitch all events belonging to a `trace_id` / `request_id` / `correlation_id` chronologically
/// across all queried sources, optionally including bounded surrounding context (ADR-0004).
pub fn slice_by_trace(
    events: &[LogEvent],
    sources_searched: Vec<LogSourceId>,
    trace_id: &str,
    context_secs: u64,
) -> TraceTimeline {
    let needle = trace_id.trim().to_ascii_lowercase();
    let mut matched: Vec<LogEvent> = events
        .iter()
        .filter(|ev| matches_trace(ev, &needle))
        .cloned()
        .collect();

    matched.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));

    let first_seen = matched.iter().filter_map(|e| e.timestamp).min();
    let last_seen = matched.iter().filter_map(|e| e.timestamp).max();
    let duration_ms = match (first_seen, last_seen) {
        (Some(start), Some(end)) => Some((end - start).num_milliseconds()),
        _ => None,
    };

    let mut context_events = Vec::new();
    if context_secs > 0
        && let (Some(start), Some(end)) = (first_seen, last_seen)
    {
        let matched_ids: BTreeSet<u64> = matched.iter().map(|e| e.id).collect();
        let affected_sources: BTreeSet<&LogSourceId> = matched.iter().map(|e| &e.source).collect();
        let pad = TimeDelta::seconds(i64::try_from(context_secs).unwrap_or(i64::MAX));
        let win_start = start - pad;
        let win_end = end + pad;

        context_events = events
            .iter()
            .filter(|ev| {
                !matched_ids.contains(&ev.id)
                    && affected_sources.contains(&ev.source)
                    && ev
                        .timestamp
                        .is_some_and(|ts| ts >= win_start && ts <= win_end)
            })
            .cloned()
            .collect();
        context_events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp).then_with(|| a.id.cmp(&b.id)));
        // Cap context events so surrounding noise never overwhelms the trace itself.
        context_events.truncate(40);
    }

    TraceTimeline {
        trace_id: trace_id.to_owned(),
        sources_searched,
        warnings: Vec::new(),
        matched_events: matched,
        context_events,
        first_seen,
        last_seen,
        duration_ms,
    }
}

fn matches_trace(ev: &LogEvent, needle_lower: &str) -> bool {
    if let Some(tid) = &ev.trace_id
        && tid.to_ascii_lowercase().contains(needle_lower)
    {
        return true;
    }
    if let Some(sid) = &ev.span_id
        && sid.to_ascii_lowercase().contains(needle_lower)
    {
        return true;
    }
    if ev
        .fields
        .values()
        .any(|v| v.to_ascii_lowercase().contains(needle_lower))
    {
        return true;
    }
    ev.message.to_ascii_lowercase().contains(needle_lower)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, Utc};
    use hiss_domain::{Severity, StreamKind};
    use std::collections::BTreeMap;

    #[test]
    fn stitches_trace_across_multiple_sources_chronologically() {
        let t0 = DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let api = LogSourceId::docker("api").unwrap();
        let worker = LogSourceId::docker("worker").unwrap();

        let events = vec![
            LogEvent {
                id: 2,
                source: worker.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(t0 + TimeDelta::milliseconds(250)),
                severity: Severity::Error,
                message: "payment failed".to_owned(),
                fields: BTreeMap::new(),
                trace_id: Some("tr-xyz999".to_owned()),
                span_id: None,
                stack_trace: None,
                raw: "payment failed".to_owned(),
            },
            LogEvent {
                id: 1,
                source: api.clone(),
                stream: StreamKind::Stdout,
                timestamp: Some(t0),
                severity: Severity::Info,
                message: "received checkout".to_owned(),
                fields: BTreeMap::new(),
                trace_id: Some("tr-xyz999".to_owned()),
                span_id: None,
                stack_trace: None,
                raw: "received checkout".to_owned(),
            },
        ];

        let timeline = slice_by_trace(&events, vec![api.clone(), worker.clone()], "tr-xyz999", 5);
        assert_eq!(timeline.matched_events.len(), 2);
        assert_eq!(timeline.matched_events[0].source, api);
        assert_eq!(timeline.matched_events[1].source, worker);
        assert_eq!(timeline.duration_ms, Some(250));
    }
}
