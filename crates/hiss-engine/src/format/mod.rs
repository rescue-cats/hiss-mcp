use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::Serialize;

use hiss_domain::{
    AnomalyReason, AnomalySlice, ClusterInspection, DetailLevel, OutputFormat, SearchReport,
    Severity, SourceDescriptor, StackFrame, TemplateCluster, TokenBudget, TraceCluster,
    TraceTimeline, TriageReport, WatchStatus, estimate_tokens,
};

pub fn render_sources(sources: &[SourceDescriptor], budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(sources, budget, "list_sources");
    }
    if sources.is_empty() {
        return "No log sources discovered (check container runtime socket, workspace files, or hiss.toml)."
            .to_owned();
    }

    let mut out = format!("# Log Sources ({})\n", sources.len());
    let mut omitted = 0usize;
    for src in sources {
        let mut line = format!("- `{}` [{}]", src.id, src.health.status);
        if let Some(group) = &src.group {
            let _ = write!(&mut line, " group={group}");
        }
        if src.health.oom_killed {
            line.push_str(" OOMKilled");
        }
        if src.health.restart_count > 0 {
            let _ = write!(&mut line, " restarts={}", src.health.restart_count);
        }
        if let Some(code) = src.health.exit_code
            && code != 0
        {
            let _ = write!(&mut line, " exit={code}");
        }
        if let Some(fault) = &src.health.fault_summary {
            let _ = write!(&mut line, " fault=\"{fault}\"");
        }
        line.push('\n');

        if out.len() + line.len() > budget.max_chars().saturating_sub(140) {
            omitted += 1;
            continue;
        }
        out.push_str(&line);
    }

    if omitted > 0 {
        let _ = writeln!(
            &mut out,
            "\n... [truncated to ~{} tokens; {omitted} source(s) omitted; pass max_tokens={} to view more]",
            budget.max_tokens,
            budget.max_tokens * 2
        );
    }
    out
}

pub fn render_triage(report: &TriageReport, budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(report, budget, "triage_logs");
    }

    let mut out = String::new();
    let sources_list: Vec<String> = report.sources.iter().map(ToString::to_string).collect();
    let _ = writeln!(
        &mut out,
        "# Triage Snapshot `{}`\nsources: {}",
        report.snapshot_id,
        sources_list.join(", "),
    );
    if report.scope_note.is_some() || report.omitted_sources > 0 {
        let scope = report.scope_note.as_deref().unwrap_or("auto");
        if report.omitted_sources > 0 {
            let _ = writeln!(
                &mut out,
                "scope: {scope} (+{} other source(s) omitted; pass sources=[...] or call list_sources)",
                report.omitted_sources
            );
        } else {
            let _ = writeln!(&mut out, "scope: {scope}");
        }
    }
    let _ = writeln!(
        &mut out,
        "raw_lines: {} | events: {} | noise_suppressed: {} | truncated_input: {}\nseverity: fatal={} error={} warn={} info={} debug={} trace={}",
        report.total_raw_lines,
        report.total_events,
        report.suppressed_noise_lines,
        report.truncated_input,
        report.severity_counts.fatal,
        report.severity_counts.error,
        report.severity_counts.warn,
        report.severity_counts.info,
        report.severity_counts.debug,
        report.severity_counts.trace,
    );

    if !report.warnings.is_empty() {
        let max_warn = if budget.detail == DetailLevel::Verbose {
            report.warnings.len()
        } else {
            3
        };
        for w in report.warnings.iter().take(max_warn) {
            let _ = writeln!(&mut out, "warning: {w}");
        }
        if report.warnings.len() > max_warn {
            let _ = writeln!(
                &mut out,
                "warning: (+{} more warning(s); pass detail=\"verbose\" to view)",
                report.warnings.len() - max_warn
            );
        }
    }

    if !report.health_alerts.is_empty() {
        out.push_str("\n## Lifecycle Alerts\n");
        for alert in &report.health_alerts {
            let _ = writeln!(&mut out, "- {alert}");
        }
    }

    if !report.anomalies.is_empty() {
        out.push_str("\n## Anomaly Windows\n");
        for anom in &report.anomalies {
            let reasons: Vec<String> = anom.reasons.iter().map(format_anomaly_reason).collect();
            let clusters: Vec<String> = anom
                .top_cluster_ids
                .iter()
                .map(ToString::to_string)
                .collect();
            let _ = writeln!(
                &mut out,
                "- `{}` {}..{} (peak {}, err={}, warn={}) | {}{}{}",
                anom.anomaly_id,
                fmt_ts(anom.start),
                fmt_ts(anom.end),
                fmt_ts(anom.peak_timestamp),
                anom.error_count,
                anom.warn_count,
                reasons.join("; "),
                if clusters.is_empty() {
                    String::new()
                } else {
                    format!(" | clusters: {}", clusters.join(", "))
                },
                if anom.representative_trace_ids.is_empty() {
                    String::new()
                } else {
                    format!(" | traces: {}", anom.representative_trace_ids.join(", "))
                }
            );
            for pre in &anom.precursor_events {
                let _ = writeln!(&mut out, "  precursor: {}", format_event_line(pre));
            }
        }
    }

    let soft_limit = budget.max_chars().saturating_sub(240);
    let mut omitted_traces = 0usize;
    let mut omitted_templates = 0usize;

    if !report.trace_clusters.is_empty() {
        out.push_str("\n## Collapsed Stack Traces\n");
        let max_show = budget.detail.max_trace_clusters();
        for (idx, cluster) in report.trace_clusters.iter().enumerate() {
            if idx >= max_show {
                omitted_traces += 1;
                continue;
            }
            let block = format_trace_cluster(cluster, budget.detail.max_inline_frames());
            if out.len() + block.len() > soft_limit && idx > 0 {
                omitted_traces += 1;
                continue;
            }
            out.push_str(&block);
        }
    }

    let has_warn_plus = !report.trace_clusters.is_empty()
        || report
            .template_clusters
            .iter()
            .any(|t| t.severity >= Severity::Warn);
    let visible_templates: Vec<&TemplateCluster> = report
        .template_clusters
        .iter()
        .filter(|t| {
            budget.detail == DetailLevel::Verbose || !has_warn_plus || t.severity >= Severity::Warn
        })
        .collect();
    let hidden_info_templates = report.template_clusters.len() - visible_templates.len();

    if !visible_templates.is_empty() {
        out.push_str("\n## Top Log Templates\n");
        let max_show = budget.detail.max_template_clusters();
        for (idx, tpl) in visible_templates.iter().enumerate() {
            if idx >= max_show {
                omitted_templates += 1;
                continue;
            }
            let block = format_template_cluster(tpl);
            if out.len() + block.len() > soft_limit && idx > 0 {
                omitted_templates += 1;
                continue;
            }
            out.push_str(&block);
        }
        if hidden_info_templates > 0 {
            let _ = writeln!(
                &mut out,
                "  (+{hidden_info_templates} routine info/debug template(s) hidden; pass detail=\"verbose\" to view)"
            );
        }
    }

    if omitted_traces > 0 || omitted_templates > 0 {
        let est = estimate_tokens(&out);
        let _ = writeln!(
            &mut out,
            "\n... [budget ~{} tokens (est {est}); omitted {omitted_traces} trace cluster(s), {omitted_templates} template(s). Use inspect_cluster(snapshot_id=\"{}\", cluster_id=...) or pass detail=\"verbose\" / max_tokens={}]",
            budget.max_tokens,
            report.snapshot_id,
            budget.max_tokens * 2
        );
    }

    enforce_char_cap(out, budget, "triage_logs")
}

pub fn render_cluster_inspection(insp: &ClusterInspection, budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(insp, budget, "inspect_cluster");
    }

    let mut out = format!(
        "# Cluster `{}` (snapshot `{}`)\n",
        insp.cluster_id, insp.snapshot_id
    );

    if let Some(tc) = &insp.trace_cluster {
        let _ = writeln!(
            &mut out,
            "severity: {} | count: {} | dialect: {} | span: {}..{}\nheadline: {}",
            tc.severity,
            tc.count,
            tc.dialect,
            fmt_opt_ts(tc.first_seen),
            fmt_opt_ts(tc.last_seen),
            tc.headline
        );
        if !tc.caused_by.is_empty() {
            out.push_str("caused_by:\n");
            for c in &tc.caused_by {
                let _ = writeln!(&mut out, "  - {c}");
            }
        }
        if !tc.sample_trace_ids.is_empty() {
            let _ = writeln!(&mut out, "trace_ids: {}", tc.sample_trace_ids.join(", "));
        }
        if !tc.variable_diffs.is_empty() {
            out.push_str("variable_diffs:\n");
            for (k, vals) in &tc.variable_diffs {
                let _ = writeln!(&mut out, "  - {k}: [{}]", vals.join(", "));
            }
        }
        if !tc.full_frames.is_empty() {
            out.push_str("\n## Full Stack Frames\n");
            for f in &tc.full_frames {
                let _ = writeln!(&mut out, "  {}", format_frame(f));
            }
        }
    } else if let Some(tpl) = &insp.template_cluster {
        let _ = writeln!(
            &mut out,
            "severity: {} | count: {} | span: {}..{}\ntemplate: {}\nsample: {}",
            tpl.severity,
            tpl.count,
            fmt_opt_ts(tpl.first_seen),
            fmt_opt_ts(tpl.last_seen),
            tpl.template,
            tpl.sample_message
        );
        if !tpl.sample_trace_ids.is_empty() {
            let _ = writeln!(&mut out, "trace_ids: {}", tpl.sample_trace_ids.join(", "));
        }
    }

    if !insp.context_before.is_empty() {
        out.push_str("\n## Context Before First Occurrence\n");
        for ev in &insp.context_before {
            let _ = writeln!(&mut out, "  {}", format_event_line(ev));
        }
    }
    if !insp.sample_events.is_empty() {
        out.push_str("\n## Sample Occurrences\n");
        for ev in &insp.sample_events {
            let _ = writeln!(&mut out, "  {}", format_event_line(ev));
        }
    }
    if !insp.context_after.is_empty() {
        out.push_str("\n## Context After First Occurrence\n");
        for ev in &insp.context_after {
            let _ = writeln!(&mut out, "  {}", format_event_line(ev));
        }
    }

    enforce_char_cap(out, budget, "inspect_cluster")
}

pub fn render_trace_timeline(tl: &TraceTimeline, budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(tl, budget, "slice_by_trace");
    }

    let mut out = format!(
        "# Trace Timeline `{}`\nmatched: {} | context: {} | span: {}..{} | duration_ms: {}\n",
        tl.trace_id,
        tl.matched_events.len(),
        tl.context_events.len(),
        fmt_opt_ts(tl.first_seen),
        fmt_opt_ts(tl.last_seen),
        tl.duration_ms
            .map_or_else(|| "n/a".to_owned(), |d| d.to_string())
    );
    for w in tl.warnings.iter().take(3) {
        let _ = writeln!(&mut out, "warning: {w}");
    }

    if tl.matched_events.is_empty() {
        out.push_str("No events matched this trace_id across the queried sources/window.\n");
        return out;
    }

    out.push_str("\n## Matched Events\n");
    for ev in &tl.matched_events {
        let _ = writeln!(&mut out, "- {}", format_event_line(ev));
        if let Some(st) = &ev.stack_trace {
            for f in st.frames.iter().take(budget.detail.max_inline_frames()) {
                let _ = writeln!(&mut out, "    {}", format_frame(f));
            }
        }
    }

    if !tl.context_events.is_empty() {
        out.push_str("\n## Surrounding Context\n");
        for ev in &tl.context_events {
            let _ = writeln!(&mut out, "- {}", format_event_line(ev));
        }
    }

    enforce_char_cap(out, budget, "slice_by_trace")
}

pub fn render_anomaly_slice(slice: &AnomalySlice, budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(slice, budget, "slice_anomaly");
    }

    let title = slice
        .anomaly_id
        .as_ref()
        .map_or_else(|| "Custom Window".to_owned(), ToString::to_string);
    let mut out = format!(
        "# Anomaly Slice `{title}`\nwindow: {}..{} | noise_suppressed: {}\n",
        fmt_ts(slice.start),
        fmt_ts(slice.end),
        slice.suppressed_noise_lines
    );

    if !slice.reasons.is_empty() {
        let reasons: Vec<String> = slice.reasons.iter().map(format_anomaly_reason).collect();
        let _ = writeln!(&mut out, "signals: {}", reasons.join("; "));
    }

    if !slice.trace_clusters.is_empty() {
        out.push_str("\n## Collapsed Stack Traces\n");
        for tc in slice
            .trace_clusters
            .iter()
            .take(budget.detail.max_trace_clusters())
        {
            out.push_str(&format_trace_cluster(tc, budget.detail.max_inline_frames()));
        }
    }

    let has_slice_warn_plus = !slice.trace_clusters.is_empty()
        || slice
            .template_clusters
            .iter()
            .any(|t| t.severity >= Severity::Warn);
    let visible_slice_templates: Vec<&TemplateCluster> = slice
        .template_clusters
        .iter()
        .filter(|t| {
            budget.detail == DetailLevel::Verbose
                || !has_slice_warn_plus
                || t.severity >= Severity::Warn
        })
        .collect();
    if !visible_slice_templates.is_empty() {
        out.push_str("\n## Templates in Window\n");
        for tpl in visible_slice_templates
            .into_iter()
            .take(budget.detail.max_template_clusters())
        {
            out.push_str(&format_template_cluster(tpl));
        }
    }

    if !slice.highlighted_events.is_empty() {
        out.push_str("\n## Key Events\n");
        for ev in &slice.highlighted_events {
            let _ = writeln!(&mut out, "- {}", format_event_line(ev));
        }
    }

    enforce_char_cap(out, budget, "slice_anomaly")
}

pub fn render_search_report(report: &SearchReport, budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(report, budget, "search_logs");
    }

    let mut out = format!(
        "# Search `{}`\nmatches: {} | noise_suppressed: {}\n",
        report.query, report.total_matches, report.suppressed_noise_lines
    );
    for w in report.warnings.iter().take(3) {
        let _ = writeln!(&mut out, "warning: {w}");
    }

    if report.total_matches == 0 {
        out.push_str("No matching events found in the queried window.\n");
        return out;
    }

    if !report.trace_clusters.is_empty() {
        out.push_str("\n## Matching Stack Traces\n");
        for tc in report
            .trace_clusters
            .iter()
            .take(budget.detail.max_trace_clusters())
        {
            out.push_str(&format_trace_cluster(tc, budget.detail.max_inline_frames()));
        }
    }

    if !report.template_clusters.is_empty() {
        out.push_str("\n## Matching Templates\n");
        for tpl in report
            .template_clusters
            .iter()
            .take(budget.detail.max_template_clusters())
        {
            out.push_str(&format_template_cluster(tpl));
        }
    }

    if !report.sample_events.is_empty() {
        out.push_str("\n## Sample Matching Lines\n");
        for ev in &report.sample_events {
            let _ = writeln!(&mut out, "- {}", format_event_line(ev));
        }
    }

    enforce_char_cap(out, budget, "search_logs")
}

pub fn render_watch_status(status: &WatchStatus, budget: TokenBudget) -> String {
    if budget.format == OutputFormat::Json {
        return render_json_budgeted(status, budget, "watch_source");
    }
    let mut out = format!(
        "watch `{}` | active={} | streams={} | buffered_events={} | buffered_bytes={} | dropped_events={} | started_at={}",
        status.source,
        status.active,
        status.active_streams,
        status.buffered_events,
        status.buffered_bytes,
        status.dropped_events,
        fmt_ts(status.started_at)
    );
    for warning in &status.warnings {
        let _ = write!(&mut out, "\nwarning: {warning}");
    }
    out
}

fn format_trace_cluster(tc: &TraceCluster, max_frames: usize) -> String {
    let mut s = String::new();
    let srcs: Vec<String> = tc
        .affected_sources
        .iter()
        .map(ToString::to_string)
        .collect();
    let badge = tc
        .temporal_pattern
        .badge()
        .map_or_else(String::new, |b| format!(" [{b}]"));
    let _ = writeln!(
        &mut s,
        "- `{}` [{} x{}]{badge} ({}) {}..{}\n  headline: {}",
        tc.cluster_id,
        tc.severity,
        tc.count,
        srcs.join(", "),
        fmt_opt_ts(tc.first_seen),
        fmt_opt_ts(tc.last_seen),
        tc.headline
    );
    if !tc.caused_by.is_empty() {
        let _ = writeln!(&mut s, "  caused_by: {}", tc.caused_by.join(" -> "));
    }
    if !tc.sample_trace_ids.is_empty() {
        let _ = writeln!(&mut s, "  trace_ids: {}", tc.sample_trace_ids.join(", "));
    }
    if !tc.variable_diffs.is_empty() {
        let diffs: Vec<String> = tc
            .variable_diffs
            .iter()
            .take(4)
            .map(|(k, vals)| format!("{k}=[{}]", vals.join(",")))
            .collect();
        let _ = writeln!(&mut s, "  diffs: {}", diffs.join(" | "));
    }
    let frames_to_show = tc.pruned_frames.iter().take(max_frames);
    for f in frames_to_show {
        let _ = writeln!(&mut s, "  frame: {}", format_frame(f));
    }
    if tc.full_frames.len() > tc.pruned_frames.len() {
        let _ = writeln!(
            &mut s,
            "  (+{} runtime/dep frames hidden; call inspect_cluster for full trace)",
            tc.full_frames.len() - tc.pruned_frames.len()
        );
    }
    s
}

fn format_template_cluster(tpl: &TemplateCluster) -> String {
    let srcs: Vec<String> = tpl
        .affected_sources
        .iter()
        .map(ToString::to_string)
        .collect();
    let badge = tpl
        .temporal_pattern
        .badge()
        .map_or_else(String::new, |b| format!(" [{b}]"));
    let span = match (tpl.first_seen, tpl.last_seen) {
        (Some(a), Some(b)) => format!(" {}..{}", fmt_ts(a), fmt_ts(b)),
        _ => String::new(),
    };
    let mut line = format!(
        "- `{}` [{} x{}]{badge} ({}){span} {}",
        tpl.cluster_id,
        tpl.severity,
        tpl.count,
        srcs.join(", "),
        tpl.template
    );
    if !tpl.sample_trace_ids.is_empty() {
        let _ = write!(
            &mut line,
            " | trace_ids: {}",
            tpl.sample_trace_ids.join(", ")
        );
    }
    line.push('\n');
    line
}

fn format_frame(f: &StackFrame) -> String {
    let origin_tag = match f.origin {
        hiss_domain::FrameOrigin::Application => "app",
        hiss_domain::FrameOrigin::Dependency => "dep",
        hiss_domain::FrameOrigin::Runtime => "rt",
    };
    match (&f.file, f.line) {
        (Some(file), Some(line)) => format!("[{origin_tag}] {} ({file}:{line})", f.function),
        (Some(file), None) => format!("[{origin_tag}] {} ({file})", f.function),
        _ => format!("[{origin_tag}] {}", f.function),
    }
}

fn format_event_line(ev: &hiss_domain::LogEvent) -> String {
    const SKIP_KEYS: &[&str] = &[
        "timestamp",
        "ts",
        "time",
        "level",
        "severity",
        "msg",
        "message",
        "trace_id",
        "traceid",
        "request_id",
        "requestid",
        "req_id",
        "correlation_id",
        "correlationid",
        "span_id",
        "spanid",
    ];

    let ts = fmt_opt_ts(ev.timestamp);
    let trace_part = ev
        .trace_id
        .as_deref()
        .map_or_else(String::new, |t| format!(" trace={t}"));
    let mut line = format!(
        "{ts} [{}] ({}){trace_part} {}",
        ev.severity, ev.source, ev.message
    );

    let mut extra_fields = Vec::new();
    for (k, v) in &ev.fields {
        if extra_fields.len() >= 10 {
            break;
        }
        let lower_k = k.to_ascii_lowercase();
        if SKIP_KEYS.contains(&lower_k.as_str()) {
            continue;
        }
        let val_trimmed = v.trim();
        if val_trimmed.is_empty() {
            continue;
        }
        let pair = format!("{k}={}", truncate_utf8(val_trimmed, 64));
        if ev.message.contains(&pair) {
            continue;
        }
        extra_fields.push(pair);
    }
    if !extra_fields.is_empty() {
        let _ = write!(&mut line, " | {}", extra_fields.join(" "));
    }
    line
}

fn format_anomaly_reason(reason: &AnomalyReason) -> String {
    match reason {
        AnomalyReason::RateBurst {
            observed_per_bucket,
            baseline_median,
            ratio,
        } => format!(
            "rate_burst(obs={observed_per_bucket}, baseline={baseline_median:.1}, {ratio:.1}x)"
        ),
        AnomalyReason::NovelErrorFingerprint {
            cluster_id,
            headline,
        } => format!("novel_error({cluster_id}: {headline})"),
        AnomalyReason::LifecycleFault { source, detail } => {
            format!("lifecycle_fault({source}: {detail})")
        }
    }
}

fn fmt_ts(ts: DateTime<Utc>) -> String {
    ts.format("%H:%M:%S%.3fZ").to_string()
}

fn fmt_opt_ts(ts: Option<DateTime<Utc>>) -> String {
    ts.map_or_else(|| "n/a".to_owned(), fmt_ts)
}

fn render_json_budgeted<T: Serialize + ?Sized>(
    value: &T,
    budget: TokenBudget,
    tool_name: &str,
) -> String {
    let serialized = serde_json::to_string(value).unwrap_or_else(|e| {
        format!(r#"{{"error":"failed to serialize {tool_name} response: {e}"}}"#)
    });
    if serialized.len() <= budget.max_chars() {
        return serialized;
    }
    let truncated = truncate_utf8(&serialized, budget.max_chars().saturating_sub(140));
    serde_json::json!({
        "truncated": true,
        "max_tokens": budget.max_tokens,
        "hint": format!("Output exceeded max_tokens={}; pass a higher max_tokens or use format=\"text\"", budget.max_tokens),
        "partial_json": truncated,
    })
    .to_string()
}

fn enforce_char_cap(mut text: String, budget: TokenBudget, tool_name: &str) -> String {
    let limit = budget.max_chars();
    if text.len() <= limit {
        return text;
    }
    let cut = limit.saturating_sub(140);
    let prefix = truncate_utf8(&text, cut).to_owned();
    text = prefix;
    let _ = writeln!(
        &mut text,
        "\n... [{tool_name} truncated to ~{} tokens; pass max_tokens={} or detail=\"verbose\" for more]",
        budget.max_tokens,
        budget.max_tokens * 2
    );
    text
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
