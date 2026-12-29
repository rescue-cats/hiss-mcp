pub mod go_dialect;
pub mod js_dialect;
pub mod python_dialect;
pub mod rust_dialect;

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::Value;

use hiss_domain::{
    DomainError, LogEvent, RawLogLine, SecretRedactor, Severity, StackTrace, StackTraceDialect,
    TraceConfig,
};

pub use go_dialect::GoStackTraceDialect;
pub use js_dialect::JsStackTraceDialect;
pub use python_dialect::PythonStackTraceDialect;
pub use rust_dialect::RustStackTraceDialect;

static ANSI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
        .expect("valid ansi regex")
});

static RFC3339_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$",
    )
    .expect("valid rfc3339 prefix regex")
});

static PLAIN_LEVEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[|\()?(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRIT|CRITICAL|PANIC)(?:\]|\))?[:\s-]+(.*)$")
        .expect("valid plain level regex")
});

static LOGFMT_PAIR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|\s)([A-Za-z_][A-Za-z0-9_.-]*)=("(?:[^"\\]|\\.)*"|'[^']*'|[^\s]+)"#)
        .expect("valid logfmt regex")
});

static INLINE_TRACE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:trace_?id|request_?id|req_?id|correlation_?id|x-request-id|traceparent)\s*[=:]\s*([A-Za-z0-9_.-]{6,128})",
    )
    .expect("valid inline trace regex")
});

static INLINE_SPAN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:span_?id)\s*[=:]\s*([A-Za-z0-9_.-]{4,64})")
        .expect("valid inline span regex")
});

const TRACE_ID_KEYS: &[&str] = &[
    "trace_id",
    "traceid",
    "request_id",
    "requestid",
    "req_id",
    "correlation_id",
    "correlationid",
    "x-request-id",
    "x_request_id",
    "traceparent",
];

const SPAN_ID_KEYS: &[&str] = &["span_id", "spanid"];

const EMBEDDED_STACK_KEYS: &[&str] = &[
    "stack",
    "stacktrace",
    "stack_trace",
    "traceback",
    "exc_info",
    "exception",
];

/// Strip ANSI terminal escape sequences before parsing.
pub fn strip_ansi(input: &str) -> String {
    if !input.contains('\x1b') {
        return input.to_owned();
    }
    ANSI_RE.replace_all(input, "").into_owned()
}

/// Pluggable registry of language stack-trace dialects (ADR-0004, ADR-0008).
#[derive(Default)]
pub struct DialectRegistry {
    dialects: Vec<Arc<dyn StackTraceDialect>>,
}

impl DialectRegistry {
    pub fn with_defaults() -> Self {
        let mut reg = Self::default();
        reg.register(Arc::new(RustStackTraceDialect));
        reg.register(Arc::new(PythonStackTraceDialect));
        reg.register(Arc::new(JsStackTraceDialect));
        reg.register(Arc::new(GoStackTraceDialect));
        reg
    }

    pub fn register(&mut self, dialect: Arc<dyn StackTraceDialect>) {
        self.dialects.push(dialect);
    }

    pub fn matching_start(&self, line: &str) -> Option<Arc<dyn StackTraceDialect>> {
        self.dialects
            .iter()
            .find(|d| d.is_trace_start(line))
            .cloned()
    }

    pub fn matching_starts(&self, line: &str) -> Vec<Arc<dyn StackTraceDialect>> {
        self.dialects
            .iter()
            .filter(|d| d.is_trace_start(line))
            .cloned()
            .collect()
    }

    /// Parse a multi-line stack trace embedded in a structured log field or message.
    pub fn parse_embedded(&self, text: &str, headline_hint: Option<&str>) -> Option<StackTrace> {
        let split: Vec<String> = text
            .lines()
            .map(|l| l.trim_end_matches('\r').to_owned())
            .collect();
        let first = split.iter().find(|l| !l.trim().is_empty())?.trim();

        // First try dialects whose explicit `is_trace_start` matches.
        for dialect in self.matching_starts(first) {
            if let Some(trace) = dialect.parse_embedded_stack(&split, headline_hint) {
                return Some(trace);
            }
        }
        // Fallback for headerless structured stack traces (e.g. Go `zap` `stacktrace` fields).
        for dialect in &self.dialects {
            if !dialect.is_trace_start(first)
                && let Some(trace) = dialect.parse_embedded_stack(&split, headline_hint)
            {
                return Some(trace);
            }
        }
        None
    }

    pub fn dialect_names(&self) -> Vec<&'static str> {
        self.dialects.iter().map(|d| d.name()).collect()
    }
}

/// Universal log parser + multi-line stack-trace reassembler + pre-cache secret redactor.
pub struct LogParser {
    dialects: Arc<DialectRegistry>,
    redactor: Arc<dyn SecretRedactor>,
    custom_trace_patterns: Vec<Regex>,
}

impl LogParser {
    pub fn new(
        dialects: Arc<DialectRegistry>,
        redactor: Arc<dyn SecretRedactor>,
        trace_config: &TraceConfig,
    ) -> Result<Self, DomainError> {
        let mut custom_trace_patterns = Vec::with_capacity(trace_config.custom_patterns.len());
        for pat in &trace_config.custom_patterns {
            let compiled = Regex::new(pat).map_err(|err| {
                DomainError::Config(format!("invalid trace regex `{pat}`: {err}"))
            })?;
            custom_trace_patterns.push(compiled);
        }
        Ok(Self {
            dialects,
            redactor,
            custom_trace_patterns,
        })
    }

    /// Parse a batch of raw lines into normalized, redacted `LogEvent`s with multi-line stack traces reassembled.
    pub fn parse_lines(&self, raw_lines: &[RawLogLine]) -> Vec<LogEvent> {
        let mut events: Vec<LogEvent> = Vec::with_capacity(raw_lines.len());
        let mut next_id = 1u64;
        let mut i = 0usize;

        while i < raw_lines.len() {
            let line = &raw_lines[i];
            let cleaned = strip_ansi(&line.raw);
            let trimmed = cleaned.trim();

            if trimmed.is_empty() {
                i += 1;
                continue;
            }

            // Check if this line (bare or with optional RFC3339/level prefix) starts a multi-line stack trace.
            if let Some(ReassembledTrace {
                mut trace,
                trace_lines,
                next_idx,
                prefix_ts,
                prefix_sev,
            }) = self.try_reassemble_trace(raw_lines, i, &cleaned, trimmed)
            {
                self.redact_stack_trace(&mut trace);
                let raw_joined = self.redactor.redact_text(&trace_lines.join("\n"));
                let trace_severity = match trace.error_type.as_deref() {
                    Some("panic" | "fatal") => Severity::Fatal,
                    _ => Severity::Error,
                };
                let severity = prefix_sev.map_or(trace_severity, |s| s.max(trace_severity));
                let mut fields = self.redact_metadata(&line.metadata);
                let (trace_id, span_id) =
                    self.extract_trace_ids(&trace.headline, &fields, &raw_joined);
                if let Some(err_ty) = &trace.error_type {
                    fields.insert("error_type".to_owned(), err_ty.clone());
                }
                let inferred_ts = line.timestamp.or(prefix_ts).or_else(|| {
                    events
                        .last()
                        .filter(|prev| prev.source == line.source)
                        .and_then(|prev| prev.timestamp)
                });
                let message = trace.headline.clone();
                events.push(LogEvent {
                    id: next_id,
                    source: line.source.clone(),
                    stream: line.stream,
                    timestamp: inferred_ts,
                    severity,
                    message,
                    fields,
                    trace_id,
                    span_id,
                    stack_trace: Some(trace),
                    raw: raw_joined,
                });
                next_id += 1;
                i = next_idx;
                continue;
            }

            let event = self.parse_single_line(next_id, line, &cleaned);
            events.push(event);
            next_id += 1;
            i += 1;
        }

        events
    }

    fn try_reassemble_trace(
        &self,
        raw_lines: &[RawLogLine],
        start_idx: usize,
        cleaned: &str,
        trimmed: &str,
    ) -> Option<ReassembledTrace> {
        let direct_candidates = self.dialects.matching_starts(trimmed);
        if !direct_candidates.is_empty()
            && let Some((trace, trace_lines, next_idx)) =
                Self::try_candidates(raw_lines, start_idx, cleaned, &direct_candidates)
        {
            return Some(ReassembledTrace {
                trace,
                trace_lines,
                next_idx,
                prefix_ts: None,
                prefix_sev: None,
            });
        }

        // Also check after stripping optional RFC3339 timestamp and plain severity prefix.
        let (prefix_ts, prefix_sev, stripped_body) = strip_optional_prefix(trimmed);
        if stripped_body != trimmed && !stripped_body.is_empty() {
            let stripped_candidates = self.dialects.matching_starts(stripped_body);
            if !stripped_candidates.is_empty()
                && let Some((trace, trace_lines, next_idx)) =
                    Self::try_candidates(raw_lines, start_idx, stripped_body, &stripped_candidates)
            {
                return Some(ReassembledTrace {
                    trace,
                    trace_lines,
                    next_idx,
                    prefix_ts,
                    prefix_sev,
                });
            }
        }

        None
    }

    fn try_candidates(
        raw_lines: &[RawLogLine],
        start_idx: usize,
        first_line: &str,
        candidates: &[Arc<dyn StackTraceDialect>],
    ) -> Option<(StackTrace, Vec<String>, usize)> {
        let source = &raw_lines[start_idx].source;
        for dialect in candidates {
            let mut trace_lines = vec![first_line.to_owned()];
            let mut j = start_idx + 1;
            while j < raw_lines.len() && raw_lines[j].source == *source && trace_lines.len() < 180 {
                let next_clean = strip_ansi(&raw_lines[j].raw);
                let next_trimmed = next_clean.trim();
                if next_trimmed.is_empty() {
                    if j + 1 < raw_lines.len() && raw_lines[j + 1].source == *source {
                        let after_clean = strip_ansi(&raw_lines[j + 1].raw);
                        if dialect.bridges_blank_line(after_clean.trim()) {
                            trace_lines.push(String::new());
                            j += 1;
                            continue;
                        }
                    }
                    break;
                }
                let is_panic_payload_line = trace_lines.len() == 1
                    && trace_lines[0].contains("panicked at")
                    && trace_lines[0].trim_end().ends_with(':')
                    && !next_trimmed.starts_with('{')
                    && !RFC3339_PREFIX_RE.is_match(next_trimmed)
                    && !PLAIN_LEVEL_RE.is_match(next_trimmed);
                if is_panic_payload_line || dialect.is_trace_continuation(&next_clean) {
                    trace_lines.push(next_clean);
                    j += 1;
                } else {
                    break;
                }
            }

            if let Some(trace) = dialect.parse(&trace_lines) {
                return Some((trace, trace_lines, j));
            }
        }
        None
    }

    fn parse_single_line(&self, id: u64, raw: &RawLogLine, cleaned: &str) -> LogEvent {
        let mut fields = self.redact_metadata(&raw.metadata);
        let mut timestamp = raw.timestamp;
        let mut severity = raw
            .metadata
            .get("PRIORITY")
            .and_then(|p| p.parse::<u8>().ok())
            .map(Severity::from_syslog_priority);
        let mut message = cleaned.trim().to_owned();

        let mut embedded_stack_candidates: Vec<(String, String)> = Vec::new();
        let trimmed = cleaned.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                self.extract_json_fields(
                    &map,
                    &mut timestamp,
                    &mut severity,
                    &mut message,
                    &mut fields,
                    &mut embedded_stack_candidates,
                );
            }
        } else {
            let mut rest = trimmed;
            if let Some(caps) = RFC3339_PREFIX_RE.captures(rest) {
                if timestamp.is_none()
                    && let Some(ts_str) = caps.get(1)
                {
                    timestamp = parse_timestamp_str(ts_str.as_str());
                }
                if let Some(rem) = caps.get(2) {
                    rest = rem.as_str().trim();
                }
            }
            if let Some(caps) = PLAIN_LEVEL_RE.captures(rest) {
                if let Some(lvl) = caps.get(1) {
                    severity = Severity::parse_loose(lvl.as_str());
                }
                if let Some(rem) = caps.get(2) {
                    rest = rem.as_str().trim();
                }
            }
            rest.clone_into(&mut message);

            if let Some(parsed) = Self::try_parse_logfmt(rest) {
                for (k, v) in parsed {
                    let lower = k.to_ascii_lowercase();
                    match lower.as_str() {
                        "level" | "lvl" | "severity" => {
                            if severity.is_none()
                                && let Some(sev) = Severity::parse_loose(&v)
                            {
                                severity = Some(sev);
                            }
                        }
                        "msg" | "message" => {
                            message = v;
                        }
                        "ts" | "time" | "timestamp" => {
                            if timestamp.is_none() {
                                timestamp = parse_timestamp_str(&v);
                            }
                        }
                        _ => {
                            let redacted = self.redactor.redact_field(&k, &v);
                            fields.insert(k, redacted);
                        }
                    }
                }
            }
        }

        // Parse structured stack-trace fields (pino `err.stack`, winston `stack`, structlog `exc_info`, zap `stacktrace`),
        // falling back to embedded multi-line stack traces inside `message`.
        let mut embedded_trace: Option<StackTrace> = None;
        for (key, candidate) in embedded_stack_candidates {
            if embedded_trace.is_none()
                && let Some(mut st) = self.dialects.parse_embedded(&candidate, Some(&message))
            {
                self.redact_stack_trace(&mut st);
                embedded_trace = Some(st);
            } else {
                fields.insert(key.clone(), self.redactor.redact_field(&key, &candidate));
            }
        }
        if embedded_trace.is_none() && message.contains('\n') {
            embedded_trace = self.dialects.parse_embedded(&message, None).map(|mut st| {
                self.redact_stack_trace(&mut st);
                st
            });
        }

        if let Some(ref st) = embedded_trace {
            if matches!(st.error_type.as_deref(), Some("panic" | "fatal")) {
                severity = Some(severity.map_or(Severity::Fatal, |s| s.max(Severity::Fatal)));
            } else if severity.is_none() {
                severity = Some(Severity::Error);
            }
        }

        let message_redacted = self.redactor.redact_text(&message);
        let raw_redacted = self.redactor.redact_text(trimmed);
        let severity = severity.unwrap_or_else(|| infer_severity(&message_redacted, raw.stream));
        let (trace_id, span_id) = self.extract_trace_ids(&message_redacted, &fields, &raw_redacted);

        LogEvent {
            id,
            source: raw.source.clone(),
            stream: raw.stream,
            timestamp,
            severity,
            message: message_redacted,
            fields,
            trace_id,
            span_id,
            stack_trace: embedded_trace,
            raw: raw_redacted,
        }
    }

    fn extract_json_fields(
        &self,
        map: &serde_json::Map<String, Value>,
        timestamp: &mut Option<DateTime<Utc>>,
        severity: &mut Option<Severity>,
        message: &mut String,
        fields: &mut BTreeMap<String, String>,
        embedded_stack_candidates: &mut Vec<(String, String)>,
    ) {
        let mut found_msg = false;
        for (k, v) in map {
            let lower = k.to_ascii_lowercase();
            match lower.as_str() {
                "timestamp" | "ts" | "time" | "@timestamp" => {
                    if timestamp.is_none() {
                        *timestamp = parse_json_timestamp(v);
                    }
                }
                "__realtime_timestamp" => {
                    if timestamp.is_none()
                        && let Some(micros) = value_as_i64(v)
                    {
                        *timestamp = DateTime::from_timestamp_micros(micros);
                    }
                }
                "level" | "severity" | "lvl" => {
                    if let Some(s) = v.as_str() {
                        *severity = Severity::parse_loose(s);
                    } else if let Some(n) = v.as_u64() {
                        // Pino numeric levels (10=trace..60=fatal)
                        *severity = Some(match n {
                            0..=15 => Severity::Trace,
                            16..=25 => Severity::Debug,
                            26..=35 => Severity::Info,
                            36..=45 => Severity::Warn,
                            46..=55 => Severity::Error,
                            _ => Severity::Fatal,
                        });
                    }
                }
                "priority" => {
                    if severity.is_none()
                        && let Some(p) = value_as_i64(v).and_then(|n| u8::try_from(n).ok())
                    {
                        *severity = Some(Severity::from_syslog_priority(p));
                    }
                }
                "message" | "msg" => {
                    if let Some(s) = v.as_str() {
                        s.clone_into(message);
                        found_msg = true;
                    }
                }
                "fields" | "span" if v.is_object() => {
                    if let Some(nested) = v.as_object() {
                        for (nk, nv) in nested {
                            if nk == "message"
                                && !found_msg
                                && let Some(s) = nv.as_str()
                            {
                                s.clone_into(message);
                                found_msg = true;
                                continue;
                            }
                            let val_str = json_scalar_to_string(nv);
                            fields.insert(nk.clone(), self.redactor.redact_field(nk, &val_str));
                        }
                    }
                }
                "err" | "error" | "exception" if v.is_object() => {
                    if let Some(nested) = v.as_object() {
                        for (nk, nv) in nested {
                            let nlower = nk.to_ascii_lowercase();
                            if EMBEDDED_STACK_KEYS.contains(&nlower.as_str())
                                && let Some(s) = nv.as_str()
                                && s.contains('\n')
                            {
                                embedded_stack_candidates.push((format!("{k}.{nk}"), s.to_owned()));
                                continue;
                            }
                            if nlower == "message"
                                && !found_msg
                                && let Some(s) = nv.as_str()
                            {
                                s.clone_into(message);
                                found_msg = true;
                                continue;
                            }
                            let val_str = json_scalar_to_string(nv);
                            let compound_key = format!("{k}.{nk}");
                            fields.insert(compound_key, self.redactor.redact_field(nk, &val_str));
                        }
                    }
                }
                key if EMBEDDED_STACK_KEYS.contains(&key) => {
                    if let Some(s) = v.as_str()
                        && s.contains('\n')
                    {
                        embedded_stack_candidates.push((k.clone(), s.to_owned()));
                    } else {
                        let val_str = json_scalar_to_string(v);
                        fields.insert(k.clone(), self.redactor.redact_field(k, &val_str));
                    }
                }
                _ => {
                    let val_str = json_scalar_to_string(v);
                    fields.insert(k.clone(), self.redactor.redact_field(k, &val_str));
                }
            }
        }
    }

    fn try_parse_logfmt(line: &str) -> Option<Vec<(String, String)>> {
        let mut pairs = Vec::new();
        for caps in LOGFMT_PAIR_RE.captures_iter(line) {
            let key = caps.get(1)?.as_str().to_owned();
            let raw_val = caps.get(2)?.as_str();
            let val = raw_val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| {
                    raw_val
                        .strip_prefix('\'')
                        .and_then(|s| s.strip_suffix('\''))
                })
                .unwrap_or(raw_val)
                .to_owned();
            pairs.push((key, val));
        }
        if pairs.len() >= 2 { Some(pairs) } else { None }
    }

    fn redact_metadata(&self, meta: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        meta.iter()
            .map(|(k, v)| (k.clone(), self.redactor.redact_field(k, v)))
            .collect()
    }

    fn redact_stack_trace(&self, trace: &mut StackTrace) {
        trace.headline = self.redactor.redact_text(&trace.headline);
        for cause in &mut trace.caused_by {
            *cause = self.redactor.redact_text(cause);
        }
        for line in &mut trace.raw_lines {
            *line = self.redactor.redact_text(line);
        }
    }

    fn extract_trace_ids(
        &self,
        message: &str,
        fields: &BTreeMap<String, String>,
        raw: &str,
    ) -> (Option<String>, Option<String>) {
        let mut trace_id = None;
        let mut span_id = None;

        for (k, v) in fields {
            let lower = k.to_ascii_lowercase();
            if trace_id.is_none() && TRACE_ID_KEYS.contains(&lower.as_str()) && !v.is_empty() {
                trace_id = Some(normalize_traceparent(v));
            }
            if span_id.is_none() && SPAN_ID_KEYS.contains(&lower.as_str()) && !v.is_empty() {
                span_id = Some(v.clone());
            }
        }

        if trace_id.is_none()
            && let Some(caps) = INLINE_TRACE_RE
                .captures(message)
                .or_else(|| INLINE_TRACE_RE.captures(raw))
            && let Some(m) = caps.get(1)
        {
            trace_id = Some(normalize_traceparent(m.as_str()));
        }

        if trace_id.is_none() {
            for re in &self.custom_trace_patterns {
                if let Some(caps) = re.captures(message).or_else(|| re.captures(raw))
                    && let Some(m) = caps.get(1).or_else(|| caps.get(0))
                {
                    trace_id = Some(m.as_str().to_owned());
                    break;
                }
            }
        }

        if span_id.is_none()
            && let Some(caps) = INLINE_SPAN_RE
                .captures(message)
                .or_else(|| INLINE_SPAN_RE.captures(raw))
            && let Some(m) = caps.get(1)
        {
            span_id = Some(m.as_str().to_owned());
        }

        (trace_id, span_id)
    }
}

struct ReassembledTrace {
    trace: StackTrace,
    trace_lines: Vec<String>,
    next_idx: usize,
    prefix_ts: Option<DateTime<Utc>>,
    prefix_sev: Option<Severity>,
}

fn strip_optional_prefix(trimmed: &str) -> (Option<DateTime<Utc>>, Option<Severity>, &str) {
    let mut rest = trimmed;
    let mut ts = None;
    let mut sev = None;

    if let Some(caps) = RFC3339_PREFIX_RE.captures(rest) {
        if let Some(ts_str) = caps.get(1) {
            ts = parse_timestamp_str(ts_str.as_str());
        }
        if let Some(rem) = caps.get(2) {
            rest = rem.as_str().trim();
        }
    }
    if let Some(caps) = PLAIN_LEVEL_RE.captures(rest) {
        if let Some(lvl) = caps.get(1) {
            sev = Severity::parse_loose(lvl.as_str());
        }
        if let Some(rem) = caps.get(2) {
            rest = rem.as_str().trim();
        }
    }

    (ts, sev, rest)
}

fn normalize_traceparent(val: &str) -> String {
    // OpenTelemetry traceparent format: 00-<32-hex-trace-id>-<16-hex-span-id>-01
    let parts: Vec<&str> = val.split('-').collect();
    if parts.len() == 4 && parts[0].len() == 2 && parts[1].len() == 32 {
        return parts[1].to_owned();
    }
    val.to_owned()
}

fn parse_timestamp_str(raw: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S%.f") {
        return Some(dt.and_utc());
    }
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(raw, "%Y-%m-%d %H:%M:%S") {
        return Some(dt.and_utc());
    }
    None
}

fn parse_json_timestamp(val: &Value) -> Option<DateTime<Utc>> {
    if let Some(s) = val.as_str() {
        return parse_timestamp_str(s);
    }
    if let Some(n) = val.as_i64() {
        if n > 1_000_000_000_000_000 {
            return DateTime::from_timestamp_micros(n);
        }
        if n > 1_000_000_000_000 {
            return DateTime::from_timestamp_millis(n);
        }
        return DateTime::from_timestamp(n, 0);
    }
    None
}

fn value_as_i64(val: &Value) -> Option<i64> {
    val.as_i64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<i64>().ok()))
}

fn json_scalar_to_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn infer_severity(message: &str, stream: hiss_domain::StreamKind) -> Severity {
    let lower = message.to_ascii_lowercase();
    if lower.contains("panic") || lower.contains("fatal") || lower.contains("oomkilled") {
        return Severity::Fatal;
    }
    if lower.contains("error") || lower.contains("failed") || lower.contains("exception") {
        return Severity::Error;
    }
    if lower.contains("warn") || lower.contains("timeout") || lower.contains("retry") {
        return Severity::Warn;
    }
    if stream == hiss_domain::StreamKind::Stderr {
        return Severity::Warn;
    }
    Severity::Info
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redact::DefaultSecretRedactor;
    use hiss_domain::{LogSourceId, StreamKind};

    fn make_parser() -> LogParser {
        LogParser::new(
            Arc::new(DialectRegistry::with_defaults()),
            Arc::new(DefaultSecretRedactor::default()),
            &TraceConfig::default(),
        )
        .unwrap()
    }

    #[test]
    fn parses_json_logfmt_and_ansi_plain_lines() {
        let parser = make_parser();
        let src = LogSourceId::docker("api").unwrap();
        let lines = vec![
            RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: r#"{"timestamp":"2026-12-27T10:00:00Z","level":"ERROR","message":"db timeout","trace_id":"tr-abc12345","password":"secret"}"#.to_owned(),
                metadata: BTreeMap::new(),
            },
            RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: r#"level=warn msg="slow query" request_id=req-998877 duration_ms=412"#.to_owned(),
                metadata: BTreeMap::new(),
            },
            RawLogLine {
                source: src,
                stream: StreamKind::Stderr,
                timestamp: None,
                raw: "\x1b[31m2026-12-27T10:00:05Z [ERROR] upstream failed traceparent=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\x1b[0m".to_owned(),
                metadata: BTreeMap::new(),
            },
        ];

        let events = parser.parse_lines(&lines);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].severity, Severity::Error);
        assert_eq!(events[0].trace_id.as_deref(), Some("tr-abc12345"));
        assert_eq!(
            events[0].fields.get("password").map(String::as_str),
            Some("[REDACTED:secret_field]")
        );
        assert_eq!(events[1].severity, Severity::Warn);
        assert_eq!(events[1].trace_id.as_deref(), Some("req-998877"));
        assert_eq!(
            events[2].trace_id.as_deref(),
            Some("4bf92f3577b34da6a3ce929d0e0e4736")
        );
    }

    #[test]
    fn reassembles_multiline_rust_panic() {
        let parser = make_parser();
        let src = LogSourceId::docker("worker").unwrap();
        let raw_lines: Vec<RawLogLine> = [
            "thread 'worker-1' panicked at src/jobs.rs:42:5:",
            "index out of bounds: the len is 0 but the index is 1",
            "stack backtrace:",
            "   0: worker::jobs::run",
            "             at ./src/jobs.rs:42:5",
            "2026-12-27T10:01:00Z INFO recovered worker",
        ]
        .into_iter()
        .map(|s| RawLogLine {
            source: src.clone(),
            stream: StreamKind::Stderr,
            timestamp: None,
            raw: s.to_owned(),
            metadata: BTreeMap::new(),
        })
        .collect();

        let events = parser.parse_lines(&raw_lines);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].severity, Severity::Fatal);
        assert!(events[0].stack_trace.is_some());
        assert_eq!(events[0].stack_trace.as_ref().unwrap().frames.len(), 1);
        assert_eq!(events[1].severity, Severity::Info);
    }

    #[test]
    fn disambiguates_error_prefix_between_rust_js_and_plain_lines() {
        let parser = make_parser();
        let src = LogSourceId::docker("polyglot").unwrap();
        let raw_lines: Vec<RawLogLine> = [
            "Error: failed to process webhook",
            "Caused by:",
            "    0: db connection refused",
            "Error: ENOENT: no such file or directory",
            "    at loadConfig (/app/src/config.ts:19:18)",
            "    at Object.openSync (node:fs:585:3)",
            "Error: plain single line without stack",
        ]
        .into_iter()
        .map(|s| RawLogLine {
            source: src.clone(),
            stream: StreamKind::Stderr,
            timestamp: None,
            raw: s.to_owned(),
            metadata: BTreeMap::new(),
        })
        .collect();

        let events = parser.parse_lines(&raw_lines);
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[0].stack_trace.as_ref().map(|t| t.dialect.as_str()),
            Some("rust")
        );
        assert_eq!(
            events[1].stack_trace.as_ref().map(|t| t.dialect.as_str()),
            Some("javascript")
        );
        assert!(events[2].stack_trace.is_none());
    }

    #[test]
    fn reassembles_python_chained_and_go_panic_with_blank_line_bridging() {
        let parser = make_parser();
        let src = LogSourceId::docker("svc").unwrap();
        let raw_lines: Vec<RawLogLine> = [
            "2026-12-28T10:00:00Z ERROR Traceback (most recent call last):",
            r#"  File "/app/src/db.py", line 14, in connect"#,
            "    raise OSError('conn refused')",
            "OSError: conn refused",
            "",
            "The above exception was the direct cause of the following exception:",
            "",
            "Traceback (most recent call last):",
            r#"  File "/app/src/api.py", line 50, in handle"#,
            "    connect()",
            "RuntimeError: failed with Bearer secret_token_123456",
            "2026-12-28T10:00:05Z FATAL panic: runtime error: nil pointer dereference",
            "",
            "goroutine 9 [running]:",
            "github.com/acme/api/handlers.Create(0xc000123456)",
            "\t/app/handlers/create.go:42 +0x1a",
            "2026-12-28T10:00:06Z INFO recovered",
        ]
        .into_iter()
        .map(|s| RawLogLine {
            source: src.clone(),
            stream: StreamKind::Stderr,
            timestamp: None,
            raw: s.to_owned(),
            metadata: BTreeMap::new(),
        })
        .collect();

        let events = parser.parse_lines(&raw_lines);
        assert_eq!(events.len(), 3);

        let py = events[0].stack_trace.as_ref().expect("python trace");
        assert_eq!(py.dialect, "python");
        assert!(events[0].timestamp.is_some());
        assert_eq!(py.frames.len(), 2);
        assert_eq!(py.frames[0].function, "handle");
        assert_eq!(py.caused_by, vec!["OSError: conn refused"]);
        assert!(!py.headline.contains("secret_token_123456"));
        assert!(py.headline.contains("[REDACTED:bearer]"));

        let go = events[1].stack_trace.as_ref().expect("go trace");
        assert_eq!(go.dialect, "go");
        assert_eq!(events[1].severity, Severity::Fatal);
        assert!(events[1].timestamp.is_some());
        assert_eq!(go.frames.len(), 1);
        assert_eq!(go.frames[0].function, "github.com/acme/api/handlers.Create");

        assert_eq!(events[2].severity, Severity::Info);
    }

    #[test]
    fn parses_json_embedded_stacks_for_pino_structlog_and_zap() {
        let parser = make_parser();
        let src = LogSourceId::docker("json-svc").unwrap();
        let raw_lines = vec![
            RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: r#"{"level":50,"time":"2026-12-28T10:00:00Z","msg":"checkout failed","trace_id":"tr-node-1","err":{"type":"TypeError","message":"bad amount","stack":"TypeError: bad amount\n    at charge (/app/src/pay.ts:44:9)\n    at processTicks (node:internal/process/task_queues:95:5)"}}"#.to_owned(),
                metadata: BTreeMap::new(),
            },
            RawLogLine {
                source: src.clone(),
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: r#"{"level":"error","timestamp":"2026-12-28T10:00:01Z","message":"worker crash","exc_info":"Traceback (most recent call last):\n  File \"/app/worker.py\", line 22, in run\n    raise ValueError('bad payload')\nValueError: bad payload"}"#.to_owned(),
                metadata: BTreeMap::new(),
            },
            RawLogLine {
                source: src,
                stream: StreamKind::Stdout,
                timestamp: None,
                raw: r#"{"level":"error","ts":"2026-12-28T10:00:02Z","msg":"order insert failed","stacktrace":"github.com/acme/orders.(*Repo).Insert\n\t/app/orders/repo.go:77\nnet/http.HandlerFunc.ServeHTTP\n\t/usr/local/go/src/net/http/server.go:2136"}"#.to_owned(),
                metadata: BTreeMap::new(),
            },
        ];

        let events = parser.parse_lines(&raw_lines);
        assert_eq!(events.len(), 3);

        let js = events[0].stack_trace.as_ref().expect("pino js stack");
        assert_eq!(js.dialect, "javascript");
        assert_eq!(js.frames.len(), 2);
        assert!(!events[0].fields.contains_key("err.stack"));
        assert_eq!(events[0].trace_id.as_deref(), Some("tr-node-1"));

        let py = events[1].stack_trace.as_ref().expect("structlog py stack");
        assert_eq!(py.dialect, "python");
        assert_eq!(py.frames.len(), 1);
        assert!(!events[1].fields.contains_key("exc_info"));

        let go = events[2].stack_trace.as_ref().expect("zap go stack");
        assert_eq!(go.dialect, "go");
        assert_eq!(go.headline, "order insert failed");
        assert_eq!(go.frames.len(), 2);
        assert!(!events[2].fields.contains_key("stacktrace"));
    }

    #[test]
    fn parses_rfc3339_prefix_plus_logfmt_hybrid_lines() {
        let parser = LogParser::new(
            Arc::new(DialectRegistry::with_defaults()),
            Arc::new(DefaultSecretRedactor::default()),
            &TraceConfig::default(),
        )
        .unwrap();
        let src = LogSourceId::file("order-service.log").unwrap();
        let raw = vec![RawLogLine {
            source: src,
            stream: StreamKind::Stdout,
            timestamp: None,
            raw: r#"2026-12-28T10:15:30.250Z ERROR service=order-service trace_id=tr-hybrid-99 order_id=ord-77109 msg="rolling back tentative order""#.to_owned(),
            metadata: BTreeMap::new(),
        }];

        let events = parser.parse_lines(&raw);
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert!(ev.timestamp.is_some());
        assert_eq!(ev.severity, Severity::Error);
        assert_eq!(ev.trace_id.as_deref(), Some("tr-hybrid-99"));
        assert_eq!(
            ev.fields.get("order_id").map(String::as_str),
            Some("ord-77109")
        );
        assert_eq!(
            ev.fields.get("service").map(String::as_str),
            Some("order-service")
        );
        assert_eq!(ev.message, "rolling back tentative order");
    }
}
