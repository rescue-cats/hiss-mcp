use std::sync::LazyLock;

use regex::Regex;

use hiss_domain::{FrameOrigin, StackFrame, StackTrace, StackTraceDialect};

static RUST_PANIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^thread '[^']+'(?: \(\d+\))? panicked at (.+)$").expect("valid rust panic regex")
});

static RUST_FRAME_NUM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(\d+):\s+(?:0x[0-9a-fA-F]+\s+-\s+)?(.+)$").expect("valid rust frame regex")
});

static RUST_AT_LOC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*at\s+([^:]+):(\d+)(?::(\d+))?\s*$").expect("valid rust at location regex")
});

static RUST_CAUSED_BY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*Caused by:\s*(.*)$").expect("valid rust caused_by regex"));

static RUNTIME_PREFIXES: &[&str] = &[
    "std::",
    "core::",
    "alloc::",
    "panic_unwind::",
    "rust_begin_unwind",
    "__rust_",
    "tokio::runtime::",
    "tokio::task::",
    "start_thread",
    "__libc_",
    "_start",
    "clone3",
];

static DEPENDENCY_PREFIXES: &[&str] = &[
    "hyper::",
    "hyper_util::",
    "tower::",
    "tower_http::",
    "axum::",
    "serde::",
    "serde_json::",
    "sqlx::",
    "reqwest::",
    "actix_",
    "tonic::",
    "futures_util::",
    "futures_core::",
    "rmcp::",
];

/// Rust stack-trace, panic, and `anyhow`/`eyre` error-chain dialect (ADR-0004).
#[derive(Debug, Default)]
pub struct RustStackTraceDialect;

impl RustStackTraceDialect {
    fn classify_frame(function: &str, file: Option<&str>) -> FrameOrigin {
        let func_trimmed = function.trim();
        if let Some(path) = file {
            if path.starts_with("/rustc/")
                || path.contains("/library/std/")
                || path.contains("/library/core/")
            {
                return FrameOrigin::Runtime;
            }
            if path.contains("/.cargo/registry/") || path.contains("/cargo/registry/") {
                return FrameOrigin::Dependency;
            }
        }
        if RUNTIME_PREFIXES
            .iter()
            .any(|prefix| func_trimmed.starts_with(prefix))
        {
            return FrameOrigin::Runtime;
        }
        if DEPENDENCY_PREFIXES
            .iter()
            .any(|prefix| func_trimmed.starts_with(prefix))
        {
            return FrameOrigin::Dependency;
        }
        FrameOrigin::Application
    }

    fn strip_hash_suffix(func: &str) -> String {
        if let Some(idx) = func.rfind("::h") {
            let suffix = &func[idx + 3..];
            if suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit()) {
                return func[..idx].to_owned();
            }
        }
        func.to_owned()
    }
}

impl StackTraceDialect for RustStackTraceDialect {
    fn name(&self) -> &'static str {
        "rust"
    }

    fn is_trace_start(&self, line: &str) -> bool {
        let trimmed = line.trim();
        RUST_PANIC_RE.is_match(trimmed)
            || trimmed.eq_ignore_ascii_case("stack backtrace:")
            || trimmed == "Backtrace:"
            || trimmed.starts_with("Error:")
    }

    fn is_trace_continuation(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        RUST_FRAME_NUM_RE.is_match(line)
            || RUST_AT_LOC_RE.is_match(line)
            || RUST_CAUSED_BY_RE.is_match(line)
            || trimmed.eq_ignore_ascii_case("stack backtrace:")
            || trimmed == "Backtrace:"
            || trimmed.starts_with("note: run with `RUST_BACKTRACE")
            || trimmed.starts_with("note: Some details are omitted")
            || trimmed.starts_with("Location:")
            || (line.starts_with("    ")
                && !trimmed.starts_with('{')
                && !trimmed.starts_with("at "))
    }

    fn parse(&self, lines: &[String]) -> Option<StackTrace> {
        if lines.is_empty() {
            return None;
        }

        let mut headline = String::new();
        let mut error_type = None;
        let mut caused_by = Vec::new();
        let mut frames: Vec<StackFrame> = Vec::new();
        let mut in_caused_by = false;
        let mut in_backtrace = false;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if idx == 0 {
                if RUST_PANIC_RE.is_match(trimmed) {
                    error_type = Some("panic".to_owned());
                    trimmed.clone_into(&mut headline);
                    continue;
                }
                if let Some(rest) = trimmed.strip_prefix("Error:") {
                    error_type = Some("error_chain".to_owned());
                    rest.trim().clone_into(&mut headline);
                    continue;
                }
            }

            if trimmed.eq_ignore_ascii_case("stack backtrace:") || trimmed == "Backtrace:" {
                in_backtrace = true;
                in_caused_by = false;
                continue;
            }

            if trimmed.starts_with("Caused by:") {
                in_caused_by = true;
                in_backtrace = false;
                let rest = trimmed.trim_start_matches("Caused by:").trim();
                if !rest.is_empty() {
                    caused_by.push(rest.to_owned());
                }
                continue;
            }

            if trimmed.starts_with("note:") {
                continue;
            }

            if let Some(caps) = RUST_AT_LOC_RE.captures(line) {
                let file = caps.get(1).map(|m| m.as_str().trim().to_owned());
                let line_num = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
                let col_num = caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok());
                if let Some(last) = frames.last_mut() {
                    last.origin = Self::classify_frame(&last.function, file.as_deref());
                    last.file = file;
                    last.line = line_num;
                    last.column = col_num;
                }
                continue;
            }

            if let Some(caps) = RUST_FRAME_NUM_RE.captures(line) {
                let frame_idx = caps.get(1).and_then(|m| m.as_str().parse::<usize>().ok());
                let body = caps.get(2).map_or("", |m| m.as_str()).trim();
                if in_caused_by && !in_backtrace {
                    caused_by.push(body.to_owned());
                } else {
                    let function = Self::strip_hash_suffix(body);
                    let origin = Self::classify_frame(&function, None);
                    frames.push(StackFrame {
                        index: frame_idx,
                        function,
                        file: None,
                        line: None,
                        column: None,
                        origin,
                    });
                }
                continue;
            }

            if in_caused_by && !trimmed.is_empty() {
                caused_by.push(trimmed.to_owned());
            } else if headline.is_empty() && !trimmed.is_empty() {
                trimmed.clone_into(&mut headline);
            } else if error_type.as_deref() == Some("panic")
                && frames.is_empty()
                && !in_backtrace
                && !trimmed.is_empty()
                && !headline.contains(trimmed)
            {
                // Multi-line panic payload (Rust 1.73+ prints message on line 2).
                headline.push_str(": ");
                headline.push_str(trimmed);
            }
        }

        // Only consider this a real stack trace / error chain if we captured frames, a panic, or causes.
        if frames.is_empty() && caused_by.is_empty() && error_type.as_deref() != Some("panic") {
            return None;
        }

        if headline.is_empty() {
            lines[0].trim().clone_into(&mut headline);
        }

        Some(StackTrace {
            dialect: self.name().to_owned(),
            error_type,
            headline,
            caused_by,
            frames,
            raw_lines: lines.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rust_panic_and_classifies_frames() {
        let dialect = RustStackTraceDialect;
        let lines = vec![
            "thread 'tokio-runtime-worker' panicked at crates/api/src/orders.rs:88:14:".to_owned(),
            "called `Option::unwrap()` on a `None` value".to_owned(),
            "stack backtrace:".to_owned(),
            "   0: rust_begin_unwind".to_owned(),
            "             at /rustc/1a2b3c/library/std/src/panicking.rs:665:5".to_owned(),
            "   1: api::orders::checkout::h1234567890abcdef".to_owned(),
            "             at ./crates/api/src/orders.rs:88:14".to_owned(),
            "   2: axum::routing::route_call".to_owned(),
            "             at /usr/local/cargo/registry/src/axum-0.8/src/routing.rs:120:9"
                .to_owned(),
        ];

        assert!(dialect.is_trace_start(&lines[0]));
        let trace = dialect.parse(&lines).expect("should parse rust panic");
        assert_eq!(trace.dialect, "rust");
        assert_eq!(trace.error_type.as_deref(), Some("panic"));
        assert!(trace.headline.contains("Option::unwrap()"));
        assert_eq!(trace.frames.len(), 3);
        assert_eq!(trace.frames[0].origin, FrameOrigin::Runtime);
        assert_eq!(trace.frames[1].origin, FrameOrigin::Application);
        assert_eq!(trace.frames[1].function, "api::orders::checkout");
        assert_eq!(trace.frames[1].line, Some(88));
        assert_eq!(trace.frames[2].origin, FrameOrigin::Dependency);
    }

    #[test]
    fn parses_anyhow_caused_by_chain() {
        let dialect = RustStackTraceDialect;
        let lines = vec![
            "Error: failed to process webhook".to_owned(),
            "Caused by:".to_owned(),
            "    0: database connection pool timed out".to_owned(),
            "    1: connection refused (os error 111)".to_owned(),
        ];
        let trace = dialect.parse(&lines).expect("should parse error chain");
        assert_eq!(trace.headline, "failed to process webhook");
        assert_eq!(trace.caused_by.len(), 2);
        assert_eq!(trace.caused_by[0], "database connection pool timed out");
    }
}
