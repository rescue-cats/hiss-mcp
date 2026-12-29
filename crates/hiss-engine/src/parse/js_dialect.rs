use std::sync::LazyLock;

use regex::Regex;

use hiss_domain::{FrameOrigin, StackFrame, StackTrace, StackTraceDialect};

static JS_ERROR_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:error:\s+)?Uncaught(?:\s+\([^)]+\))?\s+|UnhandledPromiseRejection:\s+|UnhandledPromiseRejection\s+)?((?:[A-Z][A-Za-z0-9_$.]*)?(?:Error|Exception)|AggregateError|AssertionError|DOMException)(?:\s*\[[^\]]+\])?(?::\s*(.*))?$",
    )
    .expect("valid js error header regex")
});

static JS_FATAL_OOM_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^FATAL ERROR:\s+.+$").expect("valid js fatal regex"));

static JS_FRAME_PAREN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s+at\s+(?:async\s+)?(?:new\s+)?(.+?)\s+\((.+)\)\s*$")
        .expect("valid js paren frame regex")
});

static JS_FRAME_BARE_LOC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s+at\s+(?:async\s+)?(.+?):(\d+)(?::(\d+))?\s*$")
        .expect("valid js bare loc frame regex")
});

static JS_FRAME_FALLBACK_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s+at\s+(.+?)\s*$").expect("valid js fallback frame regex"));

static JS_CAUSE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\[cause\]|Caused by):\s*(.+)$").expect("valid js cause regex")
});

static JS_INSPECT_PROP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s{2,}[A-Za-z_$\[][A-Za-z0-9_$\]\-]*:\s+.+$")
        .expect("valid js inspect property regex")
});

static RFC3339_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}").expect("valid rfc3339 line regex")
});

static UPPER_LEVEL_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[|\()?(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRIT|CRITICAL|PANIC)(?:\]|\))?[:\s-]")
        .expect("valid upper level regex")
});

/// JavaScript / TypeScript (Node.js, V8, Bun, Deno) stack-trace dialect (ADR-0008).
#[derive(Debug, Default)]
pub struct JsStackTraceDialect;

impl JsStackTraceDialect {
    fn normalize_file_path(raw: &str) -> String {
        let without_scheme = raw.trim().strip_prefix("file://").unwrap_or(raw.trim());
        // Strip cache-busting query strings (e.g. `?v=1234` in ESM/Vite/Deno).
        let without_query = without_scheme.split('?').next().unwrap_or(without_scheme);
        without_query.to_owned()
    }

    fn split_location(loc: &str) -> (Option<String>, Option<u32>, Option<u32>) {
        let trimmed = loc.trim();
        if trimmed.is_empty() || trimmed == "<anonymous>" || trimmed == "native" {
            return (Some(trimmed.to_owned()), None, None);
        }

        // Parse `:line:col` or `:line` from the right to preserve `file://`, `node:`, and `C:\` colons.
        let mut parts = trimmed.rsplitn(3, ':');
        let last = parts.next();
        let second = parts.next();
        let rest = parts.next();

        if let (Some(col_s), Some(line_s), Some(file_s)) = (last, second, rest)
            && let (Ok(line_num), Ok(col_num)) = (line_s.parse::<u32>(), col_s.parse::<u32>())
            && !file_s.is_empty()
        {
            return (
                Some(Self::normalize_file_path(file_s)),
                Some(line_num),
                Some(col_num),
            );
        }

        let mut two = trimmed.rsplitn(2, ':');
        if let (Some(line_s), Some(file_s)) = (two.next(), two.next())
            && let Ok(line_num) = line_s.parse::<u32>()
            && !file_s.is_empty()
        {
            return (
                Some(Self::normalize_file_path(file_s)),
                Some(line_num),
                None,
            );
        }

        (Some(Self::normalize_file_path(trimmed)), None, None)
    }

    fn classify_frame(function: &str, file: Option<&str>) -> FrameOrigin {
        if let Some(p) = file {
            if p.contains("/node_modules/")
                || p.starts_with("node_modules/")
                || p.contains("/.pnpm/")
                || p.contains("/.yarn/")
                || p.contains("/deno_dir/")
            {
                return FrameOrigin::Dependency;
            }
            if p.starts_with("node:")
                || p.starts_with("internal/")
                || p.starts_with("node:internal/")
                || p.starts_with("bun:")
                || p.starts_with("ext:deno_")
                || p.starts_with("ext:core/")
                || p.starts_with("ext:runtime/")
                || p == "<anonymous>"
                || p == "native"
                || p == "vm.js"
            {
                return FrameOrigin::Runtime;
            }
        } else if function == "<anonymous>"
            || function.starts_with("process.")
            || function.starts_with("Promise.")
            || function.starts_with("Array.")
        {
            return FrameOrigin::Runtime;
        }
        FrameOrigin::Application
    }

    fn parse_frame(line: &str, index: usize) -> Option<StackFrame> {
        let cleaned_line = line.trim_end().strip_suffix(" {").unwrap_or(line);
        if let Some(caps) = JS_FRAME_PAREN_RE.captures(cleaned_line) {
            let function = caps.get(1)?.as_str().trim().to_owned();
            let loc = caps.get(2)?.as_str();
            let (file, line_num, col_num) = Self::split_location(loc);
            let origin = Self::classify_frame(&function, file.as_deref());
            return Some(StackFrame {
                index: Some(index),
                function,
                file,
                line: line_num,
                column: col_num,
                origin,
            });
        }
        if let Some(caps) = JS_FRAME_BARE_LOC_RE.captures(cleaned_line) {
            let file = Some(Self::normalize_file_path(caps.get(1)?.as_str()));
            let line_num = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
            let col_num = caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok());
            let function = "<anonymous>".to_owned();
            let origin = Self::classify_frame(&function, file.as_deref());
            return Some(StackFrame {
                index: Some(index),
                function,
                file,
                line: line_num,
                column: col_num,
                origin,
            });
        }
        if let Some(caps) = JS_FRAME_FALLBACK_RE.captures(cleaned_line) {
            let function = caps.get(1)?.as_str().trim().to_owned();
            let origin = Self::classify_frame(&function, None);
            return Some(StackFrame {
                index: Some(index),
                function,
                file: None,
                line: None,
                column: None,
                origin,
            });
        }
        None
    }
}

impl StackTraceDialect for JsStackTraceDialect {
    fn name(&self) -> &'static str {
        "javascript"
    }

    fn is_trace_start(&self, line: &str) -> bool {
        let trimmed = line.trim();
        JS_FATAL_OOM_RE.is_match(trimmed) || JS_ERROR_HEADER_RE.is_match(trimmed)
    }

    fn is_trace_continuation(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || RFC3339_LINE_RE.is_match(trimmed)
            || UPPER_LEVEL_LINE_RE.is_match(trimmed)
        {
            return false;
        }
        if trimmed.starts_with('{') && trimmed != "{" {
            return false;
        }
        JS_FRAME_FALLBACK_RE.is_match(line)
            || JS_CAUSE_RE.is_match(line)
            || trimmed == "{"
            || trimmed == "}"
            || trimmed == "},"
            || JS_INSPECT_PROP_RE.is_match(line)
    }

    fn parse(&self, lines: &[String]) -> Option<StackTrace> {
        if lines.is_empty() {
            return None;
        }

        let first = lines[0].trim();
        let mut headline = first.trim_end_matches(" {").trim().to_owned();
        let (is_fatal, error_type) = if JS_FATAL_OOM_RE.is_match(first) {
            (true, Some("fatal".to_owned()))
        } else {
            let caps = JS_ERROR_HEADER_RE.captures(first)?;
            (false, caps.get(1).map(|m| m.as_str().to_owned()))
        };

        let mut caused_by = Vec::new();
        let mut frames = Vec::new();

        for line in lines.iter().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed == "{" || trimmed == "}" || trimmed == "}," {
                continue;
            }
            if let Some(caps) = JS_CAUSE_RE.captures(line) {
                let cause = caps.get(1).map_or("", |m| m.as_str()).trim();
                let cleaned = cause.trim_end_matches(" {").trim();
                if !cleaned.is_empty() {
                    caused_by.push(cleaned.to_owned());
                }
                continue;
            }
            if let Some(frame) = Self::parse_frame(line, frames.len()) {
                frames.push(frame);
            }
        }

        // Prevent plain single-line `Error: invalid payload` logs from being misclassified as traces.
        if frames.is_empty() && !is_fatal {
            return None;
        }

        if headline.is_empty() {
            first.clone_into(&mut headline);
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
    fn parses_node_v8_stack_and_classifies_frames() {
        let dialect = JsStackTraceDialect;
        let lines: Vec<String> = [
            "TypeError: Cannot read properties of undefined (reading 'amount')",
            "    at BillingService.charge (/app/dist/billing/service.js:88:21)",
            "    at async OrderController.checkout (file:///app/src/controllers/order.ts:42:12)",
            "    at Layer.handle [as handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)",
            "    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        assert!(dialect.is_trace_start(&lines[0]));
        let trace = dialect.parse(&lines).expect("should parse v8 stack");
        assert_eq!(trace.dialect, "javascript");
        assert_eq!(trace.error_type.as_deref(), Some("TypeError"));
        assert_eq!(trace.frames.len(), 4);

        assert_eq!(trace.frames[0].function, "BillingService.charge");
        assert_eq!(
            trace.frames[0].file.as_deref(),
            Some("/app/dist/billing/service.js")
        );
        assert_eq!(trace.frames[0].line, Some(88));
        assert_eq!(trace.frames[0].column, Some(21));
        assert_eq!(trace.frames[0].origin, FrameOrigin::Application);

        assert_eq!(
            trace.frames[1].file.as_deref(),
            Some("/app/src/controllers/order.ts")
        );
        assert_eq!(trace.frames[1].origin, FrameOrigin::Application);

        assert_eq!(trace.frames[2].origin, FrameOrigin::Dependency);
        assert_eq!(trace.frames[3].origin, FrameOrigin::Runtime);
    }

    #[test]
    fn parses_node_cause_chain_and_rejects_frameless_error_line() {
        let dialect = JsStackTraceDialect;
        assert!(
            dialect
                .parse(&["Error: just a plain message".to_owned()])
                .is_none()
        );

        let lines: Vec<String> = [
            "Error: Payment gateway request failed",
            "    at StripeClient.charge (/app/src/stripe.ts:64:11)",
            "    at file:///app/src/index.ts:7:1 {",
            "  code: 'PAYMENT_FAILED',",
            "  [cause]: Error: connect ECONNREFUSED 10.0.0.5:443",
            "      at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1595:16)",
            "}",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let trace = dialect
            .parse(&lines)
            .expect("should parse node cause chain");
        assert_eq!(
            trace.caused_by,
            vec!["Error: connect ECONNREFUSED 10.0.0.5:443"]
        );
        assert_eq!(trace.frames.len(), 3);
        assert_eq!(trace.frames[0].origin, FrameOrigin::Application);
        assert_eq!(trace.frames[1].function, "<anonymous>");
        assert_eq!(trace.frames[2].origin, FrameOrigin::Runtime);
    }
}
