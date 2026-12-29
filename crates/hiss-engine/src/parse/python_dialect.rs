use std::sync::LazyLock;

use regex::Regex;

use hiss_domain::{FrameOrigin, StackFrame, StackTrace, StackTraceDialect};

static PY_FILE_FRAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:\|\s*)?File "([^"]+)", line (\d+)(?:, in (.+))?$"#)
        .expect("valid python file frame regex")
});

static PY_CARET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\|\s*)?[~^]+(?:\s+[~^]+)*\s*$").expect("valid python caret regex")
});

static PY_EXCEPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:\+\s*)?(?:(?:[a-z_][a-z0-9_]*\.)+[A-Z][A-Za-z0-9_]*|[A-Z][A-Za-z0-9_]*(?:Error|Exception|Warning|Exit|Interrupt|Iteration|Failure|Timeout|Fault|Abort|Denied|NotFound|Rejected|Group))(?::\s*(.*))?$",
    )
    .expect("valid python exception regex")
});

static RFC3339_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}").expect("valid rfc3339 line regex")
});

static UPPER_LEVEL_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[|\()?(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRIT|CRITICAL|PANIC)(?:\]|\))?[:\s-]")
        .expect("valid upper level regex")
});

const CHAIN_DIRECT_CAUSE: &str =
    "The above exception was the direct cause of the following exception:";
const CHAIN_DURING_HANDLING: &str =
    "During handling of the above exception, another exception occurred:";

/// Python traceback and chained-exception dialect (ADR-0008).
///
/// Emits `StackTrace.frames` in canonical **innermost-first** order so crash-site frames
/// are prioritized consistently with Rust, JavaScript/TypeScript, and Go.
#[derive(Debug, Default)]
pub struct PythonStackTraceDialect;

impl PythonStackTraceDialect {
    fn is_traceback_header(trimmed: &str) -> bool {
        let stripped = trimmed.trim_start_matches(['|', '+', ' ']);
        stripped == "Traceback (most recent call last):"
            || stripped == "Exception Group Traceback (most recent call last):"
    }

    fn is_chain_bridge(trimmed: &str) -> bool {
        trimmed == CHAIN_DIRECT_CAUSE || trimmed == CHAIN_DURING_HANDLING
    }

    fn classify_frame(file: &str, function: &str) -> FrameOrigin {
        if file.contains("site-packages/")
            || file.contains("dist-packages/")
            || file.contains("/.venv/")
            || file.contains("/venv/")
            || file.contains("/virtualenv/")
            || file.contains("/.poetry/")
            || file.contains("/eggs/")
        {
            return FrameOrigin::Dependency;
        }
        if file.starts_with("<frozen")
            || file == "<stdin>"
            || file == "<string>"
            || file.contains("/usr/lib/python")
            || file.contains("/usr/local/lib/python")
            || file.contains("/lib/python3")
            || file.contains("/lib/python2")
            || file.contains("/Library/Frameworks/Python.framework/")
            || function.starts_with("_call_with_frames_removed")
        {
            return FrameOrigin::Runtime;
        }
        FrameOrigin::Application
    }

    fn extract_exception_type(line: &str) -> Option<String> {
        let cleaned = line.trim().trim_start_matches('+').trim();
        if !PY_EXCEPTION_RE.is_match(cleaned) {
            return None;
        }
        let err_type = cleaned.split(':').next().unwrap_or(cleaned).trim();
        if err_type.is_empty() {
            None
        } else {
            Some(err_type.to_owned())
        }
    }
}

impl StackTraceDialect for PythonStackTraceDialect {
    fn name(&self) -> &'static str {
        "python"
    }

    fn is_trace_start(&self, line: &str) -> bool {
        Self::is_traceback_header(line.trim())
    }

    fn bridges_blank_line(&self, next_non_empty: &str) -> bool {
        let trimmed = next_non_empty.trim();
        Self::is_chain_bridge(trimmed) || Self::is_traceback_header(trimmed)
    }

    fn is_trace_continuation(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('{')
            || RFC3339_LINE_RE.is_match(trimmed)
            || UPPER_LEVEL_LINE_RE.is_match(trimmed)
        {
            return false;
        }
        PY_FILE_FRAME_RE.is_match(line)
            || PY_CARET_RE.is_match(line)
            || Self::is_chain_bridge(trimmed)
            || Self::is_traceback_header(trimmed)
            || trimmed.starts_with("[Previous line repeated")
            || trimmed.starts_with("+-")
            || trimmed.starts_with("| ")
            || trimmed == "|"
            || line.starts_with("    ")
            || PY_EXCEPTION_RE.is_match(trimmed)
    }

    fn parse(&self, lines: &[String]) -> Option<StackTrace> {
        if lines.is_empty() {
            return None;
        }

        let mut sections: Vec<(Vec<StackFrame>, Option<String>, Option<String>)> = Vec::new();
        let mut current_frames: Vec<StackFrame> = Vec::new();
        let mut current_headline: Option<String> = None;
        let mut current_error_type: Option<String> = None;

        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if Self::is_chain_bridge(trimmed) {
                if !current_frames.is_empty() || current_headline.is_some() {
                    sections.push((
                        std::mem::take(&mut current_frames),
                        current_headline.take(),
                        current_error_type.take(),
                    ));
                }
                continue;
            }
            if Self::is_traceback_header(trimmed) {
                if !current_frames.is_empty() && current_headline.is_some() {
                    sections.push((
                        std::mem::take(&mut current_frames),
                        current_headline.take(),
                        current_error_type.take(),
                    ));
                }
                continue;
            }
            if trimmed.starts_with("[Previous line repeated")
                || PY_CARET_RE.is_match(line)
                || trimmed.starts_with("+-")
                || trimmed == "|"
            {
                continue;
            }

            if let Some(caps) = PY_FILE_FRAME_RE.captures(line) {
                let file = caps.get(1)?.as_str().trim().to_owned();
                let line_num = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
                let function = caps
                    .get(3)
                    .map_or_else(|| "<module>".to_owned(), |m| m.as_str().trim().to_owned());
                let origin = Self::classify_frame(&file, &function);
                current_frames.push(StackFrame {
                    index: None,
                    function,
                    file: Some(file),
                    line: line_num,
                    column: None,
                    origin,
                });
                continue;
            }

            // Indented source code preview lines are skipped once frames have started.
            if line.starts_with("    ") || trimmed.starts_with("| ") {
                continue;
            }

            if let Some(err_ty) = Self::extract_exception_type(trimmed) {
                let cleaned_headline = trimmed.trim_start_matches('+').trim().to_owned();
                current_error_type = Some(err_ty);
                current_headline = Some(cleaned_headline);
            }
        }

        if !current_frames.is_empty() || current_headline.is_some() {
            sections.push((current_frames, current_headline, current_error_type));
        }

        // Canonical innermost-first frame order:
        // Final (outermost) exception's frames reversed first, followed by earlier chained sections reversed.
        let mut ordered_frames: Vec<StackFrame> = Vec::new();
        let mut caused_by: Vec<String> = Vec::new();
        let mut primary_headline = String::new();
        let mut primary_error_type: Option<String> = None;

        if let Some((last_frames, last_headline, last_err_ty)) = sections.pop() {
            for (sec_frames, sec_headline, _) in &sections {
                if let Some(h) = sec_headline {
                    caused_by.push(h.clone());
                }
                let _ = sec_frames;
            }
            if let Some(h) = last_headline {
                primary_headline = h;
            }
            primary_error_type = last_err_ty;

            ordered_frames.extend(last_frames.into_iter().rev());
            for (sec_frames, _, _) in sections.into_iter().rev() {
                ordered_frames.extend(sec_frames.into_iter().rev());
            }
        }

        if ordered_frames.is_empty() {
            return None;
        }

        for (idx, frame) in ordered_frames.iter_mut().enumerate() {
            frame.index = Some(idx);
        }

        if primary_headline.is_empty() {
            primary_headline = lines
                .iter()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map_or_else(|| "Python traceback".to_owned(), |l| l.trim().to_owned());
        }

        Some(StackTrace {
            dialect: self.name().to_owned(),
            error_type: primary_error_type,
            headline: primary_headline,
            caused_by,
            frames: ordered_frames,
            raw_lines: lines.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_python_traceback_innermost_first_with_frame_classification() {
        let dialect = PythonStackTraceDialect;
        let lines: Vec<String> = [
            "Traceback (most recent call last):",
            r#"  File "/usr/local/lib/python3.12/asyncio/tasks.py", line 314, in __step"#,
            "    result = coro.send(None)",
            r#"  File "/usr/local/lib/python3.12/site-packages/fastapi/routing.py", line 212, in app"#,
            "    raw_response = await run_endpoint_function()",
            r#"  File "/app/src/billing/stripe_client.py", line 88, in charge"#,
            "    return client.post(url)",
            "           ^^^^^^^^^^^^^^^^",
            "httpx.ConnectTimeout: timed out connecting to api.stripe.com",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        assert!(dialect.is_trace_start(&lines[0]));
        let trace = dialect
            .parse(&lines)
            .expect("should parse python traceback");
        assert_eq!(trace.dialect, "python");
        assert_eq!(trace.error_type.as_deref(), Some("httpx.ConnectTimeout"));
        assert_eq!(
            trace.headline,
            "httpx.ConnectTimeout: timed out connecting to api.stripe.com"
        );
        assert_eq!(trace.frames.len(), 3);

        // Innermost crash frame must be first (index 0).
        assert_eq!(trace.frames[0].index, Some(0));
        assert_eq!(trace.frames[0].function, "charge");
        assert_eq!(
            trace.frames[0].file.as_deref(),
            Some("/app/src/billing/stripe_client.py")
        );
        assert_eq!(trace.frames[0].line, Some(88));
        assert_eq!(trace.frames[0].origin, FrameOrigin::Application);

        assert_eq!(trace.frames[1].origin, FrameOrigin::Dependency);
        assert_eq!(trace.frames[2].origin, FrameOrigin::Runtime);
    }

    #[test]
    fn parses_chained_python_exceptions() {
        let dialect = PythonStackTraceDialect;
        let lines: Vec<String> = [
            "Traceback (most recent call last):",
            r#"  File "/app/src/db/pool.py", line 31, in acquire"#,
            "    return psycopg.connect(dsn)",
            "psycopg.OperationalError: connection refused",
            "",
            "The above exception was the direct cause of the following exception:",
            "",
            "Traceback (most recent call last):",
            r#"  File "/app/src/api/orders.py", line 74, in create_order"#,
            "    conn = pool.acquire()",
            "app.errors.DatabaseUnavailableError: failed to create order 42",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        assert!(dialect.bridges_blank_line(
            "The above exception was the direct cause of the following exception:"
        ));
        let trace = dialect.parse(&lines).expect("should parse chained trace");
        assert_eq!(
            trace.error_type.as_deref(),
            Some("app.errors.DatabaseUnavailableError")
        );
        assert_eq!(
            trace.headline,
            "app.errors.DatabaseUnavailableError: failed to create order 42"
        );
        assert_eq!(
            trace.caused_by,
            vec!["psycopg.OperationalError: connection refused"]
        );
        assert_eq!(trace.frames.len(), 2);
        assert_eq!(trace.frames[0].function, "create_order");
        assert_eq!(trace.frames[1].function, "acquire");
    }
}
