use std::sync::LazyLock;

use regex::Regex;

use hiss_domain::{FrameOrigin, StackFrame, StackTrace, StackTraceDialect};

static GO_GOROUTINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^goroutine \d+ \[[^\]]+\]:$").expect("valid go goroutine regex"));

static GO_SIGNAL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\[signal [A-Z0-9_]+:.*\]$").expect("valid go signal regex"));

static GO_FILE_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s+(.+\.(?:go|s|c)):(\d+)(?:\s+\+0x[0-9a-fA-F]+)?(?:\s+.*)?$")
        .expect("valid go file line regex")
});

static GO_ELIDED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\.\.\.(?:additional|\d+)\s+frames?\s+elided\.\.\.$")
        .expect("valid go elided regex")
});

static RFC3339_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}").expect("valid rfc3339 line regex")
});

static UPPER_LEVEL_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[|\()?(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|ERR|FATAL|CRIT|CRITICAL|PANIC)(?:\]|\))?[:\s-]")
        .expect("valid upper level regex")
});

/// Go panic, fatal runtime error, goroutine dump, and `zap` stack-trace dialect (ADR-0008).
#[derive(Debug, Default)]
pub struct GoStackTraceDialect;

impl GoStackTraceDialect {
    /// Extract the normalized Go function name (with volatile pointer arguments stripped)
    /// from a standard runtime stack frame line such as:
    /// `github.com/acme/pay.(*Service).Charge(0xc0001a2000, {0x1234})`
    fn extract_go_func_name(line: &str) -> Option<String> {
        if line.starts_with(char::is_whitespace) {
            return None;
        }
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('{')
            || trimmed.starts_with('[')
            || RFC3339_LINE_RE.is_match(trimmed)
            || UPPER_LEVEL_LINE_RE.is_match(trimmed)
        {
            return None;
        }

        if let Some(rest) = trimmed.strip_prefix("created by ") {
            let func_part = rest.split(" in goroutine ").next().unwrap_or(rest).trim();
            if !func_part.is_empty() && !func_part.contains(' ') {
                return Some(func_part.to_owned());
            }
            return None;
        }

        if !trimmed.ends_with(')') {
            return None;
        }

        // Walk backwards to locate the opening `(` of the call argument list, skipping nested brackets.
        let bytes = trimmed.as_bytes();
        let mut paren_depth = 0i32;
        let mut brace_depth = 0i32;
        let mut bracket_depth = 0i32;
        let mut open_idx = None;

        for idx in (0..bytes.len()).rev() {
            match bytes[idx] {
                b')' => paren_depth += 1,
                b'(' => {
                    paren_depth -= 1;
                    if paren_depth == 0 && brace_depth == 0 && bracket_depth == 0 {
                        open_idx = Some(idx);
                        break;
                    }
                }
                b'}' => brace_depth += 1,
                b'{' => brace_depth -= 1,
                b']' => bracket_depth += 1,
                b'[' => bracket_depth -= 1,
                _ => {}
            }
        }

        let func_name = trimmed[..open_idx?].trim();
        if func_name.is_empty() {
            return None;
        }
        // Reject normal prose lines like `connection refused (os error 111)`.
        if !Self::is_valid_go_symbol(func_name) {
            return None;
        }
        Some(func_name.to_owned())
    }

    fn is_valid_go_symbol(sym: &str) -> bool {
        if sym == "panic" {
            return true;
        }
        if !sym.contains('.') {
            return false;
        }
        let mut in_generics = 0usize;
        for ch in sym.chars() {
            match ch {
                '[' => in_generics += 1,
                ']' => in_generics = in_generics.saturating_sub(1),
                c if c.is_whitespace() && in_generics == 0 => return false,
                _ => {}
            }
        }
        true
    }

    fn classify_frame(function: &str, file: Option<&str>) -> FrameOrigin {
        if let Some(p) = file {
            if p.contains("/pkg/mod/") || p.contains("/go/pkg/mod/") || p.contains("/vendor/") {
                return FrameOrigin::Dependency;
            }
            if p.contains("/usr/local/go/src/")
                || p.contains("/usr/lib/go/src/")
                || p.contains("/go/src/")
                || p.starts_with("runtime/")
            {
                return FrameOrigin::Runtime;
            }
        }
        if function == "panic"
            || function.starts_with("runtime.")
            || function.starts_with("runtime/")
            || function.starts_with("reflect.")
            || function.starts_with("syscall.")
            || function.starts_with("testing.")
            || function.starts_with("net/http.")
            || (file.is_none() && function.starts_with("internal/"))
        {
            return FrameOrigin::Runtime;
        }
        FrameOrigin::Application
    }

    /// Parse headerless `zap`/`slog` embedded stack traces consisting of alternating
    /// `pkg/path.Func` and `\t/path/file.go:line` pairs.
    fn parse_zap_stack(&self, lines: &[String], headline_hint: Option<&str>) -> Option<StackTrace> {
        let mut frames: Vec<StackFrame> = Vec::new();
        let mut i = 0usize;
        while i < lines.len() {
            let trimmed = lines[i].trim();
            if trimmed.is_empty() {
                i += 1;
                continue;
            }
            if !lines[i].starts_with(char::is_whitespace)
                && i + 1 < lines.len()
                && let Some(file_caps) = GO_FILE_LINE_RE.captures(&lines[i + 1])
            {
                let func_name = Self::extract_go_func_name(&lines[i])
                    .or_else(|| Self::is_valid_go_symbol(trimmed).then(|| trimmed.to_owned()));
                if let Some(function) = func_name {
                    let file = file_caps.get(1).map(|m| m.as_str().trim().to_owned());
                    let line_num = file_caps
                        .get(2)
                        .and_then(|m| m.as_str().parse::<u32>().ok());
                    let origin = Self::classify_frame(&function, file.as_deref());
                    frames.push(StackFrame {
                        index: Some(frames.len()),
                        function,
                        file,
                        line: line_num,
                        column: None,
                        origin,
                    });
                    i += 2;
                    continue;
                }
            }
            i += 1;
        }

        if frames.is_empty() {
            return None;
        }

        let headline = headline_hint
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .unwrap_or("Go stacktrace")
            .to_owned();

        Some(StackTrace {
            dialect: self.name().to_owned(),
            error_type: Some("stacktrace".to_owned()),
            headline,
            caused_by: Vec::new(),
            frames,
            raw_lines: lines.to_vec(),
        })
    }
}

impl StackTraceDialect for GoStackTraceDialect {
    fn name(&self) -> &'static str {
        "go"
    }

    fn is_trace_start(&self, line: &str) -> bool {
        let trimmed = line.trim();
        trimmed.starts_with("panic:")
            || trimmed.starts_with("fatal error:")
            || GO_GOROUTINE_RE.is_match(trimmed)
    }

    fn bridges_blank_line(&self, next_non_empty: &str) -> bool {
        let trimmed = next_non_empty.trim();
        GO_GOROUTINE_RE.is_match(trimmed)
            || trimmed == "runtime stack:"
            || trimmed.starts_with("created by ")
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
        GO_GOROUTINE_RE.is_match(trimmed)
            || GO_SIGNAL_RE.is_match(trimmed)
            || GO_FILE_LINE_RE.is_match(line)
            || GO_ELIDED_RE.is_match(trimmed)
            || trimmed == "runtime stack:"
            || trimmed.starts_with("created by ")
            || Self::extract_go_func_name(line).is_some()
    }

    fn parse(&self, lines: &[String]) -> Option<StackTrace> {
        if lines.is_empty() {
            return None;
        }

        let first = lines[0].trim();
        let mut headline = String::new();
        let mut error_type: Option<String> = None;
        let mut caused_by: Vec<String> = Vec::new();
        let mut frames: Vec<StackFrame> = Vec::new();
        let mut goroutine_count = 0usize;
        let mut in_primary_goroutine = true;
        let mut in_runtime_stack = false;

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if idx == 0 {
                if trimmed.starts_with("panic:") {
                    error_type = Some("panic".to_owned());
                    trimmed.clone_into(&mut headline);
                    continue;
                }
                if trimmed.starts_with("fatal error:") {
                    error_type = Some("fatal".to_owned());
                    trimmed.clone_into(&mut headline);
                    continue;
                }
                if GO_GOROUTINE_RE.is_match(trimmed) {
                    error_type = Some("goroutine_stack".to_owned());
                    trimmed.clone_into(&mut headline);
                    goroutine_count = 1;
                    continue;
                }
                return None;
            }

            if GO_SIGNAL_RE.is_match(trimmed) {
                caused_by.push(trimmed.to_owned());
                continue;
            }

            if trimmed == "runtime stack:" {
                in_runtime_stack = true;
                continue;
            }

            if GO_GOROUTINE_RE.is_match(trimmed) {
                in_runtime_stack = false;
                goroutine_count += 1;
                in_primary_goroutine = goroutine_count == 1;
                continue;
            }

            if !in_primary_goroutine || in_runtime_stack || GO_ELIDED_RE.is_match(trimmed) {
                continue;
            }

            if let Some(caps) = GO_FILE_LINE_RE.captures(line) {
                let file = caps.get(1).map(|m| m.as_str().trim().to_owned());
                let line_num = caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok());
                if let Some(last) = frames.last_mut() {
                    last.origin = Self::classify_frame(&last.function, file.as_deref());
                    last.file = file;
                    last.line = line_num;
                }
                continue;
            }

            if let Some(func_name) = Self::extract_go_func_name(line) {
                let origin = Self::classify_frame(&func_name, None);
                frames.push(StackFrame {
                    index: Some(frames.len()),
                    function: func_name,
                    file: None,
                    line: None,
                    column: None,
                    origin,
                });
            }
        }

        if goroutine_count > 1 {
            caused_by.push(format!(
                "+{} additional goroutine(s) in dump",
                goroutine_count - 1
            ));
        }

        if frames.is_empty() && !matches!(error_type.as_deref(), Some("panic" | "fatal")) {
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

    fn parse_embedded_stack(
        &self,
        lines: &[String],
        headline_hint: Option<&str>,
    ) -> Option<StackTrace> {
        let first = lines.iter().find(|l| !l.trim().is_empty())?;
        if self.is_trace_start(first.trim()) {
            return self.parse(lines);
        }
        self.parse_zap_stack(lines, headline_hint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_panic_strips_args_and_classifies_frames() {
        let dialect = GoStackTraceDialect;
        let lines: Vec<String> = [
            "panic: runtime error: invalid memory address or nil pointer dereference",
            "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x8a4b21]",
            "",
            "goroutine 42 [running]:",
            "github.com/acme/billing/internal/pay.(*Service).Charge(0xc0001a2000, {0x1234, 0xc0000b4010})",
            "\t/app/internal/pay/service.go:88 +0x145",
            "github.com/gin-gonic/gin.(*Context).Next(...)",
            "\t/go/pkg/mod/github.com/gin-gonic/gin@v1.9.1/context.go:174 +0x42",
            "net/http.HandlerFunc.ServeHTTP(0xc000123400?, {0x10a2c00, 0xc000234000}, 0xc000345000)",
            "\t/usr/local/go/src/net/http/server.go:2136 +0x29",
            "created by net/http.(*Server).Serve in goroutine 1",
            "\t/usr/local/go/src/net/http/server.go:3086 +0x5cb",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        assert!(dialect.is_trace_start(&lines[0]));
        assert!(dialect.bridges_blank_line("goroutine 42 [running]:"));

        let trace = dialect.parse(&lines).expect("should parse go panic");
        assert_eq!(trace.dialect, "go");
        assert_eq!(trace.error_type.as_deref(), Some("panic"));
        assert_eq!(trace.caused_by.len(), 1);
        assert!(trace.caused_by[0].contains("SIGSEGV"));
        assert_eq!(trace.frames.len(), 4);

        assert_eq!(
            trace.frames[0].function,
            "github.com/acme/billing/internal/pay.(*Service).Charge"
        );
        assert_eq!(
            trace.frames[0].file.as_deref(),
            Some("/app/internal/pay/service.go")
        );
        assert_eq!(trace.frames[0].line, Some(88));
        assert_eq!(trace.frames[0].origin, FrameOrigin::Application);

        assert_eq!(trace.frames[1].origin, FrameOrigin::Dependency);
        assert_eq!(trace.frames[2].origin, FrameOrigin::Runtime);
        assert_eq!(trace.frames[3].origin, FrameOrigin::Runtime);
    }

    #[test]
    fn consumes_multi_goroutine_fatal_dump_without_polluting_primary_frames() {
        let dialect = GoStackTraceDialect;
        let lines: Vec<String> = [
            "fatal error: concurrent map writes",
            "",
            "goroutine 19 [running]:",
            "github.com/acme/cache.(*Store).Set(0xc000012340, {0xc0000a1000, 0x8})",
            "\t/app/cache/store.go:54 +0x88",
            "",
            "goroutine 1 [IO wait]:",
            "internal/poll.runtime_pollWait(0x7f1234, 0x72)",
            "\t/usr/local/go/src/runtime/netpoll.go:343 +0x89",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let trace = dialect.parse(&lines).expect("should parse fatal dump");
        assert_eq!(trace.error_type.as_deref(), Some("fatal"));
        assert_eq!(trace.frames.len(), 1);
        assert_eq!(
            trace.frames[0].function,
            "github.com/acme/cache.(*Store).Set"
        );
        assert_eq!(trace.caused_by, vec!["+1 additional goroutine(s) in dump"]);
    }

    #[test]
    fn parses_headerless_zap_stacktrace() {
        let dialect = GoStackTraceDialect;
        let lines: Vec<String> = [
            "github.com/acme/billing/internal/pay.(*Service).Charge",
            "\t/app/internal/pay/service.go:88",
            "net/http.HandlerFunc.ServeHTTP",
            "\t/usr/local/go/src/net/http/server.go:2136",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let trace = dialect
            .parse_embedded_stack(&lines, Some("charge failed"))
            .expect("should parse zap stack");
        assert_eq!(trace.headline, "charge failed");
        assert_eq!(trace.frames.len(), 2);
        assert_eq!(trace.frames[0].origin, FrameOrigin::Application);
        assert_eq!(trace.frames[1].origin, FrameOrigin::Runtime);
    }
}
