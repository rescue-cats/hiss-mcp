use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::analysis::StackTrace;
use crate::error::DomainError;
use crate::events::RawLogLine;
use crate::source::{FetchResult, LogSourceId, QueryWindow, SourceDescriptor, SourceKind};

/// Runtime-agnostic boxed future so `hiss-domain` stays completely free of async runtimes.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Callback sink used by adapters to stream live raw log lines into a session watch ring buffer.
pub trait RawLineSink: Send + Sync {
    fn push(&self, line: RawLogLine);
}

/// Guard handle that terminates an active background watch when stopped or dropped.
pub trait WatchGuard: Send + Sync {
    fn stop(&self);

    /// Number of currently active underlying log streams managed by this watch (ADR-0009).
    fn active_streams(&self) -> usize {
        1
    }
}

/// Outbound port for discovering, querying, and live-watching log sources (ADR-0001, ADR-0013).
pub trait LogSource: Send + Sync {
    fn list_sources(&self) -> BoxFuture<'_, Result<Vec<SourceDescriptor>, DomainError>>;

    fn fetch(
        &self,
        source: &LogSourceId,
        window: &QueryWindow,
    ) -> BoxFuture<'_, Result<Vec<FetchResult>, DomainError>>;

    fn start_watch(
        &self,
        source: &LogSourceId,
        sink: Arc<dyn RawLineSink>,
    ) -> BoxFuture<'_, Result<Box<dyn WatchGuard>, DomainError>>;
}

/// Pluggable container runtime adapter (Docker Engine now; extensible to containerd, Kata
/// Containers, Podman, or CRI runtimes without modifying `hiss-engine`, ADR-0013).
pub trait ContainerRuntime: LogSource {
    /// Short runtime name used in diagnostics and `doctor` output (e.g. `"docker"`).
    fn runtime_name(&self) -> &'static str;

    /// Returns `true` when this runtime adapter handles the given `SourceKind`.
    fn handles(&self, kind: SourceKind) -> bool;

    /// Probe container runtime connectivity and permissions for `hiss-mcp doctor`.
    fn health_check(&self) -> BoxFuture<'_, Result<String, DomainError>>;
}

/// Pluggable language stack-trace parser and frame classifier (ADR-0004, ADR-0008).
pub trait StackTraceDialect: Send + Sync {
    fn name(&self) -> &'static str;

    fn is_trace_start(&self, line: &str) -> bool;

    fn is_trace_continuation(&self, line: &str) -> bool;

    /// Whether an empty line may bridge two sections of the same trace when `next_non_empty`
    /// continues the trace (e.g. Python chained exceptions or Go `panic:` before `goroutine`).
    fn bridges_blank_line(&self, next_non_empty: &str) -> bool {
        let _ = next_non_empty;
        false
    }

    fn parse(&self, lines: &[String]) -> Option<StackTrace>;

    /// Parse a stack trace embedded inside a structured log field (e.g. JSON `stack`, `exc_info`,
    /// or `stacktrace`). Defaults to standard `is_trace_start` + `parse`, while dialects such as
    /// Go can override to handle headerless `zap` frame stacks using `headline_hint`.
    fn parse_embedded_stack(
        &self,
        lines: &[String],
        headline_hint: Option<&str>,
    ) -> Option<StackTrace> {
        let _ = headline_hint;
        let first = lines.iter().find(|l| !l.trim().is_empty())?;
        if !self.is_trace_start(first.trim()) {
            return None;
        }
        self.parse(lines)
    }
}

/// Secret redaction boundary applied before caching or formatting (ADR-0006).
pub trait SecretRedactor: Send + Sync {
    fn redact_text(&self, input: &str) -> String;

    fn redact_field(&self, key: &str, value: &str) -> String;
}
