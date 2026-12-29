---
id: ADR-0008
title: Multi-Language Stack-Trace Dialects for Python, JavaScript/TypeScript, and Go
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Add pure-Rust Python, JavaScript/TypeScript (V8), and Go stack-trace dialects with multi-candidate dispatch, canonical innermost-first frames, blank-line bridging, and JSON stack-field extraction.
applies_to:
  - crates/hiss-domain/src/ports.rs
  - crates/hiss-engine/src/parse/**
  - crates/hiss-engine/src/collapse/**
deciders:
  - user
  - architect
tags:
  - parsing
  - stack-traces
  - dialects
  - python
  - javascript
  - go
relates_to:
  - ADR-0005
  - ADR-0006
depends_on:
  - ADR-0004
checks:
  - id: require-polyglot-dialect-modules
    kind: require_files
    paths:
      - crates/hiss-engine/src/parse/rust_dialect.rs
      - crates/hiss-engine/src/parse/python_dialect.rs
      - crates/hiss-engine/src/parse/js_dialect.rs
      - crates/hiss-engine/src/parse/go_dialect.rs
    message: Rust, Python, JS/TS, and Go stack-trace dialect modules must all exist (ADR-0008).
  - id: require-blank-line-bridging-hook
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/ports.rs
    pattern: 'fn bridges_blank_line\('
    message: StackTraceDialect must provide the bridges_blank_line hook for multi-block traces (ADR-0008).
  - id: require-embedded-stack-hook
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/ports.rs
    pattern: 'fn parse_embedded_stack\('
    message: StackTraceDialect must provide parse_embedded_stack for JSON-embedded stack traces (ADR-0008).
  - id: require-json-stack-extraction
    kind: require_pattern
    paths:
      - crates/hiss-engine/src/parse/mod.rs
    pattern: 'const EMBEDDED_STACK_KEYS'
    message: LogParser must retain JSON-embedded stack field extraction (ADR-0008).
---

# Multi-Language Stack-Trace Dialects for Python, JavaScript/TypeScript, and Go

## Context and Problem Statement

ADR-0004 introduced the `StackTraceDialect` trait and `DialectRegistry` with `RustStackTraceDialect` as the v1 reference implementation. Production local environments frequently run polyglot Docker Compose stacks combining Rust, Python (FastAPI/Django/Celery), JavaScript/TypeScript (Node.js/Bun/Deno), and Go services. Extending `hiss-engine` to collapse Python, JS/TS, and Go traces introduces cross-cutting parsing concerns not specified in ADR-0004: start-line ambiguity (`Error:` is shared by Rust anyhow chains and JS/TS V8 errors), opposite stack ordering (Python prints outermost-first while Rust/JS/Go print innermost-first), blank lines bridging chained Python exceptions or Go `panic:` + `goroutine` headers, volatile Go call arguments/offsets, and structured JSON stack fields (`stack`, `err.stack`, `exc_info`, `traceback`, `stacktrace`).

## Considered Options

- Add isolated Python, JS/TS (V8), and Go StackTraceDialect plugins with canonical innermost-first frame normalization, multi-candidate dialect dispatch, blank-line bridging, and JSON-embedded stack field extraction
- Parse only bare stderr traces without JSON stack-field extraction or blank-line bridging (simpler, but misses pino/winston/structlog/zap and splits Python chained exceptions and Go panics)
- Use external tree-sitter grammars or language-specific subprocesses for stack parsing (heavier dependencies and violates the pure-Rust minimal static binary goal in ADR-0007)

## Decision Outcome

Extend the `hiss-engine` parsing pipeline and `DialectRegistry` with three pure-Rust `StackTraceDialect` implementations (`python`, `javascript`, `go`) alongside `rust`, governed by five cross-dialect invariants:

1. **Multi-Candidate Dialect Dispatch**:
   - `DialectRegistry` exposes `matching_starts(line)` returning all dialects whose `is_trace_start` matches, in deterministic registration order (`rust`, `python`, `javascript`, `go`).
   - `LogParser` evaluates each matching candidate dialect (gathering continuations with that dialect's rules) and accepts the first `Some(StackTrace)` result. Ambiguous headers such as `Error: ...` therefore cleanly route to `rust` when followed by `Caused by:` / numbered frames and to `javascript` when followed by `at ...` frames, or fall back to single-line parsing when no stack frames follow.

2. **Blank-Line Bridging and Prefixed Start Lines**:
   - Extend `StackTraceDialect` with a defaulted `bridges_blank_line(&self, next_non_empty: &str) -> bool` hook so a single empty line inside Python chained-exception bridges or between Go `panic:` / `fatal error:` and `goroutine N [running]:` does not fragment one trace into multiple events.
   - Strip optional leading RFC3339 timestamps and plain severity prefixes on the candidate start line before dialect matching (preserving the parsed timestamp and severity on the resulting `LogEvent`).

3. **Structured JSON Embedded Stack Extraction**:
   - During JSON log parsing, inspect standard stack-trace fields (`stack`, `stacktrace`, `stack_trace`, `traceback`, `exc_info`, `exception`) as well as nested `err.stack` / `error.stack` objects (covering pino, winston, bunyan, structlog, python-json-logger, zap, and slog).
   - Parse extracted multi-line strings through `DialectRegistry` (including headerless Go `zap` frame stacks paired with the log `message`), redact secrets in the parsed trace, and omit the raw unpruned stack blob from `LogEvent.fields` to prevent duplicate token bloat.

4. **Canonical Innermost-First Frame Ordering**:
   - All dialects emit `StackTrace.frames` ordered **innermost (crash site) first** so `hiss-engine::collapse` fingerprinting and compact frame pruning work uniformly across languages.
   - `PythonStackTraceDialect` therefore reverses parsed `File "...", line N, in fn` frames (most recent call first), extracts the final exception line as `headline` and `error_type`, and records earlier chained exceptions (`During handling of...` / `The above exception was the direct cause...`) in `caused_by`.

5. **Language-Specific Normalization and `FrameOrigin` Classification**:
   - **Python (`python`)**: Handles `Traceback (most recent call last):`, `File "<path>", line <n>, in <fn>`, Python 3.11+ caret markers (`~~~^^^`), and chained exception bridges. Classifies `<frozen ...>` and stdlib paths as `Runtime`, `site-packages/`/`dist-packages/`/`venv/` as `Dependency`, and remaining frames as `Application`.
   - **JavaScript / TypeScript (`javascript`)**: Handles V8/Node/Bun/Deno `<Name>Error:`/`Exception:` headers (including `FATAL ERROR:`), `at [async] [new] <fn> (<loc>:<line>:<col>)` and `file://` ESM URLs, and Node `[cause]:` chains. Requires at least one parsed frame (or `FATAL ERROR:`) to avoid false positives on plain `Error:` lines. Classifies `node:*`/`internal/*`/`bun:*`/`ext:deno_*`/`<anonymous>` as `Runtime`, `node_modules/`/`.pnpm/`/`.yarn/` as `Dependency`, and remaining frames as `Application`.
   - **Go (`go`)**: Handles `panic:`, `fatal error:`, `[signal ...]`, `goroutine <id> [<state>]:`, two-line `pkg.Func(args)\n\t/path/file.go:line +0xoffset`, `created by ...`, and headerless `zap` stacks. Strips volatile pointer argument lists and `+0x...` PC offsets from `StackFrame.function` for stable collapsing. Consumes multi-goroutine crash dumps as one event while keeping the primary crashing goroutine's frames in `frames` (recording additional goroutine counts in `caused_by`). Classifies `runtime.*` and Go stdlib (`/usr/local/go/src/`) as `Runtime`, `/pkg/mod/` and `/vendor/` as `Dependency`, and remaining frames as `Application`.
   - Severity mapping treats `error_type` of `"panic"` or `"fatal"` as `Severity::Fatal` and all other stack traces as `Severity::Error` (unless overridden by a higher explicit prefix severity).

## Consequences

### Positive

- Consistent innermost-first frame ordering across Rust, Python, JS/TS, and Go lets the shared fingerprinting and compact frame-pruning pipeline highlight the exact crash site without language-specific branches in collapse or format modules.
- Multi-candidate dialect dispatch eliminates collisions on shared prefixes like `Error:` between Rust anyhow chains and JS/TS V8 traces.
- Supporting blank-line bridging, timestamp/level-prefixed trace starts, and JSON-embedded stack fields (pino, winston, structlog, zap) makes multi-language collapsing work across real container and structured-logging setups.
- Stripping volatile Go pointer arguments and PC offsets ensures identical Go panics collapse reliably into a single TraceCluster.

### Negative

- Heuristic path/package classifiers for runtime vs dependency vs application frames can misclassify unconventional vendor paths or self-hosted stdlib checkouts; users may eventually need configurable application package prefixes in hiss.toml.
- Trying multiple candidate dialects on ambiguous start lines (such as `Error:`) adds minor per-trace parsing work, bounded by the small fixed dialect registry and line cap.
- Suppressing secondary goroutines from Go crash fingerprints trades away full deadlock graph visibility in compact triage mode (raw lines remain accessible via inspect_cluster).

