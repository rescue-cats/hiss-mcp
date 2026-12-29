---
id: ADR-0004
title: Pluggable Parsing, Stack-Trace Collapsing, and Multi-Signal Anomaly Engine
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Design a pure-Rust parsing, pluggable stack-trace collapsing (Rust v1), Drain-style template clustering, multi-signal anomaly detection, and cross-source trace_id stitching engine.
applies_to:
  - crates/hiss-domain/src/events.rs
  - crates/hiss-domain/src/analysis.rs
  - crates/hiss-engine/src/parse/**
  - crates/hiss-engine/src/collapse/**
  - crates/hiss-engine/src/anomaly/**
  - crates/hiss-engine/src/trace/**
deciders:
  - user
  - architect
tags:
  - parsing
  - stack-traces
  - collapsing
  - anomaly-detection
  - tracing
depends_on:
  - ADR-0001
  - ADR-0002
checks:
  - id: require-stack-trace-dialect-port
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/ports.rs
    pattern: 'pub trait StackTraceDialect'
    message: Stack-trace parsing must stay behind the pluggable StackTraceDialect port trait (ADR-0004).
  - id: require-ansi-stripping
    kind: require_pattern
    paths:
      - crates/hiss-engine/src/parse/mod.rs
    pattern: 'static ANSI_RE'
    message: Universal line parser must strip ANSI escape sequences before parsing (ADR-0004).
  - id: require-engine-pipeline-modules
    kind: require_files
    paths:
      - crates/hiss-engine/src/parse/mod.rs
      - crates/hiss-engine/src/collapse/mod.rs
      - crates/hiss-engine/src/anomaly/mod.rs
      - crates/hiss-engine/src/trace/mod.rs
    message: Core engine pipeline modules (parse, collapse, anomaly, trace) must remain separated (ADR-0004).
---

# Pluggable Parsing, Stack-Trace Collapsing, and Multi-Signal Anomaly Engine

## Context and Problem Statement

Raw log tails waste thousands of context-window tokens on repeated stack traces, ANSI escape codes, healthcheck chatter, and high-frequency info lines—yet over-aggressive summarization forces the AI agent into multiple follow-up round-trips to find the root cause. Furthermore, while v1 prioritizes universal log formats and Rust stack traces, users will want clean extensibility for other language ecosystems later.

## Considered Options

- Universal line parser + pluggable StackTraceDialect registry (Rust in v1) + balanced collapsing/template clustering + multi-signal anomaly detection + cross-source trace_id stitching
- Stack-trace collapsing only without non-stack template clustering or noise suppression
- Hardcoded regexes for all languages in a monolithic parser without dialect extension points

## Decision Outcome

Build a modular, pure-Rust processing pipeline in `hiss-engine` structured around pluggable domain traits:

1. **Universal Line Parsing & Normalization**:
   - Strip ANSI escape sequences before parsing.
   - Auto-detect and parse **Structured JSON** (tracing-subscriber, pino, zap, slog, journald JSON), **`logfmt`** (`key=value`), and **plain text / syslog** lines into normalized `LogEvent` records (`timestamp`, `severity`, `source`, `message`, `fields`, `trace_id`, `span_id`, `raw`).

2. **Pluggable `StackTraceDialect` Registry (Rust First)**:
   - Define a `StackTraceDialect` trait responsible for detecting multi-line trace boundaries, extracting error headline/type, parsing ordered `StackFrame` entries, tagging frames as **application vs runtime/std/dependency**, and normalizing volatile tokens (memory addresses, UUIDs, request IDs, timestamps, numeric IDs, hex hashes).
   - Ship `RustStackTraceDialect` in v1 covering `thread '...' panicked at ...`, `RUST_BACKTRACE=1` / `full` frames (`0: crate::mod::fn at src/file.rs:line:col`), and `anyhow`/`eyre` `Caused by:` error chains.
   - Register dialects in a `DialectRegistry` so adding JS/TS, Python, Go, Java, or PHP is an additive, isolated plugin.

3. **Balanced Collapsing & Noise Reduction**:
   - **Stack-trace collapsing**: Fingerprint normalized error headline + top application frames to collapse identical stack traces into a single `TraceCluster` with `count`, `first_seen`, `last_seen`, `affected_sources`, `sample_trace_ids`, `pruned_frames` (app frames prioritized), and `variable_diffs` (distinct dynamic values seen across occurrences).
   - **Template clustering (Drain-style token normalization)**: Collapse repetitive non-stack lines (replacing UUIDs, IPs, hex, numbers, quoted paths with placeholders) into counted templates while preserving representative examples.
   - **Noise suppression**: Configurable suppression of healthchecks (`/health`, `/ready`, `/metrics`, `kube-probe`), keepalives, and user-defined drop patterns, reporting suppressed line counts transparently so nothing disappears silently.

4. **Multi-Signal Anomaly Window Detection**:
   - Bucket events across the queried window (adaptive bucket size, e.g., 10s–60s) and detect anomaly windows from three signals:
     1. **Rate bursts**: Error/warn rate exceeding rolling baseline via robust median/MAD or burst-ratio threshold.
     2. **Novel error fingerprints**: Sudden first appearance of previously unseen high-severity clusters within the window.
     3. **Lifecycle faults**: Docker `OOMKilled`, non-zero exits, container restarts, panics, or systemd unit failures.
   - Merge adjacent anomalous buckets into bounded `AnomalyWindow` records with reason tags and peak timestamps.

5. **Cross-Source `trace_id` Correlation**:
   - Automatically extract correlation identifiers from structured fields (`trace_id`, `traceId`, `request_id`, `requestId`, `correlation_id`, `x-request-id`, OpenTelemetry `traceparent`, `span_id`), plain-text key-value patterns, and user-configured regex aliases in `hiss.toml`.
   - Stitch matching events across all queried sources into a single chronologically ordered `TraceTimeline`, optionally including bounded ±N second surrounding context.

## Consequences

### Positive

- Dramatically cuts AI token usage by collapsing duplicate stack traces and repetitive noisy lines while retaining occurrence counts, time spans, variable diffs, and pruned application frames.
- Adding new language stack-trace dialects (JS/TS, Python, Go, Java, PHP) requires only implementing and registering a `StackTraceDialect` without modifying core engine pipelines.
- Cross-source `trace_id` stitching gives agents a single chronological request view spanning Docker services, systemd units, and local files.
- Multi-signal anomaly detection surfaces bursts, novel error signatures, and OOM/restart lifecycle faults automatically.

### Negative

- Heuristic anomaly detection on short windows can produce occasional false positives when baseline traffic is sparse; thresholds must be configurable.
- Multi-line stack-trace reassembly requires a bounded lookahead/flush buffer when streaming lines.

