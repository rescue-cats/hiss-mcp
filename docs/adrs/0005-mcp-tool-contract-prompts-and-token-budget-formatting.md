---
id: ADR-0005
title: MCP Tool Contract, Prompts, and Token-Budget Formatting
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Define the 8 MCP tools, 2 prompts, inline-evidence triage contract, compact text-first output with optional JSON, and strict max_tokens budgets.
applies_to:
  - crates/hiss-domain/src/budget.rs
  - crates/hiss-engine/src/format/**
  - crates/hiss-mcp/src/server.rs
deciders:
  - user
  - architect
tags:
  - mcp
  - token-budget
  - ux
  - prompts
relates_to:
  - ADR-0008
depends_on:
  - ADR-0001
  - ADR-0002
  - ADR-0004
checks:
  - id: require-tool-list-sources
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn list_sources\('
    message: MCP server must expose the list_sources tool (ADR-0005).
  - id: require-tool-triage-logs
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn triage_logs\('
    message: MCP server must expose the triage_logs tool (ADR-0005).
  - id: require-tool-inspect-cluster
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn inspect_cluster\('
    message: MCP server must expose the inspect_cluster tool (ADR-0005).
  - id: require-tool-slice-by-trace
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn slice_by_trace\('
    message: MCP server must expose the slice_by_trace tool (ADR-0005).
  - id: require-tool-slice-anomaly
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn slice_anomaly\('
    message: MCP server must expose the slice_anomaly tool (ADR-0005).
  - id: require-tool-search-logs
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn search_logs\('
    message: MCP server must expose the search_logs tool (ADR-0005).
  - id: require-tool-watch-and-unwatch
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn watch_source\('
    message: MCP server must expose watch_source (ADR-0005).
  - id: require-tool-unwatch-source
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn unwatch_source\('
    message: MCP server must expose unwatch_source (ADR-0005).
  - id: require-mcp-prompts
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn triage_incident\('
    message: MCP server must expose the triage_incident workflow prompt (ADR-0005).
  - id: require-trace-request-prompt
    kind: require_pattern
    paths:
      - crates/hiss-mcp/src/server.rs
    pattern: 'pub async fn trace_request\('
    message: MCP server must expose the trace_request workflow prompt (ADR-0005).
---

# MCP Tool Contract, Prompts, and Token-Budget Formatting

## Context and Problem Statement

The core mission of hiss-mcp is cutting AI token consumption while keeping debugging fast and low-friction. Returning raw log tails or verbose JSON floods the agent's context window, while returning opaque cluster IDs without inline frames forces extra LLM turns just to see what crashed. We need a disciplined MCP contract that balances high information density with strict token budgets.

## Considered Options

- Progressive disclosure with inline evidence + compact text/Markdown default + optional JSON format + MCP prompts (triage-incident, trace-request)
- Ultra-minimal ID-only triage requiring a mandatory second round-trip to inspect any stack trace
- JSON-only responses or MCP structuredContent duplicated alongside text summaries

## Decision Outcome

Expose a focused, token-disciplined MCP surface built on the official `rmcp` Rust SDK:

1. **MCP Tools (8 tools)**:
   - `list_sources`: Enumerate available Docker containers, Compose project groups, systemd units, and configured/workspace local file sources, including health/fault indicators (restarts, OOMs, error hints).
   - `triage_logs`: Primary entry point. Queries one or more sources (or a Compose group), runs the full collapsing/anomaly/redaction pipeline, caches a session `snapshot_id`, and returns: severity counts, noise-suppressed count, detected `AnomalyWindow` list, and top-K collapsed error/stack-trace clusters **including pruned inline application frames**, occurrence counts, first/last seen, affected sources, sample `trace_id`s, and `cluster_id` handles.
   - `inspect_cluster`: Expand a `cluster_id` from the session snapshot to view the full unpruned stack trace, variable diffs across occurrences, affected sources, and sample raw lines with optional surrounding context.
   - `slice_by_trace`: Return a chronologically stitched, noise-reduced timeline across one or more sources for a given `trace_id` / `request_id` / `correlation_id`, with optional `context_secs`.
   - `slice_anomaly`: Zoom into a specific `anomaly_id` (from a snapshot) or explicit `timestamp` ± `window_secs`, returning collapsed context around the spike with noise stripped.
   - `search_logs`: Filtered query (regex, severity, field match, source, time range) with automatic deduplication and token budgeting.
   - `watch_source` / `unwatch_source`: Start/stop a bounded live ring-buffer subscription on a source for active debugging during the current session.

2. **MCP Prompts (2 prompts)**:
   - `triage-incident`: Guides an agent through `list_sources` → `triage_logs` → targeted `slice_anomaly` / `inspect_cluster` without pulling raw tails.
   - `trace-request`: Guides an agent to stitch a failing request end-to-end across services via `slice_by_trace`.

3. **Token Budget, Detail Levels & Output Format**:
   - Every query tool accepts `detail` (`compact` [default] | `balanced` | `verbose`), `max_tokens` (defaults: `compact` ≈ 900, `balanced` ≈ 2,000, `verbose` ≈ 6,000; configurable in `hiss.toml`), and `format` (`text` [default] | `json`).
   - `triage_logs`, `slice_by_trace`, and `search_logs` allow omitting `sources` to auto-discover available local sources (or reuse the latest session snapshot), eliminating mandatory `list_sources` round-trips.
   - `triage_logs` tags clusters with temporal patterns (`[NOVEL]`, `[SPIKE]`, `[STEADY]`), surfaces app-only pruned frames in `compact`/`balanced`, omits routine `INFO` templates when `WARN+` signal exists, and inlines pre-anomaly precursor events (~15s before onset) plus top cross-service `trace_id`s inside each `AnomalyWindow`.
   - Server `instructions` embeds concise parameter signatures for all tools so lazy-loading MCP clients do not need multiple schema-file reads before calling `triage_logs` or `slice_by_trace`.
   - Default `text` output uses compact, scannable Markdown/key-value sections with zero redundant JSON syntax overhead.
   - When output exceeds `max_tokens`, the formatter applies deterministic priority truncation (preserving top clusters, anomaly headers, and drill-down IDs) and appends an explicit truncation footer noting omitted counts and exact follow-up arguments.

## Consequences

### Positive

- Compact structured text/Markdown saves ~25-40% tokens compared to verbose JSON boilerplate while remaining effortlessly scannable by LLMs and humans.
- Inline pruned stack frames and sample trace_ids inside `triage_logs` often let an AI agent diagnose root causes in a single tool call without extra round-trips.
- Hard `max_tokens` budgets with progressive truncation and drill-down IDs guarantee `hiss-mcp` never blows up an agent's context window.

### Negative

- Two output formatters (compact text/Markdown and JSON) must be kept consistent and tested against token budget caps.
- Token estimation using a fast character/word heuristic (`~chars / 4`) is approximate rather than model-tokenizer exact.

