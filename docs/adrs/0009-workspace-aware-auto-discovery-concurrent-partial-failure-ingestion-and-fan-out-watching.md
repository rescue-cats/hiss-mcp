---
id: ADR-0009
title: Workspace-Aware Auto-Discovery, Concurrent Partial-Failure Ingestion, and Fan-Out Watching
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Add workspace-aware bounded auto-discovery, opt-in journald fallback, concurrent partial-failure fetching, and single-ring fair-eviction fan-out watches for Compose projects and file globs while staying strictly in-memory.
applies_to:
  - crates/hiss-domain/src/session.rs
  - crates/hiss-domain/src/security.rs
  - crates/hiss-domain/src/analysis.rs
  - crates/hiss-domain/src/ports.rs
  - crates/hiss-adapters/src/runtimes/docker.rs
  - crates/hiss-adapters/src/files.rs
  - crates/hiss-engine/src/session/**
  - crates/hiss-engine/src/service.rs
  - crates/hiss-engine/src/format/**
deciders:
  - user
  - architect
tags:
  - auto-discovery
  - compose
  - watch
  - concurrency
  - resilience
relates_to:
  - ADR-0006
  - ADR-0007
depends_on:
  - ADR-0002
  - ADR-0003
  - ADR-0005
checks:
  - id: require-max-auto-sources-limit
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/session.rs
    pattern: 'pub max_auto_sources:\s*usize'
    message: SessionLimits must cap auto-discovered sources via max_auto_sources (ADR-0009).
  - id: require-fetch-concurrency-limit
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/session.rs
    pattern: 'pub fetch_concurrency:\s*usize'
    message: SessionLimits must bound concurrent source fetches via fetch_concurrency (ADR-0009).
  - id: require-fair-eviction-tracking
    kind: require_pattern
    paths:
      - crates/hiss-engine/src/session/mod.rs
    pattern: 'member_counts:'
    message: WatchRingBuffer must track per-member counts for fair eviction in fan-out watches (ADR-0009).
  - id: require-active-streams-watch-status
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/session.rs
    pattern: 'pub active_streams:\s*usize'
    message: WatchStatus must expose active_streams for fan-out watch visibility (ADR-0009).
  - id: require-configurable-compose-files
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/security.rs
    pattern: 'pub compose_files:\s*Vec<String>'
    message: DockerScopeConfig must expose built-in configurable compose_files patterns (ADR-0009).
  - id: require-extra-compose-files
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/security.rs
    pattern: 'pub extra_compose_files:\s*Vec<String>'
    message: DockerScopeConfig must expose extra_compose_files to extend built-in defaults (ADR-0009).
---

# Workspace-Aware Auto-Discovery, Concurrent Partial-Failure Ingestion, and Fan-Out Watching

## Context and Problem Statement

Live usage and GA readiness review surfaced five real-world operational edge cases in the initial v0.1 engine and adapters: (1) DockerAdapter::list_sources emits both individual docker:<name> and group compose:<project> descriptors, causing unscoped triage_logs({}) to fetch every Compose container twice; (2) unscoped auto-discovery on busy hosts pulls every discovered container and dozens of idle systemd units sequentially; (3) a single disappeared container or failing source in fetch_many aborts the entire multi-source triage; (4) watch_source rejects compose:<project> and file:<glob> targets; and (5) a single noisy service inside a shared fan-out watch ring can evict quieter siblings. We remain strictly in-memory per ADR-0002 rather than introducing SQLite.

## Considered Options

- In-memory 80/20 hardening: workspace Compose auto-scoping, priority-tiered capped auto-discovery, opt-in journald, bounded concurrent fetch_many with partial-failure warnings, and single-ring fair-eviction fan-out watches for compose:<project> and file:<glob>
- Full Docker /events auto-reattach state machine in v0.1 (higher async lifecycle complexity and 1-second since-overlap subtleties; better deferred to a dedicated follow-up)
- Replace in-memory session storage with persistent SQLite (breaks pure-Rust static binary and zero-disk privacy posture of ADR-0002/0006/0007 without solving single-session MCP bottlenecks)

## Decision Outcome

Harden ingestion, auto-discovery, and live watching across `hiss-domain`, `hiss-adapters`, and `hiss-engine` while keeping all session state strictly in-memory (ADR-0002):

1. **Concrete-Source Auto-Discovery & Workspace Compose Scoping**:
   - Exclude synthetic `compose:<project>` group descriptors during unscoped auto-discovery so Compose containers are never fetched twice.
   - When `docker.allow_compose_projects` and `docker.allow_containers` are both unset in `hiss.toml`, detect the current workspace's Compose project in three passes: (1a) exact/ancestor match against container `com.docker.compose.project.working_dir` labels; (1b) descendant match against container `com.docker.compose.project.config_files` (or `working_dir`) labels using the ordered relative workspace patterns in `docker.compose_files` + `docker.extra_compose_files` (defaulting to root and `docker/` `compose.{yaml,yml}`, `docker-compose.{yaml,yml}`, `compose.local.{yaml,yml}`, `docker-compose.local.{yaml,yml}`); and (2) filesystem walk upward from `cwd` (stopping at `.git`) using the same relative glob patterns (reading column-0 `name:` or normalized parent directory basename). All patterns are validated as workspace-relative without `..`.
   - When matching containers exist for the detected workspace Compose project, strictly scope unscoped auto-discovery to that project's containers plus local workspace `.log` files (`list_sources()` and explicit `sources=[...]` retain full host access). If a workspace compose file exists with zero Docker containers, triage workspace `.log` files if present (with a warning) or fall back to prioritized host containers with a warning note.

2. **Priority Tiers, Bounded Auto-Discovery Cap, and Opt-In Journald**:
   - Prioritize unscoped candidates in deterministic tiers: (1) unhealthy/restarting/OOM/non-zero-exit Docker containers, (2) local workspace `.log` files, (3) healthy running Docker containers, (4) allowed `journal:<unit>` sources (only when `journald.allow_units` is explicitly configured), and (5) cleanly exited containers.
   - When `journald.allow_units` is empty, do not auto-pull dozens of OS systemd units; fall back to a single aggregated `journal:*` source only when no Docker or local-file sources exist.
   - Bound auto-discovered sources by `session.max_auto_sources` (default `12`, configurable via `hiss.toml` / `HISS_MAX_AUTO_SOURCES`).

3. **Bounded Concurrent `fetch_many` & Partial-Failure Transparency**:
   - Fetch multi-source queries concurrently using a bounded semaphore (`session.fetch_concurrency`, default `6`) while preserving deterministic result ordering.
   - Fail fast when a single explicit user-requested source fails; for multi-source explicit calls or auto-discovered calls, record failed sources in `warnings` and succeed partially unless all sources fail.
   - Extend `TriageReport` with `scope_note`, `omitted_sources`, and `warnings` (and `SearchReport` / `TraceTimeline` with `warnings`), all `#[serde(default)]`, rendered as 1-2 compact header lines so `compact` token budgets remain tight.

4. **Single-Ring Fan-Out Watching (`compose:<project>` & `file:<glob>`) with Fair Eviction**:
   - `DockerAdapter::start_watch` supports `compose:<project>` by spawning one follower stream per allowed member container writing into the shared `RawLineSink` with each line retaining its concrete `docker:<name>` source ID; `unwatch_source` stops all member streams atomically.
   - `LocalFileAdapter::start_watch` supports `file:<glob>` patterns (capped at 25 files, validated through `PathGuard`), polling periodically for newly created files matching the glob (tailed from byte 0) while preserving rotation/truncation handling for existing files (tailed from EOF).
   - `WatchRingBuffer` enforces per-member fair eviction when full (evicting the oldest entry from the member with the largest buffered count) so noisy containers/files cannot starve quieter siblings.
   - Extend `WatchGuard` with defaulted `active_streams()` and `WatchStatus` with `active_streams` (`#[serde(default)]`). Reading a fan-out watch ring in `fetch_many` groups buffered lines into per-source `FetchResult` records to preserve container/file attribution.

## Consequences

### Positive

- Eliminates double-fetching Compose containers during unscoped triage_logs({}) auto-discovery.
- Prevents busy hosts with dozens of unrelated containers or systemd units from saturating latency and token budgets on unscoped triage calls while keeping omitted sources and partial failures transparent.
- Bounded concurrent multi-source fetching speeds up polyglot and Compose triage and survives transient missing containers without aborting the entire report.
- Single-handle compose:<project> and file:<glob> watches simplify live multi-service debugging while preserving per-container/per-file attribution and fair ring eviction in pure safe Rust.

### Negative

- Static Compose fan-out watches do not automatically attach containers recreated after watch_source starts (Docker /events auto-reattach is deferred to a follow-up).
- Containerized hiss-mcp deployments whose internal cwd differs from host paths require mounting the compose file into cwd or setting docker.allow_compose_projects for workspace scoping to trigger.
- Per-member fair eviction scans the ring deque on eviction when multiple sources share a watch ring, trading negligible O(N) eviction work for noisy-neighbor protection.

