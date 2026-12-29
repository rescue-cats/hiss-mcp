---
id: ADR-0002
title: Hybrid Session-Scoped Ingestion and Memory Bounds
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Use on-demand bounded pulls paired with an LRU-capped in-memory session snapshot cache and optional live watch ring buffers for zero idle footprint and fast drill-downs.
applies_to:
  - crates/hiss-domain/src/session.rs
  - crates/hiss-engine/src/session/**
  - crates/hiss-engine/src/service.rs
deciders:
  - user
  - architect
tags:
  - ingestion
  - session
  - caching
  - memory-bounds
depends_on:
  - ADR-0001
checks:
  - id: no-embedded-disk-db
    kind: forbid_pattern
    paths:
      - Cargo.toml
      - crates/*/Cargo.toml
    pattern: '^\s*(rusqlite|sqlx|libsqlite3-sys|rocksdb|sled|redb)\b'
    message: Session state must remain strictly in-memory with no embedded disk database dependencies (ADR-0002).
  - id: require-snapshot-memory-bound
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/session.rs
    pattern: 'pub max_snapshot_memory_bytes:\s*usize'
    message: SessionLimits must define max_snapshot_memory_bytes for LRU memory capping (ADR-0002).
  - id: require-watch-ring-bounds
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/session.rs
    pattern: 'pub watch_ring_capacity_events:\s*usize'
    message: SessionLimits must define watch_ring_capacity_events for bounded live watches (ADR-0002).
---

# Hybrid Session-Scoped Ingestion and Memory Bounds

## Context and Problem Statement

AI agents typically debug in bursty multi-step workflows: they start with a broad triage summary, then inspect specific stack-trace clusters, slice by a discovered trace_id, or zoom into an anomaly window. Pure stateless pulls repeatedly re-read and re-parse the same large log windows on every follow-up call, while an always-on daemon introduces continuous background CPU/RAM usage, daemon lifecycle complexity, and friction for ad-hoc local log files.

## Considered Options

- Hybrid session-scoped ingestion (on-demand pull + bounded LRU session snapshots + optional live watch ring buffer)
- Pure on-demand stateless pull (fetch, process, and discard on every tool call)
- Always-on background daemon with persistent SQLite/ring-buffer ingestion store

## Decision Outcome

Adopt a hybrid session-scoped ingestion lifecycle inside `hiss-engine`:

1. **On-Demand First Query**: Any query (`triage_logs`, `slice_by_trace`, `slice_anomaly`, `search_logs`) pulls a bounded window directly from the requested source(s) (default window: last 15 minutes or up to 10,000 raw lines per source, configurable via `hiss.toml` and per-call parameters).
2. **Bounded Session Snapshots (LRU)**: Processed triage results, normalized events, and cluster indices are stored in a session-scoped in-memory snapshot cache keyed by `snapshot_id` and `cluster_id`. Total cached memory is strictly bounded (default: 64 MiB estimated footprint, LRU eviction of oldest snapshots). Follow-up calls (`inspect_cluster`, `slice_by_trace`, `slice_anomaly`) can reference a snapshot directly without re-scanning sources.
3. **Optional Live Watch Ring Buffer**: Agents may explicitly attach a bounded live ring buffer via `watch_source` (default capacity: 5,000 events / 8 MiB per watched source, configurable) for active debugging during the session, and detach via `unwatch_source` or automatic cleanup on session exit.
4. **Deterministic Bounds**: Every fetch and watch enforces hard line, byte, and time caps and reports truncation metadata honestly in responses whenever caps are hit.

## Consequences

### Positive

- Zero idle CPU/RAM footprint when no AI agent session is active.
- Instant cold start on first query via on-demand pull without waiting for background backfill.
- Fast follow-up drill-downs (inspect_cluster, slice_by_trace, slice_anomaly) hit in-memory session snapshots instead of re-reading and re-parsing raw logs.
- Strict byte/line caps prevent runaway memory usage even against noisy containers or large log files.

### Negative

- Engine must manage snapshot eviction, ring-buffer bounds, and explicit watch task cancellation on session shutdown.
- Anomaly baselines span only the queried window or actively watched duration rather than multi-day persistent history.

