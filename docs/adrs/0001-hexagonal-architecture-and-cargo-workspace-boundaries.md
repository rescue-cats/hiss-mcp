---
id: ADR-0001
title: Hexagonal Architecture and Cargo Workspace Boundaries
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Enforce Hexagonal Architecture at compile time using a four-crate Rust 1.100+ Cargo workspace separating pure domain, engine pipelines, outbound adapters, and the MCP/CLI entrypoint.
applies_to:
  - Cargo.toml
  - crates/hiss-domain/**
  - crates/hiss-engine/**
  - crates/hiss-adapters/**
  - crates/hiss-mcp/**
deciders:
  - user
  - architect
tags:
  - architecture
  - hexagonal
  - workspace
  - rust
checks:
  - id: forbid-unsafe-code-lint
    kind: require_pattern
    paths:
      - Cargo.toml
    pattern: 'unsafe_code\s*=\s*"forbid"'
    message: Workspace Cargo.toml must forbid unsafe code at the lint level (ADR-0001).
  - id: rust-edition-2024
    kind: require_pattern
    paths:
      - Cargo.toml
    pattern: 'edition\s*=\s*"2024"'
    message: Workspace Cargo.toml must stay on Rust Edition 2024 (ADR-0001).
  - id: rust-msrv-1-100
    kind: require_pattern
    paths:
      - Cargo.toml
    pattern: 'rust-version\s*=\s*"1\.100'
    message: Workspace Cargo.toml must declare rust-version 1.100+ (ADR-0001).
  - id: domain-no-io-or-outer-deps
    kind: forbid_pattern
    paths:
      - crates/hiss-domain/Cargo.toml
    pattern: '^\s*(tokio|rmcp|axum|hyper|hiss-engine|hiss-adapters|hiss-mcp)\b'
    message: hiss-domain must remain pure with zero async runtime, MCP, or outer-crate dependencies (ADR-0001).
  - id: engine-no-adapter-or-mcp-deps
    kind: forbid_pattern
    paths:
      - crates/hiss-engine/Cargo.toml
    pattern: '^\s*(hiss-adapters|hiss-mcp|rmcp|axum|hyper)\b'
    message: hiss-engine must not depend on hiss-adapters, hiss-mcp, or protocol/HTTP crates (ADR-0001).
  - id: adapters-no-engine-or-mcp-deps
    kind: forbid_pattern
    paths:
      - crates/hiss-adapters/Cargo.toml
    pattern: '^\s*(hiss-engine|hiss-mcp|rmcp|axum)\b'
    message: hiss-adapters must depend only on hiss-domain, never hiss-engine or hiss-mcp (ADR-0001).
  - id: no-unsafe-blocks-in-src
    kind: forbid_pattern
    paths:
      - crates/*/src/**/*.rs
    pattern: '\bunsafe\s*(\{|fn\b|impl\b|trait\b)'
    message: Unsafe Rust is forbidden across all workspace crates (ADR-0001).
---

# Hexagonal Architecture and Cargo Workspace Boundaries

## Context and Problem Statement

hiss-mcp ingests heterogeneous local log streams (Docker Engine API, systemd journald, local files), runs stateful parsing/collapsing/anomaly/correlation pipelines, redacts secrets, and serves AI coding agents over MCP (stdio and Streamable HTTP). Without strict architectural boundaries, protocol schemas, OS-specific subprocess/socket I/O, and core log-intelligence algorithms quickly tangle, making testing brittle and future language/source plugins costly. We also require Rust 1.100+ (Edition 2024) and strict adherence to ADRs.

## Considered Options

- Multi-crate Cargo workspace with compile-time hexagonal boundaries (hiss-domain, hiss-engine, hiss-adapters, hiss-mcp)
- Single crate with internal module privacy and clippy/lint boundary checks
- Two-crate split (hiss-core library + hiss-mcp binary)

## Decision Outcome

Adopt a four-crate Cargo workspace (Rust 1.100+, Edition 2024) enforcing Hexagonal Architecture (Ports and Adapters) at compile time:

1. `crates/hiss-domain`: Pure domain entities, value objects (`LogEvent`, `LogSourceId`, `Severity`, `StackTrace`, `TraceCluster`, `AnomalyWindow`, `TraceTimeline`, `DetailLevel`, `TokenBudget`), domain errors, and port traits (`LogSource`, `JournalBackend`, `LineParser`, `StackTraceDialect`, `SecretRedactor`, `SessionStore`). Zero I/O, zero async runtime dependencies, and zero MCP protocol crates.
2. `crates/hiss-engine`: Pure processing pipelines and application use cases depending exclusively on `hiss-domain` — parsing registry, ANSI stripping, pluggable stack-trace collapsing, Drain-style template clustering, multi-signal anomaly detection, cross-source `trace_id` stitching, secret redaction, token-budgeted formatting, and bounded in-memory session caching.
3. `crates/hiss-adapters`: Outbound infrastructure adapters depending only on `hiss-domain` — Docker Engine HTTP-over-Unix-socket adapter, journald adapter, scoped local file adapter, and layered `hiss.toml`/environment configuration loader.
4. `crates/hiss-mcp`: Inbound MCP protocol adapter and CLI binary wiring `hiss-adapters` into `hiss-engine`, exposing MCP tools/prompts over stdio and Streamable HTTP plus CLI `serve` and `doctor` commands.

Dependency direction is strictly acyclic: `hiss-mcp -> {hiss-engine, hiss-adapters, hiss-domain}`, `hiss-engine -> hiss-domain`, `hiss-adapters -> hiss-domain`. Neither `hiss-domain` nor `hiss-engine` may depend on `hiss-adapters` or `hiss-mcp`.

## Consequences

### Positive

- Domain and processing invariants are enforced at compile time by Cargo's dependency graph; accidental I/O or MCP leakage into core logic fails to compile.
- Pure domain and engine logic can be unit-tested deterministically at high speed without Docker, journald, or network fixtures.
- New log sources, stack-trace dialects, or transports can be added in isolation without touching core algorithms.

### Negative

- Slightly more boilerplate converting between domain value objects and adapter/MCP DTOs across crate boundaries.
- Workspace dependency versions must be coordinated in the root Cargo.toml.

