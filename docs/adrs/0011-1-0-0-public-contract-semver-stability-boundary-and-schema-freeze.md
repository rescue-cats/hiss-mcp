---
id: ADR-0011
title: 1.0.0 Public Contract, SemVer Stability Boundary, and Schema Freeze
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Freeze MCP tools/prompts, additive format=json/doctor --json, hiss.toml/HISS_*, and CLI under 1.x SemVer; keep format=text, opaque IDs, and publish=false crates flexible; make docker.socket_path optional.
applies_to:
  - Cargo.toml
  - crates/*/Cargo.toml
  - crates/hiss-domain/src/security.rs
  - crates/hiss-mcp/src/server.rs
  - crates/hiss-mcp/src/main.rs
  - hiss.example.toml
checks:
  - id: workspace-crates-publish-false
    kind: require_pattern
    pattern: "^publish\\s*=\\s*false\\b"
    paths:
      - crates/hiss-domain/Cargo.toml
      - crates/hiss-engine/Cargo.toml
      - crates/hiss-adapters/Cargo.toml
      - crates/hiss-mcp/Cargo.toml
    message: All workspace crates must declare publish = false for 1.0.0 (distribution is GitHub Releases + GHCR, not crates.io) (ADR-0011).
    scope: all_files
  - id: docker-socket-path-optional
    kind: require_pattern
    pattern: "pub socket_path:\\s*Option<String>"
    paths:
      - crates/hiss-domain/src/security.rs
    message: DockerScopeConfig.socket_path must be Option<String> so omitted config triggers UDS auto-detection while explicit values pin the socket (ADR-0011).
  - id: workspace-package-metadata-complete
    kind: require_pattern
    pattern: "^repository\\s*="
    paths:
      - Cargo.toml
    message: Workspace Cargo.toml must declare complete package metadata (repository) before 1.0.0 freeze (ADR-0011).
  - id: workspace-version-1x
    kind: require_pattern
    pattern: "^version\\s*=\\s*\"1\\."
    paths:
      - Cargo.toml
    message: Workspace version must be bumped to 1.x when ADR-0011 is accepted for GA (ADR-0011).
deciders:
  - user
  - architect
tags:
  - semver
  - contract
  - schema
  - api-stability
  - ga
depends_on:
  - ADR-0003
  - ADR-0005
  - ADR-0006
  - ADR-0007
  - ADR-0009
---

# 1.0.0 Public Contract, SemVer Stability Boundary, and Schema Freeze

## Context and Problem Statement

Before tagging 1.0.0 General Availability, hiss-mcp must establish an explicit Semantic Versioning stability boundary so users and MCP clients know which interfaces are guaranteed backward-compatible across 1.x releases and which remain internal or free to evolve for token-efficiency improvements. Additionally, before freezing the hiss.toml schema, DockerScopeConfig.socket_path currently defaults to a hardcoded string ("/var/run/docker.sock"), making it ambiguous whether a user explicitly pinned the socket or left it unset for UDS auto-detection (rootless Docker, macOS sockets, DOCKER_HOST).

## Considered Options

- Freeze MCP tools/prompts, additive-only format=json & doctor --json, hiss.toml/HISS_*, and CLI flags under 1.x SemVer; exclude format=text prose, opaque IDs, and internal crates (publish = false); distribute via GitHub Releases + GHCR only
- Freeze the same contract plus publish workspace crates to crates.io (`cargo install hiss-mcp`) and add a schema_version field to JSON outputs
- Freeze everything including format=text prose layout and public Rust APIs across hiss-domain/hiss-engine/hiss-adapters

## Decision Outcome

Define the 1.0.0 public contract, SemVer stability boundary, pre-freeze schema cleanup, and distribution channels:

1. **SemVer-Frozen Surfaces (Backward-Compatible Across `1.x`)**:
   - **MCP surface (`ADR-0005`)**: All 8 tool names (`list_sources`, `triage_logs`, `inspect_cluster`, `slice_by_trace`, `slice_anomaly`, `search_logs`, `watch_source`, `unwatch_source`), their parameter names/types/defaults, and both prompts (`triage_incident`, `trace_request`). New optional parameters may be added in minor versions.
   - **Structured JSON outputs**: `format=json` tool payloads and `hiss-mcp doctor --json` follow additive-only evolution in `1.x` (no field renames, removals, or type changes). Outputs are versioned through the `hiss-mcp` SemVer release rather than a separate `schema_version` wrapper field.
   - **Configuration & environment**: `hiss.toml` table/key names, `HISS_*` environment variable names, and layered precedence (`ADR-0006`).
   - **CLI contract**: Subcommands (`serve`, `doctor`) and flags (`--stdio`, `--http`, `--config`, `--json`).

2. **Explicitly Outside `1.x` SemVer Guarantees**:
   - **`format=text` prose layout**: Compact Markdown/key-value formatting and truncation footers may be tuned across `1.x` releases to improve LLM token efficiency and debugging clarity.
   - **Opaque identifiers**: Internal string formats of `snapshot_id`, `cluster_id`, and `anomaly_id` are opaque handles and must not be parsed by clients.
   - **Internal Rust workspace crates**: `hiss-domain`, `hiss-engine`, `hiss-adapters`, and `hiss-mcp` are internal implementation crates marked `publish = false` in `Cargo.toml`; Rust library APIs are not part of the 1.0 SemVer promise.

3. **Pre-Freeze Configuration Adjustment & Metadata**:
   - Change `DockerScopeConfig.socket_path` from `String` to `Option<String>` (default `None`) before tagging `1.0.0`: omitted config triggers smart UDS auto-detection (`HISS_DOCKER_SOCKET` -> `DOCKER_HOST=unix://...` -> rootless `$XDG_RUNTIME_DIR/docker.sock` / `/run/user/$UID/docker.sock` -> macOS Docker Desktop/Colima/OrbStack sockets -> `/var/run/docker.sock`), while an explicit `docker.socket_path` in `hiss.toml` pins that exact UDS path (staying UDS-only per `ADR-0003`; `tcp://` proxies remain deferred to `1.1+`).
   - Populate workspace `Cargo.toml` metadata (`description`, `repository`, `readme`, `keywords`, `categories`) and bump workspace version to `1.0.0` at GA freeze.

4. **1.0.0 Distribution Channels**:
   - Distribute `hiss-mcp` exclusively via GitHub Releases (static musl tarballs + `SHA256SUMS`) and GitHub Container Registry (`ghcr.io`), deferring `crates.io` publication outside `1.0.0`.

## Consequences

### Positive

- Gives MCP clients, IDE integrations, and CI/ops scripts a clear, predictable 1.x compatibility guarantee across tools, JSON outputs, config files, and CLI flags.
- Preserves freedom to iterate on compact format=text token efficiency and internal Rust crate boundaries without triggering unnecessary 2.0.0 major bumps.
- Making docker.socket_path optional cleanly separates user-pinned Unix socket paths from automatic UDS discovery (DOCKER_HOST=unix://, rootless Docker, macOS sockets, /var/run/docker.sock) without breaking 1.x config semantics.

### Negative

- Breaking changes to MCP tool names, parameter types, format=json fields, hiss.toml keys, or CLI flags after 1.0.0 require a 2.0.0 major release.
- Users wanting `cargo install hiss-mcp` cannot install from crates.io in 1.0.0 and must use GitHub Release static binaries or the GHCR container image.
- Automated callers relying on format=text prose structure rather than format=json may see layout adjustments across 1.x minor releases.

