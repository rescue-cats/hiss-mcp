# Changelog

All notable changes to `hiss-mcp` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) under the stability boundaries defined in [ADR-0011](./docs/adrs/0011-1-0-0-public-contract-semver-stability-boundary-and-schema-freeze.md).

## [1.0.0] - 2026-12-28

### Added
- **Hexagonal Pure-Rust Workspace** (`hiss-domain`, `hiss-engine`, `hiss-adapters`, `hiss-mcp`) targeting Rust 1.100+ (Edition 2024, `#![forbid(unsafe_code)]`).
- **Container-Runtime-First & Project-Scoped Log Adapters** (host OS `journald` intentionally excluded):
  - **Pluggable `ContainerRuntime` Port + Docker Engine UDS API** (`docker:<name|id>`, `compose:<project>`): multiplexed & TTY log decoding, lifecycle health (`OOMKilled`, `RestartCount`, `ExitCode`), Compose grouping, and smart UDS auto-detection (`HISS_DOCKER_SOCKET`, `DOCKER_HOST=unix://`, rootless Linux, macOS Docker Desktop/Colima/OrbStack/Rancher Desktop, `/var/run/docker.sock`); cleanly extensible to `containerd`, Kata Containers, and Podman.
  - **Project-Scoped Local Files** (`file:<path|glob>`): EOF-bounded tail reading, rotation/truncation-aware follow, canonical symlink-safe project-folder allowlisting (optional `hiss.toml` override), and built-in sensitive-path denylist.
- **Multi-Language Stack-Trace Collapsing & Signal Engine**:
  - Pluggable `StackTraceDialect` registry with Rust (`1.73+` panics, backtraces, `anyhow` chains), Python (chained tracebacks, `structlog` `exc_info`), JavaScript/TypeScript (V8 stacks, `pino` JSON `err.stack`), and Go (`panic`/goroutine frames, `zap` `stacktrace`).
  - ANSI stripping, blank-line bridging, JSON-embedded stack extraction, Drain-style template collapsing, multi-signal anomaly detection with precursor inclusion, `[NOVEL]`/`[SPIKE]`/`[STEADY]` temporal classification, and cross-service `trace_id`/`traceparent` stitching.
  - Default-on `SecretRedactor` masking credentials before caching or formatting.
- **Bounded In-Memory Sessions & Fan-Out Watching**:
  - Workspace-aware bounded auto-discovery (`max_auto_sources`) with built-in configurable Compose file patterns (`docker.compose_files` and `docker.extra_compose_files` covering root and `docker/` `compose.{yaml,yml}`, `docker-compose.{yaml,yml}`, `compose.local.{yaml,yml}`, and `docker-compose.local.{yaml,yml}`), bounded concurrent `fetch_many` (`fetch_concurrency`) with partial-failure warnings, and single-ring fair-eviction fan-out watching for `compose:<project>` and `file:<glob>`.
  - Dead-stream warnings when watched containers exit or watched files disappear.
- **MCP Surface & Hardened Dual Transport**:
  - 8 MCP tools (`list_sources`, `triage_logs`, `inspect_cluster`, `slice_by_trace`, `slice_anomaly`, `search_logs`, `watch_source`, `unwatch_source`) and 2 prompts (`triage_incident`, `trace_request`) with compact token-budgeted text (default) and additive JSON outputs.
  - `stdio` (primary) and strictly loopback-only Streamable HTTP (`/mcp`) with `Host`/`Origin` DNS-rebinding validation, `SIGTERM`/`SIGINT` graceful shutdown, automatic watch teardown, and `hiss-mcp doctor` diagnostics.
- **Container-First Packaging, Supply-Chain & ADR Governance**:
  - Multi-stage `cargo-chef` BuildKit `Dockerfile` (`test`, `audit`, `export-bin`, `gcr.io/distroless/static-debian12:nonroot` `runtime`), committed `Cargo.lock` (`--locked`), `cargo-audit` + `cargo-deny`, dual `MIT OR Apache-2.0` license, GitHub Actions CI & multi-arch (`linux/amd64`, `linux/arm64`) release workflows, and verified ADRs in `docs/adrs/`.
