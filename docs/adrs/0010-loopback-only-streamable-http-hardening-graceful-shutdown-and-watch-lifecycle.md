---
id: ADR-0010
title: Loopback-Only Streamable HTTP Hardening, Graceful Shutdown, and Watch Lifecycle
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Restrict Streamable HTTP strictly to loopback addresses with Host/Origin DNS-rebinding validation, wire graceful SIGTERM/SIGINT watch teardown, surface dead-stream warnings, and cover /mcp with integration tests.
applies_to:
  - crates/hiss-mcp/src/transport.rs
  - crates/hiss-mcp/src/main.rs
  - crates/hiss-mcp/tests/**
  - crates/hiss-domain/src/session.rs
  - crates/hiss-engine/src/service.rs
  - crates/hiss-engine/src/session/**
checks:
  - id: http-loopback-only-bind
    kind: require_pattern
    pattern: "\\.is_loopback\\(\\)"
    paths:
      - crates/hiss-mcp/src/transport.rs
    message: Streamable HTTP transport must enforce loopback-only bind addresses via is_loopback() (ADR-0010).
  - id: http-host-origin-validation
    kind: require_pattern
    pattern: ORIGIN|Origin|origin
    paths:
      - crates/hiss-mcp/src/transport.rs
    message: Streamable HTTP transport must validate Host and Origin headers against DNS-rebinding and cross-origin attacks (ADR-0010).
  - id: http-graceful-shutdown
    kind: require_pattern
    pattern: with_graceful_shutdown
    paths:
      - crates/hiss-mcp/src/transport.rs
    message: Streamable HTTP server must wire graceful shutdown on SIGTERM/SIGINT (ADR-0010).
  - id: service-watch-shutdown-teardown
    kind: require_pattern
    pattern: "pub fn (shutdown|stop_all_watches)\\("
    paths:
      - crates/hiss-engine/src/service.rs
    message: HissService must expose explicit watch teardown called during transport shutdown (ADR-0010).
  - id: watch-status-dead-stream-warnings
    kind: require_pattern
    pattern: "pub warnings:\\s*Vec<String>"
    paths:
      - crates/hiss-domain/src/session.rs
    message: WatchStatus must surface dead-stream warnings when watched streams exit (ADR-0010).
  - id: require-http-integration-test
    kind: require_files
    paths:
      - crates/hiss-mcp/tests/http_transport_integration.rs
    message: Streamable HTTP (/mcp) transport must have an integration test covering loopback guardrails, Host/Origin checks, and MCP requests (ADR-0010).
deciders:
  - user
  - architect
tags:
  - security
  - http
  - transport
  - shutdown
  - watch
  - lifecycle
depends_on:
  - ADR-0006
  - ADR-0007
  - ADR-0009
---

# Loopback-Only Streamable HTTP Hardening, Graceful Shutdown, and Watch Lifecycle

## Context and Problem Statement

ADR-0007 introduced Streamable HTTP at /mcp as the secondary transport alongside stdio, describing it as a localhost transport. However, the initial v0.1 transport implementation accepts any SocketAddr (including 0.0.0.0) without rejecting non-loopback interfaces, performs no Host or Origin header validation against browser DNS-rebinding attacks, lacks graceful SIGTERM/SIGINT shutdown wiring to cancel active watch_source tasks, has no end-to-end /mcp integration test, and does not warn callers when watched streams die (container exited or file deleted). Before 1.0.0 GA, these security and lifecycle gaps must be closed cleanly.

## Considered Options

- Strictly loopback-only HTTP (127.0.0.1 / ::1) with Host/Origin DNS-rebinding middleware, graceful SIGTERM/SIGINT + stdio-EOF watch teardown, and dead-stream warnings
- Allow non-loopback HTTP binds behind an explicit --allow-remote flag and optional bearer token auth
- Require mandatory bearer token authentication for all HTTP binds including localhost

## Decision Outcome

Harden Streamable HTTP as a strictly loopback-only transport and enforce clean shutdown and watch lifecycle hygiene across hiss-mcp, hiss-engine, and hiss-domain:

1. **Strictly Loopback-Only HTTP Binding (No Remote Bind in 1.x)**:
   - `transport::serve_http` validates `bind.ip().is_loopback()` (`127.0.0.1/8` or `::1`) before binding the TCP listener. Any non-loopback address (such as `0.0.0.0` or LAN IPs) fails fast at startup with an actionable error explaining that `hiss-mcp` 1.x HTTP transport is loopback-only.
   - No `--allow-remote` override or built-in network authentication layer is added in 1.x. Containerized deployments use `--stdio` (recommended cross-platform) or Linux `--network=host` with `--http 127.0.0.1:<port>`.

2. **DNS-Rebinding & Cross-Origin Protection (`Host` and `Origin` Middleware)**:
   - Wrap `/mcp` in Axum middleware validating every HTTP request:
     - `Host` header must parse to a loopback host (`localhost`, `127.0.0.1`, or `[::1]`, with optional port); missing or non-loopback `Host` headers are rejected with `403 Forbidden`.
     - `Origin` header, when present, must resolve to a loopback host (`http://localhost[:port]`, `http://127.0.0.1[:port]`, `http://[::1][:port]`, or `https://` equivalents) so native/CLI MCP clients (which omit `Origin`) and localhost developer tools (such as MCP Inspector) work seamlessly while cross-origin browser pages are rejected with `403 Forbidden`.

3. **Graceful Shutdown & Active Watch Teardown**:
   - Wire OS signal handling (`SIGINT` and Unix `SIGTERM`) into both `serve_http` (via `axum::serve(...).with_graceful_shutdown(...)`) and `serve_stdio` (alongside clean `stdio` EOF disconnect).
   - Expose an explicit shutdown hook (`HissService::shutdown()` / `stop_all_watches()`) invoked on transport exit to stop all active `WatchGuard` handles atomically before process termination.

4. **Dead-Stream Visibility & HTTP Integration Testing**:
   - Extend `WatchStatus` with `warnings: Vec<String>` (`#[serde(default)]`) so callers of `watch_source` and queries reading from an active watch ring receive explicit warnings whenever `active_streams == 0` (e.g., all watched containers exited or watched files were removed).
   - Add an automated integration test (`crates/hiss-mcp/tests/http_transport_integration.rs`) exercising loopback bind rejection, `Host`/`Origin` enforcement, live `/mcp` Streamable HTTP MCP calls, and graceful shutdown.

## Consequences

### Positive

- Eliminates accidental unauthenticated network exposure of host Docker, journald, and workspace logs via 0.0.0.0 binds in 1.x.
- Blocks browser-based DNS-rebinding and cross-origin exfiltration against local Streamable HTTP endpoints while remaining compatible with CLI clients and localhost developer tools like MCP Inspector.
- Guarantees deterministic teardown of background Docker/file/journald watch tasks when IDEs restart or terminate hiss-mcp, preventing leaked tasks and stale watches.
- Makes exited containers and deleted watched files immediately visible through WatchStatus and query warnings, backed by an end-to-end /mcp integration test.

### Negative

- Containerized deployments cannot expose Streamable HTTP over Docker bridge port publishing (-p 127.0.0.1:8787:8787) and must use --stdio (cross-platform) or Linux --network=host with --http 127.0.0.1:<port>.
- Users needing remote multi-host HTTP access to hiss-mcp must wait for an authenticated remote-transport ADR in 1.1+ or tunnel over SSH to localhost.
- Adds lightweight HTTP middleware and signal-handling plumbing to crates/hiss-mcp/src/transport.rs and watch status metadata to hiss-domain/hiss-engine.

