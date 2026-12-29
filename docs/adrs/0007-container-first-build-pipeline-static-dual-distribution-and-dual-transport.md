---
id: ADR-0007
title: Container-First Build Pipeline, Static Dual-Distribution, and Dual Transport
status: superseded
date: "2026-12-28"
updated: "2026-12-28"
summary: Use a multi-stage cargo-chef BuildKit Dockerfile (Rust 1.100+ musl) to build, test, export a standalone static binary, and package a non-root container image supporting stdio and Streamable HTTP.
applies_to:
  - Dockerfile
  - .dockerignore
  - crates/hiss-mcp/src/main.rs
  - crates/hiss-mcp/src/transport.rs
checks:
  - id: require-container-build-artifacts
    kind: require_files
    paths:
      - Dockerfile
      - .dockerignore
    message: Multi-stage Dockerfile and .dockerignore must exist at repo root (ADR-0007).
  - id: dockerfile-non-root-runtime
    kind: require_pattern
    pattern: "^USER\\s+hiss\\b"
    paths:
      - Dockerfile
    message: Final container runtime stage must run as non-root user hiss (ADR-0007).
  - id: dockerfile-export-bin-stage
    kind: require_pattern
    pattern: "AS\\s+export-bin\\b"
    paths:
      - Dockerfile
    message: Dockerfile must provide the scratch export-bin stage for static binary export (ADR-0007).
  - id: dockerfile-static-musl-crt
    kind: require_pattern
    pattern: crt-static
    paths:
      - Dockerfile
    message: Builder stage must compile statically linked musl binaries (ADR-0007).
  - id: stderr-only-logging
    kind: require_pattern
    pattern: "with_writer\\(std::io::stderr\\)"
    paths:
      - crates/hiss-mcp/src/main.rs
    message: Tracing logs must write strictly to stderr so MCP stdio JSON-RPC stdout stays clean (ADR-0007).
  - id: dual-transport-stdio-and-http
    kind: require_pattern
    pattern: "pub async fn serve_http\\("
    paths:
      - crates/hiss-mcp/src/transport.rs
    message: Transport layer must support both stdio and Streamable HTTP transports (ADR-0007).
deciders:
  - user
  - architect
tags:
  - docker
  - packaging
  - transport
  - cli
  - musl
superseded_by:
  - ADR-0014
relates_to:
  - ADR-0009
depends_on:
  - ADR-0001
  - ADR-0003
  - ADR-0005
  - ADR-0006
---

# Container-First Build Pipeline, Static Dual-Distribution, and Dual Transport

## Context and Problem Statement

Our development workflow strictly requires container-first compilation and testing (no host language toolchains), while users need both fast local stdio MCP execution (~5 ms startup with seamless access to host journald and local log files) and an isolated container image (e.g., for sandboxed stdio runs or persistent Streamable HTTP deployments). We target Rust 1.100+ using cached `cargo-chef` and `rust:1.100-alpine` images.

## Considered Options

- Container-first multi-stage cargo-chef BuildKit Dockerfile producing both static musl host binary and non-root container image, supporting stdio (primary) + Streamable HTTP
- Container-only deployment without standalone static binary export
- Host-compiled binary only without Docker build/test/runtime stages

## Decision Outcome

Standardize build, test, packaging, and transport around a container-first dual-distribution pipeline:

1. **Multi-Stage BuildKit `Dockerfile` & `.dockerignore`**:
   - Uses `lukemathwalker/cargo-chef:latest-rust-1.100.1-alpine` (with `musl` static linking) and BuildKit cache mounts (`--mount=type=cache,target=/usr/local/cargo/registry` and `--mount=type=cache,target=/app/target`) so dependency layers are strictly cached separately from workspace source edits.
   - Named stages in a single `Dockerfile`:
     - `chef` / `planner` / `builder`: Plans and compiles dependencies before copying workspace source, producing a stripped statically-linked `hiss-mcp` musl binary.
     - `test`: Runs `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo fmt --all -- --check` inside the container.
     - `export-bin` (`FROM scratch`): Copies only `/hiss-mcp` so `docker build --target export-bin --output type=local,dest=./dist .` extracts a standalone zero-dependency static Linux binary for host installation.
     - `runtime` (`FROM debian:bookworm-slim` or minimal non-root image with `systemd`/journalctl client tools cleaned in the same layer, running as non-root user `hiss`): Ships the static binary in a minimal container runtime capable of reading both mounted `/var/run/docker.sock` and mounted `/var/log/journal` via `journalctl --directory`.
   - `.dockerignore` excludes `.git`, `target/`, `dist/`, `.env*`, and editor/IDE metadata.

2. **CLI & Dual MCP Transport (`hiss-mcp`)**:
   - `hiss-mcp serve` (default `--stdio`, optional `--http <bind-addr>` for Streamable HTTP on localhost such as `127.0.0.1:8787`, plus `--config <path>`).
   - `hiss-mcp doctor`: Checks Docker Unix socket reachability, `journalctl` / journal directory availability, loaded config paths, allowed local file roots, and redaction status—printing an actionable diagnostic report.
   - All server diagnostics log strictly to `stderr` (never `stdout`) so `stdio` MCP JSON-RPC framing is never corrupted.

## Consequences

### Positive

- All compilation, clippy, formatting, and test runs occur inside reproducible Docker containers with BuildKit and cargo-chef layer caching—zero host toolchain installation required.
- Produces a single statically-linked musl binary usable directly on Linux hosts (~5 ms stdio startup, full access to host journalctl and local files) AND a non-root container image for sandboxed or daemon deployments.
- `hiss-mcp doctor` gives instant diagnostics for Docker socket permissions, journald access, and active config/allowlists in both environments.

### Negative

- The container runtime stage uses Debian slim (when systemd journalctl support is bundled) rather than `scratch`, adding ~35-50 MB over a bare static scratch image, though a scratch export stage provides the standalone musl binary cleanly.
- Maintaining both stdio and Streamable HTTP transports adds a small amount of transport wiring in `hiss-mcp`.

