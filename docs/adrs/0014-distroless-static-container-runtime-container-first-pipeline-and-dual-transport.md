---
id: ADR-0014
title: Distroless Static Container Runtime, Container-First Pipeline, and Dual Transport
status: accepted
date: "2026-12-28"
summary: Replace debian:bookworm-slim (+ systemd) runtime stage with gcr.io/distroless/static-debian12:nonroot (UID 65532) while keeping cargo-chef musl builder/test/audit/export-bin stages and dual stdio/HTTP transports.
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
    message: Multi-stage Dockerfile and .dockerignore must exist at repo root (ADR-0014).
  - id: dockerfile-distroless-nonroot-runtime
    kind: require_pattern
    pattern: "^FROM\\s+gcr\\.io/distroless/static-debian12:nonroot\\s+AS\\s+runtime\\b"
    paths:
      - Dockerfile
    message: Final container runtime stage must use gcr.io/distroless/static-debian12:nonroot (ADR-0014).
  - id: dockerfile-nonroot-user
    kind: require_pattern
    pattern: "^USER\\s+nonroot:nonroot\\b"
    paths:
      - Dockerfile
    message: Final container runtime stage must run as USER nonroot:nonroot (ADR-0014).
  - id: dockerfile-forbid-systemd-in-runtime
    kind: forbid_pattern
    pattern: "apt-get\\s+install.*\\bsystemd\\b"
    paths:
      - Dockerfile
    message: Do not install systemd/journalctl in the Dockerfile runtime stage (ADR-0013, ADR-0014).
  - id: dockerfile-export-bin-stage
    kind: require_pattern
    pattern: "AS\\s+export-bin\\b"
    paths:
      - Dockerfile
    message: Dockerfile must provide the scratch export-bin stage for static binary export (ADR-0014).
  - id: dockerfile-static-musl-crt
    kind: require_pattern
    pattern: crt-static
    paths:
      - Dockerfile
    message: Builder stage must compile statically linked musl binaries (ADR-0014).
  - id: stderr-only-logging
    kind: require_pattern
    pattern: "with_writer\\(std::io::stderr\\)"
    paths:
      - crates/hiss-mcp/src/main.rs
    message: Tracing logs must write strictly to stderr so MCP stdio JSON-RPC stdout stays clean (ADR-0014).
  - id: dual-transport-stdio-and-http
    kind: require_pattern
    pattern: "pub async fn serve_http\\("
    paths:
      - crates/hiss-mcp/src/transport.rs
    message: Transport layer must support both stdio and loopback Streamable HTTP transports (ADR-0014).
deciders:
  - user
  - architect
tags:
  - docker
  - distroless
  - packaging
  - transport
  - cli
  - musl
supersedes:
  - ADR-0007
depends_on:
  - ADR-0001
  - ADR-0005
  - ADR-0006
  - ADR-0013
---

# Distroless Static Container Runtime, Container-First Pipeline, and Dual Transport

## Context and Problem Statement

ADR-0007 chose debian:bookworm-slim with systemd installed for the container runtime stage solely to ship journalctl for reading mounted host journals. With ADR-0013 removing host journald ingestion completely, hiss-mcp compiles to a single statically linked musl binary with zero runtime OS dependencies, allowing the runtime stage to shrink to a distroless non-root static image.

## Considered Options

- Replace debian:bookworm-slim (+ systemd) runtime stage with gcr.io/distroless/static-debian12:nonroot while retaining cargo-chef musl builder/test/audit/export-bin stages and dual stdio/HTTP transports
- Keep debian:bookworm-slim without systemd (~75 MB with shell and glibc tools)
- Use FROM scratch directly without distroless CA certs or /etc/passwd nonroot metadata

## Decision Outcome

Supersede ADR-0007 to adopt a minimal distroless static non-root container runtime while preserving the container-first cargo-chef BuildKit pipeline and dual transport:

1. **Multi-Stage BuildKit `Dockerfile` (`cargo-chef` + Musl + Distroless)**:
   - Retain `chef`, `planner`, `builder` (`+crt-static` musl, `--locked`), `test` (`fmt`, `clippy -D warnings`, `test --locked`), `audit` (`cargo-audit` + `cargo-deny`), and `export-bin` (`FROM scratch`) stages.
   - Replace `debian:bookworm-slim` + `systemd` in `runtime` with `FROM gcr.io/distroless/static-debian12:nonroot AS runtime`, copying only `/usr/local/bin/hiss-mcp` and running as `USER nonroot:nonroot` (UID `65532`).

2. **CLI & Dual Transport (`hiss-mcp`)**:
   - Retain `hiss-mcp serve` (`--stdio` primary, `--http <loopback-addr>` per ADR-0010, `--config <path>`) and `hiss-mcp doctor` (container runtime sockets, layered config, project file allowlists, redaction).
   - Keep all tracing logs strictly on `stderr` so `stdio` MCP JSON-RPC framing stays clean.

## Consequences

### Positive

- Shrinks the final container runtime image from ~85 MB (debian:bookworm-slim + systemd) to ~8-10 MB with zero OS package manager, zero shell, and minimal CVE surface.
- Preserves 100% container-first compilation, clippy, formatting, tests, supply-chain audit, and static musl dual distribution (`export-bin` + `runtime`).
- Keeps strict stderr-only logging and dual stdio + loopback-only Streamable HTTP transport (ADR-0010).

### Negative

- The distroless runtime image intentionally omits a shell (/bin/sh) and OS utilities, so container debugging relies on `hiss-mcp doctor` rather than `docker exec -it ... sh`.
- Running the distroless image against host `/var/run/docker.sock` requires passing `--group-add $(stat -c '%g' /var/run/docker.sock)` (UID 65532) or using rootless Docker.

