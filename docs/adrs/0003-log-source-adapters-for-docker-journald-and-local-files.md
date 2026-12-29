---
id: ADR-0003
title: Log Source Adapters for Docker, Journald, and Local Files
status: superseded
date: "2026-12-28"
updated: "2026-12-28"
summary: Implement Docker UDS API (with Compose grouping), swappable journalctl JSON backend, and scoped rotation-aware local file adapters behind the LogSource port.
applies_to:
  - crates/hiss-domain/src/ports.rs
  - crates/hiss-adapters/src/docker.rs
  - crates/hiss-adapters/src/journald.rs
  - crates/hiss-adapters/src/files.rs
checks:
  - id: no-libsystemd-binding
    kind: forbid_pattern
    pattern: "^\\s*(libsystemd|systemd|sd-journal)\\b"
    paths:
      - Cargo.toml
      - crates/*/Cargo.toml
    message: Do not link libsystemd; keep journald behind the swappable JournalBackend port for static musl builds (ADR-0003).
  - id: docker-no-cli-shellout
    kind: forbid_pattern
    pattern: "Command::new\\(\\s*\"docker\""
    paths:
      - crates/hiss-adapters/src/docker.rs
    message: DockerAdapter must communicate over the Docker Engine UDS API, not shell out to the docker CLI (ADR-0003).
  - id: require-three-outbound-adapters
    kind: require_files
    paths:
      - crates/hiss-adapters/src/docker.rs
      - crates/hiss-adapters/src/journald.rs
      - crates/hiss-adapters/src/files.rs
    message: Docker, journald, and local file adapters must exist under crates/hiss-adapters/src/ (ADR-0003).
deciders:
  - user
  - architect
tags:
  - adapters
  - docker
  - journald
  - files
superseded_by:
  - ADR-0013
depends_on:
  - ADR-0001
  - ADR-0002
---

# Log Source Adapters for Docker, Journald, and Local Files

## Context and Problem Statement

hiss-mcp v1 must ingest three distinct local log sources—Docker containers (including Compose stacks), systemd journald units, and local log files (tail and glob)—while supporting both standalone static Linux binaries and container deployments. Linking `libsystemd` breaks static musl compilation, whereas writing a full compressed `.journal` binary parser from scratch introduces unnecessary v1 risk. Meanwhile, shelling out to the `docker` CLI unnecessarily bloats container images when the Docker Engine HTTP API is directly reachable over `/var/run/docker.sock`.

## Considered Options

- Direct Docker HTTP-over-UDS API + pluggable `journalctl --output=json` backend + rotation-aware scoped local file adapter
- Pure-Rust native `.journal` binary file reader in v1 alongside Docker UDS API
- Shell out to both `docker` and `journalctl` CLIs

## Decision Outcome

Implement three concrete outbound adapters in `hiss-adapters` behind the `LogSource` port trait defined in `hiss-domain`:

1. **Docker Adapter (`docker:<id|name>` and `compose:<project>`)**:
   - Communicates directly with the Docker Engine REST API over Unix domain socket (`/var/run/docker.sock`, configurable via `DOCKER_HOST` / `hiss.toml`) using pure Rust HTTP-over-UDS.
   - Discovers running and recently exited containers, extracts lifecycle state (`RestartCount`, `OOMKilled`, `ExitCode`, status), and groups containers by the `com.docker.compose.project` label into first-class `compose:<project>` source groups.
   - Handles both multiplexed Docker log streams (8-byte stream header decoding for stdout/stderr) and TTY raw streams, requesting timestamps (`timestamps=true`) and bounded `since`/`tail` parameters.

2. **Journald Adapter (`journal:<unit>` / `journal:*`)**:
   - Delegates to an internal `JournalBackend` trait so the concrete acquisition mechanism can later swap to a pure-Rust `.journal` reader without touching `hiss-domain` or `hiss-engine`.
   - The v1 `JournalctlBackend` invokes `journalctl --output=json --no-pager` (supporting `--directory` when reading mounted host `/var/log/journal` or `/run/log/journal` inside containers, plus `--unit`, `--since`, `--lines`, and `-f` for live watch).
   - Preserves structured journald metadata (`_SYSTEMD_UNIT`, `PRIORITY`, `__REALTIME_TIMESTAMP`, `_PID`, `_COMM`, `SYSLOG_IDENTIFIER`).

3. **Local File Adapter (`file:<path|glob>`)**:
   - Supports direct file paths and glob patterns with bounded tail reading (seeking from EOF for large files rather than reading entire gigabyte files from byte 0) and inode/truncation-aware follow for live watch.
   - Strictly enforces the root allowlist and sensitive-path denylist defined in ADR-0006 before opening any path.

## Consequences

### Positive

- Zero dependency on the `docker` CLI binary in both standalone and container deployments; works natively over `/var/run/docker.sock`.
- First-class Docker Compose project grouping lets agents triage an entire multi-container stack in a single call.
- The `JournalBackend` port isolates subprocess execution and makes swapping in a pure-Rust `.journal` file reader non-breaking in the future.
- All three v1 sources share one uniform `LogSource` contract, making future adapters (Kubernetes, stdin, remote syslog) straightforward.

### Negative

- Container deployments that read host journald require either `journalctl` present in the slim runtime image (plus mounted `/var/log/journal`) or a future native `.journal` backend implementation.
- Docker stream multiplexing (8-byte stdout/stderr header framing for non-TTY containers) must be explicitly decoded by the Docker adapter.

