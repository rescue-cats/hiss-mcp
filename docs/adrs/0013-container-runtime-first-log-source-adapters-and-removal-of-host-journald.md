---
id: ADR-0013
title: Container-Runtime-First Log Source Adapters and Removal of Host Journald
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Remove host journald ingestion completely and standardize outbound adapters on a pluggable ContainerRuntime port (Docker UDS now; extensible to containerd, Kata, Podman) plus project-scoped local files.
applies_to:
  - crates/hiss-domain/src/ports.rs
  - crates/hiss-domain/src/source.rs
  - crates/hiss-adapters/src/composite.rs
  - crates/hiss-adapters/src/runtimes/**
  - crates/hiss-adapters/src/files.rs
  - crates/hiss-adapters/src/doctor.rs
checks:
  - id: forbid-journald-adapter-file
    kind: forbid_files
    paths:
      - crates/hiss-adapters/src/journald.rs
    message: Host journald ingestion is intentionally excluded; do not reintroduce crates/hiss-adapters/src/journald.rs (ADR-0013).
  - id: forbid-journald-and-libsystemd-refs
    kind: forbid_pattern
    pattern: "\\b(libsystemd|sd-journal|journalctl)\\b"
    paths:
      - Cargo.toml
      - crates/*/Cargo.toml
      - crates/*/src/**/*.rs
    message: Do not link libsystemd or shell out to journalctl; hiss-mcp is strictly container-runtime and project-file scoped (ADR-0013).
  - id: require-container-runtime-port
    kind: require_pattern
    pattern: "pub trait ContainerRuntime:\\s*LogSource"
    paths:
      - crates/hiss-domain/src/ports.rs
    message: hiss-domain must define the pluggable ContainerRuntime port trait for Docker, containerd, Kata, and Podman adapters (ADR-0013).
  - id: all-container-adapters-implement-container-runtime
    kind: require_pattern
    scope: all_files
    pattern: 'impl\s+ContainerRuntime\s+for\s+\w+'
    paths:
      - crates/hiss-adapters/src/runtimes/*.rs
    exclude:
      - crates/hiss-adapters/src/runtimes/mod.rs
    message: Every concrete container runtime adapter under crates/hiss-adapters/src/runtimes/ must implement ContainerRuntime (ADR-0013).
  - id: runtimes-no-cli-shellout
    kind: forbid_pattern
    pattern: 'Command::new\(\s*"(docker|ctr|nerdctl|podman|crictl)"'
    paths:
      - crates/hiss-adapters/src/runtimes/*.rs
    message: Container runtime adapters must communicate via native runtime APIs/sockets rather than shelling out to container CLIs (ADR-0013).
  - id: composite-uses-container-runtime-registry
    kind: require_pattern
    pattern: 'runtimes:\s*Vec<Arc<dyn ContainerRuntime>>'
    paths:
      - crates/hiss-adapters/src/composite.rs
    message: CompositeLogSource must accept pluggable dyn ContainerRuntime adapters rather than concrete runtime structs (ADR-0013).
  - id: composite-forbids-concrete-runtime-imports
    kind: forbid_pattern
    pattern: 'use crate::(runtimes|docker|containerd|kata|podman|cri)\b'
    paths:
      - crates/hiss-adapters/src/composite.rs
    message: CompositeLogSource must not import concrete container runtime implementations (ADR-0013).
  - id: doctor-uses-container-runtime-slice
    kind: require_pattern
    pattern: 'runtimes:\s*&\[Arc<dyn ContainerRuntime>\]'
    paths:
      - crates/hiss-adapters/src/doctor.rs
    message: run_doctor must probe container runtimes polymorphically via &[Arc<dyn ContainerRuntime>] (ADR-0013).
  - id: doctor-forbids-concrete-runtime-imports
    kind: forbid_pattern
    pattern: 'use crate::(runtimes|docker|containerd|kata|podman|cri)\b'
    paths:
      - crates/hiss-adapters/src/doctor.rs
    message: doctor must not import concrete container runtime implementations (ADR-0013).
  - id: require-container-and-file-adapters
    kind: require_files
    paths:
      - crates/hiss-adapters/src/runtimes/mod.rs
      - crates/hiss-adapters/src/runtimes/docker.rs
      - crates/hiss-adapters/src/files.rs
    message: Container runtime submodule (runtimes/docker.rs) and project-scoped local file adapter must exist under crates/hiss-adapters/src/ (ADR-0013).
deciders:
  - user
  - architect
tags:
  - adapters
  - containers
  - docker
  - containerd
  - kata
  - security
supersedes:
  - ADR-0003
depends_on:
  - ADR-0001
  - ADR-0002
  - ADR-0006
---

# Container-Runtime-First Log Source Adapters and Removal of Host Journald

## Context and Problem Statement

ADR-0003 included host systemd journald ingestion via journalctl alongside Docker and local files. On review before 1.0.0 GA, tailing host OS systemd journals is an undesirable security scope expansion for a developer/container debugging MCP server and forces shipping systemd inside the container runtime image. Instead, hiss-mcp should focus strictly on container logs—starting with Docker/Compose and structured cleanly for future containerd, Kata Containers, Podman, and CRI runtimes—while keeping project-scoped local file ingestion (hardscoped to the execution project directory with optional hiss.toml overrides).

## Considered Options

- Remove host journald completely; standardize on a pluggable ContainerRuntime port (Docker Engine UDS now; extensible to containerd, Kata Containers, Podman, CRI) plus project-scoped LocalFileAdapter
- Remove both host journald and LocalFileAdapter (100% container-runtime only, breaking local project log inspection)
- Keep host journald behind an explicit opt-in flag while still shipping systemd/journalctl in the runtime image

## Decision Outcome

Supersede ADR-0003 to remove host journald ingestion completely and center outbound log adapters on pluggable container runtimes plus project-scoped local files:

1. **Remove Host `journald` Completely**:
   - Remove `JournalBackend`, `JournaldAdapter`, `JournalctlBackend`, `JournaldScopeConfig`, `SourceKind::JournaldUnit`, `StreamKind::Journal`, and `HISS_JOURNALCTL_BIN` / `HISS_JOURNAL_DIRS` across all workspace crates and configuration.
   - `hiss-mcp` never reads host OS systemd journals or shells out to `journalctl`.

2. **Pluggable `ContainerRuntime` Port (`hiss-domain` + `hiss-adapters`)**:
   - Define `pub trait ContainerRuntime: LogSource` in `hiss-domain` (`runtime_name()`, `handles(kind)`, `health_check()`).
   - Place every concrete container runtime adapter in `crates/hiss-adapters/src/runtimes/<runtime>.rs` (starting with `runtimes/docker.rs`), where each concrete adapter **must** implement `ContainerRuntime` and communicate over native runtime APIs/sockets rather than shelling out to container CLIs.
   - `CompositeLogSource` and `run_doctor` operate exclusively on `dyn ContainerRuntime` (`Vec<Arc<dyn ContainerRuntime>>` / `&[Arc<dyn ContainerRuntime>]`) and must never import concrete runtime modules, so additional container runtimes (`containerd`, Kata Containers, Podman, CRI) plug in cleanly without modifying `hiss-engine` or `CompositeLogSource`.
   - `DockerAdapter` implements `ContainerRuntime` over pure-Rust HTTP-over-UDS (no `docker` CLI shell-out), with smart UDS auto-detection (`ADR-0011`), multiplexed/TTY frame decoding, lifecycle health (`OOMKilled`, `RestartCount`, `ExitCode`), and `compose:<project>` grouping/fan-out watching.

3. **Project-Scoped Local File Adapter (`file:<path|glob>`)**:
   - Retain `LocalFileAdapter` hardscoped to the canonicalized project working directory (`cwd`) by default, with optional `files.allowed_roots` overrides in `hiss.toml` and the built-in sensitive-path denylist (`ADR-0006`).

## Consequences

### Positive

- Eliminates host OS journald attack surface (sshd, sudo, kernel, and system daemon logs are never accessible to MCP clients).
- Establishes a clean ContainerRuntime port and registry in CompositeLogSource and doctor so containerd, Kata Containers, Podman, and CRI runtimes plug in without changing hiss-engine.
- Removes the only dependency on journalctl/systemd, enabling a minimal distroless static container runtime image (ADR-0014).
- Retains project-scoped LocalFileAdapter for reading workspace logs (e.g. tmp/log.txt) with symlink-safe canonicalization and optional hiss.toml overrides.

### Negative

- Users needing to inspect host OS systemd units (sshd, kernel, systemd services) cannot use hiss-mcp and should use dedicated host observability tools instead.
- Future container runtimes (containerd, Kata Containers, Podman, CRI) will each add a SourceKind variant and ContainerRuntime adapter module in hiss-adapters.

