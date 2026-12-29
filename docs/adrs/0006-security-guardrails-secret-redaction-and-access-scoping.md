---
id: ADR-0006
title: Security Guardrails, Secret Redaction, and Access Scoping
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Enable secret redaction by default before caching/output, scope local file reads to workspace/allowlisted roots with symlink-safe denylists, and support layered hiss.toml configuration.
applies_to:
  - crates/hiss-domain/src/security.rs
  - crates/hiss-engine/src/redact/**
  - crates/hiss-adapters/src/config.rs
  - crates/hiss-adapters/src/files.rs
  - crates/hiss-adapters/src/runtimes/**
deciders:
  - user
  - architect
tags:
  - security
  - redaction
  - privacy
  - config
relates_to:
  - ADR-0008
  - ADR-0009
depends_on:
  - ADR-0001
  - ADR-0003
checks:
  - id: redaction-default-enabled
    kind: require_pattern
    paths:
      - crates/hiss-domain/src/security.rs
    pattern: 'enabled:\s*true'
    message: RedactionConfig::default() must enable secret redaction by default (ADR-0006).
  - id: redaction-core-detectors-present
    kind: require_pattern
    paths:
      - crates/hiss-engine/src/redact/mod.rs
    pattern: 'static PEM_PRIVATE_KEY_RE'
    message: Secret redactor must keep built-in PEM/credential detectors intact (ADR-0006).
  - id: file-sensitive-path-denylist
    kind: require_pattern
    paths:
      - crates/hiss-adapters/src/files.rs
    pattern: 'const BUILTIN_DENY_PATTERNS'
    message: LocalFileAdapter must enforce the built-in sensitive-path denylist (ADR-0006).
  - id: file-symlink-canonicalize-check
    kind: require_pattern
    paths:
      - crates/hiss-adapters/src/files.rs
    pattern: '\bcanonicalize\('
    message: LocalFileAdapter must canonicalize paths to prevent symlink traversal outside allowed roots (ADR-0006).
---

# Security Guardrails, Secret Redaction, and Access Scoping

## Context and Problem Statement

hiss-mcp can run as a standalone binary with direct access to `/var/run/docker.sock`, host systemd journals, and local log files, feeding processed excerpts directly into an AI model's context window. Raw application logs routinely leak Authorization headers, JWTs, database passwords, API keys, and cookies. Additionally, exposing arbitrary file-reading MCP tools without path guardrails creates a prompt-injection exfiltration risk against sensitive host files.

## Considered Options

- Default-on secret redaction + zero-config workspace-scoped local file allowlist + built-in sensitive-path denylist + layered hiss.toml overrides
- Secret redaction ON with unrestricted OS-level file and container access
- Explicit opt-in config required before any Docker container, journald unit, or local file can be queried

## Decision Outcome

Enforce defense-in-depth redaction and source scoping by default, customizable via layered configuration:

1. **Built-in Secret Redaction (ON by default)**:
   - Every log event passes through `SecretRedactor` inside `hiss-engine` before caching or formatting any output (never after).
   - Default redaction rules mask: `Authorization: Bearer ...` / `Basic ...` headers, JWT tokens (`eyJ...`), URL userinfo credentials (`scheme://user:pass@host`), private key PEM blocks, known provider API keys (AWS `AKIA...`, GitHub `ghp_`/`github_pat_`, OpenAI/Anthropic `sk-...`, Slack `xox...`), and sensitive key-value/JSON fields (`password`, `passwd`, `secret`, `api_key`, `apikey`, `access_token`, `refresh_token`, `private_key`, `cookie`, `set-cookie`).
   - Replaced values use deterministic typed placeholders (e.g. `[REDACTED:jwt]`, `[REDACTED:secret_field]`) to preserve debugging signal without leaking values. Users may add custom regex patterns, exempt safe keys, or disable redaction explicitly in `hiss.toml`.

2. **Source & Path Access Scoping**:
   - **Local files**: Default allowlist permits only canonicalized paths under the current working directory (`cwd`) plus any extra `files.allowed_roots` configured in `hiss.toml`. All paths are canonicalized before validation to prevent `..` or symlink escape.
   - **Built-in sensitive-path denylist (always evaluated first)**: Blocks `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `~/.ssh/**`, `~/.aws/**`, `~/.gnupg/**`, `/etc/shadow`, `/etc/gshadow`, `/proc/*/environ`.
   - **Docker & Journald**: Auto-discovered by default for zero-config ergonomics, with optional `docker.allow_containers` / `docker.deny_containers` / `docker.allow_compose_projects` and `journald.allow_units` / `journald.deny_units` globs in `hiss.toml`.

3. **Layered Configuration Precedence**:
   - Loaded in increasing precedence: built-in defaults → `/etc/hiss-mcp/config.toml` → `~/.config/hiss-mcp/config.toml` → `./hiss.toml` → `HISS_*` environment variables → CLI flags.

## Consequences

### Positive

- Prevents accidental leakage of credentials, JWTs, API keys, and private keys from raw logs into third-party LLM contexts by default.
- Zero-config workspace scoping for local files works immediately for coding projects while blocking arbitrary filesystem reads like `~/.ssh` or `/etc/shadow`.
- Layered `hiss.toml` + `HISS_*` environment configuration lets teams tighten or customize source allowlists/denylists and redaction patterns per repository or machine.

### Negative

- Aggressive default redaction patterns can occasionally mask non-secret high-entropy strings unless allowlisted in `hiss.toml`.
- Canonicalizing file paths and enforcing allowlists/denylists requires extra checks against symlink traversal attacks.

