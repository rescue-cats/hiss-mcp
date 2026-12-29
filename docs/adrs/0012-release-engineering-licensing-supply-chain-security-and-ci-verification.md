---
id: ADR-0012
title: Release Engineering, Licensing, Supply-Chain Security, and CI Verification
status: accepted
date: "2026-12-28"
updated: "2026-12-28"
summary: Mandate dual MIT/Apache-2.0 licensing, committed Cargo.lock (--locked), containerized fmt/clippy/test/cargo-audit/cargo-deny and adrust-mcp verify CI gates, and multi-arch GitHub Releases + GHCR with SHA256SUMS.
applies_to:
  - Cargo.toml
  - Cargo.lock
  - Dockerfile
  - deny.toml
  - README.md
  - CHANGELOG.md
  - SECURITY.md
  - LICENSE-MIT
  - LICENSE-APACHE
  - .github/workflows/**
checks:
  - id: require-ga-root-docs-and-licenses
    kind: require_files
    paths:
      - README.md
      - CHANGELOG.md
      - SECURITY.md
      - LICENSE-MIT
      - LICENSE-APACHE
    message: GA release requires root README.md, CHANGELOG.md, SECURITY.md, LICENSE-MIT, and LICENSE-APACHE (ADR-0012).
  - id: require-committed-cargo-lock
    kind: require_files
    paths:
      - Cargo.lock
    message: Cargo.lock must be committed for reproducible --locked builds (ADR-0012).
  - id: require-cargo-deny-config
    kind: require_files
    paths:
      - deny.toml
    message: cargo-deny configuration (deny.toml) must exist at repo root for advisory and license enforcement (ADR-0012).
  - id: require-ci-and-release-workflows
    kind: require_files
    paths:
      - .github/workflows/ci.yml
      - .github/workflows/release.yml
    message: GitHub Actions CI and multi-arch release workflows must exist under .github/workflows/ (ADR-0012).
  - id: dockerfile-enforces-locked
    kind: require_pattern
    pattern: "--locked"
    paths:
      - Dockerfile
    message: Dockerfile builder and test stages must pass --locked against committed Cargo.lock (ADR-0012).
  - id: dual-license-declared
    kind: require_pattern
    pattern: "^license\\s*=\\s*\"MIT OR Apache-2\\.0\""
    paths:
      - Cargo.toml
    message: Workspace Cargo.toml must declare dual MIT OR Apache-2.0 licensing (ADR-0012).
  - id: ci-runs-adrust-verify
    kind: require_pattern
    pattern: "adrust-mcp\\s+verify"
    paths:
      - .github/workflows/ci.yml
    message: CI workflow must run adrust-mcp verify --deny-warnings (ADR-0012).
  - id: ci-runs-supply-chain-audit
    kind: require_pattern
    pattern: cargo-(audit|deny)|cargo (audit|deny)
    paths:
      - .github/workflows/ci.yml
      - Dockerfile
    message: CI pipeline must run cargo-audit and cargo-deny supply-chain checks (ADR-0012).
deciders:
  - user
  - architect
tags:
  - release
  - ci
  - supply-chain
  - licensing
  - security
  - ga
depends_on:
  - ADR-0001
  - ADR-0007
  - ADR-0011
---

# Release Engineering, Licensing, Supply-Chain Security, and CI Verification

## Context and Problem Statement

hiss-mcp currently passes containerized fmt, clippy, and workspace tests locally, and enforces 9 accepted ADRs via adrust-mcp 1.1.0, but lacks repository-level release engineering and supply-chain controls required for 1.0.0 GA: root documentation and dual license texts, a committed Cargo.lock enforced via --locked, automated CVE and license auditing (cargo-audit/cargo-deny), CI enforcement of adrust-mcp lint/verify, and a reproducible multi-arch release pipeline.

## Considered Options

- Dual MIT OR Apache-2.0 licensing, committed Cargo.lock with --locked Docker builds, containerized fmt/clippy/test + cargo-audit + cargo-deny + adrust-mcp lint/verify CI gates, and multi-arch GitHub Releases + GHCR with SHA256SUMS
- Same pipeline plus mandatory SLSA provenance attestations and CycloneDX/SPDX SBOM generation in 1.0.0
- Lighter CI running docker build --target test and cargo-audit only, skipping cargo-deny and automated adrust-mcp verification

## Decision Outcome

Standardize licensing, documentation, supply-chain auditing, and containerized CI/release verification for 1.0.0 GA:

1. **Dual Licensing & Root Repository Documentation**:
   - Distribute `hiss-mcp` under dual `MIT OR Apache-2.0` licensing with full `LICENSE-MIT` and `LICENSE-APACHE` texts at repository root matching `Cargo.toml`.
   - Maintain root `README.md` (overview, benchmark summary, MCP setup snippets for Antigravity/Claude Code/Cursor/Codex, Docker & static binary usage, `hiss.toml` reference), `CHANGELOG.md`, and `SECURITY.md` (disclosure policy, redaction posture, loopback-only HTTP, and Docker socket hardening guidance).

2. **Reproducible Builds & Supply-Chain Auditing**:
   - Commit `Cargo.lock` (generated inside Docker) and require `--locked` in `Dockerfile` (`builder` and `test` stages) so builds fail fast if dependencies drift.
   - Maintain a root `deny.toml` and run both `cargo-audit` (RustSec advisory database) and `cargo-deny` (advisories, OSI license allowlist, bans, sources) inside containerized CI.

3. **Automated CI Gates & Protected Main Workflow**:
   - All changes targeting `main` land exclusively via Pull Requests; direct commits or pushes to `main` are forbidden.
   - `.github/workflows/ci.yml` runs containerized `docker build --target test` (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`), supply-chain checks (`cargo-audit`, `cargo-deny`), and ADR governance gates (`adrust-mcp lint` and `adrust-mcp verify --deny-warnings`).

4. **Multi-Arch Release Pipeline**:
   - `.github/workflows/release.yml` triggers on version tags (`v*`) after PR merge to `main`, building multi-arch (`linux/amd64`, `linux/arm64`) static musl binaries exported via `Dockerfile --target export-bin`, packaging tarballs with `SHA256SUMS` on GitHub Releases, and publishing multi-arch container images to GHCR (`ghcr.io/<owner>/hiss-mcp`).

## Consequences

### Positive

- Guarantees bit-for-bit dependency reproducibility across developer machines and CI via committed Cargo.lock and --locked Docker stages.
- Catches known RustSec CVEs, forbidden licenses, unlinted/drifting ADRs, formatting, clippy warnings, and test regressions automatically before merging to main.
- Provides users with clear dual-licensed distribution, verifiable SHA256SUMS static binaries, multi-arch GHCR images, and documented security disclosure/hardening guidance.

### Negative

- Committed Cargo.lock and deny.toml require periodic updates when upgrading dependencies or adjusting transitive license allowlists.
- Multi-arch Linux release builds (linux/amd64 and linux/arm64) add build time in GitHub Actions release workflows.
- Maintaining CHANGELOG.md and strict PR-only merges to main adds light process overhead per release.

