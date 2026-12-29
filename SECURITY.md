# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities.

Instead, report vulnerabilities privately via GitHub Security Advisories on the repository (**Security -> Advisories -> Report a vulnerability**). Include:
- Affected `hiss-mcp` version and runtime mode (static host binary vs container image, `stdio` vs Streamable HTTP).
- Reproduction steps or minimal log/config sample demonstrating the issue.
- Impact assessment (e.g., secret redaction bypass, path traversal, HTTP origin/host bypass).

We aim to acknowledge reports within 48 hours and provide a remediation timeline within 5 business days.

## Built-In Security Posture

`hiss-mcp` is designed for local-first developer and incident debugging with defense-in-depth defaults ([ADR-0006](./docs/adrs/0006-security-guardrails-secret-redaction-and-access-scoping.md), [ADR-0010](./docs/adrs/0010-loopback-only-streamable-http-hardening-graceful-shutdown-and-watch-lifecycle.md)):

1. **Pure Safe Rust & Zero Disk Persistence**: `#![forbid(unsafe_code)]` across the entire workspace; all snapshots and watch rings live strictly in bounded in-memory structures (`64 MiB` snapshot LRU / `8 MiB` watch ring defaults) and are never written to disk.
2. **Default-On Secret Redaction**: Every log line passes through `SecretRedactor` **before** caching or output formatting, masking Bearer/Basic auth headers, JWTs, URL passwords, PEM private keys, cloud/provider API keys (AWS, GitHub, OpenAI/Anthropic, Stripe, Slack), and sensitive key-value/JSON fields.
3. **Scoped Local File Reads**: Only canonicalized paths under the working directory (`cwd`) plus explicit `files.allowed_roots` may be opened. A built-in sensitive-path denylist (`.env*`, `*.pem`, `*.key`, SSH/AWS/GPG credentials, `/etc/shadow`, `/proc/*/environ`) is always evaluated first after `canonicalize()` symlink resolution.
4. **Strictly Loopback-Only Streamable HTTP**: `hiss-mcp serve --http` refuses non-loopback bind addresses (`127.0.0.1` / `::1` only in `1.x`) and validates HTTP `Host` and `Origin` headers to block browser DNS-rebinding and cross-origin exfiltration.
5. **Distroless Non-Root Container Runtime**: The container `runtime` stage runs on `gcr.io/distroless/static-debian12:nonroot` (UID `65532`) with zero OS packages, zero shell, and no host `journald` access.

## Docker Socket Hardening Guidance

Accessing the Docker Engine Unix socket (`/var/run/docker.sock`) is powerful because the Docker daemon API does not enforce Unix-socket-level read-only permissions—**mounting `/var/run/docker.sock:ro` on Linux does NOT prevent `POST` requests to the Docker daemon**, because `connect(2)` on a Unix domain socket only checks socket permissions.

`hiss-mcp` itself only ever issues read-only `GET` endpoints (`/_ping`, `/containers/json`, `/containers/{id}/json`, `/containers/{id}/logs`), and never spawns containers or shells out to `docker`. To further minimize host blast radius:
- **Prefer Rootless Docker** when available (`hiss-mcp` automatically detects `$XDG_RUNTIME_DIR/docker.sock` and `/run/user/$UID/docker.sock`).
- **Scope visible containers** in `hiss.toml` using `docker.allow_compose_projects`, `docker.allow_containers`, or `docker.deny_containers` (e.g. `["vault*", "*secret*"]`).
- **Run containers with minimal privileges**: keep `USER nonroot:nonroot` (`--group-add <docker-gid>` rather than `--user root`), `--read-only`, `--cap-drop=ALL`, and `--security-opt=no-new-privileges`.
- **Use a read-only UDS socket proxy** (allowing only `GET /_ping` and `GET /containers/*`) if you require daemon-enforced read-only isolation on shared hosts.
