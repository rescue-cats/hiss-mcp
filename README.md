# `hiss-mcp`

**Local-first log ingestion, stack-trace collapsing, anomaly slicing, and secret-redacting MCP server in pure safe Rust.**

`hiss-mcp` lets AI coding agents debug container logs (Docker & Docker Compose today; extensible to `containerd`, Kata Containers, and Podman via the `ContainerRuntime` port) and project-scoped local log files **without dumping raw log tails into the context window** — without touching host OS `journald` journals.

---

## Why `hiss-mcp`? (Verified Benchmarks)

Evaluated across 8 deterministic easy/medium/hard incident scenarios (102,604 raw lines / 4.93M `o200k` tokens across Rust, Python, Node/TS, and Go logs):

| Benchmark Layer | Metric | Without `hiss-mcp` | With `hiss-mcp` | Improvement |
| :--- | :--- | ---: | ---: | :---: |
| **Layer A** (Deterministic BPE, 8 scenarios) | Total Tokens (`o200k`) | 4,928,286 | 10,658 | **-99.78% (462.4× compression)** |
| **Layer B** (Live `agy` A/B, 48 trials) | End-to-End Wall Time | 145.69 s | 96.09 s | **-34.0% (1.5× faster)** |
| **Layer B** (Live `agy` A/B, 48 trials) | Gross Tokens Processed | 747,204 | 485,943 | **-35.0% (1.5× fewer)** |
| **Layer B** (Live `agy` A/B, 48 trials) | Context Window Bloat (`Delta`) | +71,182 | +33,218 | **-53.3% (2.1× less)** |
| **Layer B** (Live `agy` A/B, 48 trials) | Diagnostic Accuracy / Secret Leaks | 100.0% / 0 | **100.0% / 0** | **Won 8/8 scenarios** |

Full methodology, corpus generator, and reports live in [`benchmarks/README.md`](./benchmarks/README.md).

---

## Key Features

- **Container-Runtime-First & Zero-Config Discovery:** Auto-discovers workspace Docker Compose stacks and project-scoped local `.log` files when `sources` is omitted, behind a pluggable `ContainerRuntime` port ready for `containerd`, Kata Containers, and Podman. Host OS `journald` is intentionally excluded.
- **Multi-Language Stack-Trace Collapsing:** Collapses identical stack traces across **Rust** (`1.73+` panics, backtraces, `anyhow`), **Python** (chained tracebacks, `structlog` `exc_info`), **JavaScript/TypeScript** (V8 stacks, `pino` JSON `err.stack`), and **Go** (panics, goroutine dumps, `zap` `stacktrace`) with occurrence counts and app-only pruned frames.
- **Multi-Signal Anomaly & Trace Slicing:** Detects rate bursts, novel error clusters (`[NOVEL]`/`[SPIKE]`/`[STEADY]`), and container lifecycle faults (`OOMKilled`, restarts, non-zero exits); stitches cross-service timelines by `trace_id`, `request_id`, `correlation_id`, or OTel `traceparent`.
- **Token-Budgeted Output:** Compact Markdown/key-value text by default (`compact` ≈ 900 tokens, `balanced` ≈ 2,000, `verbose` ≈ 6,000) plus additive `format="json"`.
- **Defense-in-Depth Security:** Default-on secret redaction before caching/output, symlink-safe workspace file scoping + built-in sensitive-path denylist, zero-disk bounded in-memory sessions, strictly loopback-only HTTP (`127.0.0.1` / `::1`) with `Host`/`Origin` DNS-rebinding checks, and `#![forbid(unsafe_code)]`.

---

## Installation

### Option 1: Static Linux Binary (GitHub Releases — Recommended for Host Use)

Fastest startup (~5 ms) with native access to rootless/system Docker UDS and project-scoped workspace files:

```bash
# Download the latest release tarball and checksums from GitHub Releases:
#   hiss-mcp-v1.0.0-x86_64-unknown-linux-musl.tar.gz
#   hiss-mcp-v1.0.0-aarch64-unknown-linux-musl.tar.gz
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf hiss-mcp-v1.0.0-x86_64-unknown-linux-musl.tar.gz
install -m 0755 hiss-mcp ~/.local/bin/hiss-mcp

# Verify environment connectivity & guardrails
hiss-mcp doctor
```

### Option 2: Container Image (GHCR)

```bash
docker pull ghcr.io/rescue-cats/hiss-mcp:1.0.0

# Run diagnostics against host Docker socket + current workspace
docker run --rm \
  --group-add "$(stat -c '%g' /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$PWD:/workspace:ro" \
  -w /workspace \
  ghcr.io/rescue-cats/hiss-mcp:1.0.0 doctor
```

> **Non-root Docker socket permissions:** The distroless runtime image (`gcr.io/distroless/static-debian12:nonroot`, ~24 MB, zero shell/OS packages) executes as non-root user `nonroot` (UID `65532`). Pass `--group-add $(stat -c '%g' /var/run/docker.sock)` (or mount your rootless Docker socket) so `nonroot` can connect to the daemon without running as `root`.

### Option 3: Build From Source (Container-First — No Host Rust Toolchain Needed)

```bash
# Run formatting, clippy, and all unit/integration tests inside Docker
DOCKER_BUILDKIT=1 docker build --target test .

# Run supply-chain audits (cargo-audit + cargo-deny) inside Docker
DOCKER_BUILDKIT=1 docker build --target audit .

# Export standalone static musl binary to ./dist/hiss-mcp
DOCKER_BUILDKIT=1 docker build --target export-bin --output type=local,dest=./dist .

# Build local non-root container runtime image
DOCKER_BUILDKIT=1 docker build --target runtime -t hiss-mcp:latest .
```

---

## MCP Client Configuration

### Antigravity (`~/.gemini/antigravity/mcp_config.json`)

```json
{
  "mcpServers": {
    "hiss-mcp": {
      "command": "/home/<user>/.local/bin/hiss-mcp",
      "args": ["serve", "--stdio"]
    }
  }
}
```

### Claude Code (`.mcp.json`)

```json
{
  "mcpServers": {
    "hiss-mcp": {
      "command": "hiss-mcp",
      "args": ["serve", "--stdio"]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "hiss-mcp": {
      "command": "hiss-mcp",
      "args": ["serve", "--stdio"]
    }
  }
}
```

### Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.hiss-mcp]
command = "hiss-mcp"
args = ["serve", "--stdio"]
```

### Containerized `stdio` MCP Configuration

```json
{
  "mcpServers": {
    "hiss-mcp": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-v", "/var/run/docker.sock:/var/run/docker.sock",
        "-v", "${workspaceFolder}:/workspace:ro",
        "-w", "/workspace",
        "ghcr.io/rescue-cats/hiss-mcp:1.0.0",
        "serve", "--stdio"
      ]
    }
  }
}
```

### Localhost Streamable HTTP (`/mcp`)

`hiss-mcp` also supports Streamable HTTP strictly on loopback addresses (`127.0.0.1` or `[::1]`):

```bash
hiss-mcp serve --http 127.0.0.1:8787
```

Requests to `http://127.0.0.1:8787/mcp` validate `Host` and `Origin` headers to prevent DNS-rebinding and cross-origin attacks. In Docker containers, prefer `--stdio` (cross-platform) or use `--network=host` on Linux for loopback HTTP.

### Try It Live (Demo Docker Compose Stack)

Spin up the 5-container polyglot demo stack (Node/TS, Python, Go, Rust, plus an intentional `exit 137` worker and a cross-service `tr-demo-9001` trace) in [`examples/demo-stack/`](./examples/demo-stack/README.md):

```bash
docker compose -f examples/demo-stack/docker-compose.yml up -d
```

---

## MCP Tools & Prompts

| Tool | Purpose |
| :--- | :--- |
| `list_sources` | Enumerate container runtime containers (Docker), `compose:<project>` groups, and project-scoped local files with health indicators. |
| `triage_logs` | **Primary one-shot entry point.** Omit `sources` to auto-discover workspace sources; returns severity summary, anomalies with precursors, collapsed trace/template clusters, and a `snapshot_id`. |
| `inspect_cluster` | Expand a `cluster_id` to view full unpruned stack frames, variable diffs, and surrounding context lines. |
| `slice_by_trace` | Stitch chronologically ordered events for a `trace_id` / `request_id` / `correlation_id` / `traceparent` across services. |
| `slice_anomaly` | Zoom into an `anomaly_id` or RFC3339 `timestamp` ± `window_secs` with noise stripped. |
| `search_logs` | Deduplicated regex/text, severity, and field search across sources or a cached snapshot. |
| `watch_source` | Start a bounded live in-memory ring buffer on a container, `compose:<project>`, or `file:<glob>` (per-member fair eviction). |
| `unwatch_source` | Stop an active watch subscription and return buffer statistics. |

**Workflow Prompts:** `triage_incident` and `trace_request`.

---

## Configuration (`hiss.toml` & `HISS_*`)

Layered precedence (lowest to highest):
1. Built-in zero-config defaults
2. `/etc/hiss-mcp/config.toml`
3. `~/.config/hiss-mcp/config.toml`
4. `./hiss.toml`
5. `--config <path>`
6. Environment overrides (`DOCKER_HOST=unix://...`, `HISS_DOCKER_SOCKET`, `HISS_ALLOWED_ROOTS`, `HISS_REDACTION_ENABLED`, `HISS_DEFAULT_WINDOW_SECS`, `HISS_DEFAULT_MAX_LINES`, `HISS_MAX_AUTO_SOURCES`, `HISS_FETCH_CONCURRENCY`)

See [`hiss.example.toml`](./hiss.example.toml) for a full annotated configuration reference, including built-in workspace Compose patterns (`docker.compose_files` and `docker.extra_compose_files` supporting `compose.{yaml,yml}`, `docker-compose.{yaml,yml}`, `docker-compose.local.{yaml,yml}`, and `docker/` layouts out of the box).

---

## Architecture, ADRs & Stability

- Architecture and governance decisions are recorded as MADR ADRs in [`docs/adrs/`](./docs/adrs/) and verified automatically with `adrust-mcp lint` and `adrust-mcp verify --deny-warnings`.
- `1.x` Semantic Versioning guarantees cover MCP tool/prompt contracts, additive `format=json` and `doctor --json` schemas, `hiss.toml` / `HISS_*` config keys, and CLI flags ([ADR-0011](./docs/adrs/0011-1-0-0-public-contract-semver-stability-boundary-and-schema-freeze.md)).
- Security reporting and Docker socket hardening guidance are documented in [`SECURITY.md`](./SECURITY.md).

## License

Dual-licensed under either of:
- [MIT License](./LICENSE-MIT)
- [Apache License, Version 2.0](./LICENSE-APACHE)

at your option.
