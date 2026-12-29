# `hiss-mcp` Live Demo Stack

A lightweight, zero-build Docker Compose stack (`alpine:3.21`) that injects realistic polyglot errors, healthcheck noise, embedded secrets, an anomaly burst, a non-zero exited container, and a cross-service failing trace (`tr-demo-9001`) so you can watch `hiss-mcp` work live.

## Included Containers (`compose:hiss-demo`)

| Container | Injected Signals | What It Demonstrates in `hiss-mcp` |
| :--- | :--- | :--- |
| `hiss-demo-api-gateway` | `/healthz` + `/readyz` spam, Node/TS `pino` JSON `err.stack` (`calculator.ts:64`), `Bearer` secret | Noise suppression, JS/TS embedded-stack collapsing, secret redaction |
| `hiss-demo-billing-py` | Repeated Python chained tracebacks (`db_pool.py:49` -> `invoice.py:118`), `STRIPE_API_KEY=sk_live_...` | Python chained traceback collapsing, blank-line bridging, app-only frame pruning, Stripe redaction |
| `hiss-demo-ledger-go` | Repeated Go `SIGSEGV` panics with volatile goroutines & hex pointers (`engine.go:203`) | Go stack collapsing & volatile pointer normalization |
| `hiss-demo-checkout-rs` | Quiet baseline -> `WARN` config hot-reload (`rev=482`) -> burst of 12 Rust panics (`shard_router.rs:88`) + URL password | Rust panic collapsing, anomaly window detection + precursor surfacing, URL password redaction |
| `hiss-demo-media-worker` | Processes `corrupt_scan_4k.tiff` (`65535x65535`) then exits with code `137` | Non-zero exit lifecycle health alert (`ExitCode=137`) |

All 5 containers participate in cross-service trace **`tr-demo-9001`**.

## Quick Start

### 1. Start the Demo Stack

```bash
docker compose -f examples/demo-stack/docker-compose.yml up -d
```

Wait ~10 seconds so `checkout-rs` completes its baseline and triggers the config-reload panic burst.

### 2. Try `hiss-mcp` Live

From `examples/demo-stack/` (workspace Compose auto-discovery automatically scopes to `compose:hiss-demo`!):

- **MCP Inspector / Localhost HTTP:**
  ```bash
  cd examples/demo-stack
  ../../dist/hiss-mcp serve --http 127.0.0.1:8787
  ```
  Then connect MCP Inspector (`http://localhost:5173` / `6274`) to `http://127.0.0.1:8787/mcp`.

- **AI Coding Agent (Antigravity / Claude Code / Cursor / Codex):**
  Open `examples/demo-stack/` with `hiss-mcp` configured and ask:
  - *"Triage the logs in this Compose stack and tell me what's broken."* (`triage_logs({})`)
  - *"Trace request `tr-demo-9001` end to end across all services."* (`slice_by_trace(trace_id="tr-demo-9001")`)
  - *"Expand the Python traceback cluster to see full frames."* (`inspect_cluster`)
  - *"Watch `compose:hiss-demo` live for new events."* (`watch_source(source="compose:hiss-demo")`)

### 3. Clean Up

```bash
docker compose -f examples/demo-stack/docker-compose.yml down
```
