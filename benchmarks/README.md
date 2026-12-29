# `hiss-mcp` Benchmark Suite

Two-layer reproducible benchmark suite comparing log debugging **without `hiss-mcp`** vs **with `hiss-mcp`** across **wall time**, **token usage broken down by category**, **tool activity**, **diagnostic accuracy**, and **secret-redaction safety**.

## Architecture

| Layer | Script | What It Measures | Runtime |
| :--- | :--- | :--- | :--- |
| **Layer A (Deterministic)** | `bench_deterministic.py` | Raw corpus BPE tokens (`tiktoken` `o200k_base` & `cl100k_base`) vs canonical `hiss-mcp` JSON-RPC `stdio` workflow tokens, server wall-clock latency, clue recall, and zero-leak secret redaction | 100% inside Docker (`benchmarks/Dockerfile`) |
| **Layer B (Live `agy` A/B)** | `run_agy_ab.py` | End-to-end agentic debugging via `agy --output-format stream-json` in isolated `.git`-bounded workspaces (`without-hiss` built-in file/grep/shell tools vs `with-hiss` workspace-local `hiss-mcp` MCP plugin) | Host `agy` + containerized `hiss-mcp:latest` (or exported static binary) |

## Scenario Catalog (2 Easy, 3 Medium, 3 Hard)

Generated deterministically by `generate_corpus.py` (`--seed 42`) with realistic mixes of JSON, `logfmt`, plain text, Rust 1.73+ panics/backtraces, `anyhow` error chains, Python chained tracebacks (`structlog` `exc_info`), Node/TS V8 stacks (`pino` `err.stack`), Go panics/`zap` stacktraces, healthcheck spam, distractors, and embedded secrets:

| Tier | Scenario ID | Services / Lines | Raw Tokens (`o200k`) | Debugging Challenge |
| :--- | :--- | :--- | ---: | :--- |
| **Easy** | `easy_01_panic_storm` | 1 service (`6,725` lines) | 243,729 | 120 identical Rust panics (`pricing.rs:142`) buried in 48-template INFO/DEBUG noise, healthchecks, varied steady warnings, and Bearer tokens |
| **Easy** | `easy_02_secret_auth_failure` | 1 service (`4,870` lines) | 234,071 | 85 repeated Rust `anyhow` error chains (HTTP 401 revoked signing key `kid=k2026-09`) + 48-template noise + embedded Stripe/webhook secrets |
| **Medium** | `medium_01_distributed_trace_failure` | 4 services (`11,147` lines) | 594,348 | Cross-service `trace_id` (`tr-9f4e2a7c8b10`) across heterogeneous JSON/`logfmt`/plain logs with a 140-error metrics distractor |
| **Medium** | `medium_02_anomaly_rate_burst` | 3 services (`14,242` lines) | 687,567 | No `trace_id` given: sudden rate burst + novel Rust panic (`shard_router.rs:88`) triggered 6s after config reload `rev=482` and recovered by rollback `rev=481` |
| **Medium** | `medium_03_polyglot_stack_collapse` | 3 services (`8,450` lines) | 369,794 | Polyglot collapsing of 60 Python chained tracebacks (`invoice.py:118`), 70 Node/TS `pino` JSON `err.stack` traces (`calculator.ts:64`), and 55 Go SIGSEGV panics with volatile pointers (`engine.go:203`) + Bearer secrets |
| **Hard** | `hard_01_cascading_retry_storm` | 5 services (`23,452` lines) | 1,142,800 | 48-template background noise + 3 steady-state red-herring error clusters hiding a DDL migration lock (`db-proxy`) amplified by a `retry_delay_ms=0` retry storm + panic (`tx_commit.rs:219`) |
| **Hard** | `hard_02_silent_poison_pill_oom` | 4 services (`15,676` lines) | 753,270 | Periodic worker `OOMKilled` crash loop every ~93s from a poison-pill TIFF (`65535x65535` -> 16 GiB alloc) hidden behind 48-template noise + 30 red-herring EXIF panics |
| **Hard** | `hard_03_busy_host_autodiscovery` | 16 services (`18,042` lines) | 902,707 | Busy 16-service host exceeding `max_auto_sources=12`, exercising bounded concurrent auto-discovery, omitted-source headers, and cross-service Python (`exc_info`) + Go (`zap`) trace stitching (`tr-poly-8821`) |

Objective grading is performed automatically by `grader.py` against each scenario's structured JSON rubric plus secret-leakage assertions.

## Running the Benchmarks

### 1. Build `hiss-mcp` and Layer A Benchmark Images (Docker)

```bash
# Build hiss-mcp runtime image (if not already built)
DOCKER_BUILDKIT=1 docker build --target runtime -t hiss-mcp:latest .

# Build Layer A deterministic benchmark image (includes tiktoken + hiss-mcp binary)
DOCKER_BUILDKIT=1 docker build -t hiss-bench:latest benchmarks
```

### 2. Run Layer A — Deterministic Token & Latency Benchmark

```bash
mkdir -p benchmarks/results
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/benchmarks/results:/out" \
  hiss-bench:latest \
  --repeats 3 \
  --json-out /out/deterministic_latest.json \
  --md-out /out/deterministic_latest.md
```

### 3. Run Layer B — Live `agy` End-to-End A/B Benchmark

```bash
# Full 8-scenario paired A/B run (4 parallel workers, static binary)
python3 benchmarks/run_agy_ab.py \
  --model gemini-helium-medium \
  --repeats 3 \
  --concurrency 4 \
  --hiss-mode binary \
  --out-dir benchmarks/results/agy_ab_latest

# Fast iteration: reuse recorded `without-hiss` baseline (auto-runs `without-hiss` only for new scenarios)
python3 benchmarks/run_agy_ab.py \
  --model gemini-helium-medium \
  --repeats 3 \
  --concurrency 4 \
  --hiss-mode binary \
  --baseline benchmarks/results/agy_ab_v3/report.json \
  --out-dir benchmarks/results/agy_ab_v4

# Resume an interrupted run or run only newly added scenarios in an existing out-dir
python3 benchmarks/run_agy_ab.py \
  --model gemini-helium-medium \
  --repeats 3 \
  --concurrency 4 \
  --hiss-mode binary \
  --resume \
  --out-dir benchmarks/results/agy_ab_v4
```

Useful `run_agy_ab.py` flags:
- `--concurrency N` (default `4`; parallel isolated workers with paired arms adjacent; pass `1` for strictly serial runs)
- `--baseline <report.json>` (reuses completed `without-hiss` trials from a prior run, cutting wall time & LLM spend ~64% during `hiss-mcp` iterations while automatically running `without-hiss` for any newly added scenarios)
- `--resume` (skips completed trials recorded in `--out-dir/report.json` or `trials_checkpoint.jsonl`)
- `--only easy medium hard` or specific scenario IDs
- `--repeats N` (alternates `without-hiss`/`with-hiss` order on even repeats to neutralize latency drift)
- `--model <id>` (see `agy models`) and `--effort <low|medium|high|xhigh>`
- `--hiss-mode docker|binary`
- `--no-plugin-rule` (omits the `AGENTS.md` hint in `with-hiss` to test unprompted MCP tool discovery)

## Recorded Baseline Results (`v1.0.0`, Seed `42`, High-Entropy 48-Template Corpus)

### Layer A — Deterministic Compression & Server Wall Time (`tiktoken` `o200k_base`, 8 Scenarios)

| Tier | Scenario | Raw Lines | Raw Tokens | `hiss-mcp` Calls | `hiss-mcp` Tokens | Reduction | Compression | Median Wall Time | Verification |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| easy | `easy_01_panic_storm` | 6,725 | 243,729 | 1 | 943 | **99.61%** | **258.5x** | 90.9 ms | PASS |
| easy | `easy_02_secret_auth_failure` | 4,870 | 234,071 | 1 | 683 | **99.71%** | **342.7x** | 86.2 ms | PASS |
| medium | `medium_01_distributed_trace_failure` | 11,147 | 594,348 | 1 | 554 | **99.91%** | **1072.8x** | 163.0 ms | PASS |
| medium | `medium_02_anomaly_rate_burst` | 14,242 | 687,567 | 2 | 2,497 | **99.64%** | **275.4x** | 281.2 ms | WARN* |
| medium | `medium_03_polyglot_stack_collapse` | 8,450 | 369,794 | 1 | 966 | **99.74%** | **382.8x** | 144.8 ms | PASS |
| hard | `hard_01_cascading_retry_storm` | 23,452 | 1,142,800 | 2 | 2,206 | **99.81%** | **518.0x** | 385.0 ms | PASS |
| hard | `hard_02_silent_poison_pill_oom` | 15,676 | 753,270 | 2 | 1,812 | **99.76%** | **415.7x** | 278.5 ms | PASS |
| hard | `hard_03_busy_host_autodiscovery` | 18,042 | 902,707 | 2 | 997 | **99.89%** | **905.4x** | 258.2 ms | PASS |
| **ALL** | **Total / Aggregate** | **102,604** | **4,928,286** | **12** | **10,658** | **99.78%** | **462.4x** | **1687.8 ms** | **0 leaks** |

*\*In `medium_02_anomaly_rate_burst`, `compact` mode surfaces `rev=482` directly in `triage_logs` precursors while `rev=481` recovery is retrieved via `detail="balanced"` or `search_logs` (verified 100% accuracy in Layer B).*

### Layer B — Live `agy` End-to-End A/B (`agy_ab_1.0.0`, 8 Scenarios × 3 Repeats = 48 Isolated Trials, `gemini-helium-medium`, `--hiss-mode binary`, `--concurrency 4`, 0 Secret Leaks)

| Scope | Arm | Total Wall (s) | Uncached Input | Cache Read | Thinking | Visible Out | Billed Non-Cached | Gross Total | Delta Context | Est. Tool Out | Avg Accuracy |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| easy | without-hiss | 34.61 | 47,920 | 89,174 | 1,235 | 2,389 | 51,609 | 147,725 | +8,615 | 3,190 | 100.0% |
| easy | **with-hiss** | **18.69** (-46.0%) | **39,695** (-17.2%) | **38,048** (-57.3%) | **773** (-37.4%) | **505** (-78.9%) | **40,924** (-20.7%) | **79,264** (-46.3%) | **+4,849** (-43.7%) | **2,387** (-25.2%) | **100.0%** |
| medium | without-hiss | 52.24 | 82,212 | 199,144 | 2,941 | 3,484 | 88,453 | 287,597 | +27,499 | 10,715 | 100.0% |
| medium | **with-hiss** | **36.39** (-30.3%) | **66,418** (-19.2%) | **101,723** (-48.9%) | **1,782** (-39.4%) | **1,073** (-69.2%) | **69,256** (-21.7%) | **170,983** (-40.5%) | **+12,134** (-55.9%) | **5,974** (-44.2%) | **100.0%** |
| hard | without-hiss | 58.83 | 89,328 | 213,027 | 2,448 | 3,564 | 94,735 | 311,882 | +35,068 | 15,987 | 100.0% |
| hard | **with-hiss** | **41.01** (-30.3%) | **78,572** (-12.0%) | **156,207** (-26.7%) | **1,889** (-22.8%) | **1,249** (-65.0%) | **81,448** (-14.0%) | **235,696** (-24.4%) | **+16,235** (-53.7%) | **7,634** (-52.2%) | **100.0%** |
| **ALL** | without-hiss | 145.69 | 219,460 | 501,345 | 6,624 | 9,437 | 234,797 | 747,204 | +71,182 | 29,892 | 100.0% |
| **ALL** | **with-hiss** | **96.09** (-34.0%) | **184,685** (-15.8%) | **295,978** (-41.0%) | **4,444** (-32.9%) | **2,827** (-70.0%) | **191,628** (-18.4%) | **485,943** (-35.0%) | **+33,218** (-53.3%) | **15,995** (-46.5%) | **100.0%** |

> **Note**: Every `agy` session includes ~14k fixed system-prompt tokens (`initial_step_context`). `Delta Context` (`peak_step_context - initial_step_context`) isolates actual context window growth during debugging — reduced by **53.3%** (**2.1× less context bloat**) with `hiss-mcp`, alongside a **34.0% wall-time reduction** (**1.5× faster**), **35.0% fewer gross tokens** (**1.5× reduction**), **46.5% smaller tool outputs**, **8/8 scenario wins**, **100.0% accuracy across all 48 trials**, and **0 secret leaks**. Full per-scenario breakdown in `benchmarks/results/agy_ab_1.0.0/report.md` (gitignored; reproduce with the commands above).
