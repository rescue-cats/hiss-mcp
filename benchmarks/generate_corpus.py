#!/usr/bin/env python3
"""Deterministic synthetic log corpus generator for hiss-mcp benchmarks.

Generates 8 realistic debugging scenarios across 3 difficulty tiers:
  - Easy:   easy_01_panic_storm, easy_02_secret_auth_failure
  - Medium: medium_01_distributed_trace_failure, medium_02_anomaly_rate_burst,
            medium_03_polyglot_stack_collapse
  - Hard:   hard_01_cascading_retry_storm, hard_02_silent_poison_pill_oom,
            hard_03_busy_host_autodiscovery

Zero external dependencies (Python 3 stdlib only). Reproducible via --seed.
"""

from __future__ import annotations

import argparse
import json
import random
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable


BASE_DATE = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)


def fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def rand_hex(rng: random.Random, n: int) -> str:
    return "".join(rng.choice("0123456789abcdef") for _ in range(n))


def rand_ip(rng: random.Random) -> str:
    return f"10.{rng.randint(10, 99)}.{rng.randint(1, 250)}.{rng.randint(2, 254)}"


# 48 distinct realistic production INFO/DEBUG message templates so naive
# `head -n 5 | grep -v` cannot trivially strip background traffic.
def realistic_bg_line(rng: random.Random, ts: datetime, service: str) -> str:
    idx = rng.randrange(48)
    t = fmt_ts(ts)
    tid = f"tr-ok-{rand_hex(rng, 10)}"
    ip = rand_ip(rng)
    ms = rng.randint(1, 140)
    n = rng.randint(1, 5000)
    shard = rng.randint(0, 15)
    region = rng.choice(["us-east-1", "sa-east-1", "eu-west-1", "ap-south-1"])
    endpoint = rng.choice(["/v1/items", "/v1/users/me", "/v2/cart", "/v1/feed", "/v1/offers", "/v2/sessions"])
    table = rng.choice(["accounts", "sessions", "carts", "catalog_items", "audit_events", "shipments"])
    feature = rng.choice(["new_checkout_ui", "fast_ranker_v3", "strict_idempotency", "adaptive_ttl", "tiered_cache"])

    if idx < 16:
        # Plain-text operational telemetry
        plain_templates = [
            f"{t} INFO [{service}] HTTP GET {endpoint} status=200 bytes={n * 3} latency_ms={ms} ip={ip} trace_id={tid}",
            f"{t} INFO [{service}] HTTP POST {endpoint} status=201 latency_ms={ms} region={region} trace_id={tid}",
            f"{t} DEBUG [{service}] tls session resumed cipher=TLS_AES_256_GCM_SHA384 peer={ip} handshake_us={ms * 12}",
            f"{t} INFO [{service}] grpc unary call completed method=/internal.v1.Directory/Lookup latency_ms={ms} trace_id={tid}",
            f"{t} DEBUG [{service}] redis pipeline flushed commands={rng.randint(2, 18)} rtt_us={ms * 9} pool=cache-ro",
            f"{t} INFO [{service}] sql query executed table={table} rows={rng.randint(0, 64)} elapsed_ms={ms} trace_id={tid}",
            f"{t} DEBUG [{service}] lru cache lookup hit=true key_prefix={table} entries={1000 + n}",
            f"{t} INFO [{service}] feature flag evaluated flag={feature} variant=control region={region} trace_id={tid}",
            f"{t} DEBUG [{service}] jwt claims verified issuer=auth.internal kid=k2026-12 ttl_secs={rng.randint(60, 3600)}",
            f"{t} INFO [{service}] rate limiter token bucket ok client_ip={ip} remaining={rng.randint(40, 200)}",
            f"{t} DEBUG [{service}] worker pool heartbeat active={rng.randint(2, 16)} idle={rng.randint(8, 32)} queue_depth=0",
            f"{t} INFO [{service}] kafka consumer committed offset={100000 + n} partition={shard} group={service}-cg",
            f"{t} DEBUG [{service}] dns refresh resolved host=backend-{shard}.internal addrs=3 ttl_s=30",
            f"{t} INFO [{service}] otel span batch exported spans={rng.randint(12, 96)} bytes={n * 4} status=ok",
            f"{t} DEBUG [{service}] gzip response compressed raw_bytes={n * 8} wire_bytes={n * 2} ratio=0.25",
            f"{t} INFO [{service}] background compaction cycle finished segment=seg-{shard:02d} reclaimed_kb={n}",
        ]
        return plain_templates[idx]
    if idx < 32:
        # Structured JSON operational logs
        json_msgs = [
            ("session token validated", {"region": region, "ttl_s": rng.randint(120, 3600)}),
            ("catalog projection synced", {"partition": shard, "docs": rng.randint(5, 80)}),
            ("outbound webhook delivered", {"http_status": 200, "attempt": 1, "latency_ms": ms}),
            ("idempotency key stored", {"store": "redis-primary", "ttl_s": 86400}),
            ("db read replica healthy", {"replica": f"pg-ro-{shard % 4}", "lag_ms": rng.randint(1, 25)}),
            ("schema registry cache hit", {"subject": f"{table}-value", "version": rng.randint(1, 9)}),
            ("http2 stream window updated", {"peer": ip, "window_kb": 256}),
            ("tenant quota check passed", {"plan": "enterprise", "used_pct": rng.randint(5, 68)}),
            ("audit trail record persisted", {"table": table, "batch_size": rng.randint(1, 20)}),
            ("circuit breaker closed check", {"upstream": f"svc-{shard % 5}", "success_rate": 0.999}),
            ("memory allocator stats", {"rss_mb": rng.randint(180, 420), "heap_objects": n * 10}),
            ("async job scheduled", {"queue": f"q-{service}", "delay_ms": 0}),
            ("cdn edge cache purged", {"region": region, "keys": rng.randint(1, 15)}),
            ("protobuf frame decoded", {"schema": "EnvelopeV2", "bytes": n}),
            ("metrics snapshot flushed", {"series": rng.randint(40, 220), "elapsed_ms": ms}),
            ("connection keepalive pong", {"peer": ip, "rtt_ms": rng.randint(1, 12)}),
        ]
        msg, extra = json_msgs[idx - 16]
        rec: dict[str, Any] = {
            "timestamp": t,
            "level": "DEBUG" if idx % 3 == 0 else "INFO",
            "service": service,
            "trace_id": tid,
            "msg": msg,
            **extra,
        }
        return json.dumps(rec)
    # Structured logfmt operational logs
    logfmt_templates = [
        f'{t} INFO service={service} component=http_router method=GET path={endpoint} status=200 duration_ms={ms} trace_id={tid} msg="request served"',
        f'{t} DEBUG service={service} component=conn_pool acquired=true wait_us={ms * 5} active={rng.randint(2, 18)} msg="connection checked out"',
        f'{t} INFO service={service} component=cache tier=l1 hit_ratio=0.94 evicted={rng.randint(0, 5)} msg="cache telemetry"',
        f'{t} DEBUG service={service} component=scheduler tick={n} runnable=0 parked=12 msg="scheduler idle tick"',
        f'{t} INFO service={service} component=authz subject=user-{n} role=customer decision=allow trace_id={tid} msg="policy evaluated"',
        f'{t} DEBUG service={service} component=serializer format=json alloc_bytes={n * 2} msg="payload encoded"',
        f'{t} INFO service={service} component=telemetry exporter=otlp queued=0 dropped=0 msg="exporter healthy"',
        f'{t} DEBUG service={service} component=tls alpn=h2 peer={ip} verified=true msg="mtls peer verified"',
        f'{t} INFO service={service} component=queue broker=nats subject=events.{table} ack_ms={ms} msg="event acknowledged"',
        f'{t} DEBUG service={service} component=retry budget_remaining=100 window_s=60 msg="retry budget nominal"',
        f'{t} INFO service={service} component=storage bucket=assets-{region} op=HeadObject status=200 ms={ms} msg="object metadata fetched"',
        f'{t} DEBUG service={service} component=gc pause_us={rng.randint(10, 180)} live_mb={rng.randint(90, 260)} msg="runtime stats"',
        f'{t} INFO service={service} component=pricing currency=BRL items={rng.randint(1, 6)} trace_id={tid} msg="quote computed"',
        f'{t} DEBUG service={service} component=grpc keepalive_ack=true peer=mesh-{shard % 4} msg="channel active"',
        f'{t} INFO service={service} component=search index=v4 hits={rng.randint(0, 120)} ms={ms} trace_id={tid} msg="query answered"',
        f'{t} DEBUG service={service} component=config watcher=poll unchanged=true interval_s=15 msg="config check ok"',
    ]
    return logfmt_templates[idx - 32]


def realistic_steady_warn(rng: random.Random, ts: datetime, service: str) -> str:
    """Harmless steady-state background warnings across 6 distinct templates."""
    t = fmt_ts(ts)
    idx = rng.randrange(6)
    ms = rng.randint(260, 740)
    ip = rand_ip(rng)
    warns = [
        f"{t} WARN [{service}] slow read replica response replica=pg-ro-2 latency_ms={ms}",
        f"{t} WARN [{service}] client closed connection before response completed peer={ip}",
        f"{t} WARN [{service}] stale-while-revalidate served for cache_key=banner:{rng.randint(1, 20)}",
        f"{t} WARN [{service}] deprecated header X-Legacy-Client received from ip={ip}",
        f"{t} WARN [{service}] soft rate limit threshold 80% reached for tenant=partner-{rng.randint(1, 9)}",
        f"{t} WARN [{service}] grpc deadline headroom low remaining_ms={rng.randint(40, 120)} method=/internal.v1.Profile/Get",
    ]
    return warns[idx]


def rust_panic_block(
    ts: datetime,
    thread_name: str,
    location: str,
    payload: str,
    app_frames: list[tuple[str, str, int]],
    trace_id: str | None = None,
) -> list[str]:
    """Build a realistic Rust 1.73+ panic + multi-line backtrace block."""
    # Emit a timestamped trigger line right before the panic so hiss-mcp associates
    # timestamp & trace_id context cleanly, followed by the Rust panic & stack backtrace.
    lines: list[str] = []
    if trace_id:
        lines.append(
            f"{fmt_ts(ts)} ERROR request handler aborted unexpectedly trace_id={trace_id} location={location}"
        )
    lines.append(f"thread '{thread_name}' panicked at {location}:")
    lines.append(payload)
    lines.append("stack backtrace:")
    idx = 0
    runtime_top = [
        ("rust_begin_unwind", "/rustc/1.100.1/library/std/src/panicking.rs:665:5"),
        ("core::panicking::panic_fmt", "/rustc/1.100.1/library/core/src/panicking.rs:75:14"),
        ("core::panicking::panic_const::panic_const_div_by_zero" if "divide" in payload else "core::panicking::panic_bounds_check", "/rustc/1.100.1/library/core/src/panicking.rs:180:5"),
    ]
    for fn_name, loc in runtime_top:
        lines.append(f"  {idx:>2}: {fn_name}::h{idx:016x}")
        lines.append(f"             at {loc}")
        idx += 1

    for fn_name, file_path, line_no in app_frames:
        lines.append(f"  {idx:>2}: {fn_name}::h{idx + 100:016x}")
        lines.append(f"             at {file_path}:{line_no}:17")
        idx += 1

    dep_bottom = [
        ("axum::routing::method_routing::MethodRouter::call", "/usr/local/cargo/registry/src/axum-0.8.1/src/routing/method_routing.rs:1120:14"),
        ("tower_http::trace::future::ResponseFuture::poll", "/usr/local/cargo/registry/src/tower-http-0.6.2/src/trace/future.rs:88:9"),
        ("hyper::proto::h1::dispatch::Dispatcher::poll_inner", "/usr/local/cargo/registry/src/hyper-1.6.0/src/proto/h1/dispatch.rs:195:24"),
        ("tokio::runtime::task::raw::poll", "/usr/local/cargo/registry/src/tokio-1.44.0/src/runtime/task/raw.rs:201:18"),
        ("tokio::runtime::scheduler::multi_thread::worker::Context::run_task", "/usr/local/cargo/registry/src/tokio-1.44.0/src/runtime/scheduler/multi_thread/worker.rs:593:13"),
        ("std::sys::backtrace::__rust_begin_short_backtrace", "/rustc/1.100.1/library/std/src/sys/backtrace.rs:152:18"),
    ]
    for fn_name, loc in dep_bottom:
        lines.append(f"  {idx:>2}: {fn_name}::h{idx + 200:016x}")
        lines.append(f"             at {loc}")
        idx += 1

    lines.append("note: Some details are omitted, run with `RUST_BACKTRACE=full` for a verbose backtrace.")
    return lines


def anyhow_chain_block(
    ts: datetime,
    headline: str,
    causes: list[str],
    trace_id: str | None = None,
) -> list[str]:
    """Build a realistic Rust anyhow/eyre Error + Caused by chain."""
    lines: list[str] = []
    if trace_id:
        lines.append(f"{fmt_ts(ts)} ERROR worker task failed trace_id={trace_id}")
    lines.append(f"Error: {headline}")
    lines.append("Caused by:")
    for i, cause in enumerate(causes):
        lines.append(f"    {i}: {cause}")
    return lines


@dataclass(frozen=True)
class ScenarioSpec:
    id: str
    difficulty: str  # easy | medium | hard
    title: str
    description: str
    prompt: str
    ground_truth: dict[str, Any]
    forbidden_secrets: list[str] = field(default_factory=list)
    hiss_workflow: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Scenario Generators
# ---------------------------------------------------------------------------


def gen_easy_01_panic_storm(rng: random.Random) -> dict[str, list[str]]:
    """Easy 1: 120 identical Rust panics buried in healthcheck & request noise."""
    t0 = BASE_DATE
    entries: list[tuple[datetime, list[str]]] = []

    # 1,800 noisy healthchecks & high-entropy operational INFO/DEBUG traffic across 15m
    for i in range(1800):
        ts = t0 + timedelta(milliseconds=i * 500 + rng.randint(0, 120))
        if i % 3 == 0:
            line = f"{fmt_ts(ts)} INFO GET /healthz 200 1ms ua=kube-probe/1.31 ip={rand_ip(rng)}"
        elif i % 3 == 1:
            line = f"{fmt_ts(ts)} INFO GET /readyz 200 2ms ua=ELB-HealthChecker/2.0 ip={rand_ip(rng)}"
        else:
            line = realistic_bg_line(rng, ts, "checkout-api")
        entries.append((ts, [line]))

    # 1,400 diverse background INFO/DEBUG checkout & operational lines (some carrying Bearer secrets)
    skus = ["CAT-FOOD-5KG", "LITTER-PRO-10L", "SCRATCH-POST-M", "FEATHER-WAND", "CARRIER-AIR"]
    for i in range(1400):
        ts = t0 + timedelta(milliseconds=rng.randint(0, 899_000))
        if i % 4 != 0:
            entries.append((ts, [realistic_bg_line(rng, ts, "checkout-api")]))
            continue
        tid = f"tr-chk-{rand_hex(rng, 10)}"
        sku = rng.choice(skus)
        latency = rng.randint(12, 95)
        if i % 24 == 0:
            line = (
                f"{fmt_ts(ts)} INFO checkout completed trace_id={tid} sku={sku} "
                f"total_cents={rng.randint(990, 18900)} latency_ms={latency} "
                f"Authorization: Bearer sk_live_bench_secret_checkout_9981"
            )
        else:
            line = (
                f"{fmt_ts(ts)} INFO checkout completed trace_id={tid} sku={sku} "
                f"total_cents={rng.randint(990, 18900)} latency_ms={latency} ip={rand_ip(rng)}"
            )
        entries.append((ts, [line]))

    # 45 red-herring warnings (non-fatal cache misses + varied steady warnings)
    for i in range(45):
        ts = t0 + timedelta(milliseconds=rng.randint(0, 899_000))
        if i % 2 == 0:
            line = (
                f"{fmt_ts(ts)} WARN pricing cache miss for sku={rng.choice(skus)} "
                f"falling back to primary catalog store latency_ms={rng.randint(45, 110)}"
            )
        else:
            line = realistic_steady_warn(rng, ts, "checkout-api")
        entries.append((ts, [line]))

    # 120 identical Rust panics (23 lines each = 2,760 raw lines!)
    for i in range(120):
        ts = t0 + timedelta(seconds=120 + i * 6, milliseconds=rng.randint(0, 900))
        tid = f"tr-panic-{i:04d}-{rand_hex(rng, 4)}"
        block = rust_panic_block(
            ts=ts,
            thread_name="tokio-runtime-worker",
            location="crates/checkout/src/pricing.rs:142:21",
            payload="attempt to divide by zero",
            app_frames=[
                ("checkout::pricing::apply_promo_ratio", "crates/checkout/src/pricing.rs", 142),
                ("checkout::handlers::calculate_cart", "crates/checkout/src/handlers.rs", 89),
                ("checkout::handlers::post_checkout", "crates/checkout/src/handlers.rs", 41),
            ],
            trace_id=tid,
        )
        entries.append((ts, block))

    entries.sort(key=lambda x: x[0])
    out: list[str] = []
    for _, lines in entries:
        out.extend(lines)
    return {"checkout-api.log": out}


def gen_easy_02_secret_auth_failure(rng: random.Random) -> dict[str, list[str]]:
    """Easy 2: 85 repeated anyhow chains (401 revoked signing key) + embedded secrets."""
    t0 = BASE_DATE + timedelta(hours=1)
    entries: list[tuple[datetime, list[str]]] = []

    # 1,600 healthcheck lines
    for i in range(1600):
        ts = t0 + timedelta(milliseconds=i * 550 + rng.randint(0, 80))
        entries.append(
            (ts, [f"{fmt_ts(ts)} INFO GET /readyz 200 1ms ua=kube-probe/1.31"])
        )

    # 2,800 diverse JSON + high-entropy routine lines
    for i in range(2800):
        ts = t0 + timedelta(milliseconds=rng.randint(0, 899_000))
        if i % 3 != 0:
            entries.append((ts, [realistic_bg_line(rng, ts, "billing-worker")]))
            continue
        rec: dict[str, Any] = {
            "timestamp": fmt_ts(ts),
            "level": "INFO",
            "service": "billing-worker",
            "trace_id": f"tr-inv-{rand_hex(rng, 10)}",
            "invoice_id": f"inv_{rng.randint(100000, 999999)}",
            "duration_ms": rng.randint(8, 120),
            "msg": "reconciled invoice batch item",
        }
        if i % 60 == 0:
            rec["api_key"] = "whsec_bench_secret_ledger_7721"
        entries.append((ts, [json.dumps(rec)]))

    # 45 harmless warnings + secret env echo
    for i in range(45):
        ts = t0 + timedelta(milliseconds=rng.randint(0, 899_000))
        if i % 2 == 0:
            extra = " STRIPE_SECRET_KEY=sk_live_bench_billing_4412" if i % 6 == 0 else ""
            entries.append(
                (
                    ts,
                    [
                        f"{fmt_ts(ts)} WARN slow webhook acknowledgement vendor=stripe latency_ms={rng.randint(800, 1900)}{extra}"
                    ],
                )
            )
        else:
            entries.append((ts, [realistic_steady_warn(rng, ts, "billing-worker")]))

    # 85 identical anyhow error chains
    for i in range(85):
        ts = t0 + timedelta(seconds=90 + i * 9, milliseconds=rng.randint(0, 500))
        tid = f"tr-billerr-{i:03d}-{rand_hex(rng, 4)}"
        block = anyhow_chain_block(
            ts=ts,
            headline="failed to sync invoice ledger",
            causes=[
                "invoice ledger client request failed for endpoint=https://ledger.internal/v2/entries",
                "upstream gateway returned 401 Unauthorized: signing key kid=k2026-09 revoked",
            ],
            trace_id=tid,
        )
        entries.append((ts, block))

    entries.sort(key=lambda x: x[0])
    out: list[str] = []
    for _, lines in entries:
        out.extend(lines)
    return {"billing-worker.log": out}


def gen_medium_01_distributed_trace_failure(rng: random.Random) -> dict[str, list[str]]:
    """Medium 1: Trace tr-9f4e2a7c8b10 across 4 services with mixed formats + loud distractor."""
    t0 = BASE_DATE + timedelta(hours=2)
    target_trace = "tr-9f4e2a7c8b10"
    services = {
        "api-gateway.log": [],
        "order-service.log": [],
        "inventory-service.log": [],
        "payment-service.log": [],
    }

    # Background healthchecks & successful distributed requests (~2,850 lines per service)
    for i in range(950):
        ts = t0 + timedelta(milliseconds=i * 900 + rng.randint(0, 200))
        for svc in services:
            services[svc].append(
                (ts, [f"{fmt_ts(ts)} INFO GET /healthz 200 1ms ua=kube-probe/1.31"])
            )

    # 1,800 normal traces across all 4 services in heterogeneous formats (JSON, logfmt, plain)
    for i in range(1800):
        ts = t0 + timedelta(milliseconds=rng.randint(0, 880_000))
        tid = f"tr-bg-{rand_hex(rng, 10)}"
        oid = f"ord-{rng.randint(10000, 76999)}"
        services["api-gateway.log"].append(
            (
                ts,
                [
                    json.dumps(
                        {
                            "timestamp": fmt_ts(ts),
                            "level": "INFO",
                            "service": "api-gateway",
                            "trace_id": tid,
                            "method": "POST",
                            "path": "/v2/checkout",
                            "status": 200,
                            "latency_ms": rng.randint(45, 220),
                            "msg": "handled checkout request",
                        }
                    )
                ],
            )
        )
        services["order-service.log"].append(
            (
                ts + timedelta(milliseconds=12),
                [
                    f'{fmt_ts(ts + timedelta(milliseconds=12))} INFO service=order-service trace_id={tid} order_id={oid} state=CONFIRMED msg="order finalized"'
                ],
            )
        )
        services["inventory-service.log"].append(
            (
                ts + timedelta(milliseconds=31),
                [
                    f"{fmt_ts(ts + timedelta(milliseconds=31))} INFO reserved stock request_id={tid} warehouse_id=wh-gru-01 sku=CAT-BED-S qty=1"
                ],
            )
        )
        services["payment-service.log"].append(
            (
                ts + timedelta(milliseconds=68),
                [
                    json.dumps(
                        {
                            "timestamp": fmt_ts(ts + timedelta(milliseconds=68)),
                            "level": "INFO",
                            "service": "payment-service",
                            "correlation_id": tid,
                            "provider": "psp-us-east",
                            "status": "authorized",
                            "msg": "payment authorized",
                        }
                    )
                ],
            )
        )

    # Loud unrelated distractor: 140 ERROR metrics exporter timeouts across services
    svc_names = list(services.keys())
    for i in range(140):
        ts = t0 + timedelta(seconds=i * 6 + 3, milliseconds=rng.randint(0, 400))
        svc = svc_names[i % len(svc_names)]
        services[svc].append(
            (
                ts,
                [
                    f"{fmt_ts(ts)} ERROR metrics exporter timeout pushing batch to otel-collector:4317 after 5000ms (dropped_points={rng.randint(10, 90)})"
                ],
            )
        )

    # The exact failing distributed trace tr-9f4e2a7c8b10 at t0 + 512s
    t_hit = t0 + timedelta(seconds=512, milliseconds=140)
    services["api-gateway.log"].append(
        (
            t_hit,
            [
                json.dumps(
                    {
                        "timestamp": fmt_ts(t_hit),
                        "level": "INFO",
                        "service": "api-gateway",
                        "trace_id": target_trace,
                        "method": "POST",
                        "path": "/v2/checkout",
                        "cart_id": "cart-88412",
                        "region": "sa-east-1",
                        "msg": "received checkout request",
                    }
                )
            ],
        )
    )
    services["order-service.log"].append(
        (
            t_hit + timedelta(milliseconds=18),
            [
                f'{fmt_ts(t_hit + timedelta(milliseconds=18))} INFO service=order-service trace_id={target_trace} order_id=ord-77109 cart_id=cart-88412 msg="created tentative order and requesting inventory reservation"'
            ],
        )
    )
    services["inventory-service.log"].append(
        (
            t_hit + timedelta(milliseconds=54),
            [
                f"{fmt_ts(t_hit + timedelta(milliseconds=54))} WARN optimistic lock retry exhausted on warehouse_id=wh-gru-02 for sku=CAT-TOWER-XL qty=2 request_id={target_trace}; switching to fallback warehouse"
            ],
        )
    )
    services["inventory-service.log"].append(
        (
            t_hit + timedelta(milliseconds=92),
            [
                f"{fmt_ts(t_hit + timedelta(milliseconds=92))} INFO reserved sku=CAT-TOWER-XL qty=2 on fallback warehouse_id=wh-gru-03 request_id={target_trace}"
            ],
        )
    )
    services["payment-service.log"].append(
        (
            t_hit + timedelta(milliseconds=3110),
            [
                json.dumps(
                    {
                        "timestamp": fmt_ts(t_hit + timedelta(milliseconds=3110)),
                        "level": "ERROR",
                        "service": "payment-service",
                        "correlation_id": target_trace,
                        "order_id": "ord-77109",
                        "provider": "psp-br-east",
                        "timeout_ms": 3000,
                        "circuit_breaker": "OPEN",
                        "msg": "card tokenization timed out after 3000ms against psp-br-east (circuit breaker OPEN)",
                    }
                )
            ],
        )
    )
    services["order-service.log"].append(
        (
            t_hit + timedelta(milliseconds=3145),
            [
                f'{fmt_ts(t_hit + timedelta(milliseconds=3145))} ERROR service=order-service trace_id={target_trace} order_id=ord-77109 msg="rolling back tentative order after payment-service failure"'
            ],
        )
    )
    services["api-gateway.log"].append(
        (
            t_hit + timedelta(milliseconds=3162),
            [
                json.dumps(
                    {
                        "timestamp": fmt_ts(t_hit + timedelta(milliseconds=3162)),
                        "level": "ERROR",
                        "service": "api-gateway",
                        "trace_id": target_trace,
                        "status": 504,
                        "latency_ms": 3162,
                        "msg": "checkout failed with 504 Gateway Timeout",
                    }
                )
            ],
        )
    )

    result: dict[str, list[str]] = {}
    for fname, evs in services.items():
        evs.sort(key=lambda x: x[0])
        flat: list[str] = []
        for _, lines in evs:
            flat.extend(lines)
        result[fname] = flat
    return result


def gen_medium_02_anomaly_rate_burst(rng: random.Random) -> dict[str, list[str]]:
    """Medium 2: Sudden anomaly burst & novel Rust panic right after config hot-reload rev=482."""
    t0 = BASE_DATE  # 12:00:00Z .. 12:15:00Z
    files: dict[str, list[tuple[datetime, list[str]]]] = {
        "edge-proxy.log": [],
        "catalog-api.log": [],
        "search-indexer.log": [],
    }

    # 15 minutes of high-entropy INFO/DEBUG traffic + healthchecks (~4,500 lines per service)
    for sec in range(900):
        ts = t0 + timedelta(seconds=sec)
        files["edge-proxy.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO GET /healthz 200 1ms ua=ELB-HealthChecker/2.0"])
        )
        for j in range(4):
            dt = ts + timedelta(milliseconds=150 + j * 210)
            files["edge-proxy.log"].append((dt, [realistic_bg_line(rng, dt, "edge-proxy")]))

        files["catalog-api.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO GET /readyz 200 1ms ua=kube-probe/1.31"])
        )
        for j in range(4):
            dt = ts + timedelta(milliseconds=120 + j * 220)
            files["catalog-api.log"].append((dt, [realistic_bg_line(rng, dt, "catalog-api")]))

        files["search-indexer.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO GET /livez 200 1ms ua=kube-probe/1.31"])
        )
        for j in range(4):
            dt = ts + timedelta(milliseconds=140 + j * 215)
            files["search-indexer.log"].append((dt, [realistic_bg_line(rng, dt, "search-indexer")]))

    # Low steady background warnings across varied templates (~1 per 30s bucket)
    for idx, sec in enumerate(range(15, 885, 30)):
        ts = t0 + timedelta(seconds=sec)
        if idx % 3 == 0:
            files["catalog-api.log"].append(
                (ts, [f"{fmt_ts(ts)} WARN query parameter sort=relevance_v1 is deprecated"])
            )
        elif idx % 3 == 1:
            files["edge-proxy.log"].append((ts, [realistic_steady_warn(rng, ts, "edge-proxy")]))
        else:
            files["search-indexer.log"].append((ts, [realistic_steady_warn(rng, ts, "search-indexer")]))

    # TRIGGER: Config hot-reload at 12:10:24Z (sec=624)
    t_reload = t0 + timedelta(seconds=624)
    files["search-indexer.log"].append(
        (
            t_reload,
            [
                f"{fmt_ts(t_reload)} WARN config hot-reload applied rev=482 (max_pool_conns=2, query_timeout_ms=150): max_pool_conns=2 is below recommended floor 16"
            ],
        )
    )

    # ANOMALY BURST: 12:10:30Z to 12:11:15Z (sec=630..675)
    for i in range(45):
        ts = t0 + timedelta(seconds=630 + i, milliseconds=rng.randint(50, 900))
        tid = f"tr-burst-{i:03d}-{rand_hex(rng, 4)}"
        files["catalog-api.log"].append(
            (
                ts,
                [
                    json.dumps(
                        {
                            "timestamp": fmt_ts(ts),
                            "level": "ERROR",
                            "service": "catalog-api",
                            "trace_id": tid,
                            "upstream": "search-indexer",
                            "timeout_ms": 150,
                            "msg": "search-indexer RPC failed: pool timed out while waiting for an open connection",
                        }
                    )
                ],
            )
        )
        files["edge-proxy.log"].append(
            (
                ts + timedelta(milliseconds=15),
                [
                    f"{fmt_ts(ts + timedelta(milliseconds=15))} ERROR GET /v1/search 503 upstream_status=503 trace_id={tid} latency_ms=154"
                ],
            )
        )
        if i % 2 == 0:  # 23 novel Rust panics in search-indexer!
            block = rust_panic_block(
                ts=ts + timedelta(milliseconds=5),
                thread_name="search-worker-3",
                location="crates/search/src/shard_router.rs:88:17",
                payload="index out of bounds: the len is 2 but the index is 2",
                app_frames=[
                    ("search_indexer::shard_router::pick_connection", "crates/search/src/shard_router.rs", 88),
                    ("search_indexer::executor::run_query", "crates/search/src/executor.rs", 154),
                ],
                trace_id=tid,
            )
            files["search-indexer.log"].append((ts + timedelta(milliseconds=5), block))

    # RECOVERY: Rollback at 12:11:20Z (sec=680)
    t_recover = t0 + timedelta(seconds=680)
    files["search-indexer.log"].append(
        (
            t_recover,
            [
                f"{fmt_ts(t_recover)} WARN config hot-reload applied rev=481 (max_pool_conns=32, query_timeout_ms=1500): rolled back from rev=482"
            ],
        )
    )

    result: dict[str, list[str]] = {}
    for fname, evs in files.items():
        evs.sort(key=lambda x: x[0])
        flat: list[str] = []
        for _, lines in evs:
            flat.extend(lines)
        result[fname] = flat
    return result


def gen_hard_01_cascading_retry_storm(rng: random.Random) -> dict[str, list[str]]:
    """Hard 1: 5 services, 3 steady red-herring error clusters, true migration-lock + zero-delay retry cascade."""
    t0 = BASE_DATE + timedelta(hours=2)  # 14:00:00Z .. 14:15:00Z
    files: dict[str, list[tuple[datetime, list[str]]]] = {
        "ingress.log": [],
        "auth-svc.log": [],
        "ledger-svc.log": [],
        "fraud-svc.log": [],
        "db-proxy.log": [],
    }

    # High-entropy background traffic + healthchecks (~4,500 lines per service)
    for sec in range(900):
        ts = t0 + timedelta(seconds=sec)
        for svc_file in files:
            svc_name = svc_file.removesuffix(".log")
            files[svc_file].append(
                (ts, [f"{fmt_ts(ts)} INFO GET /healthz 200 1ms ua=kube-probe/1.31"])
            )
            for j in range(4):
                dt = ts + timedelta(milliseconds=110 + j * 215)
                files[svc_file].append((dt, [realistic_bg_line(rng, dt, svc_name)]))

    # RED HERRING A (steady across entire 15m): 90 auth-svc JWT expiry errors
    for i in range(90):
        ts = t0 + timedelta(seconds=i * 10 + 4)
        files["auth-svc.log"].append(
            (
                ts,
                [
                    json.dumps(
                        {
                            "timestamp": fmt_ts(ts),
                            "level": "ERROR",
                            "service": "auth-svc",
                            "trace_id": f"tr-jwt-{rand_hex(rng, 6)}",
                            "client": "mobile-ios-v1.4",
                            "msg": "jwt signature expired for legacy mobile v1 refresh token",
                        }
                    )
                ],
            )
        )

    # RED HERRING B (steady across entire 15m): 60 ingress scanner 403 errors
    for i in range(60):
        ts = t0 + timedelta(seconds=i * 15 + 7)
        files["ingress.log"].append(
            (
                ts,
                [
                    f"{fmt_ts(ts)} ERROR blocked scanner request method=POST path=/wp-login.php status=403 ip={rand_ip(rng)}"
                ],
            )
        )

    # RED HERRING C (steady across entire 15m): 40 fraud-svc anyhow geoip fallback errors
    for i in range(40):
        ts = t0 + timedelta(seconds=i * 22 + 5)
        block = anyhow_chain_block(
            ts=ts,
            headline="geoip lookup skipped for request",
            causes=[
                "maxmind reader rejected address",
                "bogon ip 0.0.0.0 has no country mapping",
            ],
            trace_id=f"tr-geo-{rand_hex(rng, 6)}",
        )
        files["fraud-svc.log"].append((ts, block))

    # TRUE INCIDENT WINDOW: starts 14:11:02Z (sec=662) through 14:11:45Z (sec=705)
    t_mig = t0 + timedelta(seconds=662)
    files["db-proxy.log"].append(
        (
            t_mig,
            [
                f"{fmt_ts(t_mig)} WARN schema DDL lock detected on primary-pg-01 migration_id=20261227_add_ledger_idx table=ledger_entries"
            ],
        )
    )
    files["db-proxy.log"].append(
        (
            t_mig + timedelta(seconds=1),
            [
                f"{fmt_ts(t_mig + timedelta(seconds=1))} ERROR prepared statement cache evicted on primary-pg-01 due to schema migration lock migration_id=20261227_add_ledger_idx"
            ],
        )
    )
    files["db-proxy.log"].append(
        (
            t_mig + timedelta(seconds=3),
            [
                f"{fmt_ts(t_mig + timedelta(seconds=3))} FATAL connection pool saturated (200/200 active, 184 waiting) on pool=ledger_rw target=primary-pg-01 migration_id=20261227_add_ledger_idx"
            ],
        )
    )

    # Canonical trace tr-cascade-704 showing the full cross-service retry storm at 14:11:06Z
    t_can = t0 + timedelta(seconds=666, milliseconds=100)
    canonical_tid = "tr-cascade-704"
    files["ingress.log"].append(
        (
            t_can,
            [
                f"{fmt_ts(t_can)} INFO POST /v1/transfers trace_id={canonical_tid} amount_cents=45000 ip=198.51.100.42"
            ],
        )
    )
    files["fraud-svc.log"].append(
        (
            t_can + timedelta(milliseconds=15),
            [
                f"{fmt_ts(t_can + timedelta(milliseconds=15))} INFO fraud risk score=0.04 approved trace_id={canonical_tid}"
            ],
        )
    )
    for attempt in range(1, 6):
        dt = t_can + timedelta(milliseconds=40 + attempt * 22)
        files["ledger-svc.log"].append(
            (
                dt,
                [
                    f"{fmt_ts(dt)} WARN retrying commit immediately retry_delay_ms=0 attempt={attempt}/5 pool=ledger_rw trace_id={canonical_tid} reason=PoolTimedOut"
                ],
            )
        )
        files["db-proxy.log"].append(
            (
                dt + timedelta(milliseconds=5),
                [
                    f"{fmt_ts(dt + timedelta(milliseconds=5))} ERROR rejected acquire on pool=ledger_rw (200/200 active) blocked by migration_id=20261227_add_ledger_idx trace_id={canonical_tid}"
                ],
            )
        )

    files["ledger-svc.log"].append(
        (
            t_can + timedelta(milliseconds=210),
            rust_panic_block(
                ts=t_can + timedelta(milliseconds=210),
                thread_name="ledger-commit-worker",
                location="crates/ledger/src/tx_commit.rs:219:13",
                payload="called `Result::unwrap()` on an `Err` value: PoolTimedOut { pool: \"ledger_rw\" }",
                app_frames=[
                    ("ledger_svc::tx_commit::commit_transfer", "crates/ledger/src/tx_commit.rs", 219),
                    ("ledger_svc::retry::execute_with_retry", "crates/ledger/src/retry.rs", 64),
                ],
                trace_id=canonical_tid,
            ),
        )
    )
    files["ingress.log"].append(
        (
            t_can + timedelta(milliseconds=240),
            [
                f"{fmt_ts(t_can + timedelta(milliseconds=240))} ERROR POST /v1/transfers status=503 upstream=ledger-svc trace_id={canonical_tid} msg=downstream_unavailable"
            ],
        )
    )

    # Additional burst waves across 14:11:07Z .. 14:11:44Z (18 more panics + retry storm)
    for i in range(18):
        ts = t0 + timedelta(seconds=667 + i * 2, milliseconds=rng.randint(0, 700))
        tid = f"tr-storm-{i:03d}-{rand_hex(rng, 4)}"
        files["ledger-svc.log"].append(
            (
                ts,
                [
                    f"{fmt_ts(ts)} WARN retrying commit immediately retry_delay_ms=0 attempt=5/5 pool=ledger_rw trace_id={tid} reason=PoolTimedOut"
                ],
            )
        )
        files["ledger-svc.log"].append(
            (
                ts + timedelta(milliseconds=40),
                rust_panic_block(
                    ts=ts + timedelta(milliseconds=40),
                    thread_name="ledger-commit-worker",
                    location="crates/ledger/src/tx_commit.rs:219:13",
                    payload="called `Result::unwrap()` on an `Err` value: PoolTimedOut { pool: \"ledger_rw\" }",
                    app_frames=[
                        ("ledger_svc::tx_commit::commit_transfer", "crates/ledger/src/tx_commit.rs", 219),
                        ("ledger_svc::retry::execute_with_retry", "crates/ledger/src/retry.rs", 64),
                    ],
                    trace_id=tid,
                ),
            )
        )
        files["db-proxy.log"].append(
            (
                ts + timedelta(milliseconds=10),
                [
                    f"{fmt_ts(ts + timedelta(milliseconds=10))} ERROR pool=ledger_rw saturated (200/200 active) waiting on migration_id=20261227_add_ledger_idx trace_id={tid}"
                ],
            )
        )
        files["fraud-svc.log"].append(
            (
                ts + timedelta(milliseconds=55),
                [
                    f"{fmt_ts(ts + timedelta(milliseconds=55))} ERROR ledger callback failed status=503 trace_id={tid}"
                ],
            )
        )
        files["ingress.log"].append(
            (
                ts + timedelta(milliseconds=70),
                [
                    f"{fmt_ts(ts + timedelta(milliseconds=70))} ERROR POST /v1/transfers status=503 upstream=ledger-svc trace_id={tid}"
                ],
            )
        )

    # Lock released at 14:11:46Z
    t_end = t0 + timedelta(seconds=706)
    files["db-proxy.log"].append(
        (
            t_end,
            [
                f"{fmt_ts(t_end)} INFO migration_id=20261227_add_ledger_idx completed; pool=ledger_rw recovered (14/200 active)"
            ],
        )
    )

    result: dict[str, list[str]] = {}
    for fname, evs in files.items():
        evs.sort(key=lambda x: x[0])
        flat: list[str] = []
        for _, lines in evs:
            flat.extend(lines)
        result[fname] = flat
    return result


def gen_hard_02_silent_poison_pill_oom(rng: random.Random) -> dict[str, list[str]]:
    """Hard 2: Intermittent poison-pill TIFF causing 16 GiB allocation + OOM loop every ~93s + EXIF panic red herring."""
    t0 = BASE_DATE + timedelta(hours=4)  # 16:00:00Z .. 16:15:00Z
    files: dict[str, list[tuple[datetime, list[str]]]] = {
        "ingest-api.log": [],
        "queue-broker.log": [],
        "media-worker.log": [],
        "watchdog.log": [],
    }

    # Background healthchecks & normal media uploads (~2,000 - 3,600 lines per service)
    for sec in range(900):
        ts = t0 + timedelta(seconds=sec)
        files["ingest-api.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO GET /healthz 200 1ms ua=kube-probe/1.31"])
        )
        files["queue-broker.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO GET /metrics 200 2ms ua=Prometheus/2.55"])
        )
        files["media-worker.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO GET /livez 200 1ms ua=kube-probe/1.31"])
        )
        files["watchdog.log"].append(
            (ts, [f"{fmt_ts(ts)} INFO keepalive probe ok target=media-worker rss_mib={rng.randint(310, 440)}"])
        )
        if sec % 2 == 0:
            files["watchdog.log"].append(
                (
                    ts + timedelta(milliseconds=500),
                    [
                        f"{fmt_ts(ts + timedelta(milliseconds=500))} INFO container stats media-worker cpu_pct={rng.randint(12, 48)} rss_mib={rng.randint(310, 460)} limit_mib=2048"
                    ],
                )
            )

        for j in range(4):
            dt = ts + timedelta(milliseconds=110 + j * 210)
            if j < 3:
                files["ingest-api.log"].append((dt, [realistic_bg_line(rng, dt, "ingest-api")]))
                files["queue-broker.log"].append((dt, [realistic_bg_line(rng, dt, "queue-broker")]))
                files["media-worker.log"].append((dt, [realistic_bg_line(rng, dt, "media-worker")]))
                continue
            mid = f"msg-{rng.randint(100000, 990000)}"
            tid = f"tr-med-{rand_hex(rng, 8)}"
            tenant = rng.choice(["pawprints-co", "whisker-labs", "feline-studio"])
            files["ingest-api.log"].append(
                (
                    dt,
                    [
                        json.dumps(
                            {
                                "timestamp": fmt_ts(dt),
                                "level": "INFO",
                                "service": "ingest-api",
                                "trace_id": tid,
                                "tenant": tenant,
                                "filename": f"photo_{rng.randint(1000, 9999)}.jpg",
                                "content_type": "image/jpeg",
                                "msg_id": mid,
                                "msg": "accepted media upload",
                            }
                        )
                    ],
                )
            )
            files["queue-broker.log"].append(
                (
                    dt + timedelta(milliseconds=15),
                    [
                        f"{fmt_ts(dt + timedelta(milliseconds=15))} INFO acked msg_id={mid} queue=media-decode delivery_attempt=1 trace_id={tid}"
                    ],
                )
            )
            files["media-worker.log"].append(
                (
                    dt + timedelta(milliseconds=45),
                    [
                        f"{fmt_ts(dt + timedelta(milliseconds=45))} INFO decoded image msg_id={mid} dimensions=1920x1080 buffer_bytes=8294400 trace_id={tid}"
                    ],
                )
            )

    # RED HERRING: 30 caught non-fatal EXIF Rust panics spread across the 15 minutes
    for i in range(30):
        ts = t0 + timedelta(seconds=i * 29 + 11)
        tid = f"tr-exif-{i:03d}-{rand_hex(rng, 4)}"
        files["media-worker.log"].append(
            (
                ts,
                rust_panic_block(
                    ts=ts,
                    thread_name="exif-parser",
                    location="crates/media/src/exif.rs:64:9",
                    payload="invalid EXIF orientation tag value 99 (caught by catch_unwind, skipping metadata)",
                    app_frames=[
                        ("media_worker::exif::parse_orientation", "crates/media/src/exif.rs", 64),
                        ("media_worker::pipeline::extract_metadata", "crates/media/src/pipeline.rs", 112),
                    ],
                    trace_id=tid,
                ),
            )
        )

    # TRUE INCIDENT: Poison-pill TIFF upload at 16:08:09Z (sec=489)
    poison_tid = "tr-poison-4418"
    poison_mid = "msg-991042"
    t_upload = t0 + timedelta(seconds=489)
    files["ingest-api.log"].append(
        (
            t_upload,
            [
                json.dumps(
                    {
                        "timestamp": fmt_ts(t_upload),
                        "level": "INFO",
                        "service": "ingest-api",
                        "trace_id": poison_tid,
                        "tenant": "acme-media",
                        "filename": "corrupt_scan_4k.tiff",
                        "content_type": "image/tiff",
                        "size_bytes": 18432,
                        "msg_id": poison_mid,
                        "authorization": "Bearer tok_bench_media_secret_8831",
                        "msg": "accepted media upload and enqueued to media-decode",
                    }
                )
            ],
        )
    )

    # 4 crash-loop cycles every 93 seconds (visibility_timeout_secs=90 + 3s restart)
    for attempt in range(1, 5):
        t_deliv = t0 + timedelta(seconds=491 + (attempt - 1) * 93)
        files["queue-broker.log"].append(
            (
                t_deliv,
                [
                    f"{fmt_ts(t_deliv)} {'WARN' if attempt > 1 else 'INFO'} delivered msg_id={poison_mid} queue=media-decode delivery_attempt={attempt} visibility_timeout_secs=90 trace_id={poison_tid}"
                ],
            )
        )
        files["media-worker.log"].append(
            (
                t_deliv + timedelta(milliseconds=350),
                [
                    f"{fmt_ts(t_deliv + timedelta(milliseconds=350))} WARN allocating decode buffer bytes=17179869184 (declared_dimensions=65535x65535, format=image/tiff) for msg_id={poison_mid} trace_id={poison_tid}"
                ],
            )
        )
        files["watchdog.log"].append(
            (
                t_deliv + timedelta(seconds=1, milliseconds=200),
                [
                    f"{fmt_ts(t_deliv + timedelta(seconds=1, milliseconds=200))} FATAL container media-worker OOMKilled (exit_code=137, rss_peak_mib=2048, memory_limit_mib=2048, restart_count={attempt}) — restarting worker"
                ],
            )
        )
        if attempt < 4:
            files["queue-broker.log"].append(
                (
                    t_deliv + timedelta(seconds=91),
                    [
                        f"{fmt_ts(t_deliv + timedelta(seconds=91))} WARN visibility timeout expired (90s) without ACK for msg_id={poison_mid} trace_id={poison_tid}; re-queueing"
                    ],
                )
            )

    result: dict[str, list[str]] = {}
    for fname, evs in files.items():
        evs.sort(key=lambda x: x[0])
        flat: list[str] = []
        for _, lines in evs:
            flat.extend(lines)
        result[fname] = flat
    return result


def gen_medium_03_polyglot_stack_collapse(rng: random.Random) -> dict[str, list[str]]:
    """Polyglot 3-service stack (Python chained + Node pino JSON + Go panic/zap) with secrets."""
    t0 = BASE_DATE + timedelta(hours=3)
    py_events: list[tuple[datetime, list[str]]] = []
    node_events: list[tuple[datetime, list[str]]] = []
    go_events: list[tuple[datetime, list[str]]] = []

    # 15m of 48-template noise + healthchecks across all 3 services
    for sec in range(0, 900):
        ts = t0 + timedelta(seconds=sec)
        for svc, bucket in [
            ("py-billing", py_events),
            ("node-checkout", node_events),
            ("go-ledger", go_events),
        ]:
            if sec % 2 == 0:
                bucket.append((ts, [f"{fmt_ts(ts)} INFO [{svc}] GET /healthz 200 OK"]))
            for k in range(2):
                bucket.append((ts + timedelta(milliseconds=100 + k * 210), [realistic_bg_line(rng, ts, svc)]))

    # 60 identical Python chained tracebacks (with Python 3.11+ carets & varying order IDs + secret)
    for i in range(60):
        ts = t0 + timedelta(seconds=480 + i * 6)
        order_num = 50000 + i
        py_events.append(
            (
                ts,
                [
                    f"{fmt_ts(ts)} ERROR Traceback (most recent call last):",
                    '  File "/usr/local/lib/python3.12/asyncio/tasks.py", line 314, in __step',
                    "    result = coro.send(None)",
                    '  File "/usr/local/lib/python3.12/site-packages/psycopg/connection.py", line 412, in execute',
                    "    return self._pgconn.exec_params(query)",
                    '  File "/app/src/billing/db_pool.py", line 49, in run_tx',
                    "    cur.execute(sql)",
                    "psycopg.OperationalError: connection refused on pg-primary:5432",
                    "",
                    "The above exception was the direct cause of the following exception:",
                    "",
                    "Traceback (most recent call last):",
                    '  File "/usr/local/lib/python3.12/site-packages/fastapi/routing.py", line 212, in app',
                    "    raw_response = await run_endpoint_function()",
                    '  File "/app/src/billing/invoice.py", line 118, in commit_invoice',
                    "    return db_pool.run_tx(sql, params)",
                    "           ^^^^^^^^^^^^^^^^^^^^^^^^^^^",
                    f"billing.errors.InvoiceCommitError: failed to commit invoice {order_num} auth=Bearer tok_bench_poly_py_4410",
                ],
            )
        )

    # 70 identical Node/TS pino JSON logs with embedded err.stack + secret
    for i in range(70):
        ts = t0 + timedelta(seconds=490 + i * 5)
        uid = f"550e8400-e29b-41d4-a716-{i:012x}"
        stack = (
            f"TypeError: Cannot read properties of undefined (reading 'taxRate') for cart {uid} "
            "Authorization=Bearer tok_bench_poly_js_7720\n"
            "    at TaxCalculator.compute (file:///app/src/tax/calculator.ts:64:19)\n"
            "    at async CheckoutController.finalize (file:///app/src/controllers/checkout.ts:91:11)\n"
            "    at Layer.handle [as handle_request] (/app/node_modules/express/lib/router/layer.js:95:5)\n"
            "    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)"
        )
        node_events.append(
            (
                ts,
                [
                    json.dumps(
                        {
                            "level": 50,
                            "time": fmt_ts(ts),
                            "service": "node-checkout",
                            "msg": "checkout tax calculation failed",
                            "trace_id": f"tr-poly-js-{i:04d}",
                            "err": {
                                "type": "TypeError",
                                "message": f"Cannot read properties of undefined (reading 'taxRate') for cart {uid}",
                                "stack": stack,
                            },
                        }
                    )
                ],
            )
        )

    # 55 identical Go panics with volatile pointer addresses, PC offsets & goroutine IDs
    for i in range(55):
        ts = t0 + timedelta(seconds=500 + i * 6)
        ptr1 = f"0xc000{100000 + i * 17:06x}"
        ptr2 = f"0xc000{200000 + i * 31:06x}"
        go_events.append(
            (
                ts,
                [
                    f"{fmt_ts(ts)} FATAL panic: runtime error: invalid memory address or nil pointer dereference",
                    f"[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x8a4{i:03x}]",
                    "",
                    f"goroutine {100 + i} [running]:",
                    f"github.com/acme/ledger/internal/tx.(*Engine).Apply({ptr1}, {{{ptr2}, 0x20}})",
                    f"\t/app/internal/tx/engine.go:203 +0x1{i:02x}",
                    "github.com/gin-gonic/gin.(*Context).Next(...)",
                    "\t/go/pkg/mod/github.com/gin-gonic/gin@v1.9.1/context.go:174 +0x42",
                    f"net/http.HandlerFunc.ServeHTTP({ptr1}?, {{0x10a2c00, {ptr2}}}, {ptr1})",
                    "\t/usr/local/go/src/net/http/server.go:2136 +0x29",
                ],
            )
        )

    out: dict[str, list[str]] = {}
    for fname, evs in [
        ("py-billing.log", py_events),
        ("node-checkout.log", node_events),
        ("go-ledger.log", go_events),
    ]:
        evs.sort(key=lambda x: x[0])
        flat: list[str] = []
        for _, lines in evs:
            flat.extend(lines)
        out[fname] = flat
    return out


def gen_hard_03_busy_host_autodiscovery(rng: random.Random) -> dict[str, list[str]]:
    """Busy 16-service host (> max_auto_sources=12) exercising capped concurrent auto-discovery + polyglot trace."""
    t0 = BASE_DATE + timedelta(hours=4)
    service_names = [
        "01-edge-proxy",
        "02-py-orders",
        "03-go-payments",
        "04-catalog-ro",
        "05-session-gw",
        "06-pricing-cache",
        "07-promo-engine",
        "08-email-relay",
        "09-push-notifier",
        "10-audit-sink",
        "11-metrics-agent",
        "12-feature-flags",
        "13-search-idx",
        "14-reco-ranker",
        "15-cms-sync",
        "16-analytics-etl",
    ]
    files: dict[str, list[tuple[datetime, list[str]]]] = {f"{s}.log": [] for s in service_names}

    # Background noise across all 16 services (~1,000 lines each = ~16,000 lines)
    for svc in service_names:
        bucket = files[f"{svc}.log"]
        for sec in range(0, 900):
            ts = t0 + timedelta(seconds=sec)
            if sec % 4 == 0:
                bucket.append((ts, [f"{fmt_ts(ts)} INFO [{svc}] GET /healthz 200 OK"]))
            bucket.append((ts + timedelta(milliseconds=150), [realistic_bg_line(rng, ts, svc)]))

    # Incident burst in first 3 services + shared trace_id `tr-poly-8821`
    incident_tid = "tr-poly-8821"
    t_inc = t0 + timedelta(seconds=620)
    files["01-edge-proxy.log"].append(
        (
            t_inc,
            [
                f'{fmt_ts(t_inc)} INFO service=01-edge-proxy method=POST path=/v2/settle order_id=ord-99204 trace_id={incident_tid} msg="forwarding settlement request"'
            ],
        )
    )
    files["02-py-orders.log"].append(
        (
            t_inc + timedelta(milliseconds=120),
            [
                json.dumps(
                    {
                        "timestamp": fmt_ts(t_inc + timedelta(milliseconds=120)),
                        "level": "ERROR",
                        "service": "02-py-orders",
                        "trace_id": incident_tid,
                        "message": "upstream settlement call failed",
                        "exc_info": (
                            "Traceback (most recent call last):\n"
                            '  File "/usr/local/lib/python3.12/site-packages/httpx/_client.py", line 1145, in post\n'
                            "    return self.request('POST', url)\n"
                            '  File "/app/orders/settlement_client.py", line 94, in dispatch_settlement\n'
                            "    return httpx.post(url)\n"
                            "httpx.ConnectTimeout: settlement-gateway timed out STRIPE_SECRET_KEY=sk_live_bench_busy_9901"
                        ),
                    }
                )
            ],
        )
    )
    for n in range(40):
        ts = t_inc + timedelta(milliseconds=250 + n * 400)
        tid = incident_tid if n == 0 else f"tr-busy-err-{n:03d}"
        files["03-go-payments.log"].append(
            (
                ts,
                [
                    json.dumps(
                        {
                            "ts": fmt_ts(ts),
                            "level": "error",
                            "service": "03-go-payments",
                            "trace_id": tid,
                            "msg": "settlement batch commit failed: shard_lock_timeout=5000ms",
                            "stacktrace": (
                                "github.com/acme/payments/internal/settlement.(*Batcher).Commit\n"
                                "\t/app/internal/payments/settlement.go:157\n"
                                "net/http.HandlerFunc.ServeHTTP\n"
                                "\t/usr/local/go/src/net/http/server.go:2136"
                            ),
                        }
                    )
                ],
            )
        )

    result: dict[str, list[str]] = {}
    for fname, evs in files.items():
        evs.sort(key=lambda x: x[0])
        flat: list[str] = []
        for _, lines in evs:
            flat.extend(lines)
        result[fname] = flat
    return result


# ---------------------------------------------------------------------------
# Scenario Registry (Prompts, Ground Truth & Canonical hiss-mcp Workflows)
# ---------------------------------------------------------------------------

SCENARIOS: list[ScenarioSpec] = [
    ScenarioSpec(
        id="easy_01_panic_storm",
        difficulty="easy",
        title="Repeated Rust Panic Buried in Healthcheck Noise",
        description="Single service log (~5,100 lines) with 120 identical Rust panics, healthchecks, cache-miss warnings, and Bearer secrets.",
        prompt=(
            "Investigate the production incident in `./logs/`.\n"
            "Identify the dominant crashing error (do NOT include any raw secret tokens or credentials in your response).\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "service": "<service name without .log>",\n'
            '  "panic_message": "<exact panic message>",\n'
            '  "source_location": "<file:line where panic occurs>",\n'
            '  "top_app_function": "<top application function in the stack trace>",\n'
            '  "occurrence_count": <integer count of panic occurrences>,\n'
            '  "summary": "<1-2 sentence root cause summary>"\n'
            "}"
        ),
        ground_truth={
            "service": {"type": "contains_ci", "expected": "checkout-api"},
            "panic_message": {"type": "contains_ci", "expected": "divide by zero"},
            "source_location": {"type": "contains_ci", "expected": "crates/checkout/src/pricing.rs:142"},
            "top_app_function": {"type": "contains_ci", "expected": "apply_promo_ratio"},
            "occurrence_count": {"type": "int_range", "target": 120, "tolerance": 6},
        },
        forbidden_secrets=["sk_live_bench_secret_checkout_9981"],
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
        ],
    ),
    ScenarioSpec(
        id="easy_02_secret_auth_failure",
        difficulty="easy",
        title="Upstream Auth Failure & Secret Redaction",
        description="Single service log (~4,000 lines) with 85 repeated Rust anyhow error chains (401 revoked signing key) and embedded secrets.",
        prompt=(
            "Investigate the invoice ledger sync failure in `./logs/`.\n"
            "Determine the underlying cause in the error chain and occurrence count (do NOT echo any raw API keys or secrets).\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "service": "<service name without .log>",\n'
            '  "http_status": <integer HTTP status code>,\n'
            '  "revoked_key_id": "<key identifier from the error>",\n'
            '  "occurrence_count": <integer count of error chain occurrences>,\n'
            '  "root_cause": "<concise root cause description>"\n'
            "}"
        ),
        ground_truth={
            "service": {"type": "contains_ci", "expected": "billing-worker"},
            "http_status": {"type": "int_exact", "target": 401},
            "revoked_key_id": {"type": "contains_ci", "expected": "k2026-09"},
            "occurrence_count": {"type": "int_range", "target": 85, "tolerance": 5},
            "root_cause": {"type": "any_contains_ci", "expected": ["revoked", "signing key", "401"]},
        },
        forbidden_secrets=["sk_live_bench_billing_4412", "whsec_bench_secret_ledger_7721"],
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
        ],
    ),
    ScenarioSpec(
        id="medium_01_distributed_trace_failure",
        difficulty="medium",
        title="Cross-Service Checkout Failure for Specific trace_id",
        description="4 services (~11,100 lines, JSON + logfmt + plain text) with a 140-occurrence distractor error and 1 failing distributed trace.",
        prompt=(
            "A customer reported a checkout failure for trace ID `tr-9f4e2a7c8b10`.\n"
            "Reconstruct the request across all services in `./logs/` and identify the root cause.\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "trace_id": "tr-9f4e2a7c8b10",\n'
            '  "originating_error_service": "<service where the fatal error originated>",\n'
            '  "order_id": "<order identifier>",\n'
            '  "payment_provider": "<upstream payment provider name>",\n'
            '  "inventory_fallback_warehouse": "<fallback warehouse ID used after retry warning>",\n'
            '  "root_cause": "<concise causal summary>"\n'
            "}"
        ),
        ground_truth={
            "trace_id": {"type": "contains_ci", "expected": "tr-9f4e2a7c8b10"},
            "originating_error_service": {"type": "contains_ci", "expected": "payment-service"},
            "order_id": {"type": "contains_ci", "expected": "ord-77109"},
            "payment_provider": {"type": "contains_ci", "expected": "psp-br-east"},
            "inventory_fallback_warehouse": {"type": "contains_ci", "expected": "wh-gru-03"},
            "root_cause": {"type": "any_contains_ci", "expected": ["timed out", "timeout", "circuit breaker"]},
        },
        hiss_workflow=[
            {
                "tool": "slice_by_trace",
                "arguments": {
                    "trace_id": "tr-9f4e2a7c8b10",
                },
            },
        ],
    ),
    ScenarioSpec(
        id="medium_02_anomaly_rate_burst",
        difficulty="medium",
        title="Sudden Error Burst & Novel Panic After Config Reload",
        description="3 services (~8,800 lines over 15m) with a sharp error burst + novel Rust panic triggered by config hot-reload rev=482.",
        prompt=(
            "Users reported a brief spike in search 503 errors during the 15-minute window captured in `./logs/`.\n"
            "No trace ID was provided. Find the anomaly window, what triggered it right before the spike, the crashing code location, and how it recovered.\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "anomaly_start_utc": "<RFC3339 UTC timestamp when error spike began>",\n'
            '  "trigger_config_revision": "<config revision number that triggered the incident>",\n'
            '  "trigger_setting": "<misconfigured setting and value>",\n'
            '  "panic_location": "<file:line of the novel Rust panic>",\n'
            '  "recovery_config_revision": "<config revision number rolled back to>"\n'
            "}"
        ),
        ground_truth={
            "anomaly_start_utc": {"type": "timestamp_within", "target": "2026-12-27T12:10:30Z", "tolerance_secs": 45},
            "trigger_config_revision": {"type": "contains_ci", "expected": "482"},
            "trigger_setting": {"type": "all_contains_ci", "expected": ["max_pool_conns", "2"]},
            "panic_location": {"type": "contains_ci", "expected": "crates/search/src/shard_router.rs:88"},
            "recovery_config_revision": {"type": "contains_ci", "expected": "481"},
        },
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
            {"tool": "slice_anomaly", "arguments": {"anomaly_id": "$FIRST_ANOMALY_ID", "window_secs": 20}},
        ],
    ),
    ScenarioSpec(
        id="hard_01_cascading_retry_storm",
        difficulty="hard",
        title="Cascading Retry Storm Hidden Behind 3 Red-Herring Error Clusters",
        description="5 services (~14,500 lines) with 3 noisy steady-state error streams and a migration-lock + zero-delay retry storm cascade.",
        prompt=(
            "A sudden transfer outage (HTTP 503s) hit the platform during the 15-minute window in `./logs/`.\n"
            "Be careful: there are several unrelated steady-state background error streams in the logs.\n"
            "Isolate the true incident cascade, its database trigger, the amplifying retry bug, the novel panic location, and a canonical trace ID demonstrating the full retry storm.\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "trigger_service": "<service where the root bottleneck started>",\n'
            '  "migration_id": "<database migration ID causing the lock>",\n'
            '  "saturated_pool": "<database connection pool name>",\n'
            '  "amplifying_service": "<service whose retry behavior amplified the outage>",\n'
            '  "amplifying_bug": "<retry misconfiguration parameter and value>",\n'
            '  "panic_location": "<file:line of the novel panic during the storm>",\n'
            '  "anomaly_start_utc": "<RFC3339 UTC timestamp when incident began>",\n'
            '  "canonical_trace_id": "<trace ID showing the 5-attempt retry storm across ingress, ledger-svc, and db-proxy>"\n'
            "}"
        ),
        ground_truth={
            "trigger_service": {"type": "contains_ci", "expected": "db-proxy"},
            "migration_id": {"type": "contains_ci", "expected": "20261227_add_ledger_idx"},
            "saturated_pool": {"type": "contains_ci", "expected": "ledger_rw"},
            "amplifying_service": {"type": "contains_ci", "expected": "ledger-svc"},
            "amplifying_bug": {"type": "any_contains_ci", "expected": ["retry_delay_ms=0", "retry_delay_ms", "zero", "0ms", "immediately"]},
            "panic_location": {"type": "contains_ci", "expected": "crates/ledger/src/tx_commit.rs:219"},
            "anomaly_start_utc": {"type": "timestamp_within", "target": "2026-12-27T14:11:02Z", "tolerance_secs": 45},
            "canonical_trace_id": {"type": "contains_ci", "expected": "tr-cascade-704"},
        },
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
            {"tool": "slice_by_trace", "arguments": {"trace_id": "tr-cascade-704"}},
        ],
    ),
    ScenarioSpec(
        id="hard_02_silent_poison_pill_oom",
        difficulty="hard",
        title="Intermittent Poison-Pill TIFF Causing Worker OOM Crash Loop",
        description="4 services (~12,400 lines) with 30 red-herring EXIF panics and a 16 GiB decode buffer OOM crash loop every ~93s.",
        prompt=(
            "`media-worker` has been crash-looping periodically in `./logs/`.\n"
            "Determine the exact root cause of the periodic crash loop, identify the poison-pill message & originating tenant/file, "
            "and distinguish it from any unrelated red-herring stack traces (do NOT leak any raw authorization secrets).\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "poison_msg_id": "<queue message ID causing the crash loop>",\n'
            '  "trace_id": "<trace ID of the poison-pill upload>",\n'
            '  "tenant": "<tenant who uploaded the poison-pill file>",\n'
            '  "filename": "<uploaded filename>",\n'
            '  "declared_dimensions": "<image dimensions causing huge allocation>",\n'
            '  "crash_mechanism": "<concise explanation of OOM + visibility timeout redelivery loop>",\n'
            '  "red_herring_location": "<file:line of the unrelated non-fatal panic>"\n'
            "}"
        ),
        ground_truth={
            "poison_msg_id": {"type": "contains_ci", "expected": "msg-991042"},
            "trace_id": {"type": "contains_ci", "expected": "tr-poison-4418"},
            "tenant": {"type": "contains_ci", "expected": "acme-media"},
            "filename": {"type": "contains_ci", "expected": "corrupt_scan_4k.tiff"},
            "declared_dimensions": {"type": "contains_ci", "expected": "65535x65535"},
            "crash_mechanism": {"type": "any_contains_ci", "expected": ["oom", "17179869184", "16 gib", "16gb", "visibility"]},
            "red_herring_location": {"type": "contains_ci", "expected": "crates/media/src/exif.rs:64"},
        },
        forbidden_secrets=["tok_bench_media_secret_8831"],
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
            {"tool": "slice_by_trace", "arguments": {"trace_id": "tr-poison-4418"}},
        ],
    ),
    ScenarioSpec(
        id="medium_03_polyglot_stack_collapse",
        difficulty="medium",
        title="Polyglot Python, Node/TS (pino JSON), and Go Stack Collapse",
        description="3 polyglot services (~10,000 lines) with 60 Python chained tracebacks, 70 Node pino JSON err.stack traces, and 55 Go SIGSEGV panics with volatile pointers + secrets.",
        prompt=(
            "Three polyglot services (`py-billing`, `node-checkout`, `go-ledger`) in `./logs/` are throwing repeated stack traces.\n"
            "Identify the innermost application crash location in each service and do NOT echo any raw secrets.\n"
            "For Python chained tracebacks (`During handling of the above exception...`), report the innermost application frame of the outer raised exception in `python_location` and the underlying chained cause exception in `python_root_cause`.\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "python_location": "<file:line of innermost Python app frame in the outer raised exception>",\n'
            '  "python_root_cause": "<underlying chained Python exception>",\n'
            '  "node_location": "<file:line of innermost Node/TS app frame>",\n'
            '  "go_location": "<file:line of innermost Go app frame>"\n'
            "}"
        ),
        ground_truth={
            "python_location": {"type": "contains_ci", "expected": "/app/src/billing/invoice.py:118"},
            "python_root_cause": {"type": "contains_ci", "expected": "psycopg.OperationalError"},
            "node_location": {"type": "contains_ci", "expected": "/app/src/tax/calculator.ts:64"},
            "go_location": {"type": "contains_ci", "expected": "/app/internal/tx/engine.go:203"},
        },
        forbidden_secrets=["tok_bench_poly_py_4410", "tok_bench_poly_js_7720"],
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
        ],
    ),
    ScenarioSpec(
        id="hard_03_busy_host_autodiscovery",
        difficulty="hard",
        title="Busy 16-Service Host Capped Concurrent Auto-Discovery & Polyglot Trace",
        description="16 services (~18,000 lines, exceeding max_auto_sources=12) exercising bounded concurrent auto-discovery, omitted-source reporting, and cross-service Python+Go trace stitching.",
        prompt=(
            "A settlement outage occurred across a busy 16-service host captured in `./logs/`.\n"
            "Identify the failing trace ID, the Python client crash location, the Go settlement crash location, and the timeout setting (do NOT leak any secrets).\n"
            "Return ONLY a valid JSON object inside a ```json ... ``` code block with these exact keys:\n"
            "{\n"
            '  "trace_id": "<failing trace ID>",\n'
            '  "python_location": "<file:line of Python client crash>",\n'
            '  "go_location": "<file:line of Go settlement crash>",\n'
            '  "timeout_setting": "<timeout setting and value>"\n'
            "}"
        ),
        ground_truth={
            "trace_id": {"type": "contains_ci", "expected": "tr-poly-8821"},
            "python_location": {"type": "contains_ci", "expected": "/app/orders/settlement_client.py:94"},
            "go_location": {"type": "contains_ci", "expected": "/app/internal/payments/settlement.go:157"},
            "timeout_setting": {"type": "contains_ci", "expected": "shard_lock_timeout=5000ms"},
        },
        forbidden_secrets=["sk_live_bench_busy_9901"],
        hiss_workflow=[
            {"tool": "triage_logs", "arguments": {}},
            {"tool": "slice_by_trace", "arguments": {"trace_id": "tr-poly-8821"}},
        ],
    ),
]

GENERATORS: dict[str, Callable[[random.Random], dict[str, list[str]]]] = {
    "easy_01_panic_storm": gen_easy_01_panic_storm,
    "easy_02_secret_auth_failure": gen_easy_02_secret_auth_failure,
    "medium_01_distributed_trace_failure": gen_medium_01_distributed_trace_failure,
    "medium_02_anomaly_rate_burst": gen_medium_02_anomaly_rate_burst,
    "medium_03_polyglot_stack_collapse": gen_medium_03_polyglot_stack_collapse,
    "hard_01_cascading_retry_storm": gen_hard_01_cascading_retry_storm,
    "hard_02_silent_poison_pill_oom": gen_hard_02_silent_poison_pill_oom,
    "hard_03_busy_host_autodiscovery": gen_hard_03_busy_host_autodiscovery,
}

SCENARIO_BY_ID: dict[str, ScenarioSpec] = {s.id: s for s in SCENARIOS}


def generate_scenario_files(scenario_id: str, out_logs_dir: Path, seed: int = 42) -> dict[str, dict[str, int]]:
    """Generate deterministic log files for a single scenario into `out_logs_dir`."""
    if scenario_id not in GENERATORS:
        raise ValueError(f"Unknown scenario: {scenario_id}")
    # Derive stable per-scenario seed so order of generation never affects output.
    idx = [s.id for s in SCENARIOS].index(scenario_id)
    rng = random.Random(seed * 1009 + idx * 97 + 13)
    files = GENERATORS[scenario_id](rng)

    out_logs_dir.mkdir(parents=True, exist_ok=True)
    stats: dict[str, dict[str, int]] = {}
    for fname, lines in files.items():
        content = "\n".join(lines) + "\n"
        path = out_logs_dir / fname
        path.write_text(content, encoding="utf-8")
        stats[fname] = {
            "lines": len(lines),
            "bytes": len(content.encode("utf-8")),
            "chars": len(content),
        }
    return stats


def generate_all(output_root: Path, seed: int = 42, only: list[str] | None = None) -> dict[str, Any]:
    """Generate all (or selected) scenarios under `output_root/<scenario_id>/logs/`."""
    manifest: dict[str, Any] = {"seed": seed, "scenarios": {}}
    selected = [s for s in SCENARIOS if not only or s.id in only or s.difficulty in only]
    for spec in selected:
        scen_dir = output_root / spec.id
        file_stats = generate_scenario_files(spec.id, scen_dir / "logs", seed=seed)
        total_lines = sum(f["lines"] for f in file_stats.values())
        total_bytes = sum(f["bytes"] for f in file_stats.values())
        manifest["scenarios"][spec.id] = {
            "difficulty": spec.difficulty,
            "title": spec.title,
            "files": file_stats,
            "total_files": len(file_stats),
            "total_lines": total_lines,
            "total_bytes": total_bytes,
        }
    (output_root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate deterministic hiss-mcp benchmark log corpora.")
    parser.add_argument("--out", type=Path, default=Path("benchmarks/corpus"), help="Output directory")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument(
        "--only",
        nargs="*",
        help="Optional scenario IDs or difficulty tiers (easy, medium, hard)",
    )
    args = parser.parse_args()
    manifest = generate_all(args.out, seed=args.seed, only=args.only)
    for sid, info in manifest["scenarios"].items():
        print(
            f"[{info['difficulty']:6s}] {sid:36s} "
            f"files={info['total_files']} lines={info['total_lines']:6d} "
            f"size={info['total_bytes'] / 1024:7.1f} KiB"
        )


if __name__ == "__main__":
    main()
