#!/usr/bin/env python3
"""Layer A: Deterministic hiss-mcp payload, BPE token, and latency benchmark.

Runs the real `hiss-mcp serve --stdio` server over JSON-RPC 2.0 against all 6
Easy / Medium / Hard scenarios, comparing raw log corpus BPE tokens against
hiss-mcp tool output tokens while measuring exact server wall-clock latency
and verifying zero secret leakage + full diagnostic clue recall.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from generate_corpus import SCENARIOS, generate_scenario_files

try:
    import tiktoken  # type: ignore

    ENC_O200K = tiktoken.get_encoding("o200k_base")
    ENC_CL100K = tiktoken.get_encoding("cl100k_base")
    TOKENIZER_BACKEND = "tiktoken"
except ImportError:
    ENC_O200K = None
    ENC_CL100K = None
    TOKENIZER_BACKEND = "heuristic_chars_div_4"


ANOMALY_ID_RE = re.compile(r"\b(anom-\d{3})\b")


def count_tokens(text: str) -> dict[str, int]:
    if ENC_O200K is not None and ENC_CL100K is not None:
        return {
            "o200k_base": len(ENC_O200K.encode(text, disallowed_special=())),
            "cl100k_base": len(ENC_CL100K.encode(text, disallowed_special=())),
        }
    est = max(1, (len(text) + 3) // 4) if text else 0
    return {"o200k_base": est, "cl100k_base": est}


class StdioMcpClient:
    """Minimal JSON-RPC 2.0 stdio client for benchmarking hiss-mcp directly."""

    def __init__(self, cmd: list[str], cwd: Path) -> None:
        self._id = 0
        self._proc = subprocess.Popen(
            cmd,
            cwd=str(cwd),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert self._proc.stdin is not None and self._proc.stdout is not None

    def _send(self, payload: dict[str, Any]) -> None:
        assert self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(payload) + "\n")
        self._proc.stdin.flush()

    def _recv_response(self, expected_id: int) -> dict[str, Any]:
        assert self._proc.stdout is not None
        while True:
            line = self._proc.stdout.readline()
            if not line:
                err = self._proc.stderr.read() if self._proc.stderr else ""
                raise RuntimeError(f"hiss-mcp EOF before response id={expected_id}: {err}")
            line = line.strip()
            if not line:
                continue
            msg = json.loads(line)
            if msg.get("id") == expected_id:
                return msg

    def initialize(self) -> float:
        t0 = time.perf_counter()
        self._id += 1
        req_id = self._id
        self._send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "hiss-bench", "version": "1.0.0"},
                },
            }
        )
        resp = self._recv_response(req_id)
        if "error" in resp:
            raise RuntimeError(f"initialize error: {resp['error']}")
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return (time.perf_counter() - t0) * 1000.0

    def call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[str, float, bool]:
        t0 = time.perf_counter()
        self._id += 1
        req_id = self._id
        self._send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        resp = self._recv_response(req_id)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if "error" in resp:
            return json.dumps(resp["error"]), elapsed_ms, True
        result = resp.get("result", {})
        is_error = bool(result.get("isError", False))
        blocks = result.get("content", [])
        text = "\n".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        return text, elapsed_ms, is_error

    def close(self) -> None:
        if self._proc.stdin:
            try:
                self._proc.stdin.close()
            except OSError:
                pass
        try:
            self._proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._proc.kill()


def extract_required_clues(ground_truth: dict[str, Any]) -> list[str]:
    clues: list[str] = []
    for key, rule in ground_truth.items():
        if key in {"occurrence_count", "anomaly_start_utc"}:
            continue
        rtype = rule["type"]
        if rtype == "contains_ci":
            clues.append(str(rule["expected"]))
        elif rtype == "int_exact":
            clues.append(str(rule["target"]))
        elif rtype == "all_contains_ci":
            clues.extend(str(x) for x in rule["expected"])
    return clues


def benchmark_scenario(
    spec_id: str,
    hiss_bin: str,
    seed: int,
    repeats: int,
) -> dict[str, Any]:
    spec = next(s for s in SCENARIOS if s.id == spec_id)
    with tempfile.TemporaryDirectory(prefix=f"hiss-det-{spec_id}-") as tmp:
        work_dir = Path(tmp)
        logs_dir = work_dir / "logs"
        file_stats = generate_scenario_files(spec_id, logs_dir, seed=seed)

        # Measure raw corpus size and BPE tokens
        raw_texts = [p.read_text(encoding="utf-8") for p in sorted(logs_dir.glob("*.log"))]
        raw_combined = "\n".join(raw_texts)
        raw_tokens = count_tokens(raw_combined)
        raw_lines = sum(s["lines"] for s in file_stats.values())
        raw_bytes = sum(s["bytes"] for s in file_stats.values())

        run_latencies_ms: list[float] = []
        last_step_records: list[dict[str, Any]] = []
        combined_hiss_output = ""

        for _ in range(repeats):
            client = StdioMcpClient([hiss_bin, "serve", "--stdio"], cwd=work_dir)
            try:
                init_ms = client.initialize()
                step_records: list[dict[str, Any]] = []
                discovered_anomaly_id = "anom-001"
                outputs: list[str] = []
                total_tool_ms = 0.0

                for step in spec.hiss_workflow:
                    tool_name = step["tool"]
                    args = json.loads(json.dumps(step["arguments"]))
                    if args.get("anomaly_id") == "$FIRST_ANOMALY_ID":
                        args["anomaly_id"] = discovered_anomaly_id

                    text, ms, is_err = client.call_tool(tool_name, args)
                    total_tool_ms += ms
                    outputs.append(text)
                    if tool_name == "triage_logs":
                        m = ANOMALY_ID_RE.search(text)
                        if m:
                            discovered_anomaly_id = m.group(1)

                    tok = count_tokens(text)
                    step_records.append(
                        {
                            "tool": tool_name,
                            "arguments": args,
                            "latency_ms": round(ms, 2),
                            "is_error": is_err,
                            "chars": len(text),
                            "tokens": tok,
                        }
                    )

                run_latencies_ms.append(init_ms + total_tool_ms)
                last_step_records = step_records
                combined_hiss_output = "\n\n".join(outputs)
            finally:
                client.close()

        hiss_tokens = {
            "o200k_base": sum(s["tokens"]["o200k_base"] for s in last_step_records),
            "cl100k_base": sum(s["tokens"]["cl100k_base"] for s in last_step_records),
        }
        reduction_o200k = (
            1.0 - (hiss_tokens["o200k_base"] / raw_tokens["o200k_base"])
            if raw_tokens["o200k_base"] > 0
            else 0.0
        )
        compression_x = (
            raw_tokens["o200k_base"] / max(1, hiss_tokens["o200k_base"])
        )

        # Verify clue recall & redaction in hiss-mcp outputs
        lower_out = combined_hiss_output.lower()
        clues = extract_required_clues(spec.ground_truth)
        missing_clues = [c for c in clues if c.lower() not in lower_out]
        leaked_secrets = [s for s in spec.forbidden_secrets if s in combined_hiss_output]

        sorted_lat = sorted(run_latencies_ms)
        median_ms = sorted_lat[len(sorted_lat) // 2]

        return {
            "scenario_id": spec.id,
            "difficulty": spec.difficulty,
            "title": spec.title,
            "raw": {
                "files": len(file_stats),
                "lines": raw_lines,
                "bytes": raw_bytes,
                "tokens": raw_tokens,
            },
            "hiss_mcp": {
                "tool_calls": len(last_step_records),
                "steps": last_step_records,
                "tokens": hiss_tokens,
                "median_workflow_wall_ms": round(median_ms, 2),
                "all_workflow_wall_ms": [round(x, 2) for x in run_latencies_ms],
            },
            "savings": {
                "token_reduction_pct_o200k": round(reduction_o200k * 100.0, 2),
                "compression_ratio_x": round(compression_x, 1),
            },
            "verification": {
                "clues_checked": len(clues),
                "missing_clues": missing_clues,
                "all_clues_present": len(missing_clues) == 0,
                "leaked_secrets": leaked_secrets,
                "redaction_clean": len(leaked_secrets) == 0,
            },
        }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Layer A — Deterministic `hiss-mcp` Token & Latency Benchmark",
        "",
        f"- **Tokenizer**: `{report['tokenizer']}`",
        f"- **Seed**: `{report['seed']}` | **Repeats per scenario**: `{report['repeats']}`",
        "",
        "| Tier | Scenario | Raw Lines | Raw Tokens (`o200k`) | `hiss-mcp` Calls | `hiss-mcp` Tokens (`o200k`) | Token Reduction | Compression | Median Wall Time | Clues / Redaction |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for s in report["scenarios"]:
        v = s["verification"]
        status = "PASS" if (v["all_clues_present"] and v["redaction_clean"]) else "WARN"
        lines.append(
            f"| {s['difficulty']} | `{s['scenario_id']}` | {s['raw']['lines']:,} | "
            f"{s['raw']['tokens']['o200k_base']:,} | {s['hiss_mcp']['tool_calls']} | "
            f"{s['hiss_mcp']['tokens']['o200k_base']:,} | "
            f"**{s['savings']['token_reduction_pct_o200k']:.2f}%** | "
            f"**{s['savings']['compression_ratio_x']:.1f}x** | "
            f"{s['hiss_mcp']['median_workflow_wall_ms']:.1f} ms | {status} |"
        )
    tot = report["totals"]
    lines.append(
        f"| **ALL** | **Total / Aggregate** | **{tot['raw_lines']:,}** | "
        f"**{tot['raw_tokens_o200k']:,}** | **{tot['hiss_tool_calls']}** | "
        f"**{tot['hiss_tokens_o200k']:,}** | "
        f"**{tot['token_reduction_pct_o200k']:.2f}%** | "
        f"**{tot['compression_ratio_x']:.1f}x** | "
        f"**{tot['sum_median_wall_ms']:.1f} ms** | — |"
    )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Deterministic hiss-mcp payload & latency benchmark.")
    parser.add_argument("--hiss-bin", default="/usr/local/bin/hiss-mcp", help="Path to hiss-mcp binary")
    parser.add_argument("--seed", type=int, default=42, help="Corpus seed")
    parser.add_argument("--repeats", type=int, default=3, help="Timing repeats per scenario")
    parser.add_argument("--only", nargs="*", help="Filter scenario IDs or tiers (easy, medium, hard)")
    parser.add_argument("--json-out", type=Path, help="Optional JSON report path")
    parser.add_argument("--md-out", type=Path, help="Optional Markdown report path")
    args = parser.parse_args()

    selected = [
        s for s in SCENARIOS if not args.only or s.id in args.only or s.difficulty in args.only
    ]
    results = [benchmark_scenario(s.id, args.hiss_bin, args.seed, args.repeats) for s in selected]

    raw_lines = sum(r["raw"]["lines"] for r in results)
    raw_tok = sum(r["raw"]["tokens"]["o200k_base"] for r in results)
    hiss_tok = sum(r["hiss_mcp"]["tokens"]["o200k_base"] for r in results)
    hiss_calls = sum(r["hiss_mcp"]["tool_calls"] for r in results)
    sum_wall = sum(r["hiss_mcp"]["median_workflow_wall_ms"] for r in results)

    report = {
        "tokenizer": TOKENIZER_BACKEND,
        "seed": args.seed,
        "repeats": args.repeats,
        "scenarios": results,
        "totals": {
            "raw_lines": raw_lines,
            "raw_tokens_o200k": raw_tok,
            "hiss_tokens_o200k": hiss_tok,
            "hiss_tool_calls": hiss_calls,
            "token_reduction_pct_o200k": round((1.0 - hiss_tok / max(1, raw_tok)) * 100.0, 2),
            "compression_ratio_x": round(raw_tok / max(1, hiss_tok), 1),
            "sum_median_wall_ms": round(sum_wall, 2),
        },
    }

    md = render_markdown(report)
    print(md)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        args.md_out.parent.mkdir(parents=True, exist_ok=True)
        args.md_out.write_text(md + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
