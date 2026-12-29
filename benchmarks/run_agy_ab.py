#!/usr/bin/env python3
"""Layer B: End-to-End `agy` A/B Benchmark Runner (without-hiss vs with-hiss).

Executes each Easy / Medium / Hard debugging scenario inside an isolated temporary
workspace twice via `agy --output-format stream-json`:
  - Arm A (`without-hiss`): standard built-in file/grep/shell tools only
  - Arm B (`with-hiss`):    workspace-local `hiss-mcp` MCP plugin enabled

Collects wall time (total, LLM, tool, overhead), exact token usage broken down by
category (uncached input, cache read, cache creation, thinking, visible output,
billed non-cached, gross total, peak context, tool output payload), tool call
counts, and objective accuracy / secret-leakage grades.

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from generate_corpus import SCENARIOS, ScenarioSpec, generate_scenario_files
from grader import grade_response


REPO_ROOT = Path(__file__).resolve().parent.parent


HISS_PLUGIN_RULE = """# Log Triage Guidance

For investigating log files in `./logs/`, use the `hiss-mcp` MCP server directly
instead of reading/grepping raw logs or reading individual tool schema JSON files:
- Incident triage: `call_mcp_tool(ServerName="hiss-mcp_hiss-mcp", ToolName="triage_logs", Arguments={})` (auto-discovers all sources; returns collapsed traces, `[NOVEL]`/`[SPIKE]`/`[STEADY]` tags, anomaly windows with precursors & representative `trace_id`s).
- Specific trace ID: `call_mcp_tool(ServerName="hiss-mcp_hiss-mcp", ToolName="slice_by_trace", Arguments={"trace_id": "..."})`.
- Targeted drill-down only if needed: `slice_anomaly({"anomaly_id": "anom-001", "window_secs": 20})`, `inspect_cluster({"cluster_id": "..."})`, or `search_logs({"query": "..."})`.
"""


def prepare_shared_corpora(
    selected: list[ScenarioSpec],
    seed: int,
) -> tuple[Path, dict[str, tuple[Path, dict[str, dict[str, int]]]]]:
    """Generate each scenario's deterministic log files once into a shared directory."""
    corpus_root = Path(tempfile.mkdtemp(prefix="hiss-ab-corpus-"))
    shared: dict[str, tuple[Path, dict[str, dict[str, int]]]] = {}
    for spec in selected:
        logs_dir = corpus_root / spec.id / "logs"
        stats = generate_scenario_files(spec.id, logs_dir, seed=seed)
        shared[spec.id] = (logs_dir, stats)
    return corpus_root, shared


def link_or_copy_logs(src_logs_dir: Path, dst_logs_dir: Path) -> None:
    """Populate `dst_logs_dir` using zero-copy hardlinks (keeps canonical paths inside trial_dir)."""
    dst_logs_dir.mkdir(parents=True, exist_ok=True)
    for src_file in sorted(src_logs_dir.iterdir()):
        if not src_file.is_file():
            continue
        dst_file = dst_logs_dir / src_file.name
        try:
            os.link(src_file, dst_file)
        except OSError:
            shutil.copy2(src_file, dst_file)


def setup_trial_workspace(
    trial_dir: Path,
    spec: ScenarioSpec,
    arm: str,
    seed: int,
    hiss_mode: str,
    hiss_image: str,
    hiss_bin: Path,
    include_plugin_rule: bool,
    shared_corpus: tuple[Path, dict[str, dict[str, int]]] | None = None,
) -> dict[str, dict[str, int]]:
    """Create a clean, isolated trial workspace with `.git` boundary and generated logs."""
    trial_dir.mkdir(parents=True, exist_ok=True)
    # Minimal .git directory stops `agy` customization traversal at `trial_dir`.
    (trial_dir / ".git").mkdir(exist_ok=True)

    if shared_corpus is not None:
        src_logs_dir, file_stats = shared_corpus
        link_or_copy_logs(src_logs_dir, trial_dir / "logs")
    else:
        file_stats = generate_scenario_files(spec.id, trial_dir / "logs", seed=seed)

    if arm == "with-hiss":
        plugin_dir = trial_dir / ".agents" / "plugins" / "hiss-mcp"
        plugin_dir.mkdir(parents=True, exist_ok=True)
        (plugin_dir / "plugin.json").write_text(
            json.dumps({"name": "hiss-mcp"}, indent=2) + "\n",
            encoding="utf-8",
        )

        if hiss_mode == "docker":
            mcp_server_cfg = {
                "command": "docker",
                "args": [
                    "run",
                    "-i",
                    "--rm",
                    "-v",
                    f"{trial_dir / 'logs'}:/logs:ro",
                    "-w",
                    "/",
                    hiss_image,
                    "serve",
                    "--stdio",
                ],
            }
        else:
            hiss_cfg_path = trial_dir / "hiss.toml"
            hiss_cfg_path.write_text(
                "[docker]\n"
                'socket_path = "/nonexistent/hiss-bench-docker.sock"\n\n'
                "[files]\n"
                f'allowed_roots = ["{trial_dir.resolve()}"]\n',
                encoding="utf-8",
            )
            mcp_server_cfg = {
                "command": str(hiss_bin.resolve()),
                "args": ["--config", str(hiss_cfg_path.resolve()), "serve", "--stdio"],
            }

        (plugin_dir / "mcp_config.json").write_text(
            json.dumps({"mcpServers": {"hiss-mcp": mcp_server_cfg}}, indent=2) + "\n",
            encoding="utf-8",
        )

        if include_plugin_rule:
            rules_dir = plugin_dir / "rules"
            rules_dir.mkdir(parents=True, exist_ok=True)
            (rules_dir / "AGENTS.md").write_text(HISS_PLUGIN_RULE, encoding="utf-8")

    return file_stats


def parse_agy_stream_json(raw_stdout: str) -> dict[str, Any]:
    """Parse `agy --output-format stream-json` NDJSON into structured telemetry."""
    events: list[dict[str, Any]] = []
    parse_errors = 0

    for line in raw_stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            parse_errors += 1

    conversation_id: str | None = None
    final_status = "UNKNOWN"
    final_response = ""
    agy_duration_s = 0.0
    num_turns = 0
    result_usage: dict[str, Any] = {}

    llm_steps = 0
    llm_wall_s = 0.0
    tool_wall_s = 0.0
    tool_calls = 0
    hiss_mcp_calls = 0
    tool_breakdown: dict[str, int] = {}
    tool_output_chars = 0
    tool_output_chars_by_tool: dict[str, int] = {}
    step_prompt_sizes: list[int] = []

    # Fallback accumulators if result.usage is missing (e.g., timeout/error)
    acc_input = 0
    acc_cache_read = 0
    acc_cache_create = 0
    acc_output = 0
    acc_thinking = 0
    acc_total = 0

    for ev in events:
        etype = ev.get("event")
        if etype == "init":
            conversation_id = ev.get("conversation_id")
        elif etype == "step_update":
            su = ev.get("step_update", {})
            state = su.get("state")
            stype = su.get("step_type")
            if state != "DONE":
                continue

            dur = float(su.get("duration_seconds") or 0.0)
            if stype == "agent_response":
                llm_steps += 1
                llm_wall_s += dur
                u = su.get("usage") or {}
                in_tok = int(u.get("input_tokens") or 0)
                cr_tok = int(u.get("cache_read_tokens") or 0)
                cc_tok = int(u.get("cache_creation_tokens") or u.get("cache_write_tokens") or 0)
                out_tok = int(u.get("output_tokens") or 0)
                th_tok = int(u.get("thinking_tokens") or 0)
                tot_tok = int(u.get("total_tokens") or (in_tok + out_tok))

                acc_input += in_tok
                acc_cache_read += cr_tok
                acc_cache_create += cc_tok
                acc_output += out_tok
                acc_thinking += th_tok
                acc_total += tot_tok
                if in_tok + cr_tok + cc_tok > 0:
                    step_prompt_sizes.append(in_tok + cr_tok + cc_tok)

            elif stype == "tool":
                tool_calls += 1
                tool_wall_s += dur
                tname = su.get("tool_name") or "unknown"
                tinfo = su.get("tool_info") or {}
                params = tinfo.get("parameters") or {}
                label = tname
                if tname == "call_mcp_tool":
                    srv = str(params.get("ServerName") or "")
                    mtool = str(params.get("ToolName") or "")
                    label = f"mcp:{mtool}" if mtool else "call_mcp_tool"
                    if "hiss" in srv.lower():
                        hiss_mcp_calls += 1
                tool_breakdown[label] = tool_breakdown.get(label, 0) + 1

                out_val = tinfo.get("output")
                if isinstance(out_val, str):
                    out_len = len(out_val)
                elif out_val is not None:
                    out_len = len(json.dumps(out_val))
                else:
                    out_len = 0
                tool_output_chars += out_len
                tool_output_chars_by_tool[label] = tool_output_chars_by_tool.get(label, 0) + out_len

        elif etype == "result":
            res = ev.get("result", {})
            conversation_id = res.get("conversation_id") or conversation_id
            final_status = str(res.get("status") or "UNKNOWN")
            final_response = str(res.get("response") or "")
            agy_duration_s = float(res.get("duration_seconds") or 0.0)
            num_turns = int(res.get("num_turns") or 0)
            result_usage = res.get("usage") or {}

    uncached_input = int(result_usage.get("input_tokens") if result_usage else acc_input)
    cache_read = int(result_usage.get("cache_read_tokens") if result_usage else acc_cache_read)
    cache_creation = int(
        (result_usage.get("cache_creation_tokens") or result_usage.get("cache_write_tokens") or 0)
        if result_usage
        else acc_cache_create
    )
    total_output = int(result_usage.get("output_tokens") if result_usage else acc_output)
    thinking = int(result_usage.get("thinking_tokens") if result_usage else acc_thinking)
    billed_non_cached = int(result_usage.get("total_tokens") if result_usage else acc_total)

    visible_output = max(0, total_output - thinking)
    total_prompt = uncached_input + cache_read + cache_creation
    gross_tokens = total_prompt + total_output

    return {
        "conversation_id": conversation_id,
        "status": final_status,
        "response": final_response,
        "agy_duration_s": round(agy_duration_s, 3),
        "llm_wall_s": round(llm_wall_s, 3),
        "tool_wall_s": round(tool_wall_s, 3),
        "num_turns": num_turns,
        "llm_steps": llm_steps,
        "tool_calls": tool_calls,
        "hiss_mcp_calls": hiss_mcp_calls,
        "tool_breakdown": tool_breakdown,
        "tool_output_chars": tool_output_chars,
        "est_tool_output_tokens": (tool_output_chars + 3) // 4,
        "tool_output_chars_by_tool": tool_output_chars_by_tool,
        "parse_errors": parse_errors,
        "tokens": {
            "uncached_input": uncached_input,
            "cache_read": cache_read,
            "cache_creation": cache_creation,
            "total_prompt": total_prompt,
            "thinking": thinking,
            "visible_output": visible_output,
            "total_output": total_output,
            "billed_non_cached": billed_non_cached,
            "gross_total": gross_tokens,
            "initial_step_context": step_prompt_sizes[0] if step_prompt_sizes else 0,
            "peak_step_context": max(step_prompt_sizes) if step_prompt_sizes else 0,
        },
    }


def run_single_trial(
    spec: ScenarioSpec,
    arm: str,
    repeat_idx: int,
    args: argparse.Namespace,
    traces_dir: Path,
    shared_corpus: tuple[Path, dict[str, dict[str, int]]] | None = None,
) -> dict[str, Any]:
    """Execute one isolated `agy` trial and return full telemetry + grade."""
    tmp_parent = Path(tempfile.mkdtemp(prefix=f"hiss-ab-{spec.id}-{arm}-r{repeat_idx}-"))
    try:
        file_stats = setup_trial_workspace(
            trial_dir=tmp_parent,
            spec=spec,
            arm=arm,
            seed=args.seed,
            hiss_mode=args.hiss_mode,
            hiss_image=args.hiss_image,
            hiss_bin=args.hiss_bin,
            include_plugin_rule=not args.no_plugin_rule,
            shared_corpus=shared_corpus,
        )

        cmd = [
            args.agy_bin,
            "--model",
            args.model,
            "--output-format",
            "stream-json",
            "--disable-slash-commands",
            "--no-server",
            "--dangerously-skip-permissions",
        ]
        if args.effort:
            cmd.extend(["--effort", args.effort])
        if args.timeout > 0:
            cmd.extend(["--print-timeout", f"{args.timeout}s"])
        cmd.append(f"-p={spec.prompt}")

        t0 = time.perf_counter()
        timed_out = False
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(tmp_parent),
                capture_output=True,
                text=True,
                timeout=args.timeout + 30 if args.timeout > 0 else None,
            )
            stdout = proc.stdout
            stderr = proc.stderr
            exit_code = proc.returncode
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
            stderr = (exc.stderr or "") if isinstance(exc.stderr, str) else ""
            exit_code = -1
        wall_time_s = time.perf_counter() - t0

        trace_path = traces_dir / f"{spec.id}__{arm}__r{repeat_idx}.jsonl"
        trace_path.write_text(stdout, encoding="utf-8")

        parsed = parse_agy_stream_json(stdout)
        grade = grade_response(spec.id, parsed["response"])
        overhead_s = max(0.0, wall_time_s - parsed["llm_wall_s"] - parsed["tool_wall_s"])

        return {
            "scenario_id": spec.id,
            "difficulty": spec.difficulty,
            "arm": arm,
            "repeat": repeat_idx,
            "exit_code": exit_code,
            "timed_out": timed_out,
            "status": "TIMEOUT" if timed_out else parsed["status"],
            "conversation_id": parsed["conversation_id"],
            "raw_corpus_lines": sum(f["lines"] for f in file_stats.values()),
            "raw_corpus_bytes": sum(f["bytes"] for f in file_stats.values()),
            "timing": {
                "wall_time_s": round(wall_time_s, 3),
                "agy_duration_s": parsed["agy_duration_s"],
                "llm_wall_s": parsed["llm_wall_s"],
                "tool_wall_s": parsed["tool_wall_s"],
                "overhead_wall_s": round(overhead_s, 3),
            },
            "tokens": parsed["tokens"],
            "activity": {
                "num_turns": parsed["num_turns"],
                "llm_steps": parsed["llm_steps"],
                "tool_calls": parsed["tool_calls"],
                "hiss_mcp_calls": parsed["hiss_mcp_calls"],
                "tool_breakdown": parsed["tool_breakdown"],
                "tool_output_chars": parsed["tool_output_chars"],
                "est_tool_output_tokens": parsed["est_tool_output_tokens"],
                "tool_output_chars_by_tool": parsed["tool_output_chars_by_tool"],
            },
            "grade": grade,
            "trace_file": str(trace_path),
            "stderr_tail": stderr[-600:] if stderr else "",
        }
    finally:
        if not args.keep_workspaces:
            shutil.rmtree(tmp_parent, ignore_errors=True)


def median_metric(trials: list[dict[str, Any]], fn) -> float:
    vals = [float(fn(t)) for t in trials]
    return round(statistics.median(vals), 3) if vals else 0.0


def mean_metric(trials: list[dict[str, Any]], fn) -> float:
    vals = [float(fn(t)) for t in trials]
    return round(statistics.mean(vals), 3) if vals else 0.0


def pct_delta(without_val: float, with_val: float) -> str:
    if without_val == 0:
        return "n/a"
    delta = ((with_val - without_val) / without_val) * 100.0
    sign = "+" if delta > 0 else ""
    return f"{sign}{delta:.1f}%"


def summarize_group(trials: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "n": len(trials),
        "wall_time_s": median_metric(trials, lambda t: t["timing"]["wall_time_s"]),
        "agy_duration_s": median_metric(trials, lambda t: t["timing"]["agy_duration_s"]),
        "llm_wall_s": median_metric(trials, lambda t: t["timing"]["llm_wall_s"]),
        "tool_wall_s": median_metric(trials, lambda t: t["timing"]["tool_wall_s"]),
        "overhead_wall_s": median_metric(trials, lambda t: t["timing"]["overhead_wall_s"]),
        "uncached_input": round(median_metric(trials, lambda t: t["tokens"]["uncached_input"])),
        "cache_read": round(median_metric(trials, lambda t: t["tokens"]["cache_read"])),
        "cache_creation": round(median_metric(trials, lambda t: t["tokens"]["cache_creation"])),
        "total_prompt": round(median_metric(trials, lambda t: t["tokens"]["total_prompt"])),
        "thinking": round(median_metric(trials, lambda t: t["tokens"]["thinking"])),
        "visible_output": round(median_metric(trials, lambda t: t["tokens"]["visible_output"])),
        "total_output": round(median_metric(trials, lambda t: t["tokens"]["total_output"])),
        "billed_non_cached": round(median_metric(trials, lambda t: t["tokens"]["billed_non_cached"])),
        "gross_total": round(median_metric(trials, lambda t: t["tokens"]["gross_total"])),
        "initial_step_context": round(median_metric(trials, lambda t: t["tokens"]["initial_step_context"])),
        "peak_step_context": round(median_metric(trials, lambda t: t["tokens"]["peak_step_context"])),
        "delta_context": round(
            median_metric(
                trials,
                lambda t: max(0, t["tokens"]["peak_step_context"] - t["tokens"]["initial_step_context"]),
            )
        ),
        "est_tool_output_tokens": round(median_metric(trials, lambda t: t["activity"]["est_tool_output_tokens"])),
        "llm_steps": round(median_metric(trials, lambda t: t["activity"]["llm_steps"]), 1),
        "tool_calls": round(median_metric(trials, lambda t: t["activity"]["tool_calls"]), 1),
        "hiss_mcp_calls": round(median_metric(trials, lambda t: t["activity"]["hiss_mcp_calls"]), 1),
        "accuracy_pct": round(mean_metric(trials, lambda t: t["grade"]["accuracy"]) * 100.0, 1),
        "perfect_runs": sum(1 for t in trials if t["grade"]["perfect"]),
        "secret_leaks": sum(len(t["grade"]["leaked_secrets"]) for t in trials),
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    meta = report["meta"]
    lines = [
        "# Layer B — `agy` End-to-End A/B Benchmark (`without-hiss` vs `with-hiss`)",
        "",
        f"- **Timestamp (UTC)**: `{meta['timestamp_utc']}`",
        f"- **Model**: `{meta['model']}`" + (f" (effort: `{meta['effort']}`)" if meta.get("effort") else ""),
        f"- **`hiss-mcp` Mode**: `{meta['hiss_mode']}` | **Repeats**: `{meta['repeats']}` | **Concurrency**: `{meta.get('concurrency', 1)}` | **Seed**: `{meta['seed']}`"
        + (f" | **Baseline**: `{meta['baseline_report']}`" if meta.get("baseline_report") else ""),
        "",
        "> **Token Category Definitions (`agy --output-format stream-json`)**:",
        "> - **Uncached Input**: `usage.input_tokens` (fresh prompt/context tokens not served from prompt cache).",
        "> - **Cache Read**: `usage.cache_read_tokens` (cached prompt prefix hits across multi-step tool calls).",
        "> - **Thinking**: `usage.thinking_tokens` (internal reasoning tokens, subset of total output).",
        "> - **Visible Output**: `usage.output_tokens - usage.thinking_tokens` (assistant text + tool call arguments).",
        "> - **Billed Non-Cached**: `usage.total_tokens` (`uncached_input + total_output`).",
        "> - **Gross Total**: `uncached_input + cache_read + cache_creation + total_output` (total tokens processed across all steps).",
        "> - **Est. Tool Output**: `ceil(tool_output_chars / 4)` across all tool responses returned into context.",
        "",
        "## 1. Wall Time, Accuracy & Activity (Median Across Repeats)",
        "",
        "| Tier | Scenario | Arm | Wall (s) | LLM (s) | Tool (s) | Steps | Tool Calls (`hiss`) | Accuracy | Secret Leaks |",
        "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for sid, comp in report["by_scenario"].items():
        wo = comp["without-hiss"]
        wi = comp["with-hiss"]
        tier = comp["difficulty"]
        lines.append(
            f"| {tier} | `{sid}` | without-hiss | {wo['wall_time_s']:.2f} | {wo['llm_wall_s']:.2f} | "
            f"{wo['tool_wall_s']:.2f} | {wo['llm_steps']:.1f} | {wo['tool_calls']:.1f} (0) | "
            f"{wo['accuracy_pct']:.1f}% | {wo['secret_leaks']} |"
        )
        lines.append(
            f"| {tier} | `{sid}` | **with-hiss** | **{wi['wall_time_s']:.2f}** ({pct_delta(wo['wall_time_s'], wi['wall_time_s'])}) | "
            f"{wi['llm_wall_s']:.2f} | {wi['tool_wall_s']:.2f} | {wi['llm_steps']:.1f} | "
            f"{wi['tool_calls']:.1f} ({wi['hiss_mcp_calls']:.1f}) | **{wi['accuracy_pct']:.1f}%** | {wi['secret_leaks']} |"
        )

    lines.extend(
        [
            "",
            "## 2. Token Usage Breakdown by Category",
            "",
            "| Tier | Scenario | Arm | Uncached Input | Cache Read | Thinking | Visible Out | Billed Non-Cached | Gross Total | Delta Context | Est. Tool Out |",
            "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for sid, comp in report["by_scenario"].items():
        wo = comp["without-hiss"]
        wi = comp["with-hiss"]
        tier = comp["difficulty"]
        lines.append(
            f"| {tier} | `{sid}` | without-hiss | {wo['uncached_input']:,} | {wo['cache_read']:,} | "
            f"{wo['thinking']:,} | {wo['visible_output']:,} | {wo['billed_non_cached']:,} | "
            f"{wo['gross_total']:,} | +{wo['delta_context']:,} | {wo['est_tool_output_tokens']:,} |"
        )
        lines.append(
            f"| {tier} | `{sid}` | **with-hiss** | **{wi['uncached_input']:,}** ({pct_delta(wo['uncached_input'], wi['uncached_input'])}) | "
            f"{wi['cache_read']:,} | {wi['thinking']:,} | {wi['visible_output']:,} | "
            f"**{wi['billed_non_cached']:,}** ({pct_delta(wo['billed_non_cached'], wi['billed_non_cached'])}) | "
            f"**{wi['gross_total']:,}** ({pct_delta(wo['gross_total'], wi['gross_total'])}) | "
            f"**+{wi['delta_context']:,}** ({pct_delta(wo['delta_context'], wi['delta_context'])}) | "
            f"**{wi['est_tool_output_tokens']:,}** ({pct_delta(wo['est_tool_output_tokens'], wi['est_tool_output_tokens'])}) |"
        )

    lines.extend(
        [
            "",
            "## 3. Aggregate by Difficulty Tier & Overall (Sum of Scenario Medians)",
            "",
            "| Scope | Arm | Total Wall (s) | Uncached Input | Cache Read | Thinking | Visible Out | Billed Non-Cached | Gross Total | Delta Context | Est. Tool Out | Avg Accuracy |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )

    for scope, agg in report["aggregates"].items():
        wo = agg["without-hiss"]
        wi = agg["with-hiss"]
        lines.append(
            f"| {scope} | without-hiss | {wo['wall_time_s']:.2f} | {wo['uncached_input']:,} | "
            f"{wo['cache_read']:,} | {wo['thinking']:,} | {wo['visible_output']:,} | "
            f"{wo['billed_non_cached']:,} | {wo['gross_total']:,} | +{wo['delta_context']:,} | {wo['est_tool_output_tokens']:,} | "
            f"{wo['accuracy_pct']:.1f}% |"
        )
        lines.append(
            f"| {scope} | **with-hiss** | **{wi['wall_time_s']:.2f}** ({pct_delta(wo['wall_time_s'], wi['wall_time_s'])}) | "
            f"**{wi['uncached_input']:,}** ({pct_delta(wo['uncached_input'], wi['uncached_input'])}) | "
            f"{wi['cache_read']:,} | {wi['thinking']:,} | {wi['visible_output']:,} | "
            f"**{wi['billed_non_cached']:,}** ({pct_delta(wo['billed_non_cached'], wi['billed_non_cached'])}) | "
            f"**{wi['gross_total']:,}** ({pct_delta(wo['gross_total'], wi['gross_total'])}) | "
            f"**+{wi['delta_context']:,}** ({pct_delta(wo['delta_context'], wi['delta_context'])}) | "
            f"**{wi['est_tool_output_tokens']:,}** ({pct_delta(wo['est_tool_output_tokens'], wi['est_tool_output_tokens'])}) | "
            f"**{wi['accuracy_pct']:.1f}%** |"
        )

    lines.append("")
    return "\n".join(lines)


def aggregate_scenario_summaries(items: list[dict[str, Any]]) -> dict[str, Any]:
    if not items:
        return {}
    return {
        "wall_time_s": round(sum(x["wall_time_s"] for x in items), 3),
        "uncached_input": sum(x["uncached_input"] for x in items),
        "cache_read": sum(x["cache_read"] for x in items),
        "cache_creation": sum(x["cache_creation"] for x in items),
        "thinking": sum(x["thinking"] for x in items),
        "visible_output": sum(x["visible_output"] for x in items),
        "total_output": sum(x["total_output"] for x in items),
        "billed_non_cached": sum(x["billed_non_cached"] for x in items),
        "gross_total": sum(x["gross_total"] for x in items),
        "delta_context": sum(x["delta_context"] for x in items),
        "est_tool_output_tokens": sum(x["est_tool_output_tokens"] for x in items),
        "accuracy_pct": round(statistics.mean(x["accuracy_pct"] for x in items), 1),
    }


def is_completed_trial(trial: dict[str, Any]) -> bool:
    status = str(trial.get("status") or "").upper()
    return (
        status in {"SUCCESS", "COMPLETED", "DONE"}
        and not trial.get("timed_out")
        and int(trial.get("exit_code", 0)) == 0
    )


def load_completed_trials_from_report(
    report_path: Path,
    arm_filter: str | None = None,
) -> tuple[dict[str, Any], dict[tuple[str, str, int], dict[str, Any]]]:
    """Load completed trial records keyed by `(scenario_id, arm, repeat)` from a prior report.json."""
    data = json.loads(report_path.read_text(encoding="utf-8"))
    meta = data.get("meta") or {}
    loaded: dict[tuple[str, str, int], dict[str, Any]] = {}
    for trial in data.get("trials") or []:
        if not is_completed_trial(trial):
            continue
        arm = str(trial.get("arm") or "")
        if arm_filter is not None and arm != arm_filter:
            continue
        key = (str(trial["scenario_id"]), arm, int(trial["repeat"]))
        loaded[key] = trial
    return meta, loaded


def load_resume_trials(out_dir: Path) -> dict[tuple[str, str, int], dict[str, Any]]:
    """Load completed trials from an interrupted or prior run directory (`report.json` + checkpoint)."""
    resumed: dict[tuple[str, str, int], dict[str, Any]] = {}
    report_path = out_dir / "report.json"
    if report_path.is_file():
        try:
            _, from_report = load_completed_trials_from_report(report_path)
            resumed.update(from_report)
        except (OSError, json.JSONDecodeError, KeyError):
            pass

    checkpoint_path = out_dir / "trials_checkpoint.jsonl"
    if checkpoint_path.is_file():
        for line in checkpoint_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                trial = json.loads(line)
                if is_completed_trial(trial):
                    key = (str(trial["scenario_id"]), str(trial["arm"]), int(trial["repeat"]))
                    resumed[key] = trial
            except (json.JSONDecodeError, KeyError, ValueError):
                continue
    return resumed


def format_trial_summary_line(trial: dict[str, Any], tag: str = "") -> str:
    tok = trial["tokens"]
    prefix = f"[{tag}] " if tag else ""
    return (
        f"    -> {prefix}status={trial['status']} wall={trial['timing']['wall_time_s']:.2f}s "
        f"acc={trial['grade']['accuracy'] * 100:.0f}% "
        f"steps={trial['activity']['llm_steps']} tools={trial['activity']['tool_calls']} "
        f"(hiss={trial['activity']['hiss_mcp_calls']}) "
        f"billed={tok['billed_non_cached']:,} gross={tok['gross_total']:,} "
        f"(in={tok['uncached_input']:,} cache={tok['cache_read']:,} "
        f"think={tok['thinking']:,} vis_out={tok['visible_output']:,}) "
        f"tool_out~={trial['activity']['est_tool_output_tokens']:,}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run isolated A/B benchmarks comparing `agy` without vs with `hiss-mcp`."
    )
    parser.add_argument("--model", default="gemini-helium-medium", help="agy model ID (see `agy models`)")
    parser.add_argument("--effort", default=None, help="Optional reasoning effort override (low|medium|high|xhigh)")
    parser.add_argument("--only", nargs="*", help="Filter scenario IDs or difficulty tiers (easy, medium, hard)")
    parser.add_argument("--repeats", type=int, default=1, help="Repeats per scenario per arm")
    parser.add_argument(
        "--concurrency",
        type=int,
        default=4,
        help="Max concurrent isolated agy trials (default: 4; pass 1 for strictly serial runs)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic corpus RNG seed")
    parser.add_argument("--timeout", type=int, default=180, help="Per-trial timeout in seconds")
    parser.add_argument(
        "--hiss-mode",
        choices=["docker", "binary"],
        default="docker",
        help="Run hiss-mcp inside Docker (default) or via exported static binary",
    )
    parser.add_argument("--hiss-image", default="hiss-mcp:latest", help="Docker image when --hiss-mode=docker")
    parser.add_argument(
        "--hiss-bin",
        type=Path,
        default=REPO_ROOT / "dist" / "hiss-mcp",
        help="Binary path when --hiss-mode=binary",
    )
    parser.add_argument("--agy-bin", default="agy", help="Path to agy CLI executable")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Reuse completed `without-hiss` trials from a prior report.json (still runs missing/new scenarios)",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume an interrupted or partial run in --out-dir, skipping already completed trials",
    )
    parser.add_argument(
        "--no-plugin-rule",
        action="store_true",
        help="Omit AGENTS.md guidance in with-hiss arm (test unprompted MCP discovery)",
    )
    parser.add_argument("--keep-workspaces", action="store_true", help="Keep temporary trial directories")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Directory for report.json, report.md, and raw JSONL traces",
    )
    args = parser.parse_args()

    if args.concurrency < 1:
        sys.exit("--concurrency must be >= 1")
    if args.resume and args.out_dir is None:
        sys.exit("--resume requires --out-dir pointing to the run directory")

    selected = [
        s for s in SCENARIOS if not args.only or s.id in args.only or s.difficulty in args.only
    ]
    if not selected:
        sys.exit("No scenarios matched --only filter.")

    if args.hiss_mode == "binary" and not args.hiss_bin.exists():
        sys.exit(f"hiss-mcp binary not found at {args.hiss_bin}; build via Docker export-bin or use --hiss-mode docker")

    baseline_trials: dict[tuple[str, str, int], dict[str, Any]] = {}
    if args.baseline is not None:
        if not args.baseline.is_file():
            sys.exit(f"Baseline report not found: {args.baseline}")
        base_meta, baseline_trials = load_completed_trials_from_report(
            args.baseline, arm_filter="without-hiss"
        )
        mismatches = []
        if base_meta.get("model") and base_meta.get("model") != args.model:
            mismatches.append(f"model={base_meta.get('model')} vs {args.model}")
        if base_meta.get("seed") is not None and base_meta.get("seed") != args.seed:
            mismatches.append(f"seed={base_meta.get('seed')} vs {args.seed}")
        if base_meta.get("effort") != args.effort:
            mismatches.append(f"effort={base_meta.get('effort')} vs {args.effort}")
        if mismatches:
            print(
                f"WARNING: baseline `{args.baseline}` differs on ({', '.join(mismatches)}); proceeding anyway.",
                file=sys.stderr,
                flush=True,
            )

    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out_dir or (REPO_ROOT / "benchmarks" / "results" / f"agy_ab_{ts_slug}")
    traces_dir = out_dir / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_path = out_dir / "trials_checkpoint.jsonl"

    resumed_trials = load_resume_trials(out_dir) if args.resume else {}

    # Schedule jobs with paired arms adjacent so concurrent workers experience identical API conditions.
    scenario_order = {s.id: idx for idx, s in enumerate(selected)}
    scheduled: list[tuple[ScenarioSpec, str, int]] = []
    for spec in selected:
        for repeat_idx in range(1, args.repeats + 1):
            arms = ["without-hiss", "with-hiss"] if repeat_idx % 2 == 1 else ["with-hiss", "without-hiss"]
            for arm in arms:
                scheduled.append((spec, arm, repeat_idx))

    all_trials: list[dict[str, Any]] = []
    pending_jobs: list[tuple[ScenarioSpec, str, int]] = []
    total_runs = len(scheduled)

    for spec, arm, repeat_idx in scheduled:
        key = (spec.id, arm, repeat_idx)
        if key in resumed_trials:
            trial = dict(resumed_trials[key])
            all_trials.append(trial)
            print(
                f"[resume] {spec.difficulty:6s} | {spec.id:36s} | {arm:12s} | r={repeat_idx}\n"
                + format_trial_summary_line(trial, tag="resumed"),
                flush=True,
            )
        elif arm == "without-hiss" and key in baseline_trials:
            trial = dict(baseline_trials[key])
            trial["reused_from"] = str(args.baseline)
            all_trials.append(trial)
            print(
                f"[base  ] {spec.difficulty:6s} | {spec.id:36s} | {arm:12s} | r={repeat_idx}\n"
                + format_trial_summary_line(trial, tag="baseline"),
                flush=True,
            )
        else:
            pending_jobs.append((spec, arm, repeat_idx))

    print(
        f"Scheduled {total_runs} trial(s): {len(all_trials)} reused, {len(pending_jobs)} to execute "
        f"(concurrency={args.concurrency}, hiss_mode={args.hiss_mode}).",
        flush=True,
    )

    # Pre-generate deterministic corpora ONCE for scenarios that actually have pending work.
    needed_specs = []
    seen_needed: set[str] = set()
    for spec, _, _ in pending_jobs:
        if spec.id not in seen_needed:
            seen_needed.add(spec.id)
            needed_specs.append(spec)

    corpus_root: Path | None = None
    shared_corpora: dict[str, tuple[Path, dict[str, dict[str, int]]]] = {}
    io_lock = threading.Lock()
    completed_count = len(all_trials)

    try:
        if needed_specs:
            corpus_root, shared_corpora = prepare_shared_corpora(needed_specs, args.seed)

        def execute_job(job: tuple[ScenarioSpec, str, int]) -> dict[str, Any]:
            spec, arm, repeat_idx = job
            with io_lock:
                print(
                    f"[start ] {spec.difficulty:6s} | {spec.id:36s} | {arm:12s} | r={repeat_idx} ...",
                    flush=True,
                )
            trial = run_single_trial(
                spec,
                arm,
                repeat_idx,
                args,
                traces_dir,
                shared_corpus=shared_corpora.get(spec.id),
            )
            with io_lock:
                nonlocal completed_count
                completed_count += 1
                with checkpoint_path.open("a", encoding="utf-8") as ckpt:
                    ckpt.write(json.dumps(trial) + "\n")
                print(
                    f"[{completed_count}/{total_runs}] {spec.difficulty:6s} | {spec.id:36s} | {arm:12s} | r={repeat_idx}\n"
                    + format_trial_summary_line(trial),
                    flush=True,
                )
            return trial

        if pending_jobs:
            if args.concurrency == 1:
                for job in pending_jobs:
                    all_trials.append(execute_job(job))
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as pool:
                    futures = [pool.submit(execute_job, job) for job in pending_jobs]
                    for fut in concurrent.futures.as_completed(futures):
                        all_trials.append(fut.result())
    finally:
        if corpus_root is not None and not args.keep_workspaces:
            shutil.rmtree(corpus_root, ignore_errors=True)

    all_trials.sort(
        key=lambda t: (
            scenario_order.get(t["scenario_id"], 999),
            int(t["repeat"]),
            0 if t["arm"] == "without-hiss" else 1,
        )
    )

    by_scenario: dict[str, Any] = {}
    for spec in selected:
        wo_trials = [t for t in all_trials if t["scenario_id"] == spec.id and t["arm"] == "without-hiss"]
        wi_trials = [t for t in all_trials if t["scenario_id"] == spec.id and t["arm"] == "with-hiss"]
        by_scenario[spec.id] = {
            "difficulty": spec.difficulty,
            "title": spec.title,
            "without-hiss": summarize_group(wo_trials),
            "with-hiss": summarize_group(wi_trials),
        }

    aggregates: dict[str, Any] = {}
    for tier in ["easy", "medium", "hard"]:
        tier_wo = [v["without-hiss"] for v in by_scenario.values() if v["difficulty"] == tier]
        tier_wi = [v["with-hiss"] for v in by_scenario.values() if v["difficulty"] == tier]
        if tier_wo and tier_wi:
            aggregates[tier] = {
                "without-hiss": aggregate_scenario_summaries(tier_wo),
                "with-hiss": aggregate_scenario_summaries(tier_wi),
            }
    aggregates["ALL"] = {
        "without-hiss": aggregate_scenario_summaries([v["without-hiss"] for v in by_scenario.values()]),
        "with-hiss": aggregate_scenario_summaries([v["with-hiss"] for v in by_scenario.values()]),
    }

    report = {
        "meta": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "model": args.model,
            "effort": args.effort,
            "hiss_mode": args.hiss_mode,
            "hiss_image": args.hiss_image,
            "repeats": args.repeats,
            "concurrency": args.concurrency,
            "seed": args.seed,
            "timeout_s": args.timeout,
            "include_plugin_rule": not args.no_plugin_rule,
            "baseline_report": str(args.baseline) if args.baseline else None,
            "resumed": bool(args.resume),
        },
        "by_scenario": by_scenario,
        "aggregates": aggregates,
        "trials": all_trials,
    }

    json_path = out_dir / "report.json"
    md_path = out_dir / "report.md"
    md = render_markdown_report(report)
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(md, encoding="utf-8")

    print("\n" + md)
    print(f"Saved JSON report: {json_path}")
    print(f"Saved Markdown report: {md_path}")


if __name__ == "__main__":
    main()
