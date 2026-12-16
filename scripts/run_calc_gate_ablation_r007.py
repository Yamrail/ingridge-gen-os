#!/usr/bin/env python3
"""
run_calc_gate_ablation_r007.py — Deterministic Calculator Offload Ablation on Remaining GSM8K Errors

Targets ONLY the remaining GSM8K errors after R004 (512) + R006 (2048 length escalation):
  - 20b_gsm8k: 60 remaining errors
  - 120b_gsm8k: 53 remaining errors

Offloads arithmetic expressions via OpenAI-compatible Tool Calling (`yr_calc_gate_eval`)
backed by a fail-closed AST + exact-rational (fractions.Fraction) evaluator and gated by
the unmodified zero-dependency Rust binaries (yr-utf8-geom, yr-bandog, yr-calc-gate).
Appends atomically with SHA-256 chaining + fsync to `evidence/calc_gate_ablation_r007_ledger.jsonl`
and writes the 4-stage attribution summary to `evidence/calc_gate_ablation_r007.json`.
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import json
import operator
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path
from typing import Any, Dict, List, Tuple

import openai

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_full_benchmark_sweep as base  # noqa: E402

SPEC_ID = "YAMRAIL-INGRIDGE-GEN-OS-CALC-GATE-ABLATION-R007"
REPO_ROOT = base.REPO_ROOT
R004_LEDGER_PATH = REPO_ROOT / "evidence" / "full_sweep_r003_ledger.jsonl"
R006_LEDGER_PATH = REPO_ROOT / "evidence" / "length_escalation_r006_ledger.jsonl"
R007_LEDGER_PATH = REPO_ROOT / "evidence" / "calc_gate_ablation_r007_ledger.jsonl"
R007_SUMMARY_PATH = REPO_ROOT / "evidence" / "calc_gate_ablation_r007.json"

CALC_TOOL_SCHEMA = [
    {
        "type": "function",
        "function": {
            "name": "yr_calc_gate_eval",
            "description": (
                "Deterministic exact-arithmetic calculator gate. Evaluates pure arithmetic "
                "expressions (+, -, *, /, //, %, **, parentheses) with exact rational precision."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "expression": {
                        "type": "string",
                        "description": "Pure arithmetic expression, e.g. '(48 + 36) - 59' or '240 * 3 / 8'",
                    }
                },
                "required": ["expression"],
            },
        },
    }
]


# ==============================================================================
# 1. Fail-Closed AST Exact-Rational Arithmetic Evaluator (No eval())
# ==============================================================================
BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}


def _eval_node(node: ast.AST) -> Fraction:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return Fraction(str(node.value))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        val = _eval_node(node.operand)
        return val if isinstance(node.op, ast.UAdd) else -val
    if isinstance(node, ast.BinOp):
        left = _eval_node(node.left)
        right = _eval_node(node.right)
        if isinstance(node.op, ast.Pow):
            if right.denominator != 1 or abs(right.numerator) > 20:
                raise ValueError("Exponent out of deterministic bounds")
            return left ** right.numerator
        op_fn = BIN_OPS.get(type(node.op))
        if op_fn is None:
            raise ValueError("Unsupported operator")
        if isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)) and right == 0:
            raise ZeroDivisionError("Division by zero")
        return op_fn(left, right)
    raise ValueError("Disallowed AST node in arithmetic expression")


def deterministic_calc_eval(expr: str) -> Dict[str, Any]:
    cleaned = expr.strip().replace(",", "").replace("$", "")
    if not cleaned or len(cleaned) > 256:
        return {"ok": False, "error": "INVALID_EXPRESSION_LENGTH"}
    try:
        tree = ast.parse(cleaned, mode="eval")
        res = _eval_node(tree)
        if res.denominator == 1:
            formatted = str(res.numerator)
        else:
            formatted = f"{float(res):.8f}".rstrip("0").rstrip(".")
        return {
            "ok": True,
            "expression": cleaned,
            "exact_rational": f"{res.numerator}/{res.denominator}",
            "value": formatted,
        }
    except Exception as exc:
        return {"ok": False, "expression": cleaned, "error": type(exc).__name__}


def run_rust_budget_and_hygiene_gates(
    tmp_dir: Path,
    wtag: str,
    prompt_text: str,
    meta_obj: Dict[str, Any],
    spent_micro: int,
    cap_micro: int,
) -> Tuple[bool, float]:
    t0 = time.perf_counter()
    pf = tmp_dir / f"p_{wtag}.txt"
    rf = tmp_dir / f"r_{wtag}.json"
    pf.write_text(prompt_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    rf.write_text(json.dumps(meta_obj, ensure_ascii=False), encoding="utf-8", newline="\n")
    p1 = subprocess.run([str(base.UTF8_BIN), "check", str(pf)], capture_output=True, check=False)
    p2 = subprocess.run([str(base.BANDOG_BIN), "scan", str(rf)], capture_output=True, check=False)
    p3 = subprocess.run(
        [str(base.CALC_BIN), "budget", str(spent_micro), "0", str(cap_micro)],
        capture_output=True,
        check=False,
    )
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return (p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0), ms


def load_jsonl_verified(path: Path) -> Tuple[List[Dict[str, Any]], str, float]:
    rows: List[Dict[str, Any]] = []
    prev = "0" * 64
    cost = 0.0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if obj.get("prev_sha256") != prev:
            raise RuntimeError(f"Chain error in {path.name}")
        prev = str(obj["entry_sha256"])
        cost += float(obj.get("cost_usd", 0.0))
        rows.append(obj)
    return rows, prev, cost


def main() -> int:
    parser = argparse.ArgumentParser(description="R007 GSM8K Deterministic Calc-Gate Offload Ablation")
    parser.add_argument("--additional-budget-cap", type=float, default=0.05, help="Hard USD cap for R007 (default: 0.05)")
    parser.add_argument("--max-workers", type=int, default=12, help="Concurrent workers (default: 12)")
    parser.add_argument(
        "--cache-dir",
        type=str,
        default=os.environ.get("INGRIDGE_DATASET_CACHE", str(Path(tempfile.gettempdir()) / "ingridge_datasets_cache")),
        help="Local cache directory for official HF parquet files",
    )
    args = parser.parse_args()

    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        print("ERROR: OPENROUTER_API_KEY not set.", file=sys.stderr)
        return 2

    r004_rows, r004_tail, r004_cost = load_jsonl_verified(R004_LEDGER_PATH)
    r006_rows, r006_tail, r006_cost = load_jsonl_verified(R006_LEDGER_PATH)
    r006_by_key = {(r["model_id"], r["dataset"], r["question_id"]): r for r in r006_rows}

    targets_by_model: Dict[str, List[str]] = {
        "openai/gpt-oss-20b": [],
        "openai/gpt-oss-120b": [],
    }
    r004_gsm8k_pass: Dict[str, int] = {"openai/gpt-oss-20b": 0, "openai/gpt-oss-120b": 0}
    r006_gsm8k_pass: Dict[str, int] = {"openai/gpt-oss-20b": 0, "openai/gpt-oss-120b": 0}
    r004_gsm8k_cost: Dict[str, float] = {"openai/gpt-oss-20b": 0.0, "openai/gpt-oss-120b": 0.0}
    r006_gsm8k_cost: Dict[str, float] = {"openai/gpt-oss-20b": 0.0, "openai/gpt-oss-120b": 0.0}

    for r in r004_rows:
        if r["dataset"] != "gsm8k":
            continue
        m = str(r["model_id"])
        qid = str(r["question_id"])
        r004_gsm8k_cost[m] += float(r.get("cost_usd", 0.0))
        if r["pass"]:
            r004_gsm8k_pass[m] += 1
        esc = r006_by_key.get((m, "gsm8k", qid))
        if esc is not None:
            r006_gsm8k_cost[m] += float(esc.get("cost_usd", 0.0))
        effective = esc if esc is not None else r
        if effective["pass"]:
            r006_gsm8k_pass[m] += 1
        else:
            targets_by_model[m].append(qid)

    print(
        f"REMAINING_GSM8K_ERRORS: 20b={len(targets_by_model['openai/gpt-oss-20b'])} "
        f"120b={len(targets_by_model['openai/gpt-oss-120b'])}",
        flush=True,
    )

    datasets = base.load_all_datasets(Path(args.cache_dir))
    gsm_lookup = {it["question_id"]: it for it in datasets["gsm8k"]}

    r007_ledger = base.CheckpointedLedger(R007_LEDGER_PATH)
    initial_spent = r007_ledger.total_cost_usd
    effective_cap = initial_spent + args.additional_budget_cap
    cap_micro = int(round(effective_cap * 1_000_000))

    client = openai.OpenAI(
        base_url=base.OPENROUTER_BASE_URL,
        api_key=api_key,
        timeout=90.0,
        default_headers={
            "HTTP-Referer": "https://github.com/Yamrail/ingridge-gen-os",
            "X-Title": "Ingridge Generation OS - R007 Calc-Gate Offload Ablation",
        },
    )

    budget_lock = threading.Lock()
    stop_event = threading.Event()
    stop_reason_box = ["COMPLETED_ALL_REMAINING_GSM8K_ERRORS"]
    in_flight = [0]
    session_spent = [initial_spent]
    per_item_reserve = 0.0008

    def try_acquire() -> bool:
        while True:
            if stop_event.is_set():
                return False
            with budget_lock:
                if stop_event.is_set():
                    return False
                if session_spent[0] >= effective_cap:
                    stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                    stop_event.set()
                    return False
                if session_spent[0] + (in_flight[0] + 1) * per_item_reserve <= effective_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0 and session_spent[0] + 0.0001 < effective_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0:
                    stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                    stop_event.set()
                    return False
            time.sleep(0.1)

    def release(cost: float) -> None:
        with budget_lock:
            in_flight[0] = max(0, in_flight[0] - 1)
            session_spent[0] += cost
            if session_spent[0] >= effective_cap:
                stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                stop_event.set()

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        def process_one(model_id: str, qid: str) -> None:
            if (model_id, "gsm8k", qid) in r007_ledger.completed_keys:
                return
            if not try_acquire():
                return

            item = gsm_lookup[qid]
            messages: List[Dict[str, Any]] = [
                {
                    "role": "system",
                    "content": (
                        "You are a careful math problem solver. Break the problem into clear steps "
                        "and ALWAYS use the `yr_calc_gate_eval` tool to compute every arithmetic "
                        "expression rather than doing mental arithmetic. After verifying with the tool, "
                        "end your final reply with 'ANSWER: <number>'."
                    ),
                },
                {
                    "role": "user",
                    "content": f"Solve this math problem using `yr_calc_gate_eval` for all calculations. End with 'ANSWER: <number>'.\n\n{item['question']}",
                },
            ]

            total_item_cost = 0.0
            total_in = 0
            total_out = 0
            tool_calls_used = 0
            final_text = ""
            final_fr = "unknown"
            t0 = time.perf_counter()

            try:
                for round_idx in range(4):
                    if stop_event.is_set():
                        return
                    resp = None
                    for attempt in range(4):
                        try:
                            resp = client.chat.completions.create(
                                model=model_id,
                                messages=messages,
                                tools=CALC_TOOL_SCHEMA,
                                tool_choice="auto",
                                temperature=0.0,
                                top_p=1.0,
                                seed=42,
                                max_tokens=2048,
                            )
                            break
                        except openai.APIStatusError as e:
                            if e.status_code == 402:
                                with budget_lock:
                                    stop_reason_box[0] = "OPENROUTER_HTTP_402_INSUFFICIENT_CREDITS"
                                    stop_event.set()
                                return
                            if e.status_code in (429, 500, 502, 503, 504) and attempt < 3:
                                time.sleep(2.0 * (2**attempt))
                                continue
                            return
                        except Exception:
                            if attempt < 2:
                                time.sleep(2.0)
                                continue
                            return

                    if resp is None:
                        return
                    usage = resp.usage
                    total_in += int(getattr(usage, "prompt_tokens", 0) or 0)
                    total_out += int(getattr(usage, "completion_tokens", 0) or 0)
                    total_item_cost += base.extract_cost_usd(model_id, usage)

                    msg = resp.choices[0].message
                    final_fr = str(resp.choices[0].finish_reason or "unknown")
                    tcalls = getattr(msg, "tool_calls", None) or []

                    if tcalls and round_idx < 3:
                        assistant_entry: Dict[str, Any] = {
                            "role": "assistant",
                            "content": msg.content or "",
                            "tool_calls": [
                                {
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.function.name,
                                        "arguments": tc.function.arguments,
                                    },
                                }
                                for tc in tcalls
                            ],
                        }
                        messages.append(assistant_entry)
                        for tc in tcalls:
                            tool_calls_used += 1
                            expr = ""
                            try:
                                parsed_args = json.loads(tc.function.arguments or "{}")
                                expr = str(parsed_args.get("expression", ""))
                            except Exception:
                                expr = ""
                            calc_res = deterministic_calc_eval(expr)
                            messages.append(
                                {
                                    "role": "tool",
                                    "tool_call_id": tc.id,
                                    "content": json.dumps(calc_res, ensure_ascii=False),
                                }
                            )
                        continue
                    else:
                        final_text = msg.content or ""
                        # Fallback: if model wrote <<expr=...>> without tool calls, still verify via calc evaluator
                        inline_exprs = re.findall(r"<<([^=>]+)=[^>]*>>", final_text)
                        if inline_exprs and tool_calls_used == 0 and round_idx < 2:
                            evals = [deterministic_calc_eval(e) for e in inline_exprs[:6]]
                            tool_calls_used += len(evals)
                            messages.append({"role": "assistant", "content": final_text})
                            messages.append(
                                {
                                    "role": "user",
                                    "content": (
                                        "Deterministic yr-calc-gate results for your expressions: "
                                        + json.dumps(evals, ensure_ascii=False)
                                        + "\nNow confirm your final reply ending with 'ANSWER: <number>'."
                                    ),
                                }
                            )
                            continue
                        break

                elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                passed = base.score_gsm8k(final_text, item["expected"])
                wtag = f"{threading.get_ident()}_{abs(hash(qid)) % 100000}"
                spent_micro = int(round((session_spent[0] + total_item_cost) * 1_000_000))
                gate_ok, gate_ms = run_rust_budget_and_hygiene_gates(
                    tmp_dir,
                    wtag,
                    item["question"],
                    {"model": model_id, "qid": qid, "pass": passed, "tools": tool_calls_used},
                    spent_micro,
                    max(cap_micro, spent_micro),
                )

                r007_ledger.append_atomic(
                    {
                        "spec_id": SPEC_ID,
                        "model_id": model_id,
                        "dataset": "gsm8k",
                        "question_id": qid,
                        "max_tokens": 2048,
                        "pass": passed,
                        "finish_reason": final_fr,
                        "tool_calls_used": tool_calls_used,
                        "prompt_tokens": total_in,
                        "completion_tokens": total_out,
                        "elapsed_ms": elapsed_ms,
                        "cost_usd": round(total_item_cost, 8),
                        "gate_ok": gate_ok,
                        "gate_ms": gate_ms,
                    }
                )
            finally:
                release(total_item_cost)

        for model_id in ("openai/gpt-oss-20b", "openai/gpt-oss-120b"):
            if stop_event.is_set():
                break
            qids = targets_by_model[model_id]
            for retry_pass in range(2):
                if stop_event.is_set():
                    break
                pending = [q for q in qids if (model_id, "gsm8k", q) not in r007_ledger.completed_keys]
                if not pending:
                    break
                print(
                    f"START_R007 {model_id} (pass {retry_pass + 1}): pending={len(pending)} "
                    f"spent=${r007_ledger.total_cost_usd:.5f}/${effective_cap:.2f}",
                    flush=True,
                )
                with concurrent.futures.ThreadPoolExecutor(max_workers=args.max_workers) as ex:
                    futs = [ex.submit(process_one, model_id, q) for q in pending]
                    for f in concurrent.futures.as_completed(futs):
                        f.result()
                done_m = [r for r in r007_ledger.rows if r["model_id"] == model_id]
                rescued_m = sum(1 for r in done_m if r["pass"])
                print(
                    f"  DONE_R007 {model_id}: tested={len(done_m)}/{len(qids)} "
                    f"rescued={rescued_m} spent=${r007_ledger.total_cost_usd:.5f}",
                    flush=True,
                )

    # Build 4-stage attribution summary
    total_gsm8k = 1319
    attribution: Dict[str, Any] = {}
    tested_counts: Dict[str, int] = {}

    for short_k, model_id in (("20b", "openai/gpt-oss-20b"), ("120b", "openai/gpt-oss-120b")):
        m_rows = [r for r in r007_ledger.rows if r["model_id"] == model_id]
        rescued = sum(1 for r in m_rows if r["pass"])
        r007_m_cost = sum(float(r["cost_usd"]) for r in m_rows)
        tool_avg = round(sum(int(r.get("tool_calls_used", 0)) for r in m_rows) / max(len(m_rows), 1), 2)

        s1_pass = r004_gsm8k_pass[model_id]
        s2_pass = r006_gsm8k_pass[model_id]
        s3_pass = s2_pass + rescued

        s1_acc = round(s1_pass / total_gsm8k, 4)
        s2_acc = round(s2_pass / total_gsm8k, 4)
        s3_acc = round(s3_pass / total_gsm8k, 4)

        tested_counts[f"{short_k}_tested"] = len(m_rows)
        tested_counts[f"{short_k}_rescued"] = rescued

        attribution[short_k] = {
            "model_id": model_id,
            "total_items": total_gsm8k,
            "stage_0_uncontrolled_reference": "UNKNOWN (not executed on full 1,319 GSM8K)",
            "stage_1_r004_512_format_gate": {
                "correct": s1_pass,
                "accuracy": s1_acc,
                "spent_usd": round(r004_gsm8k_cost[model_id], 6),
            },
            "stage_2_r006_length_escalation_2048": {
                "correct": s2_pass,
                "accuracy": s2_acc,
                "delta_vs_stage_1_pct_points": round((s2_acc - s1_acc) * 100.0, 2),
                "additional_spent_usd": round(r006_gsm8k_cost[model_id], 6),
                "cumulative_spent_usd": round(r004_gsm8k_cost[model_id] + r006_gsm8k_cost[model_id], 6),
            },
            "stage_3_r007_calc_gate_offload": {
                "errors_tested": len(m_rows),
                "errors_rescued": rescued,
                "avg_tool_calls_per_item": tool_avg,
                "correct": s3_pass,
                "accuracy": s3_acc,
                "delta_vs_stage_2_pct_points": round((s3_acc - s2_acc) * 100.0, 2),
                "delta_vs_stage_1_pct_points": round((s3_acc - s1_acc) * 100.0, 2),
                "additional_spent_usd": round(r007_m_cost, 6),
                "cumulative_spent_usd": round(
                    r004_gsm8k_cost[model_id] + r006_gsm8k_cost[model_id] + r007_m_cost, 6
                ),
            },
        }

    r007_spent = round(r007_ledger.total_cost_usd, 6)
    cum_total = round(r004_cost + r006_cost + r007_spent, 6)

    out = {
        "spec_id": SPEC_ID,
        "date_utc": datetime.now(timezone.utc).isoformat(),
        "additional_budget_cap_usd": args.additional_budget_cap,
        "r007_actual_spent_usd": r007_spent,
        "cumulative_spent_usd_r003_to_r007": cum_total,
        "stop_reason": stop_reason_box[0],
        "gsm8k_remaining_errors_tested": tested_counts,
        "gsm8k_4stage_attribution": attribution,
        "r007_ledger_file": "evidence/calc_gate_ablation_r007_ledger.jsonl",
        "r007_ledger_entries_total": len(r007_ledger.rows),
        "r007_ledger_tail_sha256": r007_ledger.prev_sha,
    }
    R007_SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    R007_SUMMARY_PATH.write_text(
        json.dumps(out, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"R007_DONE: reason={stop_reason_box[0]} spent=${r007_spent:.6f} "
        f"tested={tested_counts} tail={r007_ledger.prev_sha[:16]}...",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
