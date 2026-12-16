#!/usr/bin/env python3
"""
run_sentry_full_trace_r009.py — Full Sentry Agent Tracing Sweep & R006 Remaining 502 Closure

Executes 4 buckets in strict priority order under a hard $0.35 budget cap (or HTTP 402 graceful stop),
with full Sentry AI Agent Tracing spans (gen_ai.invoke_agent, gen_ai.chat, gen_ai.execute_tool,
ingridge.deterministic_gate):
  1) mmlu_pro_120b_remaining_502 (closes the 502 unescalated R006 items, max_tokens=2048)
  2) gsm8k_calc_113 (60 20b + 53 120b with yr_calc_gate_eval tool calls, max_tokens=2048)
  3) humaneval_120b_164 (adaptive 512 -> 2048 two-stage routing)
  4) humaneval_20b_164 (adaptive 512 -> 2048 two-stage routing)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import openai
import sentry_sdk

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_calc_gate_ablation_r007 as calc7  # noqa: E402
import run_full_benchmark_sweep as base  # noqa: E402

SPEC_ID = "YAMRAIL-INGRIDGE-GEN-OS-SENTRY-FULL-TRACE-R009"
REPO_ROOT = base.REPO_ROOT
R004_LEDGER_PATH = REPO_ROOT / "evidence" / "full_sweep_r003_ledger.jsonl"
R006_LEDGER_PATH = REPO_ROOT / "evidence" / "length_escalation_r006_ledger.jsonl"
R007_LEDGER_PATH = REPO_ROOT / "evidence" / "calc_gate_ablation_r007_ledger.jsonl"
R009_LEDGER_PATH = REPO_ROOT / "evidence" / "sentry_full_trace_r009_ledger.jsonl"
R009_SUMMARY_PATH = REPO_ROOT / "evidence" / "sentry_full_trace_r009_summary.json"


def set_span_attr(span: Any, key: str, value: Any) -> None:
    if hasattr(span, "set_attribute"):
        span.set_attribute(key, value)
    elif hasattr(span, "set_data"):
        span.set_data(key, value)


def set_conv_compat(conv_id: str) -> None:
    if hasattr(sentry_sdk, "ai") and hasattr(sentry_sdk.ai, "set_conversation_id"):
        sentry_sdk.ai.set_conversation_id(conv_id)
    elif hasattr(sentry_sdk, "set_conversation_id"):
        sentry_sdk.set_conversation_id(conv_id)


def new_trace_compat() -> None:
    if hasattr(sentry_sdk, "traces") and hasattr(sentry_sdk.traces, "new_trace"):
        sentry_sdk.traces.new_trace()


def open_span(name: str, op: str, attributes: Optional[Dict[str, Any]] = None) -> Any:
    attrs = dict(attributes or {})
    attrs["sentry.op"] = op
    if hasattr(sentry_sdk, "traces") and hasattr(sentry_sdk.traces, "start_span"):
        return sentry_sdk.start_span(name=name, attributes=attrs)
    return sentry_sdk.start_span(op=op, description=name)


class R009Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.prev_sha = "0" * 64
        self.completed_keys: Set[Tuple[str, str, str, str]] = set()
        self.rows: List[Dict[str, Any]] = []
        self.total_cost_usd = 0.0
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                obj = json.loads(line)
                if obj.get("prev_sha256") != self.prev_sha:
                    raise RuntimeError("R009 ledger chain integrity error!")
                self.prev_sha = str(obj["entry_sha256"])
                self.completed_keys.add(
                    (str(obj["bucket"]), str(obj["model_id"]), str(obj["dataset"]), str(obj["question_id"]))
                )
                self.rows.append(obj)
                self.total_cost_usd += float(obj.get("cost_usd", 0.0))

    def append_atomic(self, record: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            payload = dict(record)
            payload["prev_sha256"] = self.prev_sha
            canon = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            h = hashlib.sha256(canon.encode("utf-8")).hexdigest()
            payload["entry_sha256"] = h
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(payload, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self.prev_sha = h
            self.completed_keys.add(
                (str(payload["bucket"]), str(payload["model_id"]), str(payload["dataset"]), str(payload["question_id"]))
            )
            self.rows.append(payload)
            self.total_cost_usd += float(payload.get("cost_usd", 0.0))
            return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="R009 Full Sentry Agent Tracing Sweep")
    parser.add_argument("--additional-budget-cap", type=float, default=0.35, help="Hard USD cap (default: 0.35)")
    parser.add_argument("--max-workers", type=int, default=12, help="Concurrent workers (default: 12)")
    parser.add_argument(
        "--cache-dir",
        type=str,
        default=os.environ.get("INGRIDGE_DATASET_CACHE", str(Path(tempfile.gettempdir()) / "ingridge_datasets_cache")),
    )
    args = parser.parse_args()

    sentry_dsn = os.environ.get("SENTRY_DSN", "").strip()
    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not sentry_dsn or not api_key:
        print("ERROR: SENTRY_DSN and OPENROUTER_API_KEY must be set.", file=sys.stderr)
        return 2

    init_kwargs: Dict[str, Any] = {
        "dsn": sentry_dsn,
        "traces_sample_rate": 1.0,
        "release": "ingridge-gen-os@v0.9.0-r009",
        "environment": "sentry-full-trace-r009",
    }
    if hasattr(sentry_sdk, "consts") and "send_default_pii" in getattr(sentry_sdk.consts, "DEFAULT_OPTIONS", {}):
        init_kwargs["send_default_pii"] = False
    sentry_sdk.init(**init_kwargs)

    # Load prior verified ledgers
    r004_rows, _, r004_cost = calc7.load_jsonl_verified(R004_LEDGER_PATH)
    r006_rows, _, r006_cost = calc7.load_jsonl_verified(R006_LEDGER_PATH)
    r007_rows, _, r007_cost = calc7.load_jsonl_verified(R007_LEDGER_PATH)

    r006_120b_done = {
        str(r["question_id"])
        for r in r006_rows
        if r["model_id"] == "openai/gpt-oss-120b" and r["dataset"] == "mmlu_pro"
    }
    mmlu_120b_remaining_502 = [
        str(r["question_id"])
        for r in r004_rows
        if r["model_id"] == "openai/gpt-oss-120b"
        and r["dataset"] == "mmlu_pro"
        and r["finish_reason"] == "length"
        and str(r["question_id"]) not in r006_120b_done
    ]
    gsm8k_calc_113 = [(str(r["model_id"]), str(r["question_id"])) for r in r007_rows]

    datasets = base.load_all_datasets(Path(args.cache_dir))
    item_lookup = {d: {it["question_id"]: it for it in items} for d, items in datasets.items()}
    humaneval_qids = [it["question_id"] for it in datasets["humaneval"]]

    print(
        f"BUCKETS_PREPARED: mmlu_120b_rem={len(mmlu_120b_remaining_502)} "
        f"gsm8k_calc={len(gsm8k_calc_113)} he_120b={len(humaneval_qids)} he_20b={len(humaneval_qids)}",
        flush=True,
    )

    ledger = R009Ledger(R009_LEDGER_PATH)
    initial_spent = ledger.total_cost_usd
    effective_cap = initial_spent + args.additional_budget_cap

    client = openai.OpenAI(
        base_url=base.OPENROUTER_BASE_URL,
        api_key=api_key,
        timeout=90.0,
        default_headers={
            "HTTP-Referer": "https://github.com/Yamrail/ingridge-gen-os",
            "X-Title": "Ingridge Generation OS - R009 Sentry Full Trace",
        },
    )

    lock = threading.Lock()
    stop_event = threading.Event()
    stop_reason_box = ["COMPLETED_ALL_4_BUCKETS"]
    in_flight = [0]
    session_spent = [initial_spent]
    per_call_reserve = 0.0009

    sentry_counts = {
        "transactions": sum(1 for _ in ledger.rows),
        "llm_spans": sum(int(r.get("llm_spans", 1)) for r in ledger.rows),
        "tool_spans": sum(int(r.get("tool_spans", 0)) for r in ledger.rows),
    }

    def try_acquire() -> bool:
        while True:
            if stop_event.is_set():
                return False
            with lock:
                if stop_event.is_set():
                    return False
                if session_spent[0] >= effective_cap:
                    stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                    stop_event.set()
                    return False
                if session_spent[0] + (in_flight[0] + 1) * per_call_reserve <= effective_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0 and session_spent[0] + 0.00015 < effective_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0:
                    stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                    stop_event.set()
                    return False
            time.sleep(0.1)

    def release(cost: float) -> None:
        with lock:
            in_flight[0] = max(0, in_flight[0] - 1)
            session_spent[0] += cost
            if session_spent[0] >= effective_cap:
                stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                stop_event.set()

    def call_llm_traced(
        model_id: str,
        messages: List[Dict[str, Any]],
        max_tokens: int,
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Dict[str, Any]]:
        for attempt in range(4):
            if stop_event.is_set():
                return None
            with open_span(
                name=f"chat {model_id}",
                op="gen_ai.chat",
                attributes={
                    "gen_ai.operation.name": "chat",
                    "gen_ai.provider.name": "openrouter",
                    "gen_ai.request.model": model_id,
                    "ingridge.max_tokens": max_tokens,
                },
            ) as cspan:
                try:
                    kwargs: Dict[str, Any] = {
                        "model": model_id,
                        "messages": messages,
                        "temperature": 0.0,
                        "top_p": 1.0,
                        "seed": 42,
                        "max_tokens": max_tokens,
                    }
                    if tools is not None:
                        kwargs["tools"] = tools
                        kwargs["tool_choice"] = "auto"
                    resp = client.chat.completions.create(**kwargs)
                    choice = resp.choices[0]
                    msg = choice.message
                    fr = str(choice.finish_reason or "unknown")
                    usage = resp.usage
                    in_toks = int(getattr(usage, "prompt_tokens", 0) or 0)
                    out_toks = int(getattr(usage, "completion_tokens", 0) or 0)
                    cost = base.extract_cost_usd(model_id, usage)
                    set_span_attr(cspan, "gen_ai.usage.input_tokens", in_toks)
                    set_span_attr(cspan, "gen_ai.usage.output_tokens", out_toks)
                    set_span_attr(cspan, "ingridge.finish_reason", fr)
                    with lock:
                        sentry_counts["llm_spans"] += 1
                    return {
                        "msg": msg,
                        "text": msg.content or "",
                        "finish_reason": fr,
                        "in_toks": in_toks,
                        "out_toks": out_toks,
                        "cost": cost,
                    }
                except openai.APIStatusError as e:
                    set_span_attr(cspan, "ingridge.error", f"HTTP_{e.status_code}")
                    if e.status_code == 402:
                        with lock:
                            stop_reason_box[0] = "OPENROUTER_HTTP_402_INSUFFICIENT_CREDITS"
                            stop_event.set()
                        return None
                    if e.status_code in (429, 500, 502, 503, 504) and attempt < 3:
                        time.sleep(min(2.0 * (2**attempt), 16.0))
                        continue
                    return None
                except Exception as exc:
                    set_span_attr(cspan, "ingridge.error", type(exc).__name__)
                    if attempt < 2:
                        time.sleep(2.0)
                        continue
                    return None
        return None

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        def run_item(bucket: str, model_id: str, dataset: str, qid: str) -> None:
            if (bucket, model_id, dataset, qid) in ledger.completed_keys:
                return
            if not try_acquire():
                return

            item = item_lookup[dataset][qid]
            item_cost = 0.0
            total_in = 0
            total_out = 0
            llm_spans_here = 0
            tool_spans_here = 0
            t0 = time.perf_counter()

            try:
                with sentry_sdk.isolation_scope():
                    new_trace_compat()
                    conv_id = f"ingridge-r009-{bucket}"
                    set_conv_compat(conv_id)
                    sentry_sdk.set_tag("ingridge.bucket", bucket)
                    sentry_sdk.set_tag("ingridge.model", model_id)

                    with open_span(
                        name="invoke_agent ingridge-deterministic-harness",
                        op="gen_ai.invoke_agent",
                        attributes={
                            "gen_ai.operation.name": "invoke_agent",
                            "gen_ai.agent.name": "ingridge-deterministic-harness",
                            "gen_ai.conversation.id": conv_id,
                            "ingridge.bucket": bucket,
                            "ingridge.model": model_id,
                            "ingridge.dataset": dataset,
                            "ingridge.question_id": qid,
                        },
                    ) as root_span:
                        final_text = ""
                        final_fr = "unknown"
                        final_max_tokens = 2048
                        routing_decision = "RESOLVED"

                        if bucket == "mmlu_pro_120b_remaining_502":
                            sys_p, usr_p = base.build_prompt("mmlu_pro", item)
                            res = call_llm_traced(
                                model_id,
                                [{"role": "system", "content": sys_p}, {"role": "user", "content": usr_p}],
                                max_tokens=2048,
                            )
                            if res is None:
                                return
                            llm_spans_here += 1
                            item_cost += res["cost"]
                            total_in += res["in_toks"]
                            total_out += res["out_toks"]
                            final_text = res["text"]
                            final_fr = res["finish_reason"]
                            routing_decision = (
                                "ESCALATE_TO_FRONTIER_OR_RAG" if final_fr == "length" else "RESOLVED_AT_2048"
                            )

                        elif bucket == "gsm8k_calc_113":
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
                            for r_idx in range(4):
                                res = call_llm_traced(model_id, messages, max_tokens=2048, tools=calc7.CALC_TOOL_SCHEMA)
                                if res is None:
                                    return
                                llm_spans_here += 1
                                item_cost += res["cost"]
                                total_in += res["in_toks"]
                                total_out += res["out_toks"]
                                final_fr = res["finish_reason"]
                                msg = res["msg"]
                                tcalls = getattr(msg, "tool_calls", None) or []
                                if tcalls and r_idx < 3:
                                    messages.append(
                                        {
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
                                    )
                                    for tc in tcalls:
                                        with open_span(
                                            name="execute_tool yr_calc_gate_eval",
                                            op="gen_ai.execute_tool",
                                            attributes={
                                                "gen_ai.operation.name": "execute_tool",
                                                "gen_ai.tool.name": "yr_calc_gate_eval",
                                            },
                                        ) as tspan:
                                            expr = ""
                                            try:
                                                expr = str(json.loads(tc.function.arguments or "{}").get("expression", ""))
                                            except Exception:
                                                expr = ""
                                            cres = calc7.deterministic_calc_eval(expr)
                                            set_span_attr(tspan, "ingridge.tool_status", "OK" if cres.get("ok") else "REJECT")
                                            tool_spans_here += 1
                                            with lock:
                                                sentry_counts["tool_spans"] += 1
                                        messages.append(
                                            {
                                                "role": "tool",
                                                "tool_call_id": tc.id,
                                                "content": json.dumps(cres, ensure_ascii=False),
                                            }
                                        )
                                    continue
                                final_text = res["text"]
                                break
                            routing_decision = "CALC_GATE_OFFLOAD_2048"

                        else:
                            # HumanEval adaptive 512 -> 2048 two-stage routing
                            sys_p, usr_p = base.build_prompt("humaneval", item)
                            msgs = [{"role": "system", "content": sys_p}, {"role": "user", "content": usr_p}]
                            res1 = call_llm_traced(model_id, msgs, max_tokens=512)
                            if res1 is None:
                                return
                            llm_spans_here += 1
                            item_cost += res1["cost"]
                            total_in += res1["in_toks"]
                            total_out += res1["out_toks"]
                            final_text = res1["text"]
                            final_fr = res1["finish_reason"]
                            final_max_tokens = 512
                            routing_decision = "RESOLVED_AT_512"

                            if final_fr == "length" and not stop_event.is_set():
                                res2 = call_llm_traced(model_id, msgs, max_tokens=2048)
                                if res2 is not None:
                                    llm_spans_here += 1
                                    item_cost += res2["cost"]
                                    total_in += res2["in_toks"]
                                    total_out += res2["out_toks"]
                                    final_text = res2["text"]
                                    final_fr = res2["finish_reason"]
                                    final_max_tokens = 2048
                                    routing_decision = (
                                        "ESCALATE_TO_FRONTIER_OR_RAG"
                                        if final_fr == "length"
                                        else "ADAPTIVE_ESCALATED_512_TO_2048"
                                    )

                        passed = base.evaluate_response(dataset, item, final_text)
                        wtag = f"{threading.get_ident()}_{abs(hash(qid)) % 100000}"
                        prompt_for_gate = item.get("prompt") or item.get("question") or ""

                        with open_span(
                            name="ingridge.deterministic_gate",
                            op="ingridge.deterministic_gate",
                            attributes={"ingridge.bucket": bucket, "ingridge.model": model_id},
                        ) as gspan:
                            gate_ok, gate_ms = base.run_rust_gates(
                                tmp_dir,
                                wtag,
                                prompt_for_gate,
                                {
                                    "bucket": bucket,
                                    "model": model_id,
                                    "qid": qid,
                                    "pass": passed,
                                    "fr": final_fr,
                                    "routing": routing_decision,
                                },
                            )
                            set_span_attr(gspan, "ingridge.gate_ok", gate_ok)
                            set_span_attr(gspan, "ingridge.gate_ms", gate_ms)

                        sentry_sdk.set_tag("ingridge.routing_decision", routing_decision)
                        set_span_attr(root_span, "ingridge.routing_decision", routing_decision)
                        set_span_attr(root_span, "ingridge.answer_correct", passed)
                        set_span_attr(root_span, "ingridge.finish_reason", final_fr)

                        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        entry = ledger.append_atomic(
                            {
                                "spec_id": SPEC_ID,
                                "bucket": bucket,
                                "model_id": model_id,
                                "dataset": dataset,
                                "question_id": qid,
                                "max_tokens": final_max_tokens,
                                "routing_decision": routing_decision,
                                "pass": passed,
                                "finish_reason": final_fr,
                                "llm_spans": llm_spans_here,
                                "tool_spans": tool_spans_here,
                                "prompt_tokens": total_in,
                                "completion_tokens": total_out,
                                "elapsed_ms": elapsed_ms,
                                "cost_usd": round(item_cost, 8),
                                "gate_ok": gate_ok,
                                "gate_ms": gate_ms,
                            }
                        )
                        set_span_attr(root_span, "ingridge.sha256_ledger_head", entry["entry_sha256"])
                        with lock:
                            sentry_counts["transactions"] += 1
            finally:
                release(item_cost)

        bucket_plan: List[Tuple[str, List[Tuple[str, str, str]]]] = [
            ("mmlu_pro_120b_remaining_502", [("openai/gpt-oss-120b", "mmlu_pro", q) for q in mmlu_120b_remaining_502]),
            ("gsm8k_calc_113", [(m, "gsm8k", q) for m, q in gsm8k_calc_113]),
            ("humaneval_120b_164", [("openai/gpt-oss-120b", "humaneval", q) for q in humaneval_qids]),
            ("humaneval_20b_164", [("openai/gpt-oss-20b", "humaneval", q) for q in humaneval_qids]),
        ]

        for bname, items_list in bucket_plan:
            if stop_event.is_set():
                break
            pending = [t for t in items_list if (bname, t[0], t[1], t[2]) not in ledger.completed_keys]
            print(
                f"START_BUCKET {bname}: total={len(items_list)} pending={len(pending)} "
                f"r009_spent=${ledger.total_cost_usd:.5f}/${effective_cap:.2f}",
                flush=True,
            )
            chunk_size = 80
            for start_i in range(0, len(pending), chunk_size):
                if stop_event.is_set():
                    break
                chunk = pending[start_i : start_i + chunk_size]
                with concurrent.futures.ThreadPoolExecutor(max_workers=args.max_workers) as ex:
                    futs = [ex.submit(run_item, bname, m, d, q) for m, d, q in chunk]
                    for f in concurrent.futures.as_completed(futs):
                        f.result()
                done_b = [r for r in ledger.rows if r["bucket"] == bname]
                pass_b = sum(1 for r in done_b if r["pass"])
                print(
                    f"  PROGRESS {bname}: {len(done_b)}/{len(items_list)} "
                    f"(pass={pass_b}, r009_spent=${ledger.total_cost_usd:.5f}, tx={sentry_counts['transactions']})",
                    flush=True,
                )
            sentry_sdk.flush(timeout=10.0)

    sentry_sdk.flush(timeout=15.0)

    # Compute final 120b_mmlu_pro combined accuracy across ALL 2,714 length escalations (R004 + R006 + R009 Bucket 1)
    r006_by_key = {(r["model_id"], r["dataset"], r["question_id"]): r for r in r006_rows}
    r009_b1_by_qid = {
        str(r["question_id"]): r for r in ledger.rows if r["bucket"] == "mmlu_pro_120b_remaining_502"
    }
    mmlu_120b_r004 = [r for r in r004_rows if r["model_id"] == "openai/gpt-oss-120b" and r["dataset"] == "mmlu_pro"]
    comb_120b_pass = 0
    comb_120b_stop = 0
    comb_120b_len = 0
    for r in mmlu_120b_r004:
        qid = str(r["question_id"])
        chosen = r009_b1_by_qid.get(qid) or r006_by_key.get(("openai/gpt-oss-120b", "mmlu_pro", qid)) or r
        if chosen["pass"]:
            comb_120b_pass += 1
        if chosen["finish_reason"] == "stop":
            comb_120b_stop += 1
        elif chosen["finish_reason"] == "length":
            comb_120b_len += 1

    bucket_completion: Dict[str, Any] = {}
    for bname, target_n in (
        ("mmlu_pro_120b_remaining_502", len(mmlu_120b_remaining_502)),
        ("gsm8k_calc_113", len(gsm8k_calc_113)),
        ("humaneval_120b_164", len(humaneval_qids)),
        ("humaneval_20b_164", len(humaneval_qids)),
    ):
        brows = [r for r in ledger.rows if r["bucket"] == bname]
        bpass = sum(1 for r in brows if r["pass"])
        besc = sum(1 for r in brows if r.get("routing_decision") == "ESCALATE_TO_FRONTIER_OR_RAG")
        bucket_completion[bname] = {
            "completed": len(brows),
            "target": target_n,
            "correct": bpass,
            "accuracy": round(bpass / len(brows), 4) if brows else None,
            "escalate_to_frontier_or_rag_count": besc,
            "spent_usd": round(sum(float(r["cost_usd"]) for r in brows), 6),
        }

    r009_spent = round(ledger.total_cost_usd, 6)
    cum_spent = round(r004_cost + r006_cost + r007_cost + r009_spent, 6)

    summary = {
        "spec_id": SPEC_ID,
        "date_utc": datetime.now(timezone.utc).isoformat(),
        "additional_budget_cap_usd": args.additional_budget_cap,
        "r009_actual_spent_usd": r009_spent,
        "cumulative_spent_usd_r003_to_r009": cum_spent,
        "stop_reason": stop_reason_box[0],
        "sentry_transactions_sent_total": sentry_counts["transactions"],
        "sentry_llm_spans_sent_total": sentry_counts["llm_spans"],
        "sentry_tool_spans_sent_total": sentry_counts["tool_spans"],
        "bucket_completion": bucket_completion,
        "mmlu_pro_120b_final_adaptive_accuracy_all_2714": {
            "total_items": len(mmlu_120b_r004),
            "escalated_completed_r006_plus_r009": len(r006_120b_done) + len(r009_b1_by_qid),
            "escalated_target_total": 2714,
            "final_correct": comb_120b_pass,
            "final_accuracy": round(comb_120b_pass / max(len(mmlu_120b_r004), 1), 4),
            "final_stop_count": comb_120b_stop,
            "final_remaining_length_count": comb_120b_len,
        },
        "r009_ledger_file": "evidence/sentry_full_trace_r009_ledger.jsonl",
        "r009_ledger_entries_total": len(ledger.rows),
        "r009_ledger_tail_sha256": ledger.prev_sha,
    }
    R009_SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    R009_SUMMARY_PATH.write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"R009_DONE: reason={stop_reason_box[0]} spent=${r009_spent:.6f} "
        f"tx={sentry_counts['transactions']} llm={sentry_counts['llm_spans']} tool={sentry_counts['tool_spans']} "
        f"mmlu120b_final_acc={summary['mmlu_pro_120b_final_adaptive_accuracy_all_2714']['final_accuracy']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
