#!/usr/bin/env python3
"""
run_sentry_agent_trace.py — Sentry Agent Tracing Demo for Ingridge Generation OS

Controlled 5-item x 2-mode experiment (max 10 OpenRouter requests, openai/gpt-oss-20b)
comparing:
  - Mode A (baseline_truncated): max_tokens=64 -> reasoning-token truncation (finish_reason=length)
  - Mode B (ingridge_guarded_512): max_tokens=512 + real zero-dependency Rust gates
    (yr-utf8-geom, yr-bandog, yr-calc-gate) + SHA-256 hash-chained audit ledger.

Secrets policy (SAT-02):
  Reads SENTRY_DSN and OPENROUTER_API_KEY exclusively from environment variables.
  Never prints, logs, or writes secrets to any file or Sentry attribute.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import openai
import sentry_sdk
from sentry_sdk.integrations.openai import OpenAIIntegration

# ==============================================================================
# 1. Fixed Experiment Configuration (SAT-01)
# ==============================================================================
SPEC_ID = "YAMRAIL-INGRIDGE-GEN-OS-SENTRY-AGENT-TRACING-R001"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
MODEL_ID = "openai/gpt-oss-20b"
MAX_TOTAL_REQUESTS = 10
BUDGET_CAP_USD = 0.02
MAX_429_RETRIES = 2

# Conservative fallback pricing for openai/gpt-oss-20b on OpenRouter (USD per 1M tokens)
# Used only if OpenRouter response does not include an explicit numeric usage.cost.
FALLBACK_INPUT_USD_PER_M = 0.10
FALLBACK_OUTPUT_USD_PER_M = 0.30

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_EXT = ".exe" if os.name == "nt" else ""
REL_BIN_DIR = REPO_ROOT / "target" / "release"
UTF8_BIN = REL_BIN_DIR / f"yr-utf8-geom{BIN_EXT}"
BANDOG_BIN = REL_BIN_DIR / f"yr-bandog{BIN_EXT}"
CALC_BIN = REL_BIN_DIR / f"yr-calc-gate{BIN_EXT}"

OUT_SUMMARY_JSON = REPO_ROOT / "evidence" / "sentry_trace_summary_r001.json"
OUT_LEDGER_JSONL = REPO_ROOT / "evidence" / "sentry_trace_r001_ledger.jsonl"

# Identical MMLU-Pro idx:0..4 subset from R001/R002/R003
MMLU_PRO_5: List[Tuple[str, str]] = [
    (
        "Which data structure provides O(1) average-time lookup by key?\n"
        "A) Linked List B) Binary Search Tree C) Hash Table D) Min-Heap E) Stack "
        "F) Queue G) Trie H) Skip List I) B-Tree J) Fenwick Tree",
        "C",
    ),
    (
        "What is the derivative of f(x) = x^3 * ln(x) with respect to x (for x > 0)?\n"
        "A) 3x^2 ln(x) B) x^2(3 ln(x) + 1) C) 3x^2 + 1/x D) x^2(3 ln(x) - 1) E) x^3/x "
        "F) 3x ln(x) G) 2x^2 ln(x) + x^2 H) x^2 ln(x) I) 3x^2 / x J) x^2(ln(x) + 3)",
        "B",
    ),
    (
        "In TCP/IP networking, which protocol operates at the Transport Layer (Layer 4) "
        "and provides connectionless datagram delivery?\n"
        "A) HTTP B) TCP C) ICMP D) ARP E) UDP F) BGP G) DNS H) TLS I) Ethernet J) IPv6",
        "E",
    ),
    (
        "What is the determinant of the 2x2 matrix [[4, 7], [2, 6]]?\n"
        "A) 10 B) 14 C) 24 D) 38 E) -10 F) 8 G) 12 H) 20 I) 16 J) 6",
        "A",
    ),
    (
        "In Rust, which trait enables automatic cleanup of resources when a value goes out of scope?\n"
        "A) Clone B) Copy C) Send D) Sync E) Default F) Drop G) Deref H) Display I) Debug J) From",
        "F",
    ),
]


# ==============================================================================
# 2. Helpers: Scoring, Percentile, Ledger, Sentry v2/v3 Compatibility
# ==============================================================================
def score_mmlu_pro(text: str, expected_letter: str) -> bool:
    if not text:
        return False
    m = re.search(r"ANSWER\s*:\s*([A-J])\b", text, re.IGNORECASE)
    if m:
        return m.group(1).upper() == expected_letter.upper()
    m2 = re.search(r"\b([A-J])\b", text.strip())
    if m2:
        return m2.group(1).upper() == expected_letter.upper()
    return False


def pctl(values: List[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(q * len(s))) - 1))
    return round(s[idx], 2)


def set_span_attr(span: Any, key: str, value: Any) -> None:
    if hasattr(span, "set_attribute"):
        span.set_attribute(key, value)
    elif hasattr(span, "set_data"):
        span.set_data(key, value)


def set_conversation_id_compat(conv_id: str) -> None:
    if hasattr(sentry_sdk, "ai") and hasattr(sentry_sdk.ai, "set_conversation_id"):
        sentry_sdk.ai.set_conversation_id(conv_id)
    elif hasattr(sentry_sdk, "set_conversation_id"):
        sentry_sdk.set_conversation_id(conv_id)


def start_new_trace_compat() -> None:
    if hasattr(sentry_sdk, "traces") and hasattr(sentry_sdk.traces, "new_trace"):
        sentry_sdk.traces.new_trace()


def open_span(name: str, op: str, attributes: Optional[Dict[str, Any]] = None) -> Any:
    attrs = dict(attributes or {})
    attrs["sentry.op"] = op
    # Sentry SDK v3 unified start_span(name=..., attributes=...)
    if hasattr(sentry_sdk, "traces") and hasattr(sentry_sdk.traces, "start_span"):
        return sentry_sdk.start_span(name=name, attributes=attrs)
    # Fallback for Sentry SDK v2
    return sentry_sdk.start_span(op=op, description=name)


class Sha256Ledger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.prev_sha = "0" * 64
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self.path.unlink()

    def append(self, record: Dict[str, Any]) -> Tuple[str, float]:
        t0 = time.perf_counter()
        payload = dict(record)
        payload["prev_sha256"] = self.prev_sha
        canon = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        payload["entry_sha256"] = digest
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self.prev_sha = digest
        return digest, round((time.perf_counter() - t0) * 1000.0, 2)


# ==============================================================================
# 3. Deterministic Rust Gate Execution with Sentry Child Spans
# ==============================================================================
def run_traced_ingridge_gates(
    tmp_dir: Path,
    prompt_text: str,
    resp_obj: Dict[str, Any],
    ledger: Sha256Ledger,
    ledger_record: Dict[str, Any],
) -> Tuple[bool, float, str, List[Dict[str, Any]]]:
    pf = tmp_dir / "prompt.txt"
    rf = tmp_dir / "response.json"
    pf.write_text(prompt_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    rf.write_text(json.dumps(resp_obj, ensure_ascii=False), encoding="utf-8", newline="\n")

    gate_specs = [
        ("yr-utf8-geom", [str(UTF8_BIN), "check", str(pf)]),
        ("yr-bandog", [str(BANDOG_BIN), "scan", str(rf)]),
        ("yr-calc-gate", [str(CALC_BIN), "budget", "0", "0", "0"]),
    ]

    total_ms = 0.0
    all_ok = True
    gate_details: List[Dict[str, Any]] = []

    for gate_name, cmd in gate_specs:
        with open_span(
            name=f"execute_tool {gate_name}",
            op="gen_ai.execute_tool",
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": gate_name,
                "ingridge.gate.name": gate_name,
            },
        ) as gspan:
            t0 = time.perf_counter()
            proc = subprocess.run(cmd, capture_output=True, check=False)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            total_ms += elapsed_ms
            if proc.returncode != 0:
                all_ok = False
            set_span_attr(gspan, "ingridge.gate.elapsed_ms", elapsed_ms)
            set_span_attr(gspan, "ingridge.gate.exit_code", proc.returncode)
            gate_details.append(
                {"gate": gate_name, "exit_code": proc.returncode, "elapsed_ms": elapsed_ms}
            )

    with open_span(
        name="execute_tool ingridge-sha256-ledger",
        op="gen_ai.execute_tool",
        attributes={
            "gen_ai.operation.name": "execute_tool",
            "gen_ai.tool.name": "ingridge-sha256-ledger",
            "ingridge.gate.name": "ingridge-sha256-ledger",
        },
    ) as lspan:
        entry_sha, ledger_ms = ledger.append(ledger_record)
        total_ms += ledger_ms
        set_span_attr(lspan, "ingridge.gate.elapsed_ms", ledger_ms)
        set_span_attr(lspan, "ingridge.gate.exit_code", 0)
        set_span_attr(lspan, "ingridge.sha256_ledger_head", entry_sha)

    return all_ok, round(total_ms, 2), entry_sha, gate_details


# ==============================================================================
# 4. OpenRouter Call with Strict Retry & Cost Guard (SAT-01)
# ==============================================================================
def estimate_call_cost_usd(usage: Any) -> float:
    if usage is None:
        return 0.0
    # Check if OpenRouter provided exact cost field in usage extras
    extra_cost = getattr(usage, "cost", None)
    if isinstance(extra_cost, (int, float)) and extra_cost >= 0.0:
        return float(extra_cost)
    if hasattr(usage, "model_extra") and isinstance(usage.model_extra, dict):
        c = usage.model_extra.get("cost")
        if isinstance(c, (int, float)) and c >= 0.0:
            return float(c)
    prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
    completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
    return (
        (prompt_tokens / 1_000_000.0) * FALLBACK_INPUT_USD_PER_M
        + (completion_tokens / 1_000_000.0) * FALLBACK_OUTPUT_USD_PER_M
    )


def call_openrouter(
    client: openai.OpenAI,
    prompt: str,
    max_tokens: int,
) -> Dict[str, Any]:
    for attempt in range(MAX_429_RETRIES + 1):
        t0 = time.perf_counter()
        try:
            resp = client.chat.completions.create(
                model=MODEL_ID,
                messages=[
                    {
                        "role": "system",
                        "content": "You are a concise, accurate assistant. Follow the output format strictly.",
                    },
                    {"role": "user", "content": prompt},
                ],
                temperature=0.0,
                top_p=1.0,
                seed=42,
                max_tokens=max_tokens,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            choice = resp.choices[0]
            content = choice.message.content or ""
            finish_reason = str(choice.finish_reason or "unknown")
            usage = resp.usage
            prompt_tokens = int(getattr(usage, "prompt_tokens", 0) or 0)
            completion_tokens = int(getattr(usage, "completion_tokens", 0) or 0)
            cost_usd = estimate_call_cost_usd(usage)
            return {
                "ok": True,
                "text": content,
                "finish_reason": finish_reason,
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "elapsed_ms": elapsed_ms,
                "cost_usd": cost_usd,
            }
        except openai.RateLimitError:
            if attempt < MAX_429_RETRIES:
                time.sleep(2.0 * (2**attempt))
                continue
            return {"ok": False, "error": "RATE_LIMIT_429_MAX_RETRIES"}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}"}
    return {"ok": False, "error": "UNREACHABLE"}


# ==============================================================================
# 5. Main Controlled Trace Runner
# ==============================================================================
def main() -> int:
    sentry_dsn = os.environ.get("SENTRY_DSN", "").strip()
    openrouter_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not sentry_dsn:
        print("ERROR: SENTRY_DSN is not set in environment.", file=sys.stderr)
        return 2
    if not openrouter_key:
        print("ERROR: OPENROUTER_API_KEY is not set in environment.", file=sys.stderr)
        return 2

    for bin_path in (UTF8_BIN, BANDOG_BIN, CALC_BIN):
        if not bin_path.exists():
            print(f"ERROR: Missing release binary: {bin_path.name}", file=sys.stderr)
            return 3

    init_kwargs: Dict[str, Any] = {
        "dsn": sentry_dsn,
        "traces_sample_rate": 1.0,
        "integrations": [OpenAIIntegration()],
        "release": "ingridge-gen-os@v0.5.1-r005",
        "environment": "sentry-agent-tracing-r001",
    }
    # Explicitly pass send_default_pii=False on Sentry SDK v2; v3 disables PII by default.
    if hasattr(sentry_sdk, "consts") and "send_default_pii" in getattr(
        sentry_sdk.consts, "DEFAULT_OPTIONS", {}
    ):
        init_kwargs["send_default_pii"] = False

    sentry_sdk.init(**init_kwargs)

    client = openai.OpenAI(
        base_url=OPENROUTER_BASE_URL,
        api_key=openrouter_key,
        default_headers={
            "HTTP-Referer": "https://github.com/Yamrail/ingridge-gen-os",
            "X-Title": "Ingridge Generation OS - Sentry Agent Tracing Demo",
        },
    )

    ledger = Sha256Ledger(OUT_LEDGER_JSONL)
    request_count = 0
    cumulative_cost_usd = 0.0
    traces_emitted = 0

    modes = [
        {
            "name": "mode_a_baseline_truncated",
            "conversation_id": "ingridge-r001-mode-a-baseline-max64",
            "max_tokens": 64,
            "run_gates": False,
        },
        {
            "name": "mode_b_ingridge_guarded_512",
            "conversation_id": "ingridge-r001-mode-b-ingridge-max512",
            "max_tokens": 512,
            "run_gates": True,
        },
    ]

    results_by_mode: Dict[str, List[Dict[str, Any]]] = {
        "mode_a_baseline_truncated": [],
        "mode_b_ingridge_guarded_512": [],
    }
    stopped_early_reason: Optional[str] = None

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for mode in modes:
            if stopped_early_reason:
                break
            mode_name = str(mode["name"])
            conv_id = str(mode["conversation_id"])
            max_tokens = int(mode["max_tokens"])
            run_gates = bool(mode["run_gates"])

            for idx, (question, expected) in enumerate(MMLU_PRO_5):
                if request_count >= MAX_TOTAL_REQUESTS:
                    stopped_early_reason = "MAX_TOTAL_REQUESTS_REACHED"
                    break
                if cumulative_cost_usd >= BUDGET_CAP_USD:
                    stopped_early_reason = "BUDGET_CAP_USD_REACHED"
                    break

                prompt = (
                    "Choose the single best option (A through J). "
                    f"Reply with ONLY 'ANSWER: <LETTER>'.\n\n{question}"
                )

                with sentry_sdk.isolation_scope():
                    start_new_trace_compat()
                    set_conversation_id_compat(conv_id)
                    sentry_sdk.set_tag("ingridge.mode", mode_name)
                    sentry_sdk.set_tag("ingridge.max_tokens", str(max_tokens))

                    with open_span(
                        name="invoke_agent ingridge-deterministic-harness",
                        op="gen_ai.invoke_agent",
                        attributes={
                            "gen_ai.operation.name": "invoke_agent",
                            "gen_ai.agent.name": "ingridge-deterministic-harness",
                            "gen_ai.conversation.id": conv_id,
                            "ingridge.mode": mode_name,
                            "ingridge.benchmark": "mmlu_pro_5",
                            "ingridge.item_idx": idx,
                            "ingridge.max_tokens": max_tokens,
                        },
                    ) as root_span:
                        with open_span(
                            name=f"chat {MODEL_ID}",
                            op="gen_ai.chat",
                            attributes={
                                "gen_ai.operation.name": "chat",
                                "gen_ai.provider.name": "openrouter",
                                "gen_ai.request.model": MODEL_ID,
                                "gen_ai.request.max_tokens": max_tokens,
                                "gen_ai.request.temperature": 0.0,
                                "gen_ai.request.seed": 42,
                                "gen_ai.conversation.id": conv_id,
                            },
                        ) as llm_span:
                            request_count += 1
                            res = call_openrouter(client, prompt, max_tokens)
                            if not res.get("ok"):
                                set_span_attr(llm_span, "ingridge.error", str(res.get("error")))
                                stopped_early_reason = str(res.get("error"))
                                break

                            finish_reason = str(res["finish_reason"])
                            prompt_tokens = int(res["prompt_tokens"])
                            completion_tokens = int(res["completion_tokens"])
                            cost_usd = float(res["cost_usd"])
                            cumulative_cost_usd += cost_usd
                            passed = score_mmlu_pro(str(res["text"]), expected)
                            truncated = finish_reason == "length"

                            set_span_attr(llm_span, "gen_ai.response.finish_reasons", finish_reason)
                            set_span_attr(llm_span, "gen_ai.usage.input_tokens", prompt_tokens)
                            set_span_attr(llm_span, "gen_ai.usage.output_tokens", completion_tokens)
                            set_span_attr(llm_span, "ingridge.answer_correct", passed)
                            set_span_attr(llm_span, "ingridge.reasoning_truncated", truncated)

                            if truncated:
                                sentry_sdk.set_tag("reasoning_truncated", "true")
                                set_span_attr(
                                    llm_span,
                                    "ingridge.warning",
                                    "Reasoning token truncation detected (finish_reason=length)",
                                )
                                set_span_attr(root_span, "ingridge.reasoning_truncated", True)
                            else:
                                sentry_sdk.set_tag("reasoning_truncated", "false")
                                set_span_attr(root_span, "ingridge.reasoning_truncated", False)

                        gate_ok: Optional[bool] = None
                        gate_ms: Optional[float] = None
                        ledger_head: Optional[str] = None
                        if run_gates:
                            gate_ok, gate_ms, ledger_head, _ = run_traced_ingridge_gates(
                                tmp_dir=tmp_dir,
                                prompt_text=prompt,
                                resp_obj={
                                    "mode": mode_name,
                                    "idx": idx,
                                    "pass": passed,
                                    "finish_reason": finish_reason,
                                },
                                ledger=ledger,
                                ledger_record={
                                    "spec_id": SPEC_ID,
                                    "mode": mode_name,
                                    "model_id": MODEL_ID,
                                    "idx": idx,
                                    "expected": expected,
                                    "pass": passed,
                                    "finish_reason": finish_reason,
                                    "prompt_tokens": prompt_tokens,
                                    "completion_tokens": completion_tokens,
                                },
                            )
                            set_span_attr(root_span, "ingridge.gates_passed", gate_ok)
                            set_span_attr(root_span, "ingridge.gate_overhead_ms", gate_ms)
                            set_span_attr(root_span, "ingridge.sha256_ledger_head", ledger_head)

                        set_span_attr(root_span, "ingridge.answer_correct", passed)
                        traces_emitted += 1

                item_rec = {
                    "idx": idx,
                    "expected": expected,
                    "pass": passed,
                    "finish_reason": finish_reason,
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "elapsed_ms": res["elapsed_ms"],
                    "cost_usd": round(cost_usd, 8),
                    "gate_ok": gate_ok,
                    "gate_ms": gate_ms,
                    "sha256_ledger_head": ledger_head,
                }
                results_by_mode[mode_name].append(item_rec)
                print(
                    f"[{mode_name}] idx={idx} pass={passed} fr={finish_reason} "
                    f"in={prompt_tokens} out={completion_tokens} gate_ms={gate_ms}",
                    flush=True,
                )

    sentry_sdk.flush(timeout=10.0)

    mode_a_rows = results_by_mode["mode_a_baseline_truncated"]
    mode_b_rows = results_by_mode["mode_b_ingridge_guarded_512"]

    mode_a_summary = {
        "conversation_id": "ingridge-r001-mode-a-baseline-max64",
        "max_tokens": 64,
        "completed": len(mode_a_rows),
        "correct": sum(1 for r in mode_a_rows if r["pass"]),
        "finish_reason_length_count": sum(1 for r in mode_a_rows if r["finish_reason"] == "length"),
        "finish_reason_stop_count": sum(1 for r in mode_a_rows if r["finish_reason"] == "stop"),
        "avg_completion_tokens": round(
            sum(r["completion_tokens"] for r in mode_a_rows) / max(len(mode_a_rows), 1), 2
        ),
    }

    b_gate_ms = [float(r["gate_ms"]) for r in mode_b_rows if r["gate_ms"] is not None]
    mode_b_summary = {
        "conversation_id": "ingridge-r001-mode-b-ingridge-max512",
        "max_tokens": 512,
        "completed": len(mode_b_rows),
        "correct": sum(1 for r in mode_b_rows if r["pass"]),
        "finish_reason_stop_count": sum(1 for r in mode_b_rows if r["finish_reason"] == "stop"),
        "finish_reason_length_count": sum(1 for r in mode_b_rows if r["finish_reason"] == "length"),
        "avg_completion_tokens": round(
            sum(r["completion_tokens"] for r in mode_b_rows) / max(len(mode_b_rows), 1), 2
        ),
        "gate_overhead_ms_p50": pctl(b_gate_ms, 0.50),
        "gate_overhead_ms_p95": pctl(b_gate_ms, 0.95),
        "all_gates_passed": all(bool(r["gate_ok"]) for r in mode_b_rows) and len(mode_b_rows) > 0,
        "ledger_file": "evidence/sentry_trace_r001_ledger.jsonl",
        "ledger_tail_sha256": ledger.prev_sha,
    }

    summary_doc = {
        "spec_id": SPEC_ID,
        "date_utc": datetime.now(timezone.utc).isoformat(),
        "model_id": MODEL_ID,
        "provider": "openrouter",
        "sentry_sdk_version": sentry_sdk.VERSION,
        "openai_sdk_version": openai.__version__,
        "requests_executed": request_count,
        "traces_flushed": traces_emitted,
        "estimated_cost_usd": round(cumulative_cost_usd, 6),
        "budget_cap_usd": BUDGET_CAP_USD,
        "stopped_early_reason": stopped_early_reason,
        "mode_a_truncated_summary": mode_a_summary,
        "mode_b_ingridge_512_summary": mode_b_summary,
        "items": results_by_mode,
    }

    OUT_SUMMARY_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_SUMMARY_JSON.write_text(
        json.dumps(summary_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    print(
        f"DONE: traces_flushed={traces_emitted} requests={request_count} "
        f"est_cost_usd={summary_doc['estimated_cost_usd']} stopped_early={stopped_early_reason}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
