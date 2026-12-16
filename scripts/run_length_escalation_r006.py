#!/usr/bin/env python3
"""
run_length_escalation_r006.py — Deterministic 2-Stage Adaptive Routing (512 -> 2048 Escalation)

Extracts ONLY `finish_reason == "length"` items from the R004 27,030-item ledger,
re-runs them with `max_tokens=2048` + real zero-dependency Rust gates (yr-utf8-geom,
yr-bandog, yr-calc-gate), appends atomically with SHA-256 chaining + fsync to
`evidence/length_escalation_r006_ledger.jsonl`, and computes combined 512 vs 512->2048
adaptive routing metrics into `evidence/escalation_combined_r006.json`.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import openai

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_full_benchmark_sweep as base  # noqa: E402

SPEC_ID = "YAMRAIL-INGRIDGE-GEN-OS-LENGTH-ESCALATION-R006"
REPO_ROOT = base.REPO_ROOT
R004_LEDGER_PATH = REPO_ROOT / "evidence" / "full_sweep_r003_ledger.jsonl"
R006_LEDGER_PATH = REPO_ROOT / "evidence" / "length_escalation_r006_ledger.jsonl"
COMBINED_JSON_PATH = REPO_ROOT / "evidence" / "escalation_combined_r006.json"

ESCALATION_ORDER: List[Tuple[str, str, str]] = [
    ("20b_humaneval", "openai/gpt-oss-20b", "humaneval"),
    ("120b_humaneval", "openai/gpt-oss-120b", "humaneval"),
    ("20b_gsm8k", "openai/gpt-oss-20b", "gsm8k"),
    ("120b_gsm8k", "openai/gpt-oss-120b", "gsm8k"),
    ("20b_mmlu_pro", "openai/gpt-oss-20b", "mmlu_pro"),
    ("120b_mmlu_pro", "openai/gpt-oss-120b", "mmlu_pro"),
]


def load_r004_ledger(path: Path) -> Tuple[List[Dict[str, Any]], str, float]:
    rows: List[Dict[str, Any]] = []
    prev_sha = "0" * 64
    total_cost = 0.0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if obj.get("prev_sha256") != prev_sha:
            raise RuntimeError("R004 ledger SHA-256 chain integrity error!")
        prev_sha = str(obj["entry_sha256"])
        total_cost += float(obj.get("cost_usd", 0.0))
        rows.append(obj)
    return rows, prev_sha, total_cost


def main() -> int:
    parser = argparse.ArgumentParser(description="R006 512->2048 Deterministic Length Escalation Sweep")
    parser.add_argument("--additional-budget-cap", type=float, default=1.80, help="Hard USD cap for R006 (default: 1.80)")
    parser.add_argument("--max-workers", type=int, default=24, help="Concurrent OpenRouter workers (default: 24)")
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

    for b in (base.UTF8_BIN, base.BANDOG_BIN, base.CALC_BIN):
        if not b.exists():
            print(f"ERROR: Missing release binary {b.name}", file=sys.stderr)
            return 3

    r004_rows, r004_tail, r004_total_cost = load_r004_ledger(R004_LEDGER_PATH)
    print(
        f"R004_LOADED: entries={len(r004_rows)} tail={r004_tail[:16]}... cost=${r004_total_cost:.6f}",
        flush=True,
    )

    # Index R004 rows and extract ONLY finish_reason == "length"
    r004_by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    length_keys_by_bucket: Dict[str, List[str]] = {k: [] for k, _, _ in ESCALATION_ORDER}
    bucket_lookup = {(m, d): k for k, m, d in ESCALATION_ORDER}

    for r in r004_rows:
        m = str(r["model_id"])
        d = str(r["dataset"])
        qid = str(r["question_id"])
        r004_by_key[(m, d, qid)] = r
        if str(r.get("finish_reason")) == "length":
            bkey = bucket_lookup[(m, d)]
            length_keys_by_bucket[bkey].append(qid)

    extracted_counts = {k: len(v) for k, v in length_keys_by_bucket.items()}
    total_to_escalate = sum(extracted_counts.values())
    print(f"EXTRACTED_LENGTH_ITEMS: total={total_to_escalate} breakdown={json.dumps(extracted_counts)}", flush=True)

    datasets = base.load_all_datasets(Path(args.cache_dir))
    item_lookup: Dict[str, Dict[str, Dict[str, Any]]] = {
        d: {it["question_id"]: it for it in items} for d, items in datasets.items()
    }

    r006_ledger = base.CheckpointedLedger(R006_LEDGER_PATH)
    initial_r006_spent = r006_ledger.total_cost_usd
    effective_cap = initial_r006_spent + args.additional_budget_cap
    print(
        f"R006_CHECKPOINT_LOADED: existing={len(r006_ledger.rows)} spent=${initial_r006_spent:.6f} cap=${effective_cap:.4f}",
        flush=True,
    )

    client = openai.OpenAI(
        base_url=base.OPENROUTER_BASE_URL,
        api_key=api_key,
        timeout=90.0,
        default_headers={
            "HTTP-Referer": "https://github.com/Yamrail/ingridge-gen-os",
            "X-Title": "Ingridge Generation OS - R006 2048 Length Escalation",
        },
    )

    budget_lock = threading.Lock()
    stop_event = threading.Event()
    stop_reason_box: List[str] = ["COMPLETED_ALL_ESCALATED"]
    in_flight = [0]
    session_spent = [initial_r006_spent]
    per_call_reserve = 0.00120

    def try_acquire_slot() -> bool:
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
                if session_spent[0] + (in_flight[0] + 1) * per_call_reserve <= effective_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0 and session_spent[0] + 0.00020 < effective_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0:
                    stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                    stop_event.set()
                    return False
            time.sleep(0.1)

    def release_slot(actual_cost: float) -> None:
        with budget_lock:
            in_flight[0] = max(0, in_flight[0] - 1)
            session_spent[0] += actual_cost
            if session_spent[0] >= effective_cap:
                stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                stop_event.set()

    def write_combined_summary(current_stop_reason: str) -> Dict[str, Any]:
        r006_by_key = {
            (str(r["model_id"]), str(r["dataset"]), str(r["question_id"])): r
            for r in r006_ledger.rows
        }
        comparison: Dict[str, Any] = {}
        for bkey, model_id, dataset in ESCALATION_ORDER:
            b_r004 = [r for r in r004_rows if r["model_id"] == model_id and r["dataset"] == dataset]
            b_r006 = [r for r in r006_ledger.rows if r["model_id"] == model_id and r["dataset"] == dataset]
            total_n = len(b_r004)
            base_pass = sum(1 for r in b_r004 if r["pass"])
            base_len = sum(1 for r in b_r004 if r["finish_reason"] == "length")
            base_cost = sum(float(r["cost_usd"]) for r in b_r004)

            comb_pass = 0
            comb_stop = 0
            comb_len = 0
            for r in b_r004:
                key = (model_id, dataset, str(r["question_id"]))
                chosen = r006_by_key.get(key, r)
                if chosen["pass"]:
                    comb_pass += 1
                if chosen["finish_reason"] == "stop":
                    comb_stop += 1
                elif chosen["finish_reason"] == "length":
                    comb_len += 1

            esc_cost = sum(float(r["cost_usd"]) for r in b_r006)
            esc_pass = sum(1 for r in b_r006 if r["pass"])
            esc_stop = sum(1 for r in b_r006 if r["finish_reason"] == "stop")
            esc_len = sum(1 for r in b_r006 if r["finish_reason"] == "length")

            base_acc = round(base_pass / max(total_n, 1), 4)
            comb_acc = round(comb_pass / max(total_n, 1), 4)
            comparison[bkey] = {
                "model_id": model_id,
                "dataset": dataset,
                "total_items": total_n,
                "baseline_512_correct": base_pass,
                "baseline_512_accuracy": base_acc,
                "baseline_512_length_count": base_len,
                "escalated_target_count": base_len,
                "escalated_completed_count": len(b_r006),
                "escalated_2048_correct": esc_pass,
                "escalated_2048_stop_count": esc_stop,
                "escalated_2048_remaining_length_count": esc_len,
                "adaptive_2stage_correct": comb_pass,
                "adaptive_2stage_accuracy": comb_acc,
                "accuracy_gain_pct_points": round((comb_acc - base_acc) * 100.0, 2),
                "adaptive_2stage_stop_count": comb_stop,
                "adaptive_2stage_remaining_length_count": comb_len,
                "baseline_512_spent_usd": round(base_cost, 6),
                "escalation_2048_spent_usd": round(esc_cost, 6),
                "combined_spent_usd": round(base_cost + esc_cost, 6),
            }

        r006_spent = round(r006_ledger.total_cost_usd, 6)
        out = {
            "spec_id": SPEC_ID,
            "date_utc": datetime.now(timezone.utc).isoformat(),
            "additional_budget_cap_usd": args.additional_budget_cap,
            "r006_actual_spent_usd": r006_spent,
            "combined_total_spent_usd_r003_r004_r006": round(r004_total_cost + r006_spent, 6),
            "stop_reason": current_stop_reason,
            "total_length_items_extracted_from_r004": total_to_escalate,
            "escalated_items_completed": len(r006_ledger.rows),
            "escalation_ledger_file": "evidence/length_escalation_r006_ledger.jsonl",
            "escalation_ledger_tail_sha256": r006_ledger.prev_sha,
            "r004_ledger_tail_sha256": r004_tail,
            "comparison_512_vs_adaptive_2048": comparison,
        }
        COMBINED_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
        COMBINED_JSON_PATH.write_text(
            json.dumps(out, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return out

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        def process_one(model_id: str, dataset: str, qid: str) -> None:
            if (model_id, dataset, qid) in r006_ledger.completed_keys:
                return
            if not try_acquire_slot():
                return

            item = item_lookup[dataset][qid]
            sys_p, usr_p = base.build_prompt(dataset, item)
            cost_usd = 0.0
            try:
                for attempt in range(5):
                    if stop_event.is_set():
                        return
                    t0 = time.perf_counter()
                    try:
                        resp = client.chat.completions.create(
                            model=model_id,
                            messages=[
                                {"role": "system", "content": sys_p},
                                {"role": "user", "content": usr_p},
                            ],
                            temperature=0.0,
                            top_p=1.0,
                            seed=42,
                            max_tokens=2048,
                        )
                        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        choice = resp.choices[0]
                        text = choice.message.content or ""
                        finish_reason = str(choice.finish_reason or "unknown")
                        usage = resp.usage
                        in_toks = int(getattr(usage, "prompt_tokens", 0) or 0)
                        out_toks = int(getattr(usage, "completion_tokens", 0) or 0)
                        cost_usd = base.extract_cost_usd(model_id, usage)

                        passed = base.evaluate_response(dataset, item, text)
                        wtag = f"{threading.get_ident()}_{abs(hash(qid)) % 100000}"
                        gate_ok, gate_ms = base.run_rust_gates(
                            tmp_dir,
                            wtag,
                            usr_p,
                            {"model": model_id, "dataset": dataset, "qid": qid, "pass": passed, "fr": finish_reason, "max_tokens": 2048},
                        )

                        r006_ledger.append_atomic(
                            {
                                "spec_id": SPEC_ID,
                                "model_id": model_id,
                                "dataset": dataset,
                                "question_id": qid,
                                "max_tokens": 2048,
                                "pass": passed,
                                "finish_reason": finish_reason,
                                "prompt_tokens": in_toks,
                                "completion_tokens": out_toks,
                                "elapsed_ms": elapsed_ms,
                                "cost_usd": round(cost_usd, 8),
                                "gate_ok": gate_ok,
                                "gate_ms": gate_ms,
                            }
                        )
                        return
                    except openai.APIStatusError as e:
                        if e.status_code == 402:
                            with budget_lock:
                                stop_reason_box[0] = "OPENROUTER_HTTP_402_INSUFFICIENT_CREDITS"
                                stop_event.set()
                            return
                        if e.status_code in (429, 500, 502, 503, 504) and attempt < 4:
                            time.sleep(min(2.0 * (2**attempt), 20.0))
                            continue
                        return
                    except openai.RateLimitError:
                        if attempt < 4:
                            time.sleep(min(2.0 * (2**attempt), 20.0))
                            continue
                        return
                    except Exception:
                        if attempt < 3:
                            time.sleep(2.0 * (attempt + 1))
                            continue
                        return
            finally:
                release_slot(cost_usd)

        for bkey, model_id, dataset in ESCALATION_ORDER:
            if stop_event.is_set():
                break
            target_qids = length_keys_by_bucket[bkey]
            for retry_pass in range(3):
                if stop_event.is_set():
                    break
                pending = [q for q in target_qids if (model_id, dataset, q) not in r006_ledger.completed_keys]
                if not pending:
                    break
                print(
                    f"START_ESCALATION {bkey} (pass {retry_pass + 1}): targets={len(target_qids)} "
                    f"pending={len(pending)} r006_spent=${r006_ledger.total_cost_usd:.5f}/${effective_cap:.2f}",
                    flush=True,
                )
                chunk_size = 160
                for start_i in range(0, len(pending), chunk_size):
                    if stop_event.is_set():
                        break
                    chunk = pending[start_i : start_i + chunk_size]
                    with concurrent.futures.ThreadPoolExecutor(max_workers=args.max_workers) as ex:
                        futs = [ex.submit(process_one, model_id, dataset, q) for q in chunk]
                        for f in concurrent.futures.as_completed(futs):
                            f.result()
                    done_b = sum(
                        1 for r in r006_ledger.rows if r["model_id"] == model_id and r["dataset"] == dataset
                    )
                    pass_b = sum(
                        1
                        for r in r006_ledger.rows
                        if r["model_id"] == model_id and r["dataset"] == dataset and r["pass"]
                    )
                    print(
                        f"  PROGRESS {bkey}: {done_b}/{len(target_qids)} "
                        f"(recovered_pass={pass_b}, r006_spent=${r006_ledger.total_cost_usd:.5f})",
                        flush=True,
                    )
            write_combined_summary("IN_PROGRESS" if not stop_event.is_set() else stop_reason_box[0])

    summary = write_combined_summary(stop_reason_box[0])
    print(
        f"ESCALATION_STOPPED: reason={stop_reason_box[0]} r006_spent=${summary['r006_actual_spent_usd']:.6f} "
        f"combined_spent=${summary['combined_total_spent_usd_r003_r004_r006']:.6f} "
        f"completed={summary['escalated_items_completed']}/{total_to_escalate}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
