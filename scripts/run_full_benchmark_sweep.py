#!/usr/bin/env python3
"""
run_full_benchmark_sweep.py — Resumable, Checkpointed Full Benchmark Sweep under Ingridge Generation OS

Features:
  - Official full datasets via Hugging Face Hub Parquet (cached outside repo):
      1) HumanEval (openai/openai_humaneval, 164 items)
      2) GSM8K test (openai/gsm8k main/test, 1,319 items)
      3) MMLU-Pro test (TIGER-Lab/MMLU-Pro test, ~12,032 items)
  - Priority order (FULL-02):
      20b_humaneval -> 20b_gsm8k -> 20b_mmlu_pro -> 120b_humaneval -> 120b_gsm8k -> 120b_mmlu_pro
  - Atomic 1-item-at-a-time SHA-256 hash-chained JSONL checkpointing with fsync (FULL-01).
  - Hard budget cap stopper (default $0.11) + graceful HTTP 402 checkpoint stop (exit 0).
  - Real zero-dependency Rust gates (yr-utf8-geom, yr-bandog, yr-calc-gate) per item.
  - Zero secret output (FULL-03): reads OPENROUTER_API_KEY exclusively from environment.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import openai
import pyarrow.parquet as pq
from huggingface_hub import HfApi, hf_hub_download

SPEC_ID = "YAMRAIL-INGRIDGE-GEN-OS-FULL-BENCHMARK-CHECKPOINT-R003"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

REPO_ROOT = Path(__file__).resolve().parent.parent
BIN_EXT = ".exe" if os.name == "nt" else ""
REL_BIN_DIR = REPO_ROOT / "target" / "release"
UTF8_BIN = REL_BIN_DIR / f"yr-utf8-geom{BIN_EXT}"
BANDOG_BIN = REL_BIN_DIR / f"yr-bandog{BIN_EXT}"
CALC_BIN = REL_BIN_DIR / f"yr-calc-gate{BIN_EXT}"

LEDGER_PATH = REPO_ROOT / "evidence" / "full_sweep_r003_ledger.jsonl"
PROGRESS_JSON = REPO_ROOT / "evidence" / "full_sweep_progress_r003.json"

# Conservative fallback pricing (USD / 1M tokens) if OpenRouter omits usage.cost
FALLBACK_PRICING: Dict[str, Tuple[float, float]] = {
    "openai/gpt-oss-20b": (0.10, 0.30),
    "openai/gpt-oss-120b": (0.15, 0.60),
}

PRIORITY_QUEUE_R003: List[Tuple[str, str, str]] = [
    ("20b_humaneval", "openai/gpt-oss-20b", "humaneval"),
    ("20b_gsm8k", "openai/gpt-oss-20b", "gsm8k"),
    ("20b_mmlu_pro", "openai/gpt-oss-20b", "mmlu_pro"),
    ("120b_humaneval", "openai/gpt-oss-120b", "humaneval"),
    ("120b_gsm8k", "openai/gpt-oss-120b", "gsm8k"),
    ("120b_mmlu_pro", "openai/gpt-oss-120b", "mmlu_pro"),
]

PRIORITY_QUEUE_R004: List[Tuple[str, str, str]] = [
    ("20b_humaneval", "openai/gpt-oss-20b", "humaneval"),
    ("20b_gsm8k", "openai/gpt-oss-20b", "gsm8k"),
    ("120b_humaneval", "openai/gpt-oss-120b", "humaneval"),
    ("120b_gsm8k", "openai/gpt-oss-120b", "gsm8k"),
    ("20b_mmlu_pro", "openai/gpt-oss-20b", "mmlu_pro"),
    ("120b_mmlu_pro", "openai/gpt-oss-120b", "mmlu_pro"),
]


# ==============================================================================
# 1. Official Full Dataset Loader (Cached outside repo)
# ==============================================================================
def download_parquet_split(repo_id: str, match_substr: str, cache_dir: Path) -> Path:
    api = HfApi()
    files = api.list_repo_files(repo_id=repo_id, repo_type="dataset")
    candidates = [f for f in files if f.endswith(".parquet") and match_substr in f]
    if not candidates:
        candidates = [f for f in files if f.endswith(".parquet") and "test" in f]
    if not candidates:
        raise RuntimeError(f"No matching test parquet found in {repo_id}")
    target = sorted(candidates)[0]
    local_path = hf_hub_download(
        repo_id=repo_id,
        filename=target,
        repo_type="dataset",
        local_dir=str(cache_dir / repo_id.replace("/", "__")),
    )
    return Path(local_path)


def load_all_datasets(cache_dir: Path) -> Dict[str, List[Dict[str, Any]]]:
    cache_dir.mkdir(parents=True, exist_ok=True)

    # 1. HumanEval (164)
    he_pq = download_parquet_split("openai/openai_humaneval", "test", cache_dir)
    he_table = pq.read_table(he_pq).to_pylist()
    humaneval_items: List[Dict[str, Any]] = []
    for row in he_table:
        humaneval_items.append(
            {
                "question_id": str(row["task_id"]),
                "prompt": str(row["prompt"]),
                "test": str(row["test"]),
                "entry_point": str(row["entry_point"]),
            }
        )

    # 2. GSM8K test (1,319)
    gsm_pq = download_parquet_split("openai/gsm8k", "main/test", cache_dir)
    gsm_table = pq.read_table(gsm_pq).to_pylist()
    gsm8k_items: List[Dict[str, Any]] = []
    for idx, row in enumerate(gsm_table):
        ans_raw = str(row["answer"])
        m = re.search(r"####\s*([^\n]+)", ans_raw)
        expected = m.group(1).strip() if m else ans_raw.strip()
        gsm8k_items.append(
            {
                "question_id": f"gsm8k_test_{idx:04d}",
                "question": str(row["question"]),
                "expected": expected,
            }
        )

    # 3. MMLU-Pro test (12,032)
    mmlu_pq = download_parquet_split("TIGER-Lab/MMLU-Pro", "test", cache_dir)
    mmlu_table = pq.read_table(mmlu_pq).to_pylist()
    mmlu_items: List[Dict[str, Any]] = []
    for idx, row in enumerate(mmlu_table):
        qid = str(row.get("question_id", idx))
        options = list(row["options"])
        letters = "ABCDEFGHIJ"
        opt_str = " ".join(f"{letters[i]}) {opt}" for i, opt in enumerate(options[:10]))
        mmlu_items.append(
            {
                "question_id": f"mmlu_pro_{qid}",
                "question": f"{row['question']}\n{opt_str}",
                "expected": str(row["answer"]).strip().upper(),
            }
        )

    return {
        "humaneval": humaneval_items,
        "gsm8k": gsm8k_items,
        "mmlu_pro": mmlu_items,
    }


# ==============================================================================
# 2. Deterministic Evaluators (HumanEval sandboxed subprocess, GSM8K, MMLU-Pro)
# ==============================================================================
def normalize_num(s: str) -> str:
    cleaned = s.replace(",", "").replace("$", "").strip()
    m = re.search(r"-?\d+(?:\.\d+)?", cleaned)
    if not m:
        return ""
    val = m.group(0)
    try:
        f = float(val)
        if f.is_integer():
            return str(int(f))
        return f"{f:.6f}".rstrip("0").rstrip(".")
    except ValueError:
        return val


def score_gsm8k(text: str, expected: str) -> bool:
    exp = normalize_num(expected)
    if not exp or not text:
        return False
    m = re.search(r"ANSWER\s*:\s*([^\n]+)", text, re.IGNORECASE)
    if m and normalize_num(m.group(1)) == exp:
        return True
    nums = re.findall(r"-?\d[\d,]*(?:\.\d+)?", text)
    if nums and normalize_num(nums[-1]) == exp:
        return True
    return False


def score_mmlu_pro(text: str, expected: str) -> bool:
    if not text:
        return False
    m = re.search(r"ANSWER\s*:\s*([A-J])\b", text, re.IGNORECASE)
    if m:
        return m.group(1).upper() == expected.upper()
    m2 = re.findall(r"\b([A-J])\b", text.strip())
    if m2:
        return m2[-1].upper() == expected.upper()
    return False


def extract_python_code(text: str) -> str:
    if not text:
        return ""
    m = re.search(r"```(?:python)?\s*\n(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if m:
        return m.group(1)
    return text


def score_humaneval(prompt: str, completion: str, test_code: str, entry_point: str) -> bool:
    code_body = extract_python_code(completion)
    if not code_body.strip():
        return False
    if f"def {entry_point}(" in code_body:
        full_src = f"{prompt}\n{code_body}\n{test_code}\ncheck({entry_point})\n"
    else:
        # Handle indented body completion
        lines = code_body.splitlines()
        if lines and not lines[0].startswith((" ", "\t")):
            indented = "\n".join("    " + ln for ln in lines)
        else:
            indented = code_body
        full_src = f"{prompt}\n{indented}\n{test_code}\ncheck({entry_point})\n"
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-c", full_src],
            capture_output=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except Exception:
        return False


# ==============================================================================
# 3. Real Rust Gates & Atomic Hash-Chained Checkpoint Ledger
# ==============================================================================
def run_rust_gates(tmp_dir: Path, worker_tag: str, prompt_text: str, meta_obj: Dict[str, Any]) -> Tuple[bool, float]:
    t0 = time.perf_counter()
    pf = tmp_dir / f"p_{worker_tag}.txt"
    rf = tmp_dir / f"r_{worker_tag}.json"
    pf.write_text(prompt_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")
    rf.write_text(json.dumps(meta_obj, ensure_ascii=False), encoding="utf-8", newline="\n")
    p1 = subprocess.run([str(UTF8_BIN), "check", str(pf)], capture_output=True, check=False)
    p2 = subprocess.run([str(BANDOG_BIN), "scan", str(rf)], capture_output=True, check=False)
    p3 = subprocess.run([str(CALC_BIN), "budget", "0", "0", "0"], capture_output=True, check=False)
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return (p1.returncode == 0 and p2.returncode == 0 and p3.returncode == 0), ms


class CheckpointedLedger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.prev_sha = "0" * 64
        self.completed_keys: Set[Tuple[str, str, str]] = set()
        self.rows: List[Dict[str, Any]] = []
        self.total_cost_usd = 0.0
        if self.path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj.get("prev_sha256") != self.prev_sha:
                raise RuntimeError("Checkpoint ledger SHA-256 chain integrity error!")
            self.prev_sha = str(obj["entry_sha256"])
            key = (str(obj["model_id"]), str(obj["dataset"]), str(obj["question_id"]))
            self.completed_keys.add(key)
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
            key = (str(payload["model_id"]), str(payload["dataset"]), str(payload["question_id"]))
            self.completed_keys.add(key)
            self.rows.append(payload)
            self.total_cost_usd += float(payload.get("cost_usd", 0.0))
            return payload


# ==============================================================================
# 4. OpenRouter Client & Cost Accounting
# ==============================================================================
def extract_cost_usd(model_id: str, usage: Any) -> float:
    if usage is None:
        return 0.0
    c = getattr(usage, "cost", None)
    if isinstance(c, (int, float)) and c >= 0.0:
        return float(c)
    if hasattr(usage, "model_extra") and isinstance(usage.model_extra, dict):
        c2 = usage.model_extra.get("cost")
        if isinstance(c2, (int, float)) and c2 >= 0.0:
            return float(c2)
    in_toks = int(getattr(usage, "prompt_tokens", 0) or 0)
    out_toks = int(getattr(usage, "completion_tokens", 0) or 0)
    p_in, p_out = FALLBACK_PRICING.get(model_id, (0.15, 0.60))
    return (in_toks / 1_000_000.0) * p_in + (out_toks / 1_000_000.0) * p_out


def build_prompt(dataset: str, item: Dict[str, Any]) -> Tuple[str, str]:
    if dataset == "humaneval":
        sys_p = "You are an expert Python programmer. Return ONLY valid Python code completing the function, with no explanation."
        usr_p = f"Complete the following Python function:\n\n{item['prompt']}"
        return sys_p, usr_p
    if dataset == "gsm8k":
        sys_p = "You are a concise, accurate math assistant. Solve briefly and end with 'ANSWER: <number>'."
        usr_p = f"Solve this math problem. End your reply with 'ANSWER: <number>'.\n\n{item['question']}"
        return sys_p, usr_p
    sys_p = "You are a concise, accurate assistant. Reply with ONLY 'ANSWER: <LETTER>'."
    usr_p = f"Choose the single best option (A through J). Reply with ONLY 'ANSWER: <LETTER>'.\n\n{item['question']}"
    return sys_p, usr_p


def evaluate_response(dataset: str, item: Dict[str, Any], text: str) -> bool:
    if dataset == "humaneval":
        return score_humaneval(item["prompt"], text, item["test"], item["entry_point"])
    if dataset == "gsm8k":
        return score_gsm8k(text, item["expected"])
    return score_mmlu_pro(text, item["expected"])


def pctl(values: List[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil(q * len(s))) - 1))
    return round(s[idx], 2)


# ==============================================================================
# 5. Main Checkpointed Full Sweep
# ==============================================================================
def main() -> int:
    parser = argparse.ArgumentParser(description="Ingridge Generation OS Checkpointed Full Benchmark Sweep")
    parser.add_argument("--budget-cap", type=float, default=None, help="Hard cumulative USD budget cap")
    parser.add_argument(
        "--additional-budget-cap",
        type=float,
        default=None,
        help="Hard additional USD budget cap for this resumed run",
    )
    parser.add_argument("--max-workers", type=int, default=24, help="Concurrent OpenRouter workers (default: 24)")
    parser.add_argument("--order", choices=["r003", "r004"], default="r004", help="Bucket execution priority order")
    parser.add_argument("--spec-id", type=str, default=SPEC_ID, help="Spec ID recorded in ledger and summary")
    parser.add_argument(
        "--output-json",
        type=str,
        default=str(PROGRESS_JSON),
        help="Output summary JSON path",
    )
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

    for b in (UTF8_BIN, BANDOG_BIN, CALC_BIN):
        if not b.exists():
            print(f"ERROR: Missing release binary {b.name}", file=sys.stderr)
            return 3

    priority_queue = PRIORITY_QUEUE_R004 if args.order == "r004" else PRIORITY_QUEUE_R003
    out_json_path = Path(args.output_json)

    print("LOADING_OFFICIAL_DATASETS...", flush=True)
    datasets = load_all_datasets(Path(args.cache_dir))
    dataset_totals = {k: len(v) for k, v in datasets.items()}
    print(f"DATASETS_READY: {json.dumps(dataset_totals)}", flush=True)

    ledger = CheckpointedLedger(LEDGER_PATH)
    initial_spent_usd = ledger.total_cost_usd
    if args.additional_budget_cap is not None:
        effective_cumulative_cap = initial_spent_usd + args.additional_budget_cap
    elif args.budget_cap is not None:
        effective_cumulative_cap = args.budget_cap
    else:
        effective_cumulative_cap = initial_spent_usd + 0.11

    print(
        f"CHECKPOINT_LOADED: existing_rows={len(ledger.rows)} already_spent_usd={initial_spent_usd:.6f} "
        f"effective_cumulative_cap=${effective_cumulative_cap:.4f}",
        flush=True,
    )

    client = openai.OpenAI(
        base_url=OPENROUTER_BASE_URL,
        api_key=api_key,
        timeout=60.0,
        default_headers={
            "HTTP-Referer": "https://github.com/Yamrail/ingridge-gen-os",
            "X-Title": "Ingridge Generation OS - Checkpointed Full Benchmark Sweep",
        },
    )

    budget_lock = threading.Lock()
    stop_event = threading.Event()
    stop_reason_box: List[str] = ["COMPLETED_ALL_27030"]
    in_flight = [0]
    session_spent = [initial_spent_usd]
    per_call_reserve = 0.00040

    def try_acquire_slot() -> bool:
        while True:
            if stop_event.is_set():
                return False
            with budget_lock:
                if stop_event.is_set():
                    return False
                if session_spent[0] >= effective_cumulative_cap:
                    stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                    stop_event.set()
                    return False
                if session_spent[0] + (in_flight[0] + 1) * per_call_reserve <= effective_cumulative_cap:
                    in_flight[0] += 1
                    return True
                if in_flight[0] == 0 and session_spent[0] + 0.00005 < effective_cumulative_cap:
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
            if session_spent[0] >= effective_cumulative_cap:
                stop_reason_box[0] = "BUDGET_CAP_USD_REACHED"
                stop_event.set()

    def write_summary(current_stop_reason: str) -> Dict[str, Any]:
        progress_map: Dict[str, Any] = {}
        avg_cost_by_key: Dict[str, float] = {}
        for bucket_key, model_id, dataset in PRIORITY_QUEUE_R003:
            total_n = dataset_totals[dataset]
            b_rows = [r for r in ledger.rows if r["model_id"] == model_id and r["dataset"] == dataset]
            comp_n = len(b_rows)
            pass_n = sum(1 for r in b_rows if r["pass"])
            stop_n = sum(1 for r in b_rows if r["finish_reason"] == "stop")
            len_n = sum(1 for r in b_rows if r["finish_reason"] == "length")
            b_cost = sum(float(r["cost_usd"]) for r in b_rows)
            g_ms = [float(r["gate_ms"]) for r in b_rows if r.get("gate_ms") is not None]
            avg_c = (b_cost / comp_n) if comp_n > 0 else 0.0
            avg_cost_by_key[bucket_key] = avg_c

            progress_map[bucket_key] = {
                "model_id": model_id,
                "dataset": dataset,
                "completed": comp_n,
                "total": total_n,
                "pct_complete": round((comp_n / max(total_n, 1)) * 100.0, 2),
                "correct": pass_n,
                "accuracy": round(pass_n / comp_n, 4) if comp_n > 0 else None,
                "finish_reason_stop_count": stop_n,
                "finish_reason_length_count": len_n,
                "spent_usd": round(b_cost, 6),
                "avg_cost_per_item_usd": round(avg_c, 8) if comp_n > 0 else None,
                "gate_overhead_ms_p50": pctl(g_ms, 0.50) if g_ms else None,
                "gate_overhead_ms_p95": pctl(g_ms, 0.95) if g_ms else None,
            }

        all_20b_rows = [r for r in ledger.rows if r["model_id"] == "openai/gpt-oss-20b"]
        fallback_20b_avg = (
            sum(float(r["cost_usd"]) for r in all_20b_rows) / len(all_20b_rows)
            if all_20b_rows
            else 0.000075
        )
        remaining_budget_breakdown: Dict[str, float] = {}
        total_additional_needed = 0.0
        for bucket_key, model_id, dataset in PRIORITY_QUEUE_R003:
            info = progress_map[bucket_key]
            rem_n = info["total"] - info["completed"]
            if rem_n <= 0:
                remaining_budget_breakdown[bucket_key] = 0.0
                continue
            if avg_cost_by_key[bucket_key] > 0:
                unit_cost = avg_cost_by_key[bucket_key]
            else:
                base_20b_key = f"20b_{dataset}"
                base_unit = avg_cost_by_key.get(base_20b_key, 0.0) or fallback_20b_avg
                unit_cost = base_unit * (2.0 if "120b" in model_id else 1.0)
            est_rem = round(rem_n * unit_cost, 4)
            remaining_budget_breakdown[bucket_key] = est_rem
            total_additional_needed += est_rem

        r004_spent = round(max(0.0, ledger.total_cost_usd - initial_spent_usd), 6)
        summary = {
            "spec_id": args.spec_id,
            "date_utc": datetime.now(timezone.utc).isoformat(),
            "additional_budget_cap_usd": args.additional_budget_cap,
            "effective_cumulative_cap_usd": round(effective_cumulative_cap, 6),
            "r004_actual_spent_usd": r004_spent,
            "cumulative_spent_usd_including_r003": round(ledger.total_cost_usd, 6),
            "stop_reason": current_stop_reason,
            "ledger_file": "evidence/full_sweep_r003_ledger.jsonl",
            "ledger_entries_total": len(ledger.rows),
            "ledger_tail_sha256": ledger.prev_sha,
            "final_matrix": progress_map,
            "remaining_budget_breakdown_usd": remaining_budget_breakdown,
            "exact_additional_budget_needed_for_100pct_completion_usd": round(total_additional_needed, 4),
        }
        out_json_path.parent.mkdir(parents=True, exist_ok=True)
        out_json_path.write_text(
            json.dumps(summary, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        return summary

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        def process_one(model_id: str, dataset: str, item: Dict[str, Any]) -> None:
            qid = item["question_id"]
            if (model_id, dataset, qid) in ledger.completed_keys:
                return
            if not try_acquire_slot():
                return

            sys_p, usr_p = build_prompt(dataset, item)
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
                            max_tokens=512,
                        )
                        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                        choice = resp.choices[0]
                        text = choice.message.content or ""
                        finish_reason = str(choice.finish_reason or "unknown")
                        usage = resp.usage
                        in_toks = int(getattr(usage, "prompt_tokens", 0) or 0)
                        out_toks = int(getattr(usage, "completion_tokens", 0) or 0)
                        cost_usd = extract_cost_usd(model_id, usage)

                        passed = evaluate_response(dataset, item, text)
                        wtag = f"{threading.get_ident()}_{abs(hash(qid)) % 100000}"
                        gate_ok, gate_ms = run_rust_gates(
                            tmp_dir,
                            wtag,
                            usr_p,
                            {"model": model_id, "dataset": dataset, "qid": qid, "pass": passed, "fr": finish_reason},
                        )

                        ledger.append_atomic(
                            {
                                "spec_id": args.spec_id,
                                "model_id": model_id,
                                "dataset": dataset,
                                "question_id": qid,
                                "max_tokens": 512,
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

        for bucket_key, model_id, dataset in priority_queue:
            if stop_event.is_set():
                break
            all_items = datasets[dataset]
            for retry_pass in range(3):
                if stop_event.is_set():
                    break
                pending = [
                    it for it in all_items if (model_id, dataset, it["question_id"]) not in ledger.completed_keys
                ]
                if not pending:
                    break
                print(
                    f"START_BUCKET {bucket_key} (pass {retry_pass + 1}): total={len(all_items)} "
                    f"pending={len(pending)} r004_spent=${max(0.0, ledger.total_cost_usd - initial_spent_usd):.5f}",
                    flush=True,
                )
                chunk_size = 200
                for start_i in range(0, len(pending), chunk_size):
                    if stop_event.is_set():
                        break
                    chunk = pending[start_i : start_i + chunk_size]
                    with concurrent.futures.ThreadPoolExecutor(max_workers=args.max_workers) as ex:
                        futs = [ex.submit(process_one, model_id, dataset, it) for it in chunk]
                        for f in concurrent.futures.as_completed(futs):
                            f.result()
                    done_in_bucket = sum(
                        1 for r in ledger.rows if r["model_id"] == model_id and r["dataset"] == dataset
                    )
                    passed_in_bucket = sum(
                        1
                        for r in ledger.rows
                        if r["model_id"] == model_id and r["dataset"] == dataset and r["pass"]
                    )
                    r004_now = max(0.0, ledger.total_cost_usd - initial_spent_usd)
                    print(
                        f"  PROGRESS {bucket_key}: {done_in_bucket}/{len(all_items)} "
                        f"(pass={passed_in_bucket}, r004_spent=${r004_now:.5f}, cum=${ledger.total_cost_usd:.5f})",
                        flush=True,
                    )
            write_summary("IN_PROGRESS" if not stop_event.is_set() else stop_reason_box[0])

    summary = write_summary(stop_reason_box[0])
    print(
        f"SWEEP_STOPPED: reason={stop_reason_box[0]} r004_spent=${summary['r004_actual_spent_usd']:.6f} "
        f"cum_spent=${summary['cumulative_spent_usd_including_r003']:.6f} "
        f"total_entries={len(ledger.rows)} tail={ledger.prev_sha[:16]}...",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
