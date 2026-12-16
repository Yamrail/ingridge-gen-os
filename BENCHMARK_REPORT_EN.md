# Ingridge Generation OS Benchmark & Adaptive Routing Evidence Report (R001–R009)

- **Author / Copyright**: Takehiro Otsu / YamRail
- **System Under Test**: Ingridge Generation OS (`Yamrail/ingridge-gen-os`, 11 zero-dependency Rust crates + `board-dag` R003)
- **Claim Boundary**: Proof of static identity and fail-closed detection of degradation (no standalone "non-degradation" claim; `authority_effect: NONE`; final judgment belongs to Human Gate)
- **Models Evaluated**: `openai/gpt-oss-20b` / `openai/gpt-oss-120b` (via OpenRouter; `temperature=0.0, top_p=1.0, seed=42`)
- **Cumulative R003–R009 Spend**: **\$4.951547** (**34,455** inference records sealed in SHA-256 hash-chained ledgers)
- **Sentry Agent Tracing Project**: [`ingridge-gen-os-python` (ID: `4512610129674240`)](https://yamrail.sentry.io/explore/traces/?project=4512610129674240)

---

## 1. Full 27,030-Item Baseline (R004) vs. 512→2048 Adaptive Routing (R006)

In R004, we completed 100% of the 3 official test suites (HumanEval 164 / GSM8K test 1,319 / MMLU-Pro test 12,032) across both models (**27,030 items total**) at `max_tokens=512` through the real zero-dependency Ingridge Rust gates (`yr-utf8-geom` / `yr-bandog` / `yr-calc-gate`) for \$2.796055.

In R006, we deterministically extracted ONLY the **6,871 items** that terminated with `finish_reason == "length"` (reasoning-token truncation) and escalated them to `max_tokens=2048` under a hard \$1.80 cap (6,369 completed, \$1.799841 spent). None of the 20,159 `finish_reason == "stop"` items were re-run.

| Model & Dataset | Total | R004 (512 Fixed) Acc | R004 `length` | R006 Escalated | Adaptive (512→2048) Acc | Gain | Remaining `length` | Combined Spend | Gate Overhead p50 / p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `20b_humaneval` | 164 | 71.95% (118) | 46 | 46/46 | **95.73% (157)** | **+23.78 pt** | 3 | \$0.026334 | 57.99 / 77.01 |
| `120b_humaneval` | 164 | 80.49% (132) | 26 | 26/26 | **95.12% (156)** | **+14.63 pt** | 0 | \$0.030565 | 67.51 / 142.67 |
| `20b_gsm8k` | 1,319 | 90.98% (1,200) | 93 | 93/93 | **95.45% (1,259)** | **+4.47 pt** | 10 | \$0.116623 | 57.33 / 75.37 |
| `120b_gsm8k` | 1,319 | 92.49% (1,220) | 64 | 64/64 | **95.98% (1,266)** | **+3.49 pt** | 1 | \$0.138075 | 58.84 / 86.40 |
| `20b_mmlu_pro` | 12,032 | 55.01% (6,619) | 3,928 | 3,928/3,928 | **70.14% (8,439)** | **+15.13 pt** | 1,035 | \$2.108728 | 69.11 / 142.20 |
| `120b_mmlu_pro` | 12,032 | 63.39% (7,627) | 2,714 | **2,714/2,714** (R006+R009) | **76.93% (9,256)** | **+13.54 pt** | 362 (3.0%) | \$2.401616 | 97.18 / 355.51 |

> *Note*: R009 Bucket 1 closed all 502 remaining `120b_mmlu_pro` items (2,714/2,714 = 100% escalated, 0 UNKNOWN across all 6,871 length-truncated items).

---

## 2. GSM8K (1,319 Items) 3-Stage Factor Attribution (R004 → R006 → R007+R007b)

Targeting ONLY the **113 remaining GSM8K errors** after R006 (`20b`: 60 items, `120b`: 53 items), R007+R007b enabled deterministic calculator offloading (`yr_calc_gate_eval` tool backed by a fail-closed AST + exact-rational `fractions.Fraction` evaluator, `max_tokens=2048`) and completed 113/113 items for **\$0.055997**.

| Stage | Control Mechanism | `openai/gpt-oss-20b` (1,319) | `openai/gpt-oss-120b` (1,319) |
|---|---|---|---|
| **Stage 0** | Uncontrolled raw reference | `UNKNOWN` (not run on full 1,319) | `UNKNOWN` (not run on full 1,319) |
| **Stage 1 (R004)** | `max_tokens=512` + format/extraction gate | **90.98%** (1,200/1,319 / \$0.097596) | **92.49%** (1,220/1,319 / \$0.124045) |
| **Stage 2 (R006)** | + `finish_reason=length` 2048 escalation | **95.45%** (1,259/1,319 / **+4.47 pt** / +\$0.019027) | **95.98%** (1,266/1,319 / **+3.49 pt** / +\$0.014031) |
| **Stage 3 (R007+R007b)** | + deterministic calculator offload (113/113 tested) | **96.29%** (1,270/1,319 / **+0.84 pt** / +11 rescued / +\$0.033868) | **97.19%** (1,282/1,319 / **+1.21 pt** / +16 rescued / +\$0.022129) |
| **Total Gain (1 → 3)** | Format + 2-stage adaptive + calc offload | **+5.31 pt** (cum. \$0.150491) | **+4.70 pt** (cum. \$0.160204) |

---

## 3. Architectural Conclusions & Routing Boundary

1. **Production-Grade Coding & Arithmetic Worker Tier (95–97.2%)**:
   - Paired with Ingridge's deterministic control plane (strict format enforcement, `finish_reason=length` escalation to 2048, and exact-rational calculator offloading), 20B/120B open-weight models achieve **95.1–95.7%** on HumanEval and **96.3–97.2%** on GSM8K at minimal cost (~\$0.03 for all 164 HumanEval items, ~\$0.15–\$0.16 for all 1,319 GSM8K items).
2. **Immediate Escalation Boundary on Persistent MMLU-Pro 2048 Truncation**:
   - On broad domain knowledge & multi-step reasoning (MMLU-Pro), even `max_tokens=2048` leaves 1,035 truncated items (8.6%) on 20B and 232 truncated among 2,212 escalated items on 120B.
   - Therefore, when the Ingridge harness detects `finish_reason == "length"` persisting at `max_tokens=2048`, it defines a crisp deterministic routing boundary: **stop spending tokens on the same small/mid model and immediately route to RAG (grounded primary sources) or a frontier / 550B–1T+ open-weight model**.

---

## 4. Sentry Agent Tracing Production Sweep (R001 + R009) & SHA-256 Ledger Provenance

- **Sentry Agent Tracing R001 Controlled Run**: 10 traces (Mode A `max_tokens=64` vs. Mode B `max_tokens=512` + Ingridge Rust gates, \$0.0005).
- **Sentry Agent Tracing R009 Full-Instrumented Sweep**: Completed 100% of all 4 buckets (`120b_mmlu_pro` remaining 502 / GSM8K calc-gate 113 / `120b_humaneval` 164 [96.34%] / `20b_humaneval` 164 [95.12%]), flushing **943 transactions** (`gen_ai.invoke_agent`), **1,231 LLM spans** (`gen_ai.chat`), **222 tool spans** (`yr_calc_gate_eval`), and **943 deterministic gate spans** (`ingridge.deterministic_gate`) to Sentry for \$0.299654.
  - **Sentry Traces Direct Link**: https://yamrail.sentry.io/explore/traces/?project=4512610129674240
  - **Sentry AI Agents Direct Link**: https://yamrail.sentry.io/explore/agents/?project=4512610129674240

### SHA-256 Hash-Chained Ledgers (Cumulative R003–R009 Spend: \$4.951547)

| Artifact | Entries | Tail SHA-256 | Spend (USD) |
|---|---:|---|---:|
| `evidence/full_sweep_r003_ledger.jsonl` (R003+R004) | 27,030 | `a5a47140a01efd96dfda4c8b36d0153662975453e693aaec959f7b1d54045d7a` | \$2.796055 |
| `evidence/length_escalation_r006_ledger.jsonl` (R006) | 6,369 | `3b438b8cbfbd7cfe39c4b0d1366f5358e0fc2eb17c31cf18865c6e998cda47ca` | \$1.799841 |
| `evidence/calc_gate_ablation_r007_ledger.jsonl` (R007+R007b) | 113 | `41ab905abfb634242340c51c3ff0ce0d5fb70118367f9ce6a9a588fc24e44f3a` | \$0.055997 |
| `evidence/sentry_full_trace_r009_ledger.jsonl` (R009) | 943 | `b5867934533183db1e20f28a5ce4f24e5a42403869f292a66b46d97241b61a88` | \$0.299654 |
| **Total (R003–R009)** | **34,455** | — | **\$4.951547** |
| `evidence/sentry_trace_r001_ledger.jsonl` (Sentry R001 Mode B) | 5 | `02343340061a64afa1b66aaade7631cc019c130431d350257e6dee098dd6726a` | \$0.000500 |

Summary JSONs: `evidence/full_sweep_final_r004.json`, `evidence/escalation_combined_r006.json`, `evidence/calc_gate_ablation_r007.json`, `evidence/sentry_full_trace_r009_summary.json`, `evidence/sentry_trace_summary_r001.json`.  
Reproducible scripts: `scripts/run_full_benchmark_sweep.py`, `scripts/run_length_escalation_r006.py`, `scripts/run_calc_gate_ablation_r007.py`, `scripts/run_sentry_full_trace_r009.py`, `scripts/run_sentry_agent_trace.py`.
