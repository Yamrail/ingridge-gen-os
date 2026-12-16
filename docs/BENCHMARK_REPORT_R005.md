# Free-Tier Open-Weight Benchmark Report / 無料枠オープンウェイト実測ベンチマーク報告書 (R005)

**Spec ID**: `YAMRAIL-INGRIDGE-GEN-OS-FREE-MODEL-BENCHMARK-R001`  
**Date**: `2026-12-16` | **Author**: Takehiro Otsu / YamRail | **Total API Cost**: **$0.00 USD**  
**Machine-Readable Evidence**: [evidence/benchmark_r005.json](../evidence/benchmark_r005.json) | [evidence/benchmark_r005_ledger.jsonl](../evidence/benchmark_r005_ledger.jsonl)

---

## 1. Executive Summary / 概要

**English:**  
We evaluated free-tier ($0.00) open-weight inference endpoints through the **Ingridge Generation OS** deterministic supervision harness (`temperature=0.0`, `top_p=1.0`, `seed=42`). Every request and response was gated by compiled `--release` Rust binaries (`yr-utf8-geom`, `yr-bandog`, `yr-calc-gate` with `$0` budget ceiling) and recorded in a SHA-256 hash-chained audit ledger (`evidence/benchmark_r005_ledger.jsonl`).

**日本語:**  
**Ingridge Generation OS** の決定論監督ハーネス（`temperature=0.0`, `top_p=1.0`, `seed=42`）経由で、無料枠（$0.00 固定）のオープンウェイト推論モデルを実測評価しました。すべての入出力は `--release` ビルド済みのゼロ依存 Rust バイナリ群（`yr-utf8-geom`・`yr-bandog`・`yr-calc-gate` [$0予算上限]）を通過させ、SHA-256 ハッシュ連鎖台帳（`evidence/benchmark_r005_ledger.jsonl`）へ記録しています。

---

## 2. Discovered Free Backends ($0 Only) / 無料枠バックエンド探査結果

| Backend | Endpoint | Key Configured | Status / 状態 | Cost (USD) |
|---------|----------|----------------|---------------|------------|
| `groq_free` | `https://api.groq.com/openai/v1` | `true` | `COMPLETED` (`openai/gpt-oss-120b`, `openai/gpt-oss-20b`) | `$0.00` |
| `openrouter_free` | `https://openrouter.ai/api/v1` | `true` | `UNAVAILABLE:RATE_LIMIT_EXHAUSTED` (`google/gemma-4-26b-a4b-it:free` HTTP 429) | `$0.00` |
| `gemini_free` | `generativelanguage.googleapis.com` | `false` | `SKIPPED (GEMINI_API_KEY not set)` | `$0.00` |
| `local_ollama` | `http://127.0.0.1:11434/v1` | N/A | `SKIPPED (ollama / llama-server not installed)` | `$0.00` |

---

## 3. Speed & Gate Overhead Results / 速度および監督ゲートオーバーヘッド実測値

Warmup: 1 call + 10 timed streaming calls per model (`max_tokens=128`).

| Model (`groq_free`) | TTFT p50 / p95 (ms) | Throughput p50 / p95 (tok/s) | E2E Latency p50 / p95 (ms) | Ingridge Gate Overhead p50 / p95 (ms) | Gate Share of E2E (p50) |
|---------------------|---------------------|------------------------------|----------------------------|---------------------------------------|-------------------------|
| `openai/gpt-oss-120b` | `399.33` / `520.44` | **`492.05`** / `515.78` | `687.30` / `875.31` | **`38.56`** / `204.98` | `5.6%` |
| `openai/gpt-oss-20b` | `403.36` / `474.51` | **`787.36`** / `1014.58` | `593.53` / `684.21` | **`41.22`** / `52.58` | `6.9%` |

- **EN**: Even when spawning 3 separate OS subprocesses (`yr-utf8-geom`, `yr-bandog`, `yr-calc-gate`) plus appending a SHA-256 hash-chained ledger record on Windows, total median supervision overhead is **~39–41 ms** (~5.6–6.9% of E2E latency), proving the deterministic containment layer does not bottleneck inference throughput.
- **JA**: Windows 実機上で毎回 3 つの独立 Rust サブプロセス（`yr-utf8-geom`, `yr-bandog`, `yr-calc-gate`）の起動＋SHA-256 ハッシュ連鎖台帳追記を行っても、監督ゲートの中央値オーバーヘッドは **約 39〜41 ms**（E2E レイテンシの約 5.6〜6.9%）に留まり、決定論的統制層が推論スループットを阻害しないことを定量確認しました。

---

## 4. Deterministic Reasoning Benchmarks / 決定論推論ベンチマーク結果

| Model (`groq_free`) | GSM8K (30 Math) | HumanEval (20 Python, isolated `-I`) | MMLU-Pro (30 STEM/Logic, A–J) |
|---------------------|-----------------|--------------------------------------|-------------------------------|
| `openai/gpt-oss-120b` | **`30/30` (100.0%)** | **`20/20` (100.0%)** | `16/30` (53.3%)* |
| `openai/gpt-oss-20b` | **`30/30` (100.0%)** | **`18/20` (90.0%)** | `17/30` (56.7%)* |

> **\*Methodological Observation (No Post-Hoc Adjustment) / 計測条件の注記（事後補正なし）**:  
> Both `openai/gpt-oss-120b` and `openai/gpt-oss-20b` emit internal `reasoning` tokens prior to `content` tokens. Under the strict `max_tokens=64` cap used for MMLU-Pro, several responses exhausted the 64-token budget during internal reasoning before emitting `ANSWER: <LETTER>`, which our fail-closed scorer counted as incorrect (`16/30` and `17/30`). Raw measured scores are reported verbatim without post-hoc retry or inflation.

---

## 5. Claim Boundary & Audit Integrity / 主張境界と監査整合性

- **Claim Boundary / 主張境界**: Proof of static identity and fail-closed detection of degradation / 静的同一性の証明と劣化の Fail-closed 検知.
- Every benchmark run entry is hash-chained in `evidence/benchmark_r005_ledger.jsonl`, and all published files pass `yr-pub-quarantine` (12 rules, **0 violations**).
