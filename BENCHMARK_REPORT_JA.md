# Ingridge Generation OS ベンチマーク・適応ルーティング実証レポート（R001–R009）

- **著者 / 著作権**: Takehiro Otsu / YamRail
- **対象基盤**: Ingridge Generation OS (`Yamrail/ingridge-gen-os`, 11 ゼロ依存 Rust クレート + `board-dag` R003)
- **主張境界**: 静的同一性の証明と劣化の Fail-closed 検知（単独の「無劣化」主張なし・`authority_effect: NONE`・最終判断は Human Gate）
- **対象モデル**: `openai/gpt-oss-20b` / `openai/gpt-oss-120b`（OpenRouter 経由・`temperature=0.0, top_p=1.0, seed=42`）
- **R003–R009 累計実消費額**: **\$4.951547**（全 **34,455** 推論レコードを SHA-256 連鎖台帳に固定）
- **Sentry Agent Tracing 実測プロジェクト**: [`ingridge-gen-os-python` (ID: `4512610129674240`)](https://yamrail.sentry.io/explore/traces/?project=4512610129674240)

---

## 1. 全 27,030 問ベースライン（R004）および 512→2048 適応ルーティング比較（R006）

R004 では公式テストセット 3 種（HumanEval 164 問 / GSM8K test 1,319 問 / MMLU-Pro test 12,032 問）× 2 モデルの全 **27,030 問**を `max_tokens=512` ＋ Ingridge 決定論 Rust ゲート（`yr-utf8-geom` / `yr-bandog` / `yr-calc-gate`）経由で 100% 完走した（実消費 \$2.796055）。

続いて R006 では、R004 台帳から `finish_reason == "length"`（推論トークン打ち切り）となった **6,871 問**のみを決定論的に抽出し、`max_tokens=2048` へ昇格再実行した（\$1.80 上限ストッパーにより 6,369 問完了・実消費 \$1.799841）。`finish_reason == "stop"` 済みの 20,159 問は一切再実行していない。

| モデル・データセット | 全問数 | R004 (512単体) 精度 | R004 `length` 件数 | R006 昇格完了 | 2段階適応 (512→2048) 精度 | 回復幅 | 残存 `length` | R004+R006 合計コスト | ゲート遅延 p50 / p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `20b_humaneval` | 164 | 71.95% (118) | 46 | 46/46 | **95.73% (157)** | **+23.78 pt** | 3 | \$0.026334 | 57.99 / 77.01 |
| `120b_humaneval` | 164 | 80.49% (132) | 26 | 26/26 | **95.12% (156)** | **+14.63 pt** | 0 | \$0.030565 | 67.51 / 142.67 |
| `20b_gsm8k` | 1,319 | 90.98% (1,200) | 93 | 93/93 | **95.45% (1,259)** | **+4.47 pt** | 10 | \$0.116623 | 57.33 / 75.37 |
| `120b_gsm8k` | 1,319 | 92.49% (1,220) | 64 | 64/64 | **95.98% (1,266)** | **+3.49 pt** | 1 | \$0.138075 | 58.84 / 86.40 |
| `20b_mmlu_pro` | 12,032 | 55.01% (6,619) | 3,928 | 3,928/3,928 | **70.14% (8,439)** | **+15.13 pt** | 1,035 | \$2.108728 | 69.11 / 142.20 |
| `120b_mmlu_pro` | 12,032 | 63.39% (7,627) | 2,714 | **2,714/2,714** (R006+R009) | **76.93% (9,256)** | **+13.54 pt** | 362 (3.0%) | \$2.401616 | 97.18 / 355.51 |

> *注記*: R009 バケット 1 により R006 未昇格だった `120b_mmlu_pro` 残り 502 問が 100% 完走し、全 6,871 問の `length` エスカレーションにおける UNKNOWN は 0 件となった。

---

## 2. GSM8K（1,319 問）3 段階要因分解（R004 → R006 → R007+R007b）

R006 統合後も GSM8K で不正解として残った全 **113 問**（`20b`: 60 問、`120b`: 53 問）のみを対象に、fail-closed AST ＋ 正確有理数（`fractions.Fraction`）評価器による決定論的計算器オフロード（`yr_calc_gate_eval` Tool-Use、`max_tokens=2048`）を R007＋R007b で 100% 完走した（追加実消費 **\$0.055997**）。

| ステージ | 制御内容 | `openai/gpt-oss-20b` (1,319問) | `openai/gpt-oss-120b` (1,319問) |
|---|---|---|---|
| **Stage 0** | 素の制御なし参照値 | `UNKNOWN`（1,319問未実測） | `UNKNOWN`（1,319問未実測） |
| **Stage 1 (R004)** | `max_tokens=512` + フォーマット/抽出ゲート | **90.98%** (1,200/1,319 / \$0.097596) | **92.49%** (1,220/1,319 / \$0.124045) |
| **Stage 2 (R006)** | + `finish_reason=length` 時のみ 2048 昇格 | **95.45%** (1,259/1,319 / **+4.47 pt** / +\$0.019027) | **95.98%** (1,266/1,319 / **+3.49 pt** / +\$0.014031) |
| **Stage 3 (R007+R007b)** | + 決定論的計算器オフロード（残存全113問検証） | **96.29%** (1,270/1,319 / **+0.84 pt** / +11問救済 / +\$0.033868) | **97.19%** (1,282/1,319 / **+1.21 pt** / +11+5=16問救済 / +\$0.022129) |
| **Stage 1 → 3 合計改善** | フォーマット固定＋2段階適応＋計算器オフロード | **+5.31 pt**（累計 \$0.150491） | **+4.70 pt**（累計 \$0.160204） |

---

## 3. 設計結論：実戦ルーティング境界の確定

1. **Coding / 定型算数ワーカーとしての実用域（95〜97.2%）**:
   - 20B / 120B クラスのオープンウェイトモデルであっても、Ingridge 決定論ゲート（フォーマット固定・`finish_reason=length` 検知による 2048 適応昇格・決定論的計算器オフロード）を組み合わせることで、HumanEval **95.1〜95.7%**・GSM8K **96.3〜97.2%** の高精度を極めて低い単価（HumanEval 164 問 ≈ \$0.03、GSM8K 1,319 問 ≈ \$0.15〜\$0.16）で達成できる。
2. **MMLU-Pro 2048 打ち切り時の上位モデル即時エスカレーション境界**:
   - 一方で広域専門知識・多段階推論（MMLU-Pro）では、`max_tokens=2048` へ昇格してもなお 20B で 1,035 問（8.6%）、120B で既実行 2,212 問中 232 問が `finish_reason=length` で打ち切られた。
   - したがって、Ingridge ハーネスが `max_tokens=2048` でも `finish_reason=length`（推論発散・知識不足による空転）を検知したタスクについては、同一モデルへトークンを無限増額するのではなく、**RAG（外部一次根拠の注入）または超大型オープンウェイト（550B〜1T 級）・フロンティアモデルへ即時エスカレーションするルーティング境界**として確定する。

---

## 4. Sentry Agent Tracing 実戦規模スイープ（R001 + R009）および全 SHA-256 証跡一覧

- **Sentry Agent Tracing R001 対照検証**: 10 トレース（Mode A `max_tokens=64` vs Mode B `max_tokens=512` + Ingridge Rust ゲート、\$0.0005）。
- **Sentry Agent Tracing R009 フル計装スイープ**: 全 4 バケット（`120b_mmlu_pro` 残 502 問 / GSM8K 計算器オフロード 113 問 / `120b_humaneval` 164 問 [96.34%] / `20b_humaneval` 164 問 [95.12%]）を 100% 完走し、**943 トランザクション**（`gen_ai.invoke_agent`）・**1,231 LLM スパン**（`gen_ai.chat`）・**222 ツールスパン**（`yr_calc_gate_eval`）・**943 決定論ゲートスパン**（`ingridge.deterministic_gate`）を Sentry へ送信・フラッシュ完了（実消費 \$0.299654）。
  - **Sentry Traces 直リンク**: https://yamrail.sentry.io/explore/traces/?project=4512610129674240
  - **Sentry AI Agents 直リンク**: https://yamrail.sentry.io/explore/agents/?project=4512610129674240

### SHA-256 連鎖台帳・集計証跡一覧（累計実消費: \$4.951547）

| 証跡ファイル | エントリ数 | 末尾 SHA-256 | 消費額 (USD) |
|---|---:|---|---:|
| `evidence/full_sweep_r003_ledger.jsonl` (R003+R004) | 27,030 | `a5a47140a01efd96dfda4c8b36d0153662975453e693aaec959f7b1d54045d7a` | \$2.796055 |
| `evidence/length_escalation_r006_ledger.jsonl` (R006) | 6,369 | `3b438b8cbfbd7cfe39c4b0d1366f5358e0fc2eb17c31cf18865c6e998cda47ca` | \$1.799841 |
| `evidence/calc_gate_ablation_r007_ledger.jsonl` (R007+R007b) | 113 | `41ab905abfb634242340c51c3ff0ce0d5fb70118367f9ce6a9a588fc24e44f3a` | \$0.055997 |
| `evidence/sentry_full_trace_r009_ledger.jsonl` (R009) | 943 | `b5867934533183db1e20f28a5ce4f24e5a42403869f292a66b46d97241b61a88` | \$0.299654 |
| **R003–R009 合計** | **34,455** | — | **\$4.951547** |
| `evidence/sentry_trace_r001_ledger.jsonl` (Sentry R001 Mode B) | 5 | `02343340061a64afa1b66aaade7631cc019c130431d350257e6dee098dd6726a` | \$0.000500 |

集計 JSON: `evidence/full_sweep_final_r004.json`, `evidence/escalation_combined_r006.json`, `evidence/calc_gate_ablation_r007.json`, `evidence/sentry_full_trace_r009_summary.json`, `evidence/sentry_trace_summary_r001.json`。
再現スクリプト: `scripts/run_full_benchmark_sweep.py`, `scripts/run_length_escalation_r006.py`, `scripts/run_calc_gate_ablation_r007.py`, `scripts/run_sentry_full_trace_r009.py`, `scripts/run_sentry_agent_trace.py`。
