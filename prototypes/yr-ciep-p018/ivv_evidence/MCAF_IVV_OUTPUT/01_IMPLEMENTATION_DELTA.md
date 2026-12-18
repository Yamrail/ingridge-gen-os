# 01_IMPLEMENTATION_DELTA — MCAF-Fleet 来歴・原本確認・F06 整合（WP01）

- **監査スキーマ**: `YR_MCAF_SHARED_INDEX_OPTIMIZATION_IVV_R001`
- **実行モード**: `READ_ONLY_ADVERSARIAL_IVV`（原本改変 0、コミット/プッシュ 0）

## 1. 原本特定とクリーン状態確認
| 対象 | リポジトリ / コミット SHA | Dirty 状態 | 備考 |
|---|---|---|---|
| **MCAF-Fleet 基準 / HOLD 参照** | `Yamrail/yr-gates-rs@e16b47adbb79a3abce3c3f1cef5579e20d80f8d0` (`v0.2.0-ciep-p018-hold`)<br>HF Mirror: `YamRail/mcaf-fleet-benchmark@0d0e80cc5498` | **CLEAN** | 基準 `d83bfc102852` からの差分は `docs/mcaf/CIEP_P018_HOLD_REFERENCE.md` + `README.md` のみ |
| **CIEP P018 正本クレート** | `Yamrail/ingridge-gen-os@8a33c241b50a9368f9f3eff752779892e9a712ca` (`prototypes/yr-ciep-p018/`) | **CLEAN** | 22 ファイル `SHA256SUMS` 一致 |
| **旧比較ベースライン** | `YR_CIEP_P018_PACKAGE_20261218/prototype-audit-fix/src/main.rs` (`6cd9b392...`) | 固定原本 | Git 履歴外の固定 ZIP 原本 |

### 検証対象実ファイルの SHA-256（全 177 ファイル改変 0）
- `crates/mcaf-router/tests/golden/router_step.jsonl` (`3,059,099 B`, 4,452 遷移): `8fbf9c968b2cb7156a5560e7d131fa5925b38e36253e0d07044b9e33adcf23bb`
- `crates/mcaf-router/tests/golden/genka.jsonl` (`280,819 B`, 1,000 件): `9d36066a8d3d1aa7449389a4d7a46038f0cfcd422dadf7b076637d2da1bcede9`
- `docs/mcaf/CIEP_P018_HOLD_REFERENCE.md` (`2,745 B`): `66e9319ef7c5a3c2fdfbcf8e1e8562f28c6cf1be6afc48e68a21044dbd1f02d4`
- `artifacts/ablation_runs/*/{run_manifest.json, ledger.jsonl, trial.json}`: **175 ファイル**

## 2. MCAF 10 種別・識別子表記と F06 `CanonicalPolicy` の整合
- `mcaf_fleet::supported_record_types()` は全 10 種別（`WORK`, `EXECUTION`, `GENERATION`, `ENVIRONMENT`, `GATE`, `EVIDENCE`, `STATE_TRANSITION`, `AUTHORIZATION`, `COST`, `VERIFICATION`）を網羅。
- 実データ上の識別子（`T-1`, `BENCH1..BENCH3`, `G0..G3`, `openai/gpt-oss-120b`, `step-0..4451`, `genka-0..999`）はすべて ASCII `[A-Za-z0-9._:/-]+` であり、F06 厳格ポリシー（前後空白・制御文字・NFD 結合文字・大文字小文字揺れ衝突の拒否）と **100% 整合（誤拒否 0 / 5,761）**。
