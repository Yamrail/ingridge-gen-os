# 03_SEMANTIC_EQUIVALENCE_AUDIT — MCAF 判定同値性・GENKA 整数不変・Fail-Closed 検証（WP03）

## 1. 全 5,761 実観測の旧版 vs 新版クロス比較結果
- **対象エンティティ数**: `5,761`（`26 Works → 5,595 distinct Executions`、1 Work → 多 Execution 構造を完全保持）
- **旧版 vs 新版 `effective_assessment` 不一致件数**: **`0 / 5,761`（100.00% 完全一致）**
  - 内訳: `HOLD = 693`、`UNKNOWN = 4,918`、`VERIFIED_PASS = 150`
- **決定論ハッシュ一致**: `dump_hash = bbf9b96454e4fa5d7c2c0e166c1cd1567a0b44113e97c5f8d339b45492b98627`（Step 5 シャドー再生とビット完全一致）

## 2. 必須不変条件の独立検証
| 検証項目 | 観測値 | 判定 |
|---|---|---|
| `router_step.jsonl` 遷移列非干渉（4,452 遷移） | 前後完全一致（`router_seq_identical = True`） | **PASS** |
| `genka.jsonl` 整数不変（1,000 件：`fleet_remaining`, `task_remaining`, `reserved`, `settle`） | 前後完全一致（`genka_u64_identical = True`） | **PASS** |
| 全 177 ソースファイル SHA-256 不変 | `mutated = 0 / 177` | **PASS** |
| `BOGUS`（196 件）の `VERIFIED_PASS` 漏洩 | **0**（全件 `UNKNOWN` 隔離） | **PASS** |
| `HOLD_GENKA_*`（995 件）の `VERIFIED_PASS` 漏洩 | **0**（全件 `UNKNOWN` 隔離） | **PASS** |
| 量子化モデル由来の未信頼 `PASS` 主張（`FAIL`, `ESCALATE`, `BOGUS`, `HOLD_GENKA_RATE_UNPINNED`） | **4 / 4 境界拒否**（`forged_pass_accepted = 0`） | **PASS** |
| `authority_effect == NONE` & `permission_from_ciep() == None` | `authority_amp = 0`（全 5,761 エンティティ確認） | **PASS** |
