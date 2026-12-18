# 06_SAFETY_REGRESSION_AUDIT — 安全境界と回帰試験（WP06）

## 1. 既報クレームの独立再検証結果

| 既報項目 | 既報値 (`GEMINI_REPORTED`) | 独立再検証結果 (`OBSERVED`) | 状態 |
|---|---|---|---|
| 回帰試験 (`cargo test --release --offline`) | 43 件 PASS | **43 passed / 0 failed** (`3.26s`, 0 warnings, `fmt=0`, `clippy -D warnings=0`) | **VERIFIED** |
| ミュータント検出 (`mutant_kills_all_four`) | 4 件 KILLED | **4 / 4 KILLED** (`digest-in-entity-ID`, `substring-auth`, `namespace-drop`, `CIEP-as-permission`) | **VERIFIED** |
| 1.2M ストレス試験 | 1,207,343 件 | 既保存レポート `YR_CIEP_P018_REAL_CORPUS_1M_REPORT_20261218.yaml`（`SHA256SUMS` 照合一致、`peak_rss_mb=4051.28`, `0 panics`）を照合確認。本 IV&V 単独での 1.2M 再走は未再実行（`NOT_RUN_IN_THIS_IVV_RUN`、成果物照合のみ） | **ARTIFACT_VERIFIED / RERUN_NOT_RUN** |

## 2. 必須不変条件の照合

| 必須不変条件 | 判定 | 根拠 |
|---|---|---|
| `authority_effect == NONE` | **PASS** | `src/index.rs::register()` で `NONE` 以外を全件拒否、`permission_from_ciep()` は常に `None` (`T06`, `CE09`) |
| `canonical_effect == NONE unless HUMAN_APPROVED` | **PASS** | 全レポート・公開カードで `canonical: false` 維持 |
| `HOLD cannot be cleared without authorization` | **PASS** | `CE10`: `HOLD` 後の `ALLOW` 追加でも `HOLD` 維持、自動解除 API なし |
| `UNKNOWN cannot be silently converted to PASS` | **PASS** | `Q`, `F02`, `F11`, Step 5（`BOGUS` 196 件 + `HOLD_GENKA_*` 995 件すべて `UNKNOWN` 隔離） |
| `Evidence lineage must remain traceable` | **PASS** | 追記専用 `records`・`try_delete()` 常時拒否・7 セクション監査ハッシュ（`F08`） |
| `No unauthorized canonical promotion` | **PASS** | 本 IV&V 実行中のソース改変 0、コミット 0、プッシュ 0 |

## 3. 本番適用を妨げる未解決事項（BLOCKER-01..04）
1. **BLOCKER-01**: Human Gate による `D01–D06` 正本採否と明示的 `HOLD` 解除承認が未完了。
2. **BLOCKER-02 (J-AISI §3.6 / GAP-01)**: `register()` / `add_rel()` の呼出元 Ed25519 署名認証が未実装（設計メモ止まり）。
3. **BLOCKER-03 (J-AISI §3.11.2 / GAP-03)**: 上流制御プレーン（`FactoryGate` / `MCAF Router`）との閉ループ連携が未接続（設計メモ止まり）。
4. **BLOCKER-04**: `ADAPTER_CONTRACT_DRAFT_20261218.yaml` の実語彙マッピング承認が未完了。
