# 03_SEMANTIC_EQUIVALENCE_AUDIT — 衝突判定の意味的同値性監査（WP03）

## 1. 中心命題への回答
> **旧実装の 79,800 件の衝突判定と、新実装の 399 件の判定は、同じ安全上の結論を導出しているか？**

**結論: エンティティ単位の最終安全判定（`effective_assessment` = `CONFLICT`）は完全同値であり、かつ新版は旧版の 3 件の安全欠陥（F03/F06/F07）を塞いでいる。ただし監査ログ `conflicts` の粒度は「全ペア辺 $\binom{n}{2}$」から「ヘッド遷移鎖 $n-1$」へ変更されている（全 $n$ リビジョン本体は `records` に欠落なく保持）。**

### 5 概念の厳密な分離（`n = 400` 連続リビジョン）
| 指標 | 旧版 (`prototype-audit-fix`) | 新版 (`yr-ciep-p018`) | 意味 |
|---|---:|---:|---|
| 実際の衝突エンティティ数 | 1 | 1 | 同一（1 エンティティに 400 異リビジョン） |
| 記録された衝突辺数 (`conflicts.len()`) | 79,800 ($\binom{400}{2}$) | 399 ($400-1$) | 全ペア完全グラフ vs 連結な遷移鎖 |
| 比較実行回数 (`collision_checks`) | 3,184,059,900 | 399 | `Vec::contains` 線形走査による重複比較の爆発 |
| 重複比較回数 | 3,183,980,100 | 0 | 新版は `BTreeSet` で $O(\log n)$ 検索 |
| 最終判定 (`effective_assessment`) | `CONFLICT` | `CONFLICT` | **完全一致** |

## 2. 反例テスト CE01–CE10（独立仕様オラクル vs 旧版 vs 新版）

| ID | ケース | 独立オラクル | 旧版結果 | 新版結果 | 分類 |
|---|---|---|---|---|---|
| **CE01** | 非隣接リビジョン間衝突 (`p0:ALLOW, p1:ALLOW, p2:DENY`) | `CONFLICT` | `CONFLICT` (3) | `CONFLICT` (3) | **同値** |
| **CE02** | 隣接比較は同状態だが全体は複数リビジョン (`p0, p1, p0` 全 `ALLOW`) | `CONFLICT` | `CONFLICT` (2) | `CONFLICT` (1) | **同値**（ログ粒度のみ変化） |
| **CE03** | 同一 `entity_id`・異 `revision_id` | `CONFLICT` | `CONFLICT` | `CONFLICT` | **同値** |
| **CE04** | 同一 `revision_id`/`observation_id`・異証跡（F03） | `CONFLICT` | `VERIFIED_PASS` | `CONFLICT` | **旧版欠陥（OLD_DEFECT）** |
| **CE05** | 表記揺れ分割（`rec` DENY vs `rec ` ALLOW, F06） | `REJECT_VARIANT` | 受入 (`VERIFIED_PASS`) | **拒否 (`Err`)** | **旧版欠陥（OLD_DEFECT）** |
| **CE06** | 履歴再順序化（`ALLOW→DENY` vs `DENY→ALLOW`） | 両順 `CONFLICT` | 両順 `CONFLICT` | 両順 `CONFLICT`（到着順ハッシュ分離） | **同値** |
| **CE07** | 履歴削除試行＋関係ギャップ残存（F04） | 削除拒否＋`HOLD` | 削除拒否（関係ギャップ無視＝旧版欠陥） | 削除拒否＋`HOLD` | **旧版欠陥（OLD_DEFECT）** |
| **CE08** | 空白のみ証跡 (`["   "]`, F07) | 拒否または `HOLD` | `VERIFIED_PASS` | **拒否 (`Err`)** | **旧版欠陥（OLD_DEFECT）** |
| **CE09** | `authority_effect != "NONE"` | 拒否 | 拒否 (`Err`) | 拒否 (`Err`) | **同値** |
| **CE10** | `HOLD` 後の `ALLOW` 追加 | `HOLD` 維持 | `HOLD` | `HOLD` | **同値** |

## 3. 受入判定（WP03）
- 安全上重要な判定差異（新版劣化）: **0**
- 未説明の `REJECT → PASS` 変化: **0**
- 未承認 `HOLD` 解除: **0**
- Evidence 来歴の欠落: **0**（全リビジョン・全観測は `records` に追記保持）
- Authority 自動昇格: **0**
