# 02_BENCHMARK_PROTOCOL — 4 群（A/B/C/D）多レジーム損益分岐点計測プロトコル

## 1. 実行環境・ビルド条件
- **CPU / RAM / OS**: Intel Core i5-8250U (4C/8T) / 40,818 MB RAM / Windows 11 Pro
- **コンパイラ**: `rustc 1.100.1 (20ddd0171 2026-11-25)`
- **ビルドコマンド**: `cargo build --release --offline`（`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`、外部クレート 0）
- **ウォームアップ**: 100 件（5 エンティティ × 20 リビジョン）を本計測前に実行
- **熱・負荷条件**: 単一スレッド隔離プロセス実行（バックグラウンド高負荷ジョブなし）

## 2. 4 比較群の定義（交絡要因の完全分離）
| 群 | 定義 | 役割 |
|---|---|---|
| **A (`A_OLD_ORIGINAL`)** | 旧プロトタイプ（全ペア衝突生成＋`Vec::contains`、境界 SHA-256 再検証なし） | 既報ベースライン対比 |
| **B (`B_NEW_SHARED_INDEX`)** | 現行 `yr-ciep-p018@8a33c241b50a`（完全 F01–F14 境界検証＋`BTreeMap`/`BTreeSet` ヘッド遷移） | 評価対象 |
| **C (`C_OLD_EQUIVALENT_VALIDATION`)** | **同条件対照群**: B と完全に同一の境界検証（3× SHA-256 + F02/F06/F07/F11）＋旧全ペア衝突ループ | **純粋なアルゴリズム損益分岐点（B vs C）の抽出** |
| **D (`D_NEW_VALIDATION_COST_ONLY`)** | 境界検証（3× SHA-256 + F02/F06/F07/F11）単独計測 | 検証オーバーヘッド（µs/rec）の分離 |

## 3. 5 スイープ・レジーム（全 46 セル、`03_RAW_MEASUREMENTS.csv` 収録）
1. **`R1_SINGLE_ENTITY`**: `entities=1`, `revs=[1,2,4,6,8,12,16,24,32,64,100,200,400]`（分岐近傍 `r<=32` は **50 回反復**、`r<=100` は 30 回、`r=200` は 10 回、`r=400` は旧版 `NOT_RUN`・新版 30 回）
2. **`R2_ENTITY_X_REV`**: 独立スケール `entities=[1,4,16,64,128]` × `revs=[1,4,16,64]`（`E*r <= 2048`、10–30 回）
3. **`R3_FIXED_N500_HOT_SHARE`**: 総観測数固定 `N=500` × `hot_share=[0.0, 0.10, 0.25, 0.50, 0.75, 0.90, 1.0]`（`hot_n > 200` は旧版四乗ガードにより `NOT_RUN`）
4. **`R4_READ_WRITE_RATIO`**: `20 entities × 20 revs`（400 書込）＋ `read_write_ratio=["100:0", "90:10", "50:50", "10:90"]`（30 回）
5. **`R5_COLLISION_DENSITY`**: 総観測数固定 `N=500` × `ZERO(500×1), LOW(100×5), MEDIUM(25×20), HIGH(5×100)`（10–30 回）

## 4. 分類規則（`±5%` タイ帯域）
- `ratio = med_other / med_B`: `ratio > 1.05` → `NEW_FASTER`、`|ratio - 1.0| <= 0.05` → `TIE`、`ratio < 0.95` → `OLD_FASTER`。
