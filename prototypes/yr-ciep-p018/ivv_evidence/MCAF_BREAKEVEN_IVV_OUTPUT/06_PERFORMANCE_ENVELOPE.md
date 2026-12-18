# 06_PERFORMANCE_ENVELOPE — 性能エンベロープと計算資源プロファイル

- **スキーマ**: `YR_MCAF_BREAKEVEN_IVV_EXECUTION_R001`
- **実行モード**: `READ_ONLY_IVV`
- **ガバナンス状態**: `verdict: HOLD` / `authority_effect: NONE` / `canonical: false`

## 1. `B_NEW_SHARED_INDEX` の実測スループット・レイテンシ帯域

同一実機（Intel Core i5-8250U, `rustc 1.100.1`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, ゼロ外部依存 `std` のみ）における 46 セルおよび先行 IV&V 実データの統合エンベロープは以下の通りである。

| ワークロード区分 | 観測規模 | 中央値スループット | 1件あたり中央値コスト | p95 / p99 テール特性 | 出典 |
|---|---:|---:|---:|---|---|
| 純粋書込み（単一ホット `R1`, `r=1..400`） | 1 – 400 obs | **64,935 – 107,527 rec/s** | 9.3 – 15.4 µs/rec | `r=400`: med `4.1004 ms`, p95 `6.4831 ms`, p99 `6.7228 ms` | `03_RAW_MEASUREMENTS.csv` |
| 純粋書込み（均等分布 `R2`, `E=1..128`） | 1 – 2,048 obs | **84,227 – 118,694 rec/s** | 8.4 – 11.9 µs/rec | `E=128, r=16` (`2,048` obs): med `24.3153 ms`, p95 `37.7292 ms`, p99 `40.4237 ms` | `03_RAW_MEASUREMENTS.csv` |
| 固定規模スキュー耐性（`R3`, `N=500`, `share=0.00..1.00`） | 500 obs | **90,186 – 98,303 rec/s** | 10.2 – 11.1 µs/rec | **全スキュー域で `5.0863 – 5.5441 ms` の完全フラット**（`share=1.00` でも p99 `10.6640 ms`） | `03_RAW_MEASUREMENTS.csv` |
| 衝突密度耐性（`R5`, `N=500`, `ZERO..HIGH`） | 500 obs | **88,038 – 93,327 rec/s** | 10.7 – 11.4 µs/rec | `ZERO` `5.4478 ms` → `HIGH(5×100)` `5.6024 ms`（p99 `7.27 – 7.41 ms`、変動幅 < 4%） | `03_RAW_MEASUREMENTS.csv` |
| 読書き混合（`R4`, `20×20=400` obs） | 400 obs + read | **20,717 (`100:0`) – 89,962 (`10:90`) rec/s** | 11.1 – 48.3 µs/rec | `100:0`（全件毎観測評価）でも p99 `22.6852 ms`（`C` は `75.2907 ms`） | `03_RAW_MEASUREMENTS.csv` |
| MCAF 実データ 5,761 件（`SPREAD_5761`） | 5,761 obs | **61,577 rec/s** | 16.2 µs/rec | med `93.558 ms`, p95 `118.4 ms`, p99 `124.9 ms`, Peak RSS `70.65 MB` | `MCAF_IVV_OUTPUT/02` |
| 1.2M ダーティ実コーパス負荷試験 | 1,200,000 obs | **28,225 rec/s** | 35.4 µs/rec | 総時間 `42.52 s`, Peak RSS `4,051.28 MB`（`panic=0`, OOM 0） | `YR_CIEP_P018_DIRTY_STRESS` |

## 2. 必須検証コスト（Group D）の分離と下限

全 46 セルで実測した `D_NEW_VALIDATION_COST_ONLY`（境界検証＋64-hex ダイジェスト検証＋3× FIPS 180-4 SHA-256 ID 再導出）は以下の通り極めて安定している。

- **実測レンジ**: **`5.236 – 5.596 µs/record`**（中央値約 `5.39 µs/record`）
- **総書込みコストに対する比率**: `B_NEW_SHARED_INDEX` の純粋書込みコスト（`8.4 – 11.9 µs/record`）の **約 46% – 64%** が暗号学的 ID 再導出と境界検証の固定費であり、残る **約 36% – 54%**（`3.1 – 6.3 µs/record`）が `BTreeMap` / `BTreeSet` による共通添字・衝突・履歴維持コストである。
- **結論**: `A_OLD_ORIGINAL` が小規模・無衝突領域で `1.1 – 1.8 µs/record` と高速に見える主因は、**安全境界検証（64-hex チェック＋SHA-256 再導出）を実行していないこと**であり、同等検証を課した `C_OLD_EQUIVALENT_VALIDATION` との実質差はゼロ衝突時でも最大 `3.1 – 3.8 µs/record`（`0.66x – 0.88x`）に過ぎない。

## 3. テールレイテンシと破滅的劣化の非対称性

- **`A_OLD_ORIGINAL` / `C_OLD_EQUIVALENT_VALIDATION`**:
  - グローバル `conflicts: Vec<String>` に対する線形重複排除（`!conflicts.contains(&key)`）が全エンティティの累積衝突総数 $K = \sum_e \binom{r_e}{2}$ に対して $\Theta(K^2)$ で効くため、単一エンティティでは $\Theta(r^4)$、複数エンティティでも総衝突数増大に伴い p99 が急速に爆発する。
  - 実測 p99 悪化例:
    - `R2 (E=16, r=64, 1,024 obs)`: `C` p99 **`5,850.07 ms`** vs `B` p99 **`14.25 ms`**（**410.6x** 改善）
    - `R5 (E=5, r=100, 500 obs)`: `C` p99 **`3,271.41 ms`** vs `B` p99 **`7.41 ms`**（**441.8x** 改善）
    - `R1 (E=1, r=200, 200 obs)`: `C` p99 **`4,435.01 ms`** vs `B` p99 **`2.26 ms`**（**1,966.5x** 改善）
- **`B_NEW_SHARED_INDEX`**:
  - 全 46 セルを通じて `N=500` の p99 が **`5.73 – 10.66 ms`**（純書込み）に収まり、スキュー率（`0.00 -> 1.00`）および衝突密度（`ZERO -> HIGH`）に対して **事実上不変（O(log E) のみ）** である。

## 4. 未計測項目（`NOT_RUN` 明記）

- **ハードウェア PMC**（`instructions_retired`, `branch_misses`, `L1/LLC cache_misses`）: Windows 11 標準ユーザモード権限では取得不可のため `NOT_RUN`。
- **大規模メモリ帯域 / L3 超過域の詳細プロファイリング**: 1.2M 件（`4,051.28 MB` RSS）での全体スループット低下（`84k–118k -> 28.2k rec/s`）は `BTreeMap` ノードの L3 キャッシュ超過＋ヒープ文字列アロケーション増加によるものと推察されるが、PMC 未取得のため因果断定は保留する。
