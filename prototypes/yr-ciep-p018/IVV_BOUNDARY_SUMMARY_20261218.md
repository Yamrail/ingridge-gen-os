# CIEP P018 IV&V Boundary & Multi-Regime Breakeven Summary (2026-12-18)

> **Language Policy**: English is the **primary / authoritative** version. Japanese text is provided as a **secondary, non-authoritative** reference. If any discrepancy exists between English and Japanese, **English prevails** until reconciled.
>
> **言語ポリシー**：英語が**正本（authoritative）**であり、日本語は**副次的な参考訳（non-authoritative）**です。英日間に齟齬がある場合は、整合が取れるまで英語を優先します。

---

## 1. Governance State / ガバナンス状態

- **English (Primary)**:
  - `verdict`: **`HOLD`** | `sieve_verdict`: **`GO_HOLD`** | `ivv_verdict`: **`PARTIALLY_VERIFIED`**
  - `human_review_required`: `true` | `canonical_production_status`: `false` | `production_integration_authorized`: `false` | `hold_release_authorized`: `false`
  - `authority_effect`: **`NONE`** | `d01_d06_adoption`: **`HUMAN_HOLD`**
  - `adaptive_routing_decision`: **`DO_NOT_IMPLEMENT_SINGLE_PATH_ONLY`**
  - `atg_theorem_claim`: **`NOT_APPLICABLE`**
- **日本語（副次参考）**:
  - `HOLD` / Sieve: `GO_HOLD` / IV&V: `PARTIALLY_VERIFIED` / 人手ゲート必須 / 権限影響なし / 適応ルーティング不採用 / ATG 定理非適用

---

## 2. Executive Boundary Statement / 境界サマリ

- **English (Primary)**:  
  Common-index optimization is strong on concentrated retries, hot-key spikes, and bursty event/telemetry ingestion (e.g., disaster/river monitoring bursts), while sparse/distributed workloads are dominated by mandatory boundary-validation fixed costs (`~5.24–5.60 us/record` in Group D; `~16.2 us/record` in MCAF 5,761-obs run).
- **日本語（副次参考）**:  
  共通添字最適化は集中リトライ・ホットキー急増・突発イベント／テレメトリ取込（例：防災・河川監視のバースト）に強く、疎／分散ワークロードでは必須の境界検証固定費（Group D で約 `5.24–5.60 us/件`、MCAF 5,761 件計測で約 `16.2 us/件`）が支配的となる。

---

## 3. Same-Machine CIEP F01 IV&V (`IVV_OUTPUT/`)

- **Environment**: Intel Core i5-8250U, `rustc 1.100.1`, `-C opt-level=3` (zero external crates, offline).
- **`n=400` Single-Entity Hotspot**: **`21,709.60x`** speedup (`88,028.07 ms -> 4.055 ms`; collisions `79,800 -> 399`).
- **Asymptotic Complexity Shift**: `Theta(n^4)` / `Theta(n^2)` (global `conflicts: Vec<String>` linear dedup) -> `Theta(n log n)` / `Theta(n)` (`BTreeMap` / `BTreeSet` shared index).
- **Correction & Boundary Note**:
  - *EN*: Prior `3,192x` was cross-environment; `n=10` was `0.96x`.
  - *JA*: 既報の `3,192` 倍は異機種比較であり、`n=10` は `0.96x`。

---

## 4. 46-Cell Multi-Regime Breakeven & MCAF-Fleet IV&V (`MCAF_IVV_OUTPUT/`, `MCAF_BREAKEVEN_IVV_OUTPUT/`)

Breakeven is a **multi-dimensional surface** governed by total global conflicts $K = \sum_e \binom{r_e}{2}$, entity count $E$, skew share, read/write ratio, and collision density — **never a single scalar threshold**.

| Regime / Metric | Measured Result (`B_NEW_SHARED_INDEX` vs `C_OLD_EQUIVALENT_VALIDATION`) |
|---|---|
| **Group D Mandatory Validation Cost** | **`5.236 – 5.596 us/record`** (flat across all 46 cells: 64-hex check + 3x FIPS 180-4 SHA-256 ID re-derivation) |
| **R1 Single Hot Entity** | `r=1..4` `OLD_FASTER` (`0.70–0.80x`), `r=6..12` `TIE` (`0.956–0.985x`), **`r>=16` `NEW_FASTER`** (up to **`1,256.99x`** @ `r=200`) |
| **R2 Uniform (`E x r`)** | `E=128, r=4` **`NEW_FASTER` (`1.107x`)**; `E=16, r=64` **`NEW_FASTER` (`428.30x`)** |
| **R3 Skew (`N=500` fixed)** | `share=0.10` **`NEW_FASTER` (`2.286x`)**; `share=0.25` (**`63.26x`**); `B` stays flat at **`5.09 – 5.54 ms`** across `share=0.00..1.00` |
| **R4 Read/Write Ratio (`20x20`)** | `100:0`..`10:90` **all `NEW_FASTER` (`3.71x – 12.39x`)** |
| **R5 Collision Density (`N=500`)** | `LOW(100x5)` **`1.375x`** -> `HIGH(5x100)` **`488.50x`** |
| **Distributed MCAF-Fleet (`5,761` obs)** | **`93.558 ms`** median (`p95=121.176 ms`, `p99=200.611 ms`, `61,577.0 rec/s`, RSS `70.65 MB`; `0.122x` vs simplified unvalidated old) |
| **Equivalence & Safety Invariants** | **`0` mismatches**, **`0` `BOGUS`/`HOLD_GENKA` `VERIFIED_PASS` leaks**, **`4/4` forged `PASS` rejected**, router transitions & GENKA `u64` values **100% unchanged** |

---

## 5. Architectural Decisions & Non-Claims / 設計判断および非主張事項

1. **Adaptive Routing (`DO_NOT_IMPLEMENT_SINGLE_PATH_ONLY`)**:
   - *EN*: Dynamic routing between old linear storage and the shared-index path is **rejected** (design study only; not implemented). Maximum cold-path gain is only `~3.1–3.8 us/record` (`0.66–0.88x`), whereas mispredicting skew exposes catastrophic `Theta(n^4)` algorithmic complexity DoS plus dual-path state-migration and audit-surface risk. Unconditional single-path `B_NEW_SHARED_INDEX` is strictly preferred once Human Gate resolves `BLOCKER-01..04`.
   - *JA*: 適応ルーティング（旧経路と共通添字経路の動的切替）は**不採用**（設計検討のみ・未実装）。冷間最大利得は `~3.1–3.8 us/件` に過ぎず、スキュー誤予測時の `Theta(n^4)` DoS リスクおよび二経路監査複雑性を招くため、人手ゲート通過後は単一経路 `B_NEW_SHARED_INDEX` を無条件採用する方針とする。
2. **ATG Lower-Bound Claim (`NOT_APPLICABLE`)**:
   - *EN*: The speedup is classical data-structure remediation (`Vec` linear dedup -> `BTreeMap`/`BTreeSet` indexing), **not** an Arithmetic Tensor Geometry (ATG) lower-bound theorem proof.
   - *JA*: 本高速化は古典的データ構造改善であり、算術テンソル幾何学（ATG）の下界定理証明ではない。
3. **Hardware PMC (`NOT_RUN`)**:
   - *EN*: Windows user-mode hardware PMC counters (`instructions_retired`, `branch_misses`, `cache_misses`) remain `NOT_RUN`, keeping `ivv_verdict: PARTIALLY_VERIFIED`.

---

## 6. Open Blockers (`BLOCKER-01..04` — Unchanged, All `OPEN`)

1. **EN**: `BLOCKER-01 (GOVERNANCE): D01-D06 canonical adoption and explicit HOLD release approval`  
   **JA**: `BLOCKER-01（ガバナンス）：D01-D06の正本採否および明示的なHOLD解除承認`
2. **EN**: `BLOCKER-02 (J-AISI 3.6 / GAP-01): Ed25519 caller authentication and SignedIngressEnvelope verification`  
   **JA**: `BLOCKER-02（J-AISI 3.6 / GAP-01）：Ed25519呼出元認証およびSignedIngressEnvelope検証`
3. **EN**: `BLOCKER-03 (J-AISI 3.11.2 / GAP-03): Read-only CiepAdvisorySignal upstream control-plane integration`  
   **JA**: `BLOCKER-03（J-AISI 3.11.2 / GAP-03）：上流制御プレーンとの読み取り専用CiepAdvisorySignal連携`
4. **EN**: `BLOCKER-04 (ADAPTER VOCABULARY): Approval of ADAPTER_CONTRACT_DRAFT_20261218.yaml mappings`  
   **JA**: `BLOCKER-04（アダプタ語彙）：ADAPTER_CONTRACT_DRAFT_20261218.yaml マッピングの承認`

---

## 7. Attached Evidence Directories

- `ivv_evidence/IVV_OUTPUT/` (7 files: CIEP P018 F01 same-machine IV&V)
- `ivv_evidence/MCAF_IVV_OUTPUT/` (7 files: MCAF-Fleet IV&V)
- `ivv_evidence/MCAF_BREAKEVEN_IVV_OUTPUT/` (9 files including `SHA256SUMS`: 46-cell multi-regime breakeven IV&V)
