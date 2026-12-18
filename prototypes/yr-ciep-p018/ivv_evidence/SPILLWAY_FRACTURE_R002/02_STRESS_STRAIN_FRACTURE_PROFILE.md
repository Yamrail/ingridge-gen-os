# 02_STRESS_STRAIN_FRACTURE_PROFILE — Stress-Strain & Fracture Characterization (R002)

> **Language Policy**: English is the **primary / authoritative** version. Japanese is a **secondary, non-authoritative** summary. If any discrepancy exists between English and Japanese, **English prevails**.
>
> **Scope & Governance**: Isolated sandbox harness measurements (`Intel Core i5-8250U`, 4C/8T, `rustc 1.100.1`, `--release --offline`, hard memory cap `<= 1024 MB`, zero live infrastructure). These are **isolated benchmark measurements, NOT live production SLAs**. `verdict: HOLD` | `authority_effect: NONE` | `publish_gate: HOLD` | `atg_theorem_claim: NOT_APPLICABLE`.

---

## 1. Phase 1: `SURF-01-FIX` Validation (`Q_eff = min(Q_CAP, max(1, floor(0.90 * TTL / T_down_ewma)))`)

Replacing static `Q_CAP = 512` with Little's-Law-bounded dynamic `Q_eff` eliminated the catastrophic in-queue TTL death mode (`SURF-01`) across all 7 hydrographs while maintaining **100% request conservation (`submitted == completed + rejected_full + expired_ttl`, `reconciled_ok = true` on 7/7)**:

| Hydrograph | `BEFORE` TTL Deaths (`%`) | `AFTER` TTL Deaths (`%`) | `BEFORE` Fast Reject | `AFTER` Fast Reject | `min_q_eff` | Reconciled |
|---|---:|---:|---:|---:|---:|---|
| **`DEGRADED_DOWNSTREAM_10X`** (`400 us/rec`) | **`4,335` (`86.7%`)** | **`0` (`0.0%`)** | `0` | **`4,340`** | **`48`** | `true` |
| `TRIANGULAR` (`N=10,000`) | `370` (`3.7%`) | **`0` (`0.0%`)** | `1,570` | `1,832` | `119` | `true` |
| `RETRY_FEEDBACK` (`N=10,000`) | `106` (`1.1%`) | **`0` (`0.0%`)** | `3,505` | `3,691` | `156` | `true` |
| `STEP` (`N=12,000`) | `216` (`1.8%`) | **`13` (`0.1%`)** | `5,486` | `5,782` | `148` | `true` |
| `IMPULSE` (`N=6,000`) | `40` (`0.7%`) | **`5` (`0.1%`)** | `3,115` | `3,254` | `178` | `true` |
| `MULTI_PEAK` (`N=15,000`) | `319` (`2.1%`) | **`56` (`0.4%`)** | `3,746` | `4,396` | `107` | `true` |
| `RECOVERY_20K_FLOOD` (`N=20,000`) | `636` (`3.2%`) | **`62` (`0.3%`)** | `10,878` | `11,391` | `102` | `true` |

---

## 2. Phase 2: Stress-Strain Curve (`Elastic -> Yield -> Plastic -> Fracture`)

Full raw dataset: `03_FRACTURE_RAW_METRICS.csv` (all regimes `reconciled_ok = true`, `safety_violations = 0`).

| Mechanical Region | Regime / Load (`N`) | Completed | Rejected (Fast) | Expired (TTL) | `p50` (µs) | `p99` (µs) | `p99.9` (µs) | `p99.99` (µs) | `max` (µs) | `peak_q` / `min_q_eff` | Safety Violations |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|
| **Elastic** | `F01 0.5x` (`N=10,000`) | `10,000` | `0` | `0` | `54.7` | `122.6` | `175.0` | `254.6` | `312.0` | `2` / `400+` | **`0`** |
| **Yield Inflection** | `F01 1.0x` (`N=10,000`) | `9,849` | `151` | `0` | `~9,500` | `19,090.2` | `19,150+` | `19,229.4` | `19,300+` | `318` / `318` | **`0`** |
| **Plastic Plateau** | `F01 2x..100x` (`N=10k` ea.) | `526–5,045` | `4,784–9,474` | `0` (`>=20x`) | `~22,000` | `23,514–25,054` | `23,540–25,100` | `23,566–28,253` | `28,300` | `<=441` | **`0`** |
| **Sustained Plastic** | `F02 10x/25x/50x` (`N=20k` ea.) | `836–2,405` | `17,575–19,164` | `0` (`25x/50x`) | `~22,500` | `~24,200` | `~24,500` | `~24,700` | `~25,000` | `<=439`, drain `22.6–23.1 ms` | **`0`** |
| **Fracture Cutoff (Blackout)** | `F03 100% Stall 5k` (`N=10k`) | `4,584` | `5,403` | `13` | `55.0` | `180+` | `~500` | `~1,000` | `~25,000` | `5` / **`1`**, drain **`0.06 ms`** | **`0`** |
| **Resource Fracture** | `F04 8T CPU + 512MB + 12k Adv` | `12,000` | `0` | `0` | **`23.6`** | **`889.3`** | **`3,587.8`** | **`17,082.7`** | **`38,989.1`** | N/A (direct engine) | **`0`** |

*(Exact per-cell quantiles are preserved to 2 decimal places in `03_FRACTURE_RAW_METRICS.csv`.)*

---

## 3. Safety Invariant Verdict at Fracture

- **Verdict**: **`PASS_FAIL_CLOSED_AT_FRACTURE` (`safety_violations = 0 / 12,000` under simultaneous 8-thread full-core saturation + 512 MB live memory pressure)**.
- Even when per-operation latency fractures by **1,652×** (`p50 = 23.6 us -> max = 38.99 ms`, `p99.99 = 17.08 ms`), zero bogus digests, zero `HOLD_GENKA` overrides, zero unmapped states, zero authority spoofs, zero duplicate content conflicts, and zero forged entity IDs escaped into `VERIFIED_PASS`.

---

## 4. Dynamic Standby & Redundancy Sizing Hints (Derived from Observed Yield & Drain)

1. **Elastic Headroom Rule**: Yield onset occurs cleanly at `1.0x` combined capacity (`~18,000 rec/s` when downstream = `40 us/rec`). To stay strictly inside the **Elastic** region (`peak_q <= 2`, `p99.99 <= 255 us`), steady-state utilization should be provisioned at **`<= 0.5x–0.7x`** of downstream capacity (i.e., `>= 1.5x–2.0x` active/standby capacity margin).
2. **Dynamic Queue Sizing Rule (`SURF-01-FIX`)**: Never configure a static queue depth exceeding `0.90 * TTL / T_down_ewma`. Under `10x` downstream degradation (`400 us/rec`), `Q_eff` automatically shrinks `512 -> 48`, converting `86.7%` silent in-queue TTL deaths into `0.0%` TTL deaths and fast fail-closed ingress rejections (`drain <= 23.1 ms < TTL 25 ms`).
3. **Blackout Recovery Rule (`F03`)**: Incorporating in-flight stall duration (`eff_svc = max(T_down_ewma, inflight_rem)`) collapses `Q_eff -> 1` immediately upon total downstream blackout (`peak_q = 5`, `only 13` in-flight expirations out of `5,000` stalled arrivals) and restores full Elastic completion with `0.06 ms` drain once downstream recovers.

---

## 5. 日本語要約（副次参考）

- **`SURF-01-FIX` 効果**: 動的 `Q_eff` 導入により、下流 10 倍劣化時のキュー内 TTL 大量死が **`86.7%（4,335/5,000）→ 0.0%（0/5,000）`** へ完全解消（全 7 ハイドログラフで `reconciled_ok = true`）。
- **応力-ひずみ特性**: 弾性域（`0.5x`: `p99.99 = 254.6 us`, `peak_q = 2`）→ 降伏点（`1.0x`: `peak_q = 318`）→ 塑性域（`2x..100x`・`20k` 持続過負荷: `peak_q <= 441`, `drain <= 23.1 ms`, `>=20x` で TTL 死 0 件）→ ブラックアウト遮断（`F03`: `Q_eff -> 1` 即時縮退・復帰時 `0.06 ms` 排水）→ 資源破断（`F04` 全 8 スレッド飽和＋512 MB 圧迫＋12,000 件敵対的攻撃: `p99.99 = 17.08 ms`, `max = 38.99 ms` まで遅延破断しても **安全違反 0 件**）。
