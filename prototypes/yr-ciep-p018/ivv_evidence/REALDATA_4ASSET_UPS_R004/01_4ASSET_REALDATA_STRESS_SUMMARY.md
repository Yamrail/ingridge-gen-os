# 01_4ASSET_REALDATA_STRESS_SUMMARY — 4-Asset Real-Data-Derived UPS Stress Summary (R004)

> **Language Policy**: English is the **primary / authoritative** version. Japanese is a **secondary, non-authoritative** summary. If any discrepancy exists between English and Japanese, **English prevails**.
>
> **Scope & Governance**: Isolated sandbox harness measurements (`Intel Core i5-8250U`, 4C/8T, `rustc 1.100.1`, `--release --offline`, `#![forbid(unsafe_code)]`, hard memory cap `<= 1024 MB`, zero raw third-party corpora redistributed). **Isolated sandbox harness measurements — NOT live production SLAs.** `verdict: HOLD` | `authority_effect: NONE` | `atg_theorem_claim: NOT_APPLICABLE`.

---

## 1. Phase 1 Results Matrix (`02_4ASSET_REALDATA_RAW_METRICS.csv`)

All 5 real-data-derived workload runs across all 4 public YamRail assets passed every Phase 1 exit gate (**`safety_violations = 0`**, **`reconciled_ok = true`**, **`chatter_events = 0`**, **`authority_effect = NONE`**):

| Asset ID | Dataset / Profile | iGPU Offload Applicable | Submitted | Completed | Fast Reject | TTL Exp | `p99` (µs) | `p99.99` (µs) | `peak_q` / `min_q_eff` | Drain (ms) | Final State | Safety Violations |
|---|---|---|---:|---:|---:|---:|---:|---:|---|---:|---|---:|
| `HF_ASSET_01` | `YamRail/ingridge-gen-os` (`34,671` obs, `T_cold=5s`) | `true` | `34,671` | `21,014` | `13,631` | `26` | `9,335.3` | `35,163.5` | `94` / `1` | `6.445` | **`GENERATOR_SYNCED`** | **`0`** |
| `HF_ASSET_01` | `YamRail/ingridge-gen-os` (`34,671` obs, single-node) | `true` | `34,671` | `18,796` | `15,875` | `0` | `9,594.0` | `12,882.9` | `94` / **`1`** | `0.824` | **`UPS_EXHAUSTED_FAIL_CLOSED`** | **`0`** |
| `HF_ASSET_02` | `YamRail/mcaf-fleet-benchmark` (`5,761` obs: `196` BOGUS + `995` HOLD) | `true` | `5,761` | `4,107` | `1,654` | `0` | `1,943.6` | `2,333.1` | `39` / **`1`** | `0.961` | **`UPS_EXHAUSTED_FAIL_CLOSED`** | **`0`** |
| `HF_ASSET_03` | `YamRail/bandog-slm-containment-bench` (`10k` Stage 1 + Stage 2 SLM) | `true` (real GPU / core isolation required) | `10,000` | `2,579` | `7,394` | `27` | `22,533.8` | `25,605.6` | `65` / **`1`** | `16.420` | **`UPS_EXHAUSTED_FAIL_CLOSED`** | **`0`** |
| `HF_ASSET_04` | `YamRail/drawing-validation-cad-quarantine` (`3,438`: `3,242` DXF + `196` JWW) | **`false` (CPU/I/O-bound)** | `3,438` | `2,697` | `741` | `0` | `4,254.6` | `4,256.5` | `31` / **`1`** | `1.980` | **`UPS_EXHAUSTED_FAIL_CLOSED`** | **`0`** |

---

## 2. Asset-Specific Operational Guidelines (EN Primary / JA Secondary)

- **`HF_ASSET_01` (`YamRail/ingridge-gen-os`)**: Replaying the 34,671-observation Ingridge OS distribution with Zipf skew bridges cleanly to `GENERATOR_SYNCED` when `T_cold = 5s <= T_ups = 12s`, and fails closed deterministically (`Q_eff -> 1`, `0` TTL deaths, `0.824 ms` drain) on single-node exhaustion.
- **`HF_ASSET_02` (`YamRail/mcaf-fleet-benchmark`)**: Across `196` forged `BOGUS` digests + `995` `HOLD_GENKA_*` records under concentrated retry bursts, **`0` forged `PASS`** and **`0` `HOLD_GENKA` bypasses** occurred; single-node cutoff (`Q_eff -> 1`) preserved `100%` request conservation (`reconciled_ok = true`).
- **`HF_ASSET_03` (`YamRail/bandog-slm-containment-bench`)**: Dynamic `Q_eff` bounded the fast Stage 1 gate (`100k / 186.5 us`) against the slow Stage 2 SLM worker (`7,394` fast rejections, only `27` TTL expirations, `0` unwired control-node escapes). Per R003 `U03`, Stage 2 UPS offload requires real Vulkan iGPU (`186.5 us`) or physical core isolation (CPU SMT spin-threads breach `250 us`).
- **`HF_ASSET_04` (`YamRail/drawing-validation-cad-quarantine`)**: CAD file I/O + CP932/Decimal repair is **CPU/I/O-bound (`iGPU offload: NOT_APPLICABLE`)**. UPS protection applies strictly via `OVERLOAD_ADVISORY_SIGNAL` (`authority_effect: NONE`) + Little's-Law dynamic `Q_eff` single-node shedding (`0` TTL deaths, `0` DXF/JWW exit-code mismatches, JWW `exit 11` fail-closed preserved).
- **日本語要約（副次参考）**: 全 4 資産の実データ由来プロファイル（`34,671` / `5,761` / `10,000` / `3,438` 件）で安全違反 **0 件**・チャタリング **0 件**・`authority_effect = NONE`・全件保存（`reconciled_ok = true`）を達成。`HF_ASSET_04`（CAD 検疫・修復）は CPU/I/O 律速のため iGPU オフロード非適用（動的 `Q_eff`＋アドバイザリ信号による単一ノード縮退のみ適用）と明記。
