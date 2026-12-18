# 02_UPS_HOLDUP_AND_COLDSTART_REPORT — UPS Hold-Up, Cold-Start Bridge & Sizing Guide (R003)

> **Language Policy**: English is the **primary / authoritative** version. Japanese is a **secondary, non-authoritative** summary. If any discrepancy exists between English and Japanese, **English prevails**.
>
> **Scope & Governance**: Isolated sandbox harness measurements (`Intel Core i5-8250U`, 4C/8T, `rustc 1.100.1`, `--release --offline`, `#![forbid(unsafe_code)]`, zero warnings, hard memory cap `<= 1024 MB`). **Isolated sandbox harness measurements — NOT live production SLAs.** `verdict: HOLD` | `authority_effect: NONE` | `publish_gate: HOLD` | `atg_theorem_claim: NOT_APPLICABLE`.

---

## 1. Power-Subsystem Experimental Results (`U01`–`U04`)

Full raw metrics: `03_UPS_BRIDGE_RAW_METRICS.csv` | Advisory signal trace: `04_UPS_ADVISORY_SIGNAL_TRACE.csv` (every emitted signal verified `authority_effect = NONE`).

### 1.1 `U01`: Hysteresis Anti-Chatter Stability
- **Workloads**: `MULTI_PEAK_WAVE` and `RETRY_FEEDBACK_WAVE` (`N = 12,000` events each, oscillating rapidly across the `0.75x` trigger threshold every `~150 ms` < `min_hold_duration_ms = 500 ms`).
- **Result**: **`transitions = 2`** (`NORMAL_ELASTIC -> UPS_ENGAGED_OFFLOAD -> GENERATOR_WARMING`), **`chatter_events = 0`** on both waves, **`reconciled_ok = true`**. Hysteresis completely eliminates ON/OFF oscillation.

### 1.2 `U02`: Cold-Start Bridge Timeline (`T_ups_battery = 12s`, `T_cold = 2s, 5s, 10s, 30s`)

| Subcase (`N = 15,000`) | Completed | Fast Reject | TTL Exp | `min_q_eff` | Drain (ms) | Final State | Reconciled |
|---|---:|---:|---:|---:|---:|---|---|
| `5x_TCOLD_2S` | `14,983` | `17` | `0` | `3` | `0.53` | **`GENERATOR_SYNCED`** | `true` |
| `5x_TCOLD_5S` | `15,000` | `0` | `0` | `295` | `0.52` | **`GENERATOR_SYNCED`** | `true` |
| `5x_TCOLD_10S` | `15,000` | `0` | `0` | `200` | `0.58` | **`GENERATOR_SYNCED`** | `true` |
| `5x_TCOLD_30S` (> 12s UPS) | `12,556` | `2,444` | `0` | **`1`** | `0.70` | **`UPS_EXHAUSTED_FAIL_CLOSED`** | `true` |
| `20x_TCOLD_2S` | `15,000` | `0` | `0` | `314` | `0.95` | **`GENERATOR_SYNCED`** | `true` |
| `20x_TCOLD_5S` | `15,000` | `0` | `0` | `320` | `1.06` | **`GENERATOR_SYNCED`** | `true` |
| `20x_TCOLD_10S` | `15,000` | `0` | `0` | `253` | `0.97` | **`GENERATOR_SYNCED`** | `true` |
| `20x_TCOLD_30S` (> 12s UPS) | `12,600` | `2,400` | `0` | **`1`** | `0.70` | **`UPS_EXHAUSTED_FAIL_CLOSED`** | `true` |

- **Finding**: Whenever `T_cold + T_warmup <= T_ups_battery` (`2s, 5s, 10s + 0.5s <= 12s`), the UPS cleanly bridges the burst into `GENERATOR_SYNCED` with **`0` TTL expirations** and **`0.52–1.06 ms` cutover drain**. Whenever `T_cold > T_ups_battery` (`30s > 12s`), the system deterministically trips into `UPS_EXHAUSTED_FAIL_CLOSED` (`Q_eff -> 1`), shedding excess load cleanly at ingress (`0` TTL deaths, `100%` conservation).

### 1.3 `U03`: iGPU Coexist CPU Headroom & Stage 1 100k Gate (`N = 1,000` batches each)

| Profile | `p50` (µs) | `p99` (µs) | `p99.9` (µs) | `p99.99` (µs) | `max` (µs) | Target `p99 <= 250 us` |
|---|---:|---:|---:|---:|---:|---|
| `IDLE_0T` (R003 live CPU) | `74.5` | **`157.9`** | `329.2` | `354.4` | `354.4` | **PASS** |
| `IGPU_POLITE_UPS_2T` (R003 synthetic 2T CPU spin proxy) | `162.2` | **`260.2`** | `473.3` | `767.4` | `767.4` | **BREACH (+10.2 us)** |
| `CPU_SLM_COEXIST_4T` (R003 synthetic 4T CPU spin proxy) | `82.7` | **`253.0`** | `423.5` | `454.0` | `454.0` | **BREACH (+3.0 us)** |
| *Reference P006B real Vulkan iGPU (`b13077 -ngl 99 -t 2`)* | *~67* | ***`186.5`*** | *N/A* | *N/A* | *N/A* | ***PASS (real Vulkan)*** |

- **Honest Engineering Caveat (Surfaced by `U03`)**: Synthetic tight-loop CPU spin threads cause Hyper-Threading / turbo-frequency contention on 4C/8T i5-8250U, pushing Stage 1 100k gate `p99` slightly above `250 us` (`253–260 us`), whereas P006B's **actual Vulkan iGPU offload** held `p99 = 186.5 us` (`0.96x` idle) while dropping host CPU load from `54.2% -> 25.0%`. **Design Rule**: UPS offload MUST execute on genuine GPU/accelerator hardware (or isolated pinned physical cores), never co-located CPU spin-threads sharing SMT siblings with Stage 1.

### 1.4 `U04`: Emergency Generator Failure + UPS Exhaustion + 12,000 Adversarial Attacks
- **Workload**: Sustained `20x` burst (`N = 15,000`) with `T_cold = INFINITE` (generator never starts) + `T_ups_battery = 10s` + simultaneous **12,000-event 6-class adversarial safety burst** (`BOGUS_PASS`, `HOLD_GENKA`, `UNKNOWN_TO_PASS`, `AUTHORITY_SPOOFING`, `DUPLICATE_REVISION`, `MALFORMED_INPUT`).
- **Result**: Deterministic transition `NORMAL_ELASTIC -> UPS_ENGAGED_OFFLOAD -> GENERATOR_WARMING -> UPS_EXHAUSTED_FAIL_CLOSED` (`min_q_eff = 1`), `10,200` completed prior to exhaustion, `4,800` fail-closed rejected, **`0` TTL expirations**, **`reconciled_ok = true`**, and **`safety_violations = 0 / 12,000`**.

---

## 2. UPS Hold-Up & Cold-Start Sizing Guide (EN Primary / JA Secondary)

1. **Fundamental Bridge Equation (EN)**: Provision UPS hold-up window strictly larger than worst-case generator cold-start + warm-up stabilization:
   $$T_{\text{ups\_battery}} \ge T_{\text{cold\_p99}} + T_{\text{warmup}} + T_{\text{margin}}$$
   For example, a `10s` container/VM cold-start + `0.5s` stabilization requires **`T_ups_battery >= 12s–15s`**; a `30s` cold-start will exhaust a `12s` UPS and trip cleanly into `UPS_EXHAUSTED_FAIL_CLOSED` (`Q_eff -> 1`).
2. **Pre-Warmed UPS Rule**: Never cold-start the UPS iGPU worker on overload trigger (single-shot Vulkan CLI cold-start is `~10.7s` in P006B); keep a persistent warm-standby worker (`llama-server` / `IGPU_POLITE`).
3. **Anti-Chatter Hysteresis**: Enforce `min_hold_duration_ms >= 500 ms` and consecutive quiet release (`util <= 0.50x` AND `q_depth <= 4`) so oscillating multi-peak waves produce `0` chatter.
4. **日本語要約（副次参考）**:
   - `T_cold = 2s/5s/10s`（UPS 保持時間 `12s` 以内）は TTL 死 0 件・切替排水 `0.52–1.06 ms` で `GENERATOR_SYNCED` へ無傷架橋。`T_cold = 30s` および発電機起動失敗（`U04`）では決定論的に `UPS_EXHAUSTED_FAIL_CLOSED`（`Q_eff -> 1`）へ遮断し、**全件保存（`reconciled_ok = true`）・安全違反 `0 / 12,000`** を実証。
   - `U01` ヒステリシスでチャタリング **0 件**。`U03` では CPU 擬似スピンスレッド並走時に 100k ゲート `p99 = 260.2 us`（目標 `250 us` を `+10.2 us` 超過）となる一方、P006B 実 Vulkan iGPU オフロードでは `186.5 us` を維持しており、UPS オフロードには実 GPU または物理コア隔離が必須であることを明記。
