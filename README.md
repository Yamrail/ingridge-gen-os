# Ingridge Generation OS — Step 1 Minimal Vertical Boundary (`R003_STEP1`)

> **Respect & Scope Notice (Authoritative English)**
> We did not build Ingridge Generation OS to surpass Linux, POSIX, or the decades
> of operating-system, namespace, cgroup, and immutable-infrastructure engineering
> built by our predecessors. We built it because operating AI safely requires
> explicit, fail-closed control and verification boundaries on top of those great
> foundational assets. Both the necessity and the safety of these boundaries remain
> open to ongoing empirical verification and falsification.
>
> **尊重と適用範囲の宣言（日本語副）**
> 私たちは、Linux や POSIX、そして先人たちが築き上げてきた OS・namespace・cgroup・
> 不変基盤の偉大な技術資産を超えるために Ingridge Generation OS を作ったのでは
> ありません。それらを最大限に尊重したうえで、AI を安全に運用するためには明示的で
> Fail-Closed な統治・検証境界が必要だと考えたからです。その必要性も、安全性も、
> 今後の実証と反証によって問い続けます。


## Overview (Authoritative English)

This staging package records **Step 1 (`INGRIDGE_OS_KERN_INTEGRATION_R003_STEP1_B01_GATES_AND_IPC`)** on top of `Yamrail/ingridge-gen-os @ a0c8c461a57221bdab7622f8424729f458eee1c8` and `Yamrail/ingridge-kern @ f0a953e6f940abd2744ebedbaa3a2720a6f95d16` (`v0.1.0-pre.3`):

1. **Defect `B01` Fixed**: Replaced substring-based `extract_json_str` / `extract_json_bool` in `prototypes/yr-gen-supervisor/src/supervisor.rs` with a zero-dependency strict RFC 8259 recursive-descent parser (`9/9` differential cases, `0` divergences vs Python 3.12 `json.loads`).
2. **5-Predicate Fail-Closed Readiness Gate (`INT-06`)**: Implemented `src/kern_boundary.rs` + `src/bin/yr_kern_gate.rs` enforcing `CONTROL_READY`, `TELEMETRY_READY`, `ENFORCEMENT_READY`, `POLICY_BOUND`, and `WORKLOAD_START_AUTHORIZED` (`SHADOW_ONLY` structurally forces `ENFORCEMENT_READY == false`).
3. **5-Domain Cryptographic & Epoch Boundary (`INT-01` / `INT-02`)**: Strict RFC 8032 Ed25519 verifying-key boundary (`src/ed25519.rs`), peer authentication, SHA-256 payload integrity, monotonic `policy_epoch` high-water mark, and `HUMAN_ONLY` recovery approval. Zero dummy keys; R007 HMAC remains quarantined as `TEST_ONLY`.
4. **Live Step-1 Counterexamples (`6/6` Rejected Fail-Closed)**: `CE-01`, `CE-02`, `CE-03`, `CE-04`, `CE-05`, `CE-08` all live-verified with `0` `EXPLICIT_UNKNOWN` escapes and `0` False PASS (`data/step1_counterexamples.jsonl`).

## Lose Conditions & Deferred Step-2 `EXPLICIT_UNKNOWN` Scope

Step 1 does **NOT** claim full end-to-end kernel enforcement or production readiness. The following items are intentionally **unmocked** and remain **`DEFERRED_TO_STEP_2_EXPLICIT_UNKNOWN`** (`data/explicit_unknown_register.jsonl`):

- `CE-06`: Live Kern-fault → OS `HOLD` → verified workload termination (`INT-03`).
- `CE-07`: Pinned non-shadow kernel enforcement surviving OS control-plane `SIGKILL` (`INT-05`).
- `CE-09` / `UNK-R009_1-LIVE-DAEMON-INGEST`: Continuous live eBPF ringbuf consumer daemon & sticky `OBSERVABILITY_DEGRADED` latch (`INT-04`).
- `CE-10`: Concurrent OS→Kern policy update race against live RCU/`ARRAY_OF_MAPS`.
- `CE-11` / `CE-12`: Full coupled Step-2 live Sieve divergence and oracle fault-injection runner.
- `UNK-R007-01`: Physical bare-metal CPU FPU crossover threshold.

---

## 日本語要旨 (Japanese Secondary Summary)

本パッケージは `Yamrail/ingridge-gen-os`（`a0c8c461...`）に対する Step 1 最小垂直統合境界の公開ステージングです。`B01`（`extract_json_str` 厳格 RFC 8259 置換・9/9 乖離 0）、5 述語 Fail-Closed ゲート（`SHADOW_ONLY` で `ENFORCEMENT_READY == false`）、暗号 5 ドメイン境界（Ed25519 正本・R007 ダミー鍵隔離）、および Step 1 対象 6 反例（`CE-01, 02, 03, 04, 05, 08`）の 6/6 ライブ拒否を実証しました。Step 2 対象（`CE-06, 07, 09, 10, 11, 12` 等）はモックせず `EXPLICIT_UNKNOWN` として明示しています。
