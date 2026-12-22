# Ingridge Generation OS (Unified Workspace v0.5.0-r005)

**Author / Copyright**: Takehiro Otsu / YamRail  
**License**: Apache License, Version 2.0 ([LICENSE](LICENSE) | [NOTICE](NOTICE) | [LICENSING_BOUNDARIES.md](LICENSING_BOUNDARIES.md))  
**Dependencies**: **0 external registry crates** (`Cargo.lock` contains only the 11 workspace crates; Rust `std` + Python stdlib only)

---

## 1. Overview / 概要

**English:**  
**Ingridge Generation OS** is a deterministic, zero-dependency generation-management and containment layer for local open-weight AI/LLM workflows. Rather than replacing the host operating system, it enforces immutable Read-Only generation bundles, pre-boot environment verification (`yr-env-gate`), OS-level privilege separation (`yr-gen-supervisor`), deterministic ingress/egress quarantine, hash-chained audit ledgers (`factory-gate`), and atomic rollback to the previous verified generation upon fault detection.

**日本語:**  
**Ingridge Generation OS** は、ローカルのオープンウェイト AI/LLM ワークフロー向けに構築された、決定論的かつ外部依存ゼロの「世代管理・権限分離・検疫」統合基盤です。ホスト OS 自体を置き換えるのではなく、不変な Read-Only 世代束、起動前環境マニフェスト強制（`yr-env-gate`）、OS レベル権限分離（`yr-gen-supervisor`）、入口・出口の決定論的検疫、ハッシュ連鎖監査台帳（`factory-gate`）、および異常検知時の直前安定世代への原子ロールバックを一貫して強制します。

---

## 2. Claim Boundary / 主張境界

- **English:** This foundation guarantees **proof of static identity and fail-closed detection of degradation**. It never claims standalone "non-degradation" of model outputs; instead, any deviation in environment, fixed oracles (BC-D01), invariants (BC-D02), or quarantine rules triggers immediate fail-closed halt and atomic rollback. All automated gates, sensors (`yr-cvss4`), and control boards (`board-dag`) carry `authority_effect: NONE`; final value judgments, approvals, and canonical promotion belong exclusively to the **Human Gate (HITL)**.
- **日本語:** 本基盤が保証する範囲は **「静的同一性の証明と劣化の Fail-closed 検知」** です。推論出力の「無劣化」を単独で主張することはありません。環境・固定オラクル（BC-D01）・不変条件（BC-D02）・検疫ルールのいずれかに逸脱を検知した瞬間に Fail-closed で停止し、直前の検証済み世代へ原子ロールバックします。すべての自動ゲート・表示センサー（`yr-cvss4`）・制御盤面（`board-dag`）は `authority_effect: NONE` であり、価値判断・最終承認・正本昇格は **人間ゲート（Human Gate / HITL）** のみが担います。

---

## 3. Workspace Composition (11 Rust Crates + Control Board) / 構成一覧

Detailed architecture and module responsibilities are documented in [docs/ARCHITECTURE_OVERVIEW.md](docs/ARCHITECTURE_OVERVIEW.md).

| # | Module | Path | Role (EN / JA) | External Deps |
|---|--------|------|----------------|---------------|
| 1 | `yr-utf8-geom` | `crates/yr-utf8-geom` | Ingress: AVX2+scalar strict UTF-8 & geometry precheck / 厳格UTF-8・ジオメトリ前処理 | 0 |
| 2 | `yr-bandog` | `crates/yr-bandog` | Ingress: 3-stage JSON/ZIP-bomb/traversal/symlink/XXE gate / 3段階ファイル搬入検疫 | 0 |
| 3 | `yr-cad-quarantine` | `crates/yr-cad-quarantine` | Ingress: DXF/P21/SFC/JWW structure & prompt-injection guard / CAD図面検疫 | 0 |
| 4 | `mcaf-router` | `crates/mcaf-router` | Pre-boot: Deterministic fleet router, GENKA & HITL verifier / Fleet制御・HITL検証 | 0 |
| 5 | `yr-env-gate` | `prototypes/yr-env-gate` | Pre-boot: Environment manifest & snapshot enforcement (N-01) / 起動前環境強制 | 0 |
| 6 | `yr-gen-supervisor` | `prototypes/yr-gen-supervisor` | Supervisor: RO bundles, OS isolation & atomic rollback / OS隔離・原子ロールバック | 0 |
| 7 | `factory-gate` | `.` (root) | Ledger: Campaign budget & N-02 generation audit digest chain / 予算台帳・監査連鎖 | 0 |
| 8 | `yr-gates` | `crates/yr-gates` | Guard: 122 deterministic rules, safety DAG & sandbox checks / 決定論ルール群 | 0 |
| 9 | `yr-calc-gate` | `crates/yr-calc-gate` | Guard: Safety factor, stress, tolerance, checked budget & prob bounds / 確定計算ゲート | 0 |
| 10 | `yr-cvss4` | `crates/yr-cvss4` | Sensor: CVSS v4.0 calculator (`DISPLAY_GRADE`, Non-Authority) / CVSS表示センサー | 0 |
| 11 | `yr-pub-quarantine` | `crates/yr-pub-quarantine` | Egress: 12-rule public release quarantine (no raw secret echo) / 出口公開検疫 | 0 |
| — | `board-dag` R003 | `board_control/` | Control Board: Severity discipline, fencing & publish gate (Python stdlib) / 制御盤面 | 0 (stdlib) |

---

## 4. OS-Level Privilege Separation / OS レベル権限分離仕様

**Status / 状態**: `H-OS-ISOLATION: VERIFIED_LIFTED` (Verified on both Linux `linux_ns` and Windows `windows_acl_job` / Linux・Windows 両実機で実証済み)

- **Linux (`linux_ns`)**:
  - `unshare` (user / mount / network namespaces) + `setpriv` full capability drop (`--inh-caps=-all --ambient-caps=-all --bounding-set=-all --no-new-privs`).
  - `deny_read_write` directories (`oracles/`, etc.) hidden via tmpfs overmount; single files hidden via read-only `/dev/null` bind mount.
  - `deny_write` targets (`durable_ledger/`, generation bundles, gate binaries) enforced via read-only bind mounts.
  - `memory_limit_bytes == 0` is treated as unspecified (unlimited).
- **Windows (`windows_acl_job`)**:
  - Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` always enabled; `JOB_OBJECT_LIMIT_PROCESS_MEMORY` applied when `memory_limit_bytes > 0`, and `0` treated as unspecified matching Linux).
  - Win32 kernel share-mode locks (`CreateFileW`: `dwShareMode = 0` for `deny_read_write`, `FILE_SHARE_READ` for `deny_write`), NTFS ACL enforcement, and automatic `VolatileSandbox` cleanup on drop.

---

## 5. Offline Build & Verification / オフラインビルド・検証手順

All builds and tests run completely offline (`--offline`) with zero external crates.

```bash
# 1. Run all 11 Rust crate tests (offline) / 全11クレートテスト実行
cargo test --workspace --offline --all-targets

# 2. Run Clippy with warnings denied / Clippy 厳格検査 (0 warnings)
cargo clippy --workspace --offline --all-targets -- -D warnings

# 3. Build CLI binaries for pipeline & bridge / CLI バイナリビルド
cargo build --offline \
  -p yr-cvss4 --bin yr-cvss4 \
  -p yr-pub-quarantine --bin yr-pub-quarantine \
  -p yr-utf8-geom --bin yr-utf8-geom \
  -p yr-bandog --bin yr-bandog \
  -p yr-cad-quarantine --bin yr-cad-quarantine \
  -p yr-calc-gate --bin yr-calc-gate

# 4. Run public release quarantine sweep / 公開検疫スキャン (0 violations)
./target/debug/yr-pub-quarantine scan . --allowlist quarantine_allowlist.tsv

# 5. Run board-dag R003 (117 tests) and cross-layer bridge tests / 盤面・結合テスト
python3 -m unittest discover -s board_control/board-dag -p "test_*.py"
python3 -m unittest board_control/test_unified_bridge.py
```

---

## 6. Licensing & Governance / ライセンスおよび統治

See [LICENSING_BOUNDARIES.md](LICENSING_BOUNDARIES.md) for the Apache-2.0 unified workspace terms, dual-licensing separation from standalone GPL-3.0/AGPL-3.0 repositories, and third-party attributions (`NOTICE`).

---

## 7. Empirical Benchmark & Adaptive Routing Evidence (R001–R009) / 実証ベンチマーク・適応ルーティング証跡

Full bilingual reports: **[BENCHMARK_REPORT_EN.md](BENCHMARK_REPORT_EN.md)** | **[BENCHMARK_REPORT_JA.md](BENCHMARK_REPORT_JA.md)**

Across **34,455 SHA-256 hash-chained evaluations** (cumulative R003–R009 spend: **\$4.951547**, **0 UNKNOWN** across all 6,871 length escalations) on `openai/gpt-oss-20b` and `openai/gpt-oss-120b` through Ingridge's deterministic Rust gates:

| Suite (Full Test Set) | Model | Stage 1: R004 (512 Fixed) | Stage 2: R006+R009 (512→2048 Adaptive) | Stage 3: R007+R007b (+ Calc Offload) |
|---|---|---:|---:|---:|
| HumanEval (164) | `gpt-oss-20b` | 71.95% (118/164) | **95.73% (157/164, +23.78 pt)** | — |
| HumanEval (164) | `gpt-oss-120b` | 80.49% (132/164) | **95.12% (156/164, +14.63 pt)** | — |
| GSM8K (1,319) | `gpt-oss-20b` | 90.98% (1,200/1,319) | 95.45% (1,259/1,319, +4.47 pt) | **96.29% (1,270/1,319, +0.84 pt)** |
| GSM8K (1,319) | `gpt-oss-120b` | 92.49% (1,220/1,319) | 95.98% (1,266/1,319, +3.49 pt) | **97.19% (1,282/1,319, +1.21 pt)** |
| MMLU-Pro (12,032) | `gpt-oss-20b` | 55.01% (6,619/12,032) | **70.14% (8,439/12,032, +15.13 pt)** | — |
| MMLU-Pro (12,032) | `gpt-oss-120b` | 63.39% (7,627/12,032) | **76.93% (9,256/12,032, +13.54 pt)** | — |

- **Design Conclusion / 設計結論**: 20B/120B open-weight models under Ingridge deterministic control reach **95–97.2%** on coding & structured arithmetic at minimal cost, while persistent `finish_reason=length` at `max_tokens=2048` on MMLU-Pro (only 3.0% / 362 items on 120B) marks the exact deterministic routing boundary (`ESCALATE_TO_FRONTIER_OR_RAG`) to escalate immediately to **RAG or frontier / 550B–1T+ models**.
- **Sentry Agent Tracing (R001 + R009)**: **943 production-scale traces** (`1,231` `gen_ai.chat` LLM spans, `222` `yr_calc_gate_eval` tool spans, `943` `ingridge.deterministic_gate` spans) verified live on [Sentry Traces (`ingridge-gen-os-python`)](https://yamrail.sentry.io/explore/traces/?project=4512610129674240).
- **Verified Ledger Tail SHA-256 Hashes**:
  - R004 (`27,030` entries): `a5a47140a01efd96dfda4c8b36d0153662975453e693aaec959f7b1d54045d7a`
  - R006 (`6,369` entries): `3b438b8cbfbd7cfe39c4b0d1366f5358e0fc2eb17c31cf18865c6e998cda47ca`
  - R007+R007b (`113` entries): `41ab905abfb634242340c51c3ff0ce0d5fb70118367f9ce6a9a588fc24e44f3a`
  - R009 (`943` entries): `b5867934533183db1e20f28a5ce4f24e5a42403869f292a66b46d97241b61a88`

---

## CIEP P018 Research Prototype (`prototypes/yr-ciep-p018/`, Status: `HOLD`)

> **Language Policy**: English is the **primary / authoritative** version; Japanese is **secondary / non-authoritative** (English prevails on any discrepancy).  
> **Governance Banner (`HOLD` / `Sieve: GO_HOLD` / `IV&V: PARTIALLY_VERIFIED`)**: `verdict: HOLD` | `human_review_required: true` | `canonical_production_status: false` | `production_integration_authorized: false` | `hold_release_authorized: false` | `authority_effect: NONE` | `d01_d06_adoption: HUMAN_HOLD` | `adaptive_routing_decision: DO_NOT_IMPLEMENT_SINGLE_PATH_ONLY` | `atg_theorem_claim: NOT_APPLICABLE`.  
> *(日本語参考: HOLD / Sieve: GO_HOLD / IV&V: PARTIALLY_VERIFIED / 人手ゲート必須 / 権限影響なし / 適応ルーティング不採用 / ATG定理非適用)*  
> This is a versioned research/sandbox release (`v0.2.0-ciep-p018-hold-r2`) and does **not** lift `HOLD` or authorize production integration.

- **Boundary Statement (EN / JA)**:
  - **EN**: Common-index optimization is strong on concentrated retries, hot-key spikes, and bursty event/telemetry ingestion (e.g., disaster/river monitoring bursts), while sparse/distributed workloads are dominated by mandatory boundary-validation fixed costs (`~5.24–5.60 us/record` in Group D; `~16.2 us/record` in MCAF 5,761-obs run).
  - **JA**: 共通添字最適化は集中リトライ・ホットキー急増・突発イベント／テレメトリ取込（例：防災・河川監視のバースト）に強く、疎／分散ワークロードでは必須の境界検証固定費（Group Dで約`5.24–5.60 us/件`、MCAF 5,761件計測で約`16.2 us/件`）が支配的となる。
- **Zero-Dependency Rust Crate (`std` only, `#![forbid(unsafe_code)]`, 0 warnings)**: [`prototypes/yr-ciep-p018/`](prototypes/yr-ciep-p018/) (`cargo clippy --all-targets --offline -- -D warnings`, `cargo test --release --offline`: **46 / 46 EXECUTED_PASS**, 4/4 mutant kills, F01–F14 + `X05` NaN/Inf non-finite metric containment hardened).
- **Same-Machine CIEP F01 IV&V** (`Intel Core i5-8250U`, `rustc 1.100.1`, `-C opt-level=3`; [`IVV_BOUNDARY_SUMMARY_20261218.md`](prototypes/yr-ciep-p018/IVV_BOUNDARY_SUMMARY_20261218.md)):
  - `n=400` hotspot speedup: **`21,709.60x`** (`88,028.07 ms -> 4.055 ms`; collisions `79,800 -> 399`); asymptotic shift `Theta(n^4)/Theta(n^2) -> Theta(n log n)/Theta(n)`. *(EN: Prior `3,192x` was cross-environment; `n=10` was `0.96x`. / JA: 既報の3,192倍は異機種比較であり、n=10は0.96x。)*
- **46-Cell Multi-Regime Breakeven & MCAF-Fleet IV&V** (`prototypes/yr-ciep-p018/ivv_evidence/`):

| Regime / Workload | Measured Boundary (`B_NEW_SHARED_INDEX` vs `C_OLD_EQUIVALENT_VALIDATION`) |
|---|---|
| Group D validation fixed cost | `5.236 – 5.596 us/record` (flat across all 46 cells) |
| R1 Single Hot Entity | `r=1..4` `OLD_FASTER` (`0.70–0.80x`), `r=6..12` `TIE` (`0.956–0.985x`), `r>=16` `NEW_FASTER` (up to **`1,256.99x`** @ `r=200`) |
| R2 Uniform (`E x r`) | `E=128, r=4` `NEW_FASTER` (`1.107x`); `E=16, r=64` `NEW_FASTER` (**`428.30x`**) |
| R3 Skew (`N=500`) | `share=0.10` `NEW_FASTER` (`2.286x`), `share=0.25` (**`63.26x`**); `B` flat `5.09–5.54 ms` |
| R4 Read/Write Ratio | `100:0`..`10:90` all `NEW_FASTER` (`3.71x–12.39x`) |
| R5 Collision Density (`N=500`) | `LOW(100x5)` `1.375x` -> `HIGH(5x100)` **`488.50x`** |
| Distributed MCAF (`5,761` obs) | `93.558 ms` median (`p95=121.176 ms`, `p99=200.611 ms`, `61,577.0 rec/s`, RSS `70.65 MB`; `0.122x` vs simplified old) |
| Equivalence & Safety | `0` mismatches, `0` `BOGUS`/`HOLD_GENKA` `PASS` leaks, `4/4` forged `PASS` rejected, router/GENKA `u64` unchanged |

- **Adaptive Routing & ATG Notice**: `adaptive_routing_decision: DO_NOT_IMPLEMENT_SINGLE_PATH_ONLY` (design study only; cold-path gain `~3.8 us/rec` does not justify `Theta(n^4)` misprediction DoS or dual-path audit complexity). `atg_theorem_claim: NOT_APPLICABLE` (classical data-structure remediation, not an ATG lower-bound theorem proof).
- **R002 Stress-Strain & Fracture Characterization (`prototypes/yr-ciep-p018/ivv_evidence/SPILLWAY_FRACTURE_R002/`)** *(Isolated Sandbox Harness — NOT Live Production SLA; `Intel Core i5-8250U`, 4C/8T, `rustc 1.100.1`, hard memory cap `<= 1024 MB`)*:
  - **`SURF-01-FIX` (Dynamic Little's-Law Queue Cap `Q_eff`)**: Cut `DEGRADED_DOWNSTREAM_10X` (`400 us/rec`) in-queue TTL deaths from **`86.7%` (`4,335/5,000`) -> `0.0%` (`0/5,000`)** (`min_q_eff = 48`), with **100% request conservation (`reconciled_ok = true`)** across all 7 hydrographs.
  - **Elastic -> Yield -> Plastic -> Fracture**: Elastic `0.5x` (`p99 = 122.6 us`, `p99.99 = 254.6 us`, `peak_q = 2`) -> Yield `1.0x` (`peak_q = 318`) -> Plastic `2x–100x` (`peak_q <= 441`, `drain <= 23.1 ms`, `0` TTL deaths at `>=20x`) -> Total Blackout (`Q_eff -> 1`, `60 us` drain on recovery) -> Resource Fracture (`8`-thread CPU sat + `512 MB` mem + `12,000` 6-class adversarial attacks: `p99.9 = 3.59 ms`, `p99.99 = 17.08 ms`, `max = 38.99 ms`, **`0 / 12,000` safety violations**).
- **R003/R004 UPS Cold-Start Bridge & 4-Asset Real-Data Stress (`UPS_BRIDGE_R003/`, `REALDATA_4ASSET_UPS_R004/`)** *(Isolated Sandbox Harness — NOT Live Production SLA)*:
  - Hysteresis anti-chatter (`min_hold = 500 ms`): **`chatter_events = 0`** across `MULTI_PEAK` & `RETRY_FEEDBACK` waves (`authority_effect: NONE` on all `OVERLOAD_ADVISORY_SIGNAL` events).
  - Cold-start bridge (`T_ups_battery = 12s`): `T_cold = 2s/5s/10s` (`5x`/`20x`) cleanly bridged to `GENERATOR_SYNCED` (`0` TTL deaths, `520 us–1.06 ms` drain); `T_cold = 30s` and generator failure (`U04` + `12,000` attacks) transitioned deterministically to `UPS_EXHAUSTED_FAIL_CLOSED` (`Q_eff -> 1`, `reconciled_ok = true`, **`0 / 12,000` safety violations**).
  - Real-data-derived 4-asset stress (`34,671` Ingridge OS / `5,761` MCAF / `10,000` BanDog Stage 1+2 / `3,438` CAD DXF+JWW CPU/IO-bound `iGPU=false`): **`safety_violations = 0`**, **`chatter_events = 0`**, **`reconciled_ok = true`** across all 4 assets (`cargo run --release --offline --bin spillway_ups_r003`).
- **Reproducible Self-Test Procedure (Zero-Dependency Rust, Offline)**:
  ```bash
  cd prototypes/yr-ciep-p018
  cargo run --release --offline --bin spillway_fracture_r002
  ```
  Verify four structural invariants on your own hardware (e.g., Xeon/EPYC): (1) 100% request accounting conservation (`submitted == completed + rejected_full + expired_ttl`), (2) `SURF-01-FIX` dynamic `Q_eff` eliminating in-queue TTL death under `10x` downstream degradation, (3) `Q_eff -> 1` cutoff on total blackout with clean recovery, and (4) **`0 / 12,000` safety violations** even at resource fracture. *(Isolated sandbox harness — NOT a live production SLA.)*
- **Author's Engineering Note (EN Primary / JA Secondary)**:
  - **EN**: Why we pushed this benchmark to fracture: This work was built to test where the system actually breaks under harsh, high-stakes burst workloads—not just how fast it looks in the elastic region. All stress-strain and fracture numbers reported here come from an isolated sandbox harness on a modest laptop CPU and are NOT live production SLAs. If this architecture looks useful for your domain, please take the zero-dependency Rust harness, run it on your own hardware (e.g., Xeon/EPYC servers), verify whether the same Elastic -> Yield -> Plastic -> Fail-Closed Fracture characteristics hold in your environment, and use it where it helps.
  - **JA**: 破断限界まで計測した理由（参考訳）：本検証は、平時の弾性域での速さを見せるためではなく、厳しい高責任用途の突発負荷において「どこでどう壊れるか」の限界を把握するために行った。ここに示す応力-ひずみ・破断データは隔離サンドボックス環境での実測値であり、本番SLAではない。もし現場の用途に使えそうであれば、ゼロ依存のRust計測ハーネスを自前の計算機（Xeon等）へ持ち込み、同様の「弾性→降伏→塑性→Fail-closed破断」特性が再現するか自前検証のうえ、役立つ範囲で活用してほしい。
- **1.2M Dirty Real-Corpus Stress Test** ([`YR_CIEP_P018_REAL_CORPUS_1M_REPORT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_REAL_CORPUS_1M_REPORT_20261218.yaml)): **1,207,343** heterogeneous public records (`28,210.6 rec/s`, Peak RSS `4,051.28 MB`, 0 panics, 0 authority amplification, 0 silent DENY loss, 0 forged PASS; zero raw third-party corpora redistributed).
- **Step 5 Read-Only Shadow Replay** ([`YR_CIEP_P018_STEP5_SHADOW_REPORT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_STEP5_SHADOW_REPORT_20261218.yaml)): **34,671** Ingridge OS + **5,761** MCAF-Fleet real observations replayed with 0/186 source mutations and bit-exact 2-run `dump_hash` parity.
- **J-AISI v1.20 Audit, Sieve & Manifest**: [`YR_CIEP_P018_J_AISI_V120_SAFETY_AUDIT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_J_AISI_V120_SAFETY_AUDIT_20261218.yaml) | [`YR_CIEP_P018_SIEVE_PRE_PUBLISH_REPORT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_SIEVE_PRE_PUBLISH_REPORT_20261218.yaml) (`GO_HOLD`) | [`prototypes/yr-ciep-p018/SHA256SUMS`](prototypes/yr-ciep-p018/SHA256SUMS) (61 files; note: top-level `RELEASE_SHA256SUMS.txt` is the frozen pre-CIEP `v0.5.0-r005` baseline manifest).
- **Remaining Blockers (`BLOCKER-01..04`)**:
  1. `BLOCKER-01 (GOVERNANCE): D01-D06 canonical adoption and explicit HOLD release approval` *(JA: D01-D06の正本採否および明示的なHOLD解除承認)*
  2. `BLOCKER-02 (J-AISI 3.6 / GAP-01): Ed25519 caller authentication and SignedIngressEnvelope verification` *(JA: Ed25519呼出元認証およびSignedIngressEnvelope検証)*
  3. `BLOCKER-03 (J-AISI 3.11.2 / GAP-03): Read-only CiepAdvisorySignal upstream control-plane integration` *(JA: 上流制御プレーンとの読み取り専用CiepAdvisorySignal連携)*
  4. `BLOCKER-04 (ADAPTER VOCABULARY): Approval of ADAPTER_CONTRACT_DRAFT_20261218.yaml mappings` *(JA: ADAPTER_CONTRACT_DRAFT_20261218.yaml マッピングの承認)*

---

## Deterministic Spatial Data Substrate (`AtgreSQL` — Optional Out-of-Process Engine)

### English (Primary)
Ingridge OS supports **AtgreSQL** ([Yamrail/atgresql (`v0.1.0` @ `01893fee8f49`)](https://github.com/Yamrail/atgresql) ([HF Evidence Dataset](https://huggingface.co/datasets/YamRail/atgresql-evidence-bench) · [HF Interactive Demo](https://huggingface.co/spaces/YamRail/atgresql-zetaris-demo)), `PostgreSQL License`, `0` external crates, `0` `mmap`, `0` GPL/PostGIS links) as an isolated out-of-process spatial data substrate via Mode A (Strict NDJSON IPC) and Mode B (PostgreSQL Wire Protocol v3 for federated harnesses such as Zetaris). All governance proofs (OS `flock`/`LockFileEx` pinning, `16 MiB` bounded All-or-Nothing output, `.atgz` `(epoch, segment_digest)` binding, and `8/8` reachable state-space 1:1 receipts) are sealed under R028 (`SHA256: f546a4250a4f3ac6de3a35238f2c7c67de7375f0273908f3785e3a558c2fbb44`).

### 日本語（Secondary）
Ingridge OS は、厳格なプロセス外境界（Mode A: JSON IPC / Mode B: PG Wire v3）を介して純 Rust スタンドアロン空間 RDB **AtgreSQL**（[Yamrail/atgresql (`v0.1.0` @ `01893fee8f49`)](https://github.com/Yamrail/atgresql) ([HF Evidence Dataset](https://huggingface.co/datasets/YamRail/atgresql-evidence-bench) · [HF Interactive Demo](https://huggingface.co/spaces/YamRail/atgresql-zetaris-demo))、PostgreSQL License、外部クレート `0`、`mmap` `0`、GPL/PostGIS リンク `0`）を接続できます。R028 監査閉塞マニフェスト（`f546a425...`）により Fail-Closed 契約・OS ファイルロック保護・16 MiB 有界出力が実証済みです。
