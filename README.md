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

> **Governance Banner (`HOLD` / `Sieve: GO_HOLD`)**: `verdict: HOLD` | `human_review_required: true` | `canonical: false` | `production_integration_authorized: false` | `hold_release_authorized: false` | `authority_effect: NONE` | `d01_d06_adoption: HUMAN_HOLD`. This is a versioned research/sandbox release (`v0.2.0-ciep-p018-hold`) and does **not** lift `HOLD` or authorize production integration.

- **Zero-dependency Rust crate (`std` only, `#![forbid(unsafe_code)]`, 0 warnings)**: [`prototypes/yr-ciep-p018/`](prototypes/yr-ciep-p018/) (`cargo fmt --check`, `cargo clippy --all-targets --offline -- -D warnings`, `cargo test --release --offline`: **43 / 43 PASS**, 4/4 mutant kills, F01–F14 hardened).
- **F01 Quartic Blowup Fix (`n=400` revisions on 1 entity)**: `79,800 → 399` conflicts (**200x**), `28,152.4 ms → 8.819 ms` (**3,192x**), `21.76 MB → 0.56 MB` (**39.1x**).
- **1.2M Dirty Real-Corpus Stress Test** ([`YR_CIEP_P018_REAL_CORPUS_1M_REPORT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_REAL_CORPUS_1M_REPORT_20261218.yaml)): **1,207,343** heterogeneous public records (`28,210.6 rec/s`, Peak RSS `4,051.28 MB`, 0 panics, 0 authority amplification, 0 silent DENY loss, 0 forged PASS; zero raw third-party corpora redistributed).
- **Step 5 Read-Only Shadow Replay** ([`YR_CIEP_P018_STEP5_SHADOW_REPORT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_STEP5_SHADOW_REPORT_20261218.yaml)): **34,671** Ingridge OS + **5,761** MCAF-Fleet real observations replayed with 0/186 source mutations and bit-exact 2-run `dump_hash` parity.
- **J-AISI v1.20 Audit & Sieve Pre-Publish Gate**: [`YR_CIEP_P018_J_AISI_V120_SAFETY_AUDIT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_J_AISI_V120_SAFETY_AUDIT_20261218.yaml) | [`YR_CIEP_P018_SIEVE_PRE_PUBLISH_REPORT_20261218.yaml`](prototypes/yr-ciep-p018/YR_CIEP_P018_SIEVE_PRE_PUBLISH_REPORT_20261218.yaml) (`GO_HOLD`) | [`SHA256SUMS`](prototypes/yr-ciep-p018/SHA256SUMS) (`677502e03b89bf96...`).
- **Remaining Blockers (`BLOCKER-01..04`)**:
  1. `BLOCKER-01`: Human Gate sign-off on `D01–D06` canonical adoption and explicit `HOLD` release.
  2. `BLOCKER-02` (J-AISI §3.6 / GAP-01): Implement Ed25519 caller authentication (`SignedIngressEnvelope` / `IngressVerifier`).
  3. `BLOCKER-03` (J-AISI §3.11.2 / GAP-03): Wire read-only `CiepAdvisorySignal` handoff into upstream control planes (`FactoryGate` / `MCAF Router`) while keeping `authority_effect=NONE`.
  4. `BLOCKER-04`: Human Gate approval of `ADAPTER_CONTRACT_DRAFT_20261218.yaml` vocabulary mappings.
