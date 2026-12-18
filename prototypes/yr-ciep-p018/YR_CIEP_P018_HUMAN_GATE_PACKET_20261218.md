# YR CIEP P018 — Human Gate Decision Packet (2026-12-18)

- **Owner / Approver**: Takehiro Otsu (大津 岳広)
- **Target Crate**: `yr-ciep-p018` (`v0.2.0`, zero external dependencies, `#![forbid(unsafe_code)]`, 0 compiler warnings)
- **Governance State**: **`HOLD`** | `human_review_required: true` | `canonical: false` | `production_integration_authorized: false` | `authority_effect: NONE`
- **Evidence Basis**:
  - `tests/regression_suite.rs`: **43 / 43 PASS** (Original 20, A1–A7, Q + 12-pair matrix, F01–F14, 4/4 mutants killed, Ingridge OS & MCAF-Fleet adapters)
  - `YR_CIEP_P018_REAL_CORPUS_1M_REPORT_20261218.yaml`: **1,207,343** real dirty records (`28,210.6 rec/s`, `4,051.28 MB` Peak RSS, 0 panics, 0 authority amplification, 0 silent DENY loss, 0 forged PASS, 0 G: mutation)
  - `ADAPTER_CONTRACT_DRAFT_20261218.yaml` (read-only inventory of `Yamrail/ingridge-gen-os@eecfb8c76a4f` & `Yamrail/mcaf-fleet-benchmark@d83bfc102852`)
  - `YR_CIEP_P018_J_AISI_V120_SAFETY_AUDIT_20261218.yaml` (strict J-AISI v1.20 mapping)

---

## 1. Before / After Table — `remaining_unknown_shelf_for_real_shadow_indexing`

| Domain | Item | Before (P018 Core) | After (Real Repo Inventory) | Status |
|---|---|---|---|---|
| **Ingridge OS** | Generation lifecycle & ledger format | `UNKNOWN` | `src/generation.rs` (`GEN_ACTIVATE`, `GEN_BOOT_ALLOW`, `GEN_BOOT_HOLD`, `GEN_ROLLBACK`, `GEN_EXEC_VERDICT`) + `evidence/*_ledger.jsonl` (`prev_sha256` / `entry_sha256`, `gate_ok`, `pass`) | **CLOSED_WITH_EVIDENCE** |
| **Ingridge OS** | Env-gate manifest & runtime snapshot format | `UNKNOWN` | `prototypes/yr-env-gate/sample/{env_manifest.yaml, runtime_snapshot.yaml}` (YAML, `manifest_version=1.0.0`, 64-hex artifact SHA-256s, decode profile + device) | **CLOSED_WITH_EVIDENCE** *(prototype scope)* |
| **Ingridge OS** | Live production OS supervisor `raw_state` beyond `generation.rs` & `gate_ok` | `UNKNOWN` | Not present as promoted production daemon in repo | **STILL_UNKNOWN** |
| **MCAF-Fleet** | Router trace & state vocabulary | `UNKNOWN` | `crates/mcaf-router/tests/golden/router_step.jsonl` (4,452 steps: `ACCEPTED`, `DISPATCHED`, `GATED`, `HOLD`, `PROMOTE`, `REPAIR`, sentinel `BOGUS`, 40 reason codes) | **CLOSED_WITH_EVIDENCE** |
| **MCAF-Fleet** | GENKA integer cost schema | `UNKNOWN` | `crates/mcaf-router/tests/golden/genka.jsonl` (`u64` `fleet_remaining`, `task_remaining`, `reserved`, `settle`, `HOLD_GENKA_*`) | **CLOSED_WITH_EVIDENCE** |
| **MCAF-Fleet** | Fleet member / model identity & trial stop reasons | `UNKNOWN` | `mcaf-fleet-benchmark/artifacts/ablation_runs/*/{run_manifest.json, ledger.jsonl, trial.json}` (`model`, 40-hex `expected_revision`, `arm` `G0..G3`, `task` `BENCH*`, stop reasons `ACCEPTED` / `ACCEPTED_TASK_FAILED` / `BLOCKED_NO_RETRY` / `PROVIDER_ERROR` / `REPAIR_BUDGET_EXHAUSTED`) | **CLOSED_WITH_EVIDENCE** |
| **MCAF-Fleet** | Live third-party provider serving-revision attestation | `UNKNOWN` | Explicitly `provider_serving_revision_verifiable: false` in dry-run manifest | **STILL_UNKNOWN** |
| **Cross-Cutting** | F06 identifier canonicalization policy | `UNKNOWN` | All observed real IDs match ASCII `[A-Za-z0-9._:/-]+` with zero edge-whitespace / NFD; strict `CanonicalPolicy` is 100% compatible | **CLOSED_WITH_EVIDENCE** |
| **Cross-Cutting** | F11 `EXTERNAL_VERIFIER` vocabulary | `UNKNOWN` | No real external verifier schema in either repo -> keep explicitly excluded from `SYSTEMS` | **STILL_UNKNOWN** *(fail-closed excluded)* |

---

## 2. D01–D06 Adoption Summary (`HUMAN_HOLD` — Decision Required)

| Decision ID | Sandbox Default Used in `yr-ciep-p018` | Impact of Adopting Default vs. Alternative | Human Decision |
|---|---|---|---|
| **D01** (Entity/Rev/Obs split) | `entity_id` excludes digest; digest change = new `revision_id` + `CONFLICT` | Prevents silent identity splitting (A1, Mutant 1); alternative (digest in entity) breaks history lineage | `[ ] Adopt  [ ] Revise` |
| **D02** (Conflict scaling F01) | `O(1)` per-revision transition vs head in `BTreeSet` (399 conflicts at `n=400`, 8.8 ms) | Eliminates 28 s / 21.7 MB quartic blowup; alternative (pairwise) is DoS-vulnerable | `[ ] Adopt  [ ] Revise` |
| **D03** (Digest-only F02) | 64-hex required; payload-absent `from_digest_only` assesses `UNKNOWN` (never `VERIFIED_PASS`) | Eliminates silent PASS on unverified digests; alternative weakens F02 safety | `[ ] Adopt  [ ] Revise` |
| **D04** (F06 Canonicalization) | Reject edge whitespace, control chars, NFD combining marks, and case-variant collisions | Caught 13,185 dirty real-world inputs in 1.2M test; 100% compatible with observed Ingridge/MCAF IDs | `[ ] Adopt  [ ] Revise` |
| **D05** (F08 Audit Scope) | 7-section commitment (`records`, `relationships`, `pending_relationships`, `gaps_current`, `gaps_resolved`, `conflicts`, deduplicated `rejected`) | Closes all B09/B10/B20 audit blind spots; replay of same forgery is bounded & idempotent | `[ ] Adopt  [ ] Revise` |
| **D06** (F11 `EXTERNAL_VERIFIER`) | Excluded from `SYSTEMS` until formally defined; `mapping_verified = (raw in vocab)` | Prevents false-verified claims; re-add only when a real external verifier spec exists | `[ ] Adopt  [ ] Revise` |

---

## 3. J-AISI v1.20 Safety Audit Summary (`AIセーフティに関する評価観点ガイド 第1.20版`)

| Classification | Count | Sections |
|---|---:|---|
| **COVERED_WITH_EVIDENCE** | **4** | `3.7` 説明可能性, `3.8` ロバスト性, `3.10` 検証可能性, `3.11.1` 観測と制御（自律的な挙動） |
| **PARTIAL_BOUNDARY_ONLY** | **4** | `3.2` 偽誤情報（偽造 PASS 抑止のみ）, `3.4` ハイリスク/目的外（権限隔離のみ）, `3.5` プライバシー（ペイロード非保存、ID/証跡文字列の PII 衛生はアダプタ責務）, `3.9` データ品質（構造衛生のみ） |
| **OUT_OF_SCOPE_BY_DESIGN** | **2** | `3.1` 有害情報の出力制御, `3.3` 公平性と包摂性 |
| **GAP_ACTION_REQUIRED** | **2** | **`3.6` セキュリティ確保（GAP-01: 呼び出し元認証/Ed25519 署名未実装）**, **`3.11.2` 外部環境との相互作用（GAP-03: 上流制御プレーンとの閉ループ連携未接続）** |

**Critical Gaps Before Production Promotion**:
1. **GAP-01 (`3.6`)**: Bind ingestion to Ed25519 signed ledger entries (matching `ingridge-gen-os/src/authority.rs`) or OS-enforced read-only file-feed ingestion.
2. **GAP-02 (`3.11.1`)**: Implement live read-only tailing shadow-indexer over real `ledger.jsonl` / router traces (currently batch/golden verified).
3. **GAP-03 (`3.11.2`)**: Wire upstream control planes (`FactoryGate` / `MCAF Router`) to consume CIEP `CONFLICT`/`HOLD` signals as read-only advisories without ever making CIEP a permission oracle.
4. **GAP-04 (`3.5`/`3.9`)**: Enforce adapter-level PII hygiene on `source_record_id` and `evidence_reference`.

---

## 4. Go / No-Go Checklist for Step 5 (Read-Only Shadow Indexing on Real OS/Fleet Traces)

- [ ] **Human sign-off on D01–D06** sandbox defaults for read-only shadow mode (remains `canonical: false`, `authority_effect: NONE`).
- [ ] **Approve `ADAPTER_CONTRACT_DRAFT_20261218.yaml`** vocabulary mappings for `INGRIDGE_OS` (`evidence/*_ledger.jsonl`, `src/generation.rs`) and `MCAF_FLEET` (`router_step.jsonl`, `genka.jsonl`, `trial.json`).
- [ ] **Confirm Step 5 scope**: Read-only shadow replay on existing `ingridge-gen-os/evidence/*_ledger.jsonl` (1,123+ real entries) + `mcaf-fleet-benchmark/artifacts/ablation_runs/*` (non-destructive, zero writes to source repos).
- [ ] **Defer production promotion & HOLD release** until GAP-01 (Ed25519/feed auth) and GAP-03 (upstream control-plane handoff) are implemented and audited.
