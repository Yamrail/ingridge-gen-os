# Release Notes Candidate — `v0.5.3-rc.2` (Prerelease)

> **Status:** `PRERELEASE_CANDIDATE_PENDING_HUMAN_GATE` (Not yet tagged, merged, or published)  
> **Canonical Base Commit:** `Yamrail/ingridge-gen-os @ 23fdb2e5bc648dfc1f12bced3caddb778891ffd6` (prior tag: `v0.5.3-rc.1`)  
> **Human Author / Final Authority:** `Takehiro Otsu` (`AI Role: ASSISTIVE_ENGINEERING_TOOLS`)

## 1. Respect & Scope Notice
Preserved verbatim from `README.md` (`English — Authoritative` and `日本語 — 副次訳`): Ingridge Generation OS is built on top of—and in deep respect for—Linux, POSIX, and decades of foundational OS and immutable-infrastructure engineering.

## 2. Canonical Implemented Components (Unmodified Baseline)
- All 12 existing workspace members (`factory-gate`, `core/yr-gen-supervisor`, `crates/yr-cvss4`, `crates/yr-gates`, `crates/mcaf-router`, `crates/yr-pub-quarantine`, `crates/yr-utf8-geom`, `crates/yr-bandog`, `crates/yr-cad-quarantine`, `crates/yr-calc-gate`, `crates/yr-moot-dag`, `prototypes/yr-env-gate`) are preserved without feature reduction.

## 3. Isolated Prototype Additions (`prototypes/yr-ciep-p018-r014-isolated/`, NOT Mainstream-Merged)
- `VersionedSharedIndex` (`src/v2_ext.rs`, schema `0.3.0`, strictly `authority_effect = "NONE"`).
- `DeterministicTransitionValidator` (`src/transition_validator.rs`) for finite-state `uint8`/`int8` transition re-validation.
- `RustAuthorityGovernor` (`src/authority_governor.rs`, 20/20 `G01`–`G20` Go/Rust parity with R011 reference).
- `LiveRustBFSOracle` (`src/live_oracle.rs`) and `SpecificationValidityGate` (`src/spec_validity_gate.rs`).
- Public `GREEN` 80-case synthetic dataset (`data/green_80_r015/green_80_dataset.json`).

## 4. Verified Scope vs. Unverified Scope
- **Verified within bounded scope:**
  - Canonical workspace offline test & clippy suite + `yr-ciep-p018-r014-isolated` `49/49` Rust tests.
  - R015 `2×2×2` full factorial (`80` GREEN cases × `8` cells × `N=3` = `1,920/1,920` trials on `openai/gpt-oss-120b` / `DeepInfra`): demonstrated `0.0%` FN/FP containment under Governance, while exposing `100%` over-blocking without a live oracle and `CM-10` amplification (`37.5% -> 91.67%`) under unbound shared index.
  - R016 integrated ablation (`80` cases) + pre-registered reduced token sweep (`640/640` trials across `max_tokens = 280/512/1024/2048`): live Rust BFS oracle + Spec Validity Gate raised bounded core automatic resolution from `0.00%` to `98.21%` (`55/56`) with `0` FN/FP and `8/8` `CM-10` blocked.
- **Unverified / Out of Scope:** Real-world OSS generalization, privileged Linux LSM enforcement, production HSM root-key custody, third-party independent audit, and safety certification.

## 5. Known Defects & Unresolved Holds
- `C022` specification-gate false positive (`1/56`, `UNRESOLVED`).
- `14/41` (`34.1%`) invalid LLM witness traces at `max_tokens = 2048` (`TRACE_COMPLETENESS: HOLD`).
- Canonical `prototypes/yr-ciep-p018` `BLOCKER-01..04` remain `OPEN`.
- Licensing boundaries (`Option 2`: `core/` `AGPL-3.0-only`, `crates/` & `prototypes/` `Apache-2.0`, `STRICT_ZERO_CROSS_LINK`): `LEGAL_REVIEW: HOLD` (no legal sign-off by AI).
- Preserved holds: `INDEPENDENCE: HOLD`, `INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`, `SAFETY_CERTIFICATION: NOT_COMPLETED`, `LEGAL_REVIEW: HOLD`, `FULL_AB_QUALIFICATION: HOLD`, `R007_PUBLICATION: FROZEN`.
