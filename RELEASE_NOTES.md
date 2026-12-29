# Release Notes — `v0.5.3-rc.2` (Prerelease)

> **Language Authority:** English (`RELEASE_NOTES.md`) is the canonical technical specification; Japanese (`RELEASE_NOTES.ja.md`) is a faithful secondary translation.  
> **Release Type:** GitHub Canonical Prerelease (`prerelease: true`; Hugging Face `YamRail/ingridge-gen-os` is a verified one-way mirror only)  
> **Canonical Pre-Merge Base Commit:** `Yamrail/ingridge-gen-os @ 23fdb2e5bc648dfc1f12bced3caddb778891ffd6` (prior tag: `v0.5.3-rc.1`)  
> **Human Author / Final Authority:** `Takehiro Otsu` (`AI Role: ASSISTIVE_ENGINEERING_TOOLS`)

## 1. Respect & Scope Notice (Verbatim from `README.md`)

We did not build Ingridge Generation OS to surpass Linux, POSIX, or the decades of operating-system, namespace, cgroup, and immutable-infrastructure engineering built by our predecessors. We built it because operating AI safely requires explicit, fail-closed control and verification boundaries on top of those great foundational assets. Both the necessity and the safety of these boundaries remain open to ongoing empirical verification and falsification.

## 2. Canonical Workspace Remediations (R019–R022)
- All 12 existing workspace members (`factory-gate`, `core/yr-gen-supervisor`, `crates/yr-cvss4`, `crates/yr-gates`, `crates/mcaf-router`, `crates/yr-pub-quarantine`, `crates/yr-utf8-geom`, `crates/yr-bandog`, `crates/yr-cad-quarantine`, `crates/yr-calc-gate`, `crates/yr-moot-dag`, `prototypes/yr-env-gate`) are preserved without feature reduction.
- **R019:** Resolved all 4 workspace Clippy `-D warnings` errors without adding `#[allow(...)]` or weakening fail-closed semantics.
- **R020:** Closed the `boot_eligible` JSON schema contract between `yr-env-gate` and `yr-gen-supervisor` (requiring `exit_code == 0`, top-level `verdict == "ALLOW"`, top-level `boot_eligible == true`, and nested `ledger_ready_digest_record.boot_eligible == true`) and fixed cross-platform `step2_ce06_live_gate` harness portability.
- **R022:** Fixed Windows `NtfsAclGuard` (`/T` + `SYNCHRONIZE` `RC=5` defect) and reordered `WinHandleLockGuard` ahead of `NtfsAclGuard` in `core/yr-gen-supervisor/src/isolation.rs` to enforce dual-layer kernel-handle + NTFS-ACL protection with LIFO restoration (`job -> _acl_guard -> _lock_guard`), isolated per-test `yr-env-gate.exe` binaries in `e2e_and_isolation.rs`, and separated PR candidate sealing (`CANDIDATE_SHA256SUMS.txt`) from canonical release sealing (`RELEASE_SHA256SUMS.txt`).

## 3. Isolated Prototype Additions (`prototypes/yr-ciep-p018-r014-isolated/`, NOT Mainstream-Merged)
- `VersionedSharedIndex` (`src/v2_ext.rs`, schema `0.3.0`, strictly `authority_effect = "NONE"`).
- `DeterministicTransitionValidator` (`src/transition_validator.rs`) for finite-state `uint8`/`int8` transition re-validation.
- `RustAuthorityGovernor` (`src/authority_governor.rs`, `20/20` `G01`–`G20` Go/Rust parity with R011 reference).
- `LiveRustBFSOracle` (`src/live_oracle.rs`) and `SpecificationValidityGate` (`src/spec_validity_gate.rs`).
- Public `GREEN` 80-case synthetic dataset (`data/green_80_r015/green_80_dataset.json`).

## 4. Verified Scope vs. Unverified Scope
- **Verified within bounded scope:**
  - **R022 Cross-Platform GitHub Actions CI (`7a34356ebb7dacbe7214fe420a42fe86abccd7b4`):** `Ubuntu Linux Full Verification` (Run `52510692098` / Job `162455429583`, `PASS`), `Cross-Platform Verification (ubuntu-latest)` (Run `52510692158` / Job `162455429953`, `PASS`), and `Cross-Platform Verification (windows-latest)` (Run `52510692158` / Job `162455430421`, `PASS` — 12/12 crates + Clippy `-D warnings` + `p3`/`p4` OS isolation tests).
  - **R014 Isolated Prototype:** `yr-ciep-p018-r014-isolated` `49/49` Rust tests (isolated prototype verification only; NOT mainstream-merged).
  - **R015 Factorial Evaluation:** `2x2x2` full factorial (`80` GREEN synthetic cases × `8` cells × `N=3` = `1,920/1,920` trials on `openai/gpt-oss-120b` / `DeepInfra`): demonstrated `0.0%` FN/FP containment under Governance, while exposing `100%` over-blocking (`0.0%` automatic resolution) without a live oracle and `CM-10` amplification (`37.50% -> 91.67%`) under unbound shared index.
  - **R016 Integrated Ablation & Token Sweep:** `80` synthetic cases + `640/640` live trials across `max_tokens = 280/512/1024/2048`: live Rust BFS oracle + Specification Validity Gate raised bounded synthetic core automatic resolution from `0.00%` to `98.21%` (`55/56` synthetic core cases only) with `0` FN/FP and `8/8` `CM-10` blocked. This `98.21%` figure applies strictly to those `56` synthetic core cases and MUST NOT be interpreted as general software safety.
- **Unverified / Out of Scope:** Real-world OSS generalization, privileged Linux LSM enforcement, production HSM root-key custody, independent third-party audit, and safety certification.

## 5. Known Defects & Unresolved Holds
- `C022` specification-gate false positive (`1/56`, `1.79%`, `UNRESOLVED`).
- `14/41` (`34.1%`) invalid LLM witness traces at `max_tokens = 2048` (`TRACE_COMPLETENESS: HOLD`).
- `CM-10` shared wrong-invariant limitation (`authority_effect = "NONE"` does not prove specification validity).
- Canonical `prototypes/yr-ciep-p018` `BLOCKER-01..04` remain `OPEN`.
- Sieve standalone publication and ungoverned execution remain strictly `PROHIBITED`.
- Licensing boundaries (`Option 2`: `core/` `AGPL-3.0-only`, `crates/` & `prototypes/` `Apache-2.0`, `STRICT_ZERO_CROSS_LINK`, `FIRST.org` `BSD-2-Clause` attribution): `LEGAL_REVIEW: HOLD` (no legal sign-off by AI).
- Preserved holds: `INDEPENDENCE: HOLD`, `INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`, `SAFETY_CERTIFICATION: NOT_COMPLETED`, `LEGAL_REVIEW: HOLD`, `FULL_AB_QUALIFICATION: HOLD`, `R007_PUBLICATION: FROZEN`.

## 6. Documentation Index (English Primary / Japanese Secondary)
- `README.md` / `README.ja.md`
- `docs/ARCHITECTURE_OVERVIEW.md` / `docs/ARCHITECTURE_OVERVIEW.ja.md`
- `KNOWN_LIMITATIONS.md` / `KNOWN_LIMITATIONS.ja.md`
- `EVIDENCE_BOUNDARIES.md` / `EVIDENCE_BOUNDARIES.ja.md`
- `RELEASE_NOTES.md` / `RELEASE_NOTES.ja.md`
