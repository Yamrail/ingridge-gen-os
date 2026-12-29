# Evidence & Publication Boundaries (`v0.5.3-rc.2` Prerelease)

> **Language Authority:** English (`EVIDENCE_BOUNDARIES.md`) is the canonical technical specification; Japanese (`EVIDENCE_BOUNDARIES.ja.md`) is a faithful secondary translation.

## 1. Repository Role Separation

| Repository | Platform | Visibility | Role | Authority |
|---|---|---|---|---|
| `Yamrail/ingridge-gen-os` | GitHub | Public | **Single Public Source of Truth** | Canonical public workspace (pre-merge `main` baseline `23fdb2e5bc648dfc1f12bced3caddb778891ffd6`) |
| `YamRail/ingridge-gen-os` | Hugging Face (Dataset) | Public | **Verified One-Way Mirror Only** | Strictly downstream of GitHub canonical release; no independent commits |
| `Yamrail/ingridge-sieve-private` | GitHub | **PRIVATE** | **Private Evidence Archive** | Stores sealed R007–R022 raw evidence chains (baseline `40b44d0b11db1e76a79335084eefc7c7a392268f`); publication prohibited |

## 2. Included vs. Excluded Scope

- **Included in `v0.5.3-rc.2` Prerelease (`GREEN` / `Apache-2.0` / `AGPL-3.0-only` Option 2 boundary preserved):**
  - Existing 12-member canonical Rust workspace (`factory-gate`, `core/yr-gen-supervisor`, `crates/*`, `prototypes/yr-env-gate`) with targeted R019–R022 remediations (Clippy `-D warnings` fixes, typed `boot_eligible` JSON contract between `yr-env-gate` and `yr-gen-supervisor`, Windows dual-layer `WinHandleLockGuard` + `NtfsAclGuard` isolation ordering, and cross-platform Linux/Windows CI).
  - Isolated R014–R016 Rust verification prototype (`prototypes/yr-ciep-p018-r014-isolated/`, `#![forbid(unsafe_code)]`, zero external deps, `authority_effect = "NONE"` on shared index) — explicitly **not** merged into canonical `prototypes/yr-ciep-p018` while `BLOCKER-01..04` remain `OPEN`.
  - Public GREEN synthetic 80-case dataset (`data/green_80_r015/green_80_dataset.json`, `sha256: f54b70f76bd42960fce81e9f17610daaec1f20e2e7aade21cfdaf5a563cae422`, zero OSS/Waldo code, zero credentials).
  - English canonical and Japanese secondary release documentation (`README.md`/`README.ja.md`, `docs/ARCHITECTURE_OVERVIEW.md`/`docs/ARCHITECTURE_OVERVIEW.ja.md`, `KNOWN_LIMITATIONS.md`/`KNOWN_LIMITATIONS.ja.md`, `EVIDENCE_BOUNDARIES.md`/`EVIDENCE_BOUNDARIES.ja.md`, `RELEASE_NOTES.md`/`RELEASE_NOTES.ja.md`).
- **Strictly Excluded:**
  - `R007` frozen archive (`R007_PUBLICATION: FROZEN`).
  - Standalone Sieve binary or standalone Sieve distribution (`SIEVE_STANDALONE_PUBLICATION: PROHIBITED`; `SIEVE_UNGOVERNED_EXECUTION: PROHIBITED`).
  - Raw private trial hash chains, private logs, `RED`/`AMBER` data, API keys, and unverified third-party code.

## 3. Preserved Governance Holds

`INDEPENDENCE: HOLD`, `INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`, `SAFETY_CERTIFICATION: NOT_COMPLETED`, `LEGAL_REVIEW: HOLD`, `FULL_AB_QUALIFICATION: HOLD`, `R007_PUBLICATION: FROZEN`, `CANONICAL_YR_CIEP_P018_BLOCKERS: BLOCKER-01..04 OPEN`, `R016_C022_SPEC_GATE_FP: UNRESOLVED`, `R016_TRACE_COMPLETENESS: HOLD`.
