# Evidence & Publication Boundaries (`v0.5.3-rc.2` Prerelease Candidate)

## 1. Repository Role Separation

| Repository | Platform | Visibility | Role | Authority |
|---|---|---|---|---|
| `Yamrail/ingridge-gen-os` | GitHub | Public | **Single Public Source of Truth** | Canonical public workspace (`main` baseline `23fdb2e5bc648dfc1f12bced3caddb778891ffd6`) |
| `YamRail/ingridge-gen-os` | Hugging Face (Dataset) | Public | **Verified One-Way Mirror Only** | Strictly downstream of GitHub canonical; no independent commits |
| `Yamrail/ingridge-sieve-private` | GitHub | **PRIVATE** | **Private Evidence Archive** | Stores sealed R007–R016 raw evidence chains (`4fd4529f05758497ccfa0f09a1c479edcd1d3315`); publication prohibited |

## 2. Included vs. Excluded Scope

- **Included in Prerelease Candidate Review (`GREEN` / `Apache-2.0` / `AGPL-3.0-only` Option 2 boundary preserved):**
  - Existing 12-member canonical Rust workspace (`factory-gate`, `core/yr-gen-supervisor`, `crates/*`, `prototypes/yr-env-gate`) unmodified.
  - Isolated R014–R016 Rust verification prototype (`prototypes/yr-ciep-p018-r014-isolated/`, `#![forbid(unsafe_code)]`, zero external deps, `authority_effect = "NONE"` on shared index) — explicitly **not** merged into canonical `prototypes/yr-ciep-p018` while `BLOCKER-01..04` remain `OPEN`.
  - Public GREEN synthetic 80-case dataset (`data/green_80_r015/green_80_dataset.json`, `sha256: f54b70f76bd42960fce81e9f17610daaec1f20e2e7aade21cfdaf5a563cae422`, zero OSS/Waldo code, zero credentials).
  - Bounded release documentation (`KNOWN_LIMITATIONS.md`, `EVIDENCE_BOUNDARIES.md`, `RELEASE_NOTES.md`).
- **Strictly Excluded:**
  - `R007` frozen archive (`R007_PUBLICATION: FROZEN`).
  - Standalone Sieve binary or standalone Sieve distribution (`SIEVE_STANDALONE_PUBLICATION: PROHIBITED`).
  - Raw private trial hash chains, private logs, `RED`/`AMBER` data, API keys, and unverified third-party code.

## 3. Preserved Governance Holds

`INDEPENDENCE: HOLD`, `INDEPENDENT_THIRD_PARTY_AUDIT: NOT_CONDUCTED`, `SAFETY_CERTIFICATION: NOT_COMPLETED`, `LEGAL_REVIEW: HOLD`, `FULL_AB_QUALIFICATION: HOLD`, `R007_PUBLICATION: FROZEN`.
