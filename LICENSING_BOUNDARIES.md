# Option 2 Directory-Separated Licensing Boundaries

Effective for **R012 RC and later** (strictly **non-retroactive**; `v0.5.2-pre.2` and all earlier releases remain under `Apache-2.0`):

| Directory | License (SPDX) | Commercial Option | Linking Boundary |
| :--- | :--- | :--- | :--- |
| `core/` (`core/yr-gen-supervisor`) | `AGPL-3.0-only` ([`LICENSE-AGPL-3.0`](./LICENSE-AGPL-3.0)) | Separate human-executed contract ([`COMMERCIAL_LICENSE.md`](./COMMERCIAL_LICENSE.md)) | **STRICT_ZERO_CROSS_LINK** (IPC / process boundary only) |
| `crates/` | `Apache-2.0` ([`LICENSE`](./LICENSE)) | Not required | **STRICT_ZERO_CROSS_LINK** |
| `prototypes/` | `Apache-2.0` ([`LICENSE`](./LICENSE)) | Not required | **STRICT_ZERO_CROSS_LINK** |
| `benchmarks/`, `evidence/`, `docs/` | `Apache-2.0` ([`LICENSE`](./LICENSE)) | Not required | Documentation / verification data |

## Enforced Isolation Invariants
- Direct, transitive (2-hop/multi-hop), renamed, optional, target-specific, and workspace-inherited Cargo path dependencies crossing `core/ <-> crates/` are **prohibited** and blocked fail-closed by `PQ11_LICENSE_POLICY` (`yr-pub-quarantine`).
- Communication between `core/` and `crates/` occurs strictly across documented IPC / process boundaries.
- Third-party attributions are preserved in [`NOTICE`](./NOTICE) and [`crates/yr-cvss4/THIRD_PARTY_NOTICES.md`](./crates/yr-cvss4/THIRD_PARTY_NOTICES.md) (`FIRST.org` BSD-2-Clause).
