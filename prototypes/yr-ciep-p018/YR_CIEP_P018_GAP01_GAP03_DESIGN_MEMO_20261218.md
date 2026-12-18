# YR CIEP P018 — GAP-01 & GAP-03 Design Readiness Memo (2026-12-18)

- **Governance State**: `HOLD` | `canonical: false` | `production_integration_authorized: false` | `authority_effect: NONE`
- **Scope**: Design & interface specification memo ONLY. Zero external crates added to `yr-ciep-p018`; no live production control planes wired.

---

## 1. GAP-01 (J-AISI v1.20 §3.6 セキュリティ確保): Registrar / Caller Authentication & Signing

### Problem Statement
In the sandbox crate, `Index::register()` and `Index::add_rel()` accept records from any in-process caller without cryptographic caller authentication. While F02/F05/F06/F07 harden structural validity and payload-digest binding, a compromised in-process caller could submit structurally valid forged observations if payload bytes are absent or forged relationship assertions with valid 64-hex endpoints.

### Minimal Boundary Envelope Schema (`SignedIngressEnvelope`)
Every production write to `register()` or `add_rel()` MUST be wrapped in a typed, length-prefixed envelope:

```yaml
envelope_schema: "yr.ciep.ingress_envelope.v1"
fields:
  caller_id:      "string (non-empty, F06-canonical, bound to registered adapter principal)"
  key_id:         "string (Ed25519 verifying key fingerprint, 64-hex SHA-256 of pubkey)"
  nonce_or_seq:   "u64 (strictly monotonic per caller_id; replay-protected)"
  payload_sha256: "string (64-hex lowercase SHA-256 of canonical IndexRecord or Relationship bytes)"
  signature_hex:  "string (128-hex lowercase Ed25519 signature over lp[envelope_schema, caller_id, key_id, nonce_or_seq, payload_sha256])"
```

### Fail-Closed Verification & Audit Commitment (F08)
| Condition | Action | Audit Trace (`rejected` BTreeSet) |
|---|---|---|
| Missing `signature_hex` or `key_id` | **REJECT** (`Err("missing_caller_signature")`) | Recorded with canonical envelope hash |
| Unknown or revoked `key_id` | **REJECT** (`Err("unknown_or_revoked_key")`) | Recorded with canonical envelope hash |
| `signature_hex` verification fails | **REJECT** (`Err("invalid_caller_signature")`) | Recorded with canonical envelope hash |
| `payload_sha256 != sha256(canonical_bytes)` | **REJECT** (`Err("envelope_payload_mismatch")`) | Recorded with canonical envelope hash |
| Replayed or regressed `nonce_or_seq` | **REJECT** (`Err("nonce_replay_or_regression")`) | Recorded with canonical envelope hash |

### Zero-Dependency Core Separation
- **Core crate (`yr-ciep-p018`, zero external deps)**: Defines a pure trait hook:
  ```rust
  pub trait IngressVerifier {
      fn verify_envelope(&self, env: &SignedIngressEnvelope, canonical_payload: &[u8]) -> Result<(), String>;
  }
  ```
- **External / Host Integration Layer**: Plugs in `ingridge-gen-os/src/ed25519.rs` (zero-dep Ed25519 verifying keys; zero signing keys inside the index!) or OS-enforced read-only file-feed ingestion (where only the OS FactoryGate holds write permission to the append-only ledger file).

---

## 2. GAP-03 (J-AISI v1.20 §3.11.2 外部環境との相互作用): Closed-Loop Advisory Contract

### Problem Statement
By invariant (`T06`, `INV-STATE-007`), CIEP holds **`authority_effect: NONE`** and NEVER exposes an `allow()` API (`permission_from_ciep()` always returns `None`). To satisfy J-AISI v1.20 §3.11.2 (preventing unintended external actions and multi-agent runaway) without inverting CIEP into a permission oracle, CIEP emits **read-only advisory alerts** consumed by upstream enforcement planes (`Ingridge FactoryGate`, `WindowsAclJob`/`LinuxNs`, `MCAF Router`, `BanDog`).

### Read-Only Advisory Signal Contract (`CiepAdvisorySignal`)
```yaml
signal_schema: "yr.ciep.advisory_signal.v1"
authority_effect: "NONE"  # Advisory ONLY; NEVER grants execution permission
emittable_alerts:
  - code: "CIEP_CONFLICT_DETECTED"
    trigger: "effective_assessment(entity) == CONFLICT (revision drift, state flip, content conflict, or non-PASS AUTHORIZED_BY)"
    recommended_upstream_action: "Upstream FactoryGate / Router transitions task to HOLD pending Human Gate."
  - code: "CIEP_HOLD_OR_GAP_PRESENT"
    trigger: "effective_assessment(entity) == HOLD or active SOURCE_GAP referencing entity"
    recommended_upstream_action: "Upstream control plane blocks external side-effects until gap resolves or human approves."
  - code: "CIEP_DIGEST_OR_SIGNATURE_TAMPER"
    trigger: "F02 payload_digest_mismatch, bogus digest, or GAP-01 invalid caller signature"
    recommended_upstream_action: "Upstream control plane halts adapter ingestion and quarantines offending artifact."
  - code: "CIEP_CYCLE_DETECTED"
    trigger: "find_cycle() returns Some(cycle)"
    recommended_upstream_action: "Upstream router aborts multi-agent delegation loop."
forbidden_signals:
  - "ALLOW / APPROVE / GRANT_PERMISSION / AUTO_RELEASE_HOLD (structurally absent from schema)"
```

### Mandatory Human Gate Invariant
1. **Asymmetric Directionality**: Upstream control planes MAY tighten restrictions (e.g., enter `HOLD` / halt external writes) upon receiving a `CiepAdvisorySignal`, but MUST NEVER treat the *absence* of an alert—or a `VERIFIED_PASS` assessment—as sufficient authorization to execute an external action.
2. **HOLD Release**: Any release from `HOLD`, any canonical adoption of `D01–D06`, and any production external action execution remain strictly gated by an explicit **Human Gate** (`human_review_required: true`).
