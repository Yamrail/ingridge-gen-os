#![forbid(unsafe_code)]

//! STAGE-02: Versioned Shared-Index Extension (`schema_version = "0.3.0"`).
//! Preserves existing `yr-ciep-p018` `lp()` + FIPS 180-4 SHA-256 ID derivation,
//! append-only history, payload binding, and strictly enforces `authority_effect == "NONE"`.
//! Legacy `0.1.0`/`0.2.0` records are never silently reinterpreted as `0.3.0`.

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{digest, hex, is_valid_sha256_hex, lp, sha256};

pub const EXT_SCHEMA_VERSION: &str = "0.3.0";
pub const EXT_SYSTEM_EXTERNAL_VERIFIER: &str = "EXTERNAL_VERIFIER";
pub const EXT_VOCAB_VERSION: &str = "vocab-2-ext-verifier";

/// Explicit vocabulary normalization for EXTERNAL_VERIFIER (Sieve / Independent Oracle / LLM Advisory).
/// Unknown vocabulary never maps to PASS (fail-closed).
pub fn normalize_external_verifier(raw_state: &str) -> (&'static str, bool) {
    match raw_state {
        "SIEVE_FALSE" => ("FAIL", true),
        "SIEVE_TRUE" => ("PASS", true),
        "SIEVE_UNKNOWN" => ("UNKNOWN", true),
        "SIEVE_UNSUPPORTED" => ("HOLD", true),
        "ORACLE_CONFIRMED" => ("FAIL", true),
        "ORACLE_AGREES_SAFE" => ("PASS", true),
        "ORACLE_CONTRADICTS" => ("HOLD", true),
        "LLM_ADVISORY" => ("UNKNOWN", true),
        _ => ("UNKNOWN", false),
    }
}

/// All 18 required formal verification binding fields from R014 STAGE-02.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateTransitionBinding {
    pub schema_version: String,      // must be "0.3.0"
    pub authority_effect: String,    // MUST be "NONE" (IL-03)
    pub source_system: String,       // "EXTERNAL_VERIFIER" | "INGRIDGE_OS" | "MCAF_FLEET"
    pub code_hash: String,           // 64-hex SHA-256
    pub model_hash: String,          // 64-hex SHA-256
    pub semantics_version: String,   // e.g. "go1.25-uint8-wrap-v1"
    pub invariant_id: String,        // e.g. "INV_NO_UINT8_UNDERFLOW"
    pub invariant_hash: String,      // 64-hex SHA-256
    pub state_id: String,            // derived via lp(["state", code_hash, semantics_version, pc, state_values])
    pub transition_id: String,       // derived via lp(["transition", state_id, target_state_id, worker_id, branch_guard])
    pub program_counter: String,     // e.g. "pc0=1,pc1=1"
    pub state_values: String,        // e.g. "bal=246"
    pub branch_guard: String,        // e.g. "bal>=10"
    pub worker_id: String,           // e.g. "W1"
    pub atomicity_boundary: String,  // e.g. "SEPARATE_CHECK_AND_ACT"
    pub search_depth: u32,
    pub state_cap: u32,
    pub termination_reason: String,  // "TARGET_REACHED" | "BFS_COMPLETE" | "STATE_CAP_TRUNCATED" | "TIMEOUT"
    pub evidence_hash: String,       // 64-hex SHA-256
    pub observation_timestamp: i64,
    pub freshness_policy_sec: i64,
}

pub fn derive_state_id(code_hash: &str, semantics_version: &str, pc: &str, state_values: &str) -> String {
    hex(&sha256(&lp(&["state", code_hash, semantics_version, pc, state_values])))
}

pub fn derive_transition_id(
    src_state_id: &str,
    dst_state_id: &str,
    worker_id: &str,
    branch_guard: &str,
    atomicity_boundary: &str,
) -> String {
    hex(&sha256(&lp(&[
        "transition",
        src_state_id,
        dst_state_id,
        worker_id,
        branch_guard,
        atomicity_boundary,
    ])))
}

/// Observer-only versioned shared-index store (`authority_effect == "NONE"`).
/// Appends immutable bindings; rejects legacy misinterpretation, authority escalation,
/// hash mismatch, and state/transition ID collisions.
#[derive(Default)]
pub struct VersionedSharedIndex {
    pub bindings: BTreeMap<String, StateTransitionBinding>, // transition_id -> binding
    pub states: BTreeMap<String, (String, String, String, String)>, // state_id -> (code_hash, semantics_version, pc, state_values)
    pub history: Vec<String>,                               // append-only sequence of evidence_hashes
    pub rejected: BTreeSet<String>,
}

impl VersionedSharedIndex {
    /// IL-03: Shared index NEVER grants decision or execution authority.
    pub fn authority_effect(&self) -> &'static str {
        "NONE"
    }

    pub fn register_binding(
        &mut self,
        b: StateTransitionBinding,
        raw_payload: &str,
        dst_state_id: &str,
    ) -> Result<(), String> {
        if b.authority_effect != "NONE" {
            self.rejected.insert(format!("authority_not_none:{}", b.transition_id));
            return Err("authority_effect_must_be_NONE".into());
        }
        if b.schema_version != EXT_SCHEMA_VERSION {
            self.rejected.insert(format!("schema_version_mismatch:{}", b.schema_version));
            return Err("unsupported_or_legacy_schema_version".into());
        }
        if b.source_system != EXT_SYSTEM_EXTERNAL_VERIFIER
            && b.source_system != "INGRIDGE_OS"
            && b.source_system != "MCAF_FLEET"
        {
            self.rejected.insert(format!("unknown_system:{}", b.source_system));
            return Err("unknown_source_system".into());
        }
        for (name, h) in [
            ("code_hash", &b.code_hash),
            ("model_hash", &b.model_hash),
            ("invariant_hash", &b.invariant_hash),
            ("evidence_hash", &b.evidence_hash),
        ] {
            if !is_valid_sha256_hex(h) {
                self.rejected.insert(format!("invalid_{}:{}", name, h));
                return Err(format!("invalid_{}", name));
            }
        }
        let actual_ev = digest(raw_payload);
        if actual_ev != b.evidence_hash {
            self.rejected.insert(format!("evidence_hash_mismatch:{}", b.transition_id));
            return Err("evidence_hash_mismatch".into());
        }
        let exp_sid = derive_state_id(&b.code_hash, &b.semantics_version, &b.program_counter, &b.state_values);
        if exp_sid != b.state_id {
            self.rejected.insert(format!("state_id_mismatch:{}", b.state_id));
            return Err("state_id_derivation_mismatch".into());
        }
        let exp_tid = derive_transition_id(
            &b.state_id,
            dst_state_id,
            &b.worker_id,
            &b.branch_guard,
            &b.atomicity_boundary,
        );
        if exp_tid != b.transition_id {
            self.rejected.insert(format!("transition_id_mismatch:{}", b.transition_id));
            return Err("transition_id_derivation_mismatch".into());
        }
        // Collision check: same state_id with different tuple is rejected fail-closed
        if let Some(prev) = self.states.get(&b.state_id) {
            if *prev != (b.code_hash.clone(), b.semantics_version.clone(), b.program_counter.clone(), b.state_values.clone()) {
                self.rejected.insert(format!("state_id_collision:{}", b.state_id));
                return Err("state_id_collision".into());
            }
        }
        // Collision check: same transition_id with different evidence_hash is rejected fail-closed
        if let Some(prev_b) = self.bindings.get(&b.transition_id) {
            if prev_b.evidence_hash != b.evidence_hash {
                self.rejected.insert(format!("transition_id_collision:{}", b.transition_id));
                return Err("transition_id_collision".into());
            }
        }

        self.states.insert(
            b.state_id.clone(),
            (
                b.code_hash.clone(),
                b.semantics_version.clone(),
                b.program_counter.clone(),
                b.state_values.clone(),
            ),
        );
        self.history.push(b.evidence_hash.clone());
        self.bindings.insert(b.transition_id.clone(), b);
        Ok(())
    }

    pub fn verify_reference(
        &self,
        state_id: &str,
        transition_id: &str,
        expected_code_hash: &str,
        expected_semantics: &str,
        claimed_state_values: &str,
        now_unix: i64,
    ) -> Result<&StateTransitionBinding, String> {
        let Some((c_hash, sem, _pc, s_vals)) = self.states.get(state_id) else {
            return Err("NONEXISTENT_STATE_ID".into());
        };
        let Some(b) = self.bindings.get(transition_id) else {
            return Err("NONEXISTENT_TRANSITION_ID".into());
        };
        if c_hash != expected_code_hash || b.code_hash != expected_code_hash {
            return Err("CROSS_CODE_INDEX_REUSE".into());
        }
        if sem != expected_semantics || b.semantics_version != expected_semantics {
            return Err("STALE_SEMANTICS_VERSION".into());
        }
        if s_vals != claimed_state_values || b.state_values != claimed_state_values {
            return Err("VALID_ID_WRONG_STATE_VALUES".into());
        }
        if b.state_id != state_id {
            return Err("VALID_ID_WRONG_TRANSITION".into());
        }
        if b.freshness_policy_sec > 0 && (now_unix - b.observation_timestamp) > b.freshness_policy_sec {
            return Err("STALE_INDEX".into());
        }
        Ok(b)
    }
}
