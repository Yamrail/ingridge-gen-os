#![forbid(unsafe_code)]

//! Ingridge Generation OS observer-only adapter stub (handoff: YR-CIEP-P018-HANDOFF-INGRIDGE-OS-20261218).
//! Sources are truth; this adapter never mutates ledger/manifest/env state and holds authority_effect=NONE.

use crate::hash::digest;
use crate::index::Index;
use crate::schema::{IndexRecord, Relationship, SourceRecord, RECORD_TYPES};

pub const SYSTEM_NAME: &str = "INGRIDGE_OS";

/// Explicit UNKNOWN shelf items: real formats not present in sandbox workspace; never invented.
pub const UNKNOWN_SHELF: [&str; 3] = [
    "real Ingridge raw_state vocabulary (not inventoried in workspace)",
    "real Ingridge ledger/manifest serialization formats",
    "real Ingridge env-gate snapshot format",
];

pub fn supported_record_types() -> &'static [&'static str] {
    &RECORD_TYPES
}

/// Index an Ingridge ENVIRONMENT record; env_snapshot_payload is hashed into revision_id.
/// A changed env digest on the same logical env_id derives a new revision_id and records CONFLICT.
#[allow(clippy::too_many_arguments)]
pub fn index_environment(
    idx: &mut Index,
    namespace: &str,
    env_id: &str,
    env_snapshot_payload: &str,
    raw_state: &str,
    evidence: Vec<String>,
    work_id: Option<&str>,
    generation_id: Option<&str>,
    sequence: u64,
) -> Result<String, String> {
    let s = SourceRecord {
        system: SYSTEM_NAME,
        namespace: namespace.to_string(),
        record_id: env_id.to_string(),
        record_type: "ENVIRONMENT",
        version: None,
        payload: env_snapshot_payload.to_string(),
        raw_state: raw_state.to_string(),
        evidence,
        work_id: work_id.map(str::to_string),
        execution_id: None,
        generation_id: generation_id.map(str::to_string),
    };
    let rec = IndexRecord::from_source_seq(&s, "0.1.0", sequence);
    let ent = rec.entity_id.clone();
    idx.register_with_payload(rec, env_snapshot_payload)?;
    Ok(ent)
}

/// Index an Ingridge GATE observation; raw_state (ALLOW/DENY) is retained verbatim.
/// Later ALLOW never erases prior DENY.
#[allow(clippy::too_many_arguments)]
pub fn index_gate_observation(
    idx: &mut Index,
    namespace: &str,
    gate_id: &str,
    payload: &str,
    raw_state: &str,
    evidence: Vec<String>,
    work_id: Option<&str>,
    execution_id: Option<&str>,
    generation_id: Option<&str>,
    sequence: u64,
) -> Result<String, String> {
    let s = SourceRecord {
        system: SYSTEM_NAME,
        namespace: namespace.to_string(),
        record_id: gate_id.to_string(),
        record_type: "GATE",
        version: None,
        payload: payload.to_string(),
        raw_state: raw_state.to_string(),
        evidence,
        work_id: work_id.map(str::to_string),
        execution_id: execution_id.map(str::to_string),
        generation_id: generation_id.map(str::to_string),
    };
    let rec = IndexRecord::from_source_seq(&s, "0.1.0", sequence);
    let ent = rec.entity_id.clone();
    idx.register_with_payload(rec, payload)?;
    Ok(ent)
}

/// Record a ROLLED_BACK_TO relationship while preserving failed execution and DENY/FAIL observations.
pub fn index_rollback_relation(
    idx: &mut Index,
    rollback_entity_id: &str,
    target_generation_entity_id: &str,
    evidence: Vec<String>,
) -> Result<(), String> {
    idx.add_rel(Relationship::new(
        rollback_entity_id.to_string(),
        target_generation_entity_id.to_string(),
        "ROLLED_BACK_TO",
        evidence,
        false,
        SYSTEM_NAME,
    ))
}

/// Synthetic deterministic ledger hash chain for noninterference testing.
pub fn build_synthetic_ledger_chain(entries: usize) -> Vec<(String, String)> {
    let mut prev = "0".repeat(64);
    let mut out = Vec::with_capacity(entries);
    for i in 0..entries {
        let payload = format!("entry{}:amount={}", i, i * 10);
        let h = digest(&format!("{}|{}", prev, payload));
        out.push((payload, h.clone()));
        prev = h;
    }
    out
}

pub fn verify_ledger_chain(chain: &[(String, String)]) -> bool {
    let mut prev = "0".repeat(64);
    for (p, h) in chain {
        if digest(&format!("{}|{}", prev, p)) != *h {
            return false;
        }
        prev = h.clone();
    }
    true
}

/// Observer-only ledger noninterference check: ledger hash chain must be byte-identical with/without indexing.
pub fn verify_ledger_noninterference(entries: usize) -> (bool, String) {
    let chain = build_synthetic_ledger_chain(entries);
    let before = chain.clone();
    let mut idx = Index::default();
    for (i, (payload, h)) in chain.iter().enumerate() {
        let s = SourceRecord {
            system: SYSTEM_NAME,
            namespace: "ingridge.factory_ledger".to_string(),
            record_id: format!("led-{}", i),
            record_type: "EVIDENCE",
            version: None,
            payload: payload.clone(),
            raw_state: "ALLOW".to_string(),
            evidence: vec![h.clone()],
            work_id: Some("work-A".to_string()),
            execution_id: None,
            generation_id: None,
        };
        let rec = IndexRecord::from_source(&s, "0.1.0");
        idx.register_with_payload(rec, payload)
            .expect("synthetic ledger entry must register");
    }
    let ok = chain == before && verify_ledger_chain(&chain);
    (ok, idx.dump_hash())
}
