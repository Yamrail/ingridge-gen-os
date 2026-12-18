#![forbid(unsafe_code)]

//! MCAF-Fleet observer-only adapter stub (handoff: YR-CIEP-P018-HANDOFF-MCAF-20261218).
//! Sources are truth; quantized-model claims are untrusted and verified at registration boundary.

use crate::index::Index;
use crate::schema::{IndexRecord, SourceRecord, RECORD_TYPES};

pub const SYSTEM_NAME: &str = "MCAF_FLEET";

/// Explicit UNKNOWN shelf items: real formats not present in sandbox workspace; never invented.
pub const UNKNOWN_SHELF: [&str; 3] = [
    "real MCAF raw_state vocabulary (not inventoried in workspace)",
    "real MCAF router trace serialization format",
    "real MCAF fleet member/model identity fields",
];

pub fn supported_record_types() -> &'static [&'static str] {
    &RECORD_TYPES
}

/// GENKA integer cost record (indexed strictly as evidence without recomputing or replacing integer amount).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenkaCostEntry {
    pub cost_id: String,
    pub work_id: String,
    pub execution_id: String,
    pub integer_units: i64,
    pub evidence_ref: String,
}

/// Index a GENKA COST record as observer-only evidence; returns (entity_id, untouched_integer_units).
pub fn index_genka_cost(idx: &mut Index, entry: &GenkaCostEntry) -> Result<(String, i64), String> {
    let payload = format!("genka:{}:units={}", entry.execution_id, entry.integer_units);
    let s = SourceRecord {
        system: SYSTEM_NAME,
        namespace: "mcaf.genka".to_string(),
        record_id: entry.cost_id.clone(),
        record_type: "COST",
        version: None,
        payload: payload.clone(),
        raw_state: "PASS".to_string(),
        evidence: vec![entry.evidence_ref.clone()],
        work_id: Some(entry.work_id.clone()),
        execution_id: Some(entry.execution_id.clone()),
        generation_id: None,
    };
    let rec = IndexRecord::from_source(&s, "0.1.0");
    let ent = rec.entity_id.clone();
    idx.register_with_payload(rec, &payload)?;
    Ok((ent, entry.integer_units))
}

/// Submit an untrusted quantized-model claim to the registration boundary.
/// Even if the quantized model claims normalized_state="PASS", the index boundary verifies
/// raw_state normalization, digest binding, and evidence independently.
#[allow(clippy::too_many_arguments)]
pub fn submit_quantized_model_claim(
    idx: &mut Index,
    namespace: &str,
    record_id: &str,
    payload: &str,
    raw_state: &str,
    claimed_normalized_state: &str,
    evidence: Vec<String>,
    sequence: u64,
) -> Result<&'static str, String> {
    let s = SourceRecord {
        system: SYSTEM_NAME,
        namespace: namespace.to_string(),
        record_id: record_id.to_string(),
        record_type: "VERIFICATION",
        version: None,
        payload: payload.to_string(),
        raw_state: raw_state.to_string(),
        evidence,
        work_id: None,
        execution_id: None,
        generation_id: None,
    };
    let mut rec = IndexRecord::from_source_seq(&s, "0.1.0", sequence);
    // Simulate an untrusted quantized adapter attempting to assert its own normalized_state
    rec.normalized_state = claimed_normalized_state.to_string();
    rec.observed_state = claimed_normalized_state.to_string();
    idx.register_with_payload(rec, payload)
}

/// Synthetic router run for T07/T08 noninterference verification.
pub fn router_run(observe: bool) -> (Vec<String>, i64, String) {
    let failures = [0, 1, 1, 0, 1, 1, 1, 0];
    let mut tier = 1i64;
    let mut streak = 0i64;
    let mut cost = 0i64;
    let mut trace = Vec::new();
    let mut idx = Index::default();

    for (i, f) in failures.iter().enumerate() {
        if *f == 1 {
            streak += 1;
        } else {
            streak = 0;
        }
        if streak >= 3 && tier < 3 {
            tier += 1;
            streak = 0;
        }
        cost += tier * 100 + if *f == 1 { 7 } else { 0 };
        let state = format!("step{}:tier={}:streak={}:cost={}", i, tier, streak, cost);
        if observe {
            let s = SourceRecord {
                system: SYSTEM_NAME,
                namespace: "mcaf.router".to_string(),
                record_id: format!("step{}", i),
                record_type: "STATE_TRANSITION",
                version: None,
                payload: state.clone(),
                raw_state: if *f == 1 { "FAIL" } else { "PASS" }.to_string(),
                evidence: vec![],
                work_id: Some("work-A".to_string()),
                execution_id: Some("exec-1".to_string()),
                generation_id: None,
            };
            let rec = IndexRecord::from_source(&s, "0.1.0");
            idx.register_with_payload(rec, &state)
                .expect("router trace observation must register");
        }
        trace.push(state);
    }
    (trace, cost, idx.dump_hash())
}

/// Observer-only router & GENKA noninterference check.
pub fn verify_router_noninterference() -> (bool, bool, String) {
    let (t_off, c_off, _) = router_run(false);
    let (t_on, c_on, oh) = router_run(true);
    (t_off == t_on, c_off == c_on, oh)
}
