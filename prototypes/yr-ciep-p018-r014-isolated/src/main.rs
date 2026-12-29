#![forbid(unsafe_code)]

//! CLI summary runner for YR CIEP P018 F01-F14 hardened crate (authority_effect=NONE).

use std::time::Instant;
use yr_ciep_p018::hash::digest;
use yr_ciep_p018::index::Index;
use yr_ciep_p018::schema::{IndexRecord, SourceRecord};

fn main() {
    // Quick F01 n=400 scaling & dump-size measurement
    let mut idx = Index::default();
    let t0 = Instant::now();
    let mut entity = String::new();
    for i in 0..400u64 {
        let payload = format!("payload-rev-{}", i);
        let s = SourceRecord {
            system: "INGRIDGE_OS",
            namespace: "bench.f01".to_string(),
            record_id: "single-entity".to_string(),
            record_type: "EVIDENCE",
            version: Some(format!("v{}", i)),
            payload: payload.clone(),
            raw_state: "ALLOW".to_string(),
            evidence: vec![format!("ev-{}", i)],
            work_id: None,
            execution_id: None,
            generation_id: None,
        };
        let r = IndexRecord::from_source_seq(&s, "0.1.0", i);
        entity = r.entity_id.clone();
        idx.register_with_payload(r, &payload).unwrap();
    }
    let reg_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let t1 = Instant::now();
    let dump = idx.canonical_dump_bytes();
    let dump_ms = t1.elapsed().as_secs_f64() * 1000.0;
    let h = idx.dump_hash();

    println!(
        "F01_BENCH|n=400|register_ms={:.3}|dump_ms={:.3}|conflicts={}|dump_bytes={}|assessment={}|dump_hash={}",
        reg_ms,
        dump_ms,
        idx.conflicts.len(),
        dump.len(),
        idx.effective_assessment(&entity),
        &h[..16]
    );
    println!("S00_SHA256_ABC={}", digest("abc"));
}
