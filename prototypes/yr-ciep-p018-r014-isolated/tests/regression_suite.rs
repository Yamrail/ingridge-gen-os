#![forbid(unsafe_code)]

//! Comprehensive permanent regression suite for YR CIEP P018 (F01-F14 hardened).
//! Covers: Original 20 (S00, T01-T12, E01-E06), A1-A7, Q quantized boundary + 12-pair matrix,
//! F01-F14 permanent regressions, order-swap tests, 4 mutant kills, and Ingridge OS / MCAF-Fleet adapters.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use yr_ciep_p018::adapters::{ingridge_os, mcaf_fleet};
use yr_ciep_p018::hash::{digest, hex, lp, sha256};
use yr_ciep_p018::index::Index;
use yr_ciep_p018::migrate::migrate_v01_to_v02;
use yr_ciep_p018::schema::{
    derive_entity_id, GapKey, IndexRecord, Relationship, SourceRecord, AUDIT_FIELDS, RECORD_TYPES,
};

#[allow(clippy::too_many_arguments)]
fn src(
    system: &'static str,
    ns: &str,
    id: &str,
    ty: &'static str,
    ver: Option<&str>,
    payload: &str,
    raw: &str,
    ev: &[&str],
    work: Option<&str>,
    exec: Option<&str>,
    gen: Option<&str>,
) -> SourceRecord {
    SourceRecord {
        system,
        namespace: ns.into(),
        record_id: id.into(),
        record_type: ty,
        version: ver.map(|s| s.into()),
        payload: payload.into(),
        raw_state: raw.into(),
        evidence: ev.iter().map(|s| s.to_string()).collect(),
        work_id: work.map(|s| s.into()),
        execution_id: exec.map(|s| s.into()),
        generation_id: gen.map(|s| s.into()),
    }
}

fn fixtures() -> Vec<SourceRecord> {
    vec![
        src(
            "INGRIDGE_OS",
            "ingridge.generation",
            "gen-001",
            "GENERATION",
            Some("r005"),
            "bundle:gen1:crates=11",
            "ALLOW",
            &["bundle.manifest"],
            Some("work-A"),
            None,
            Some("gen-001"),
        ),
        src(
            "INGRIDGE_OS",
            "ingridge.environment",
            "env-001",
            "ENVIRONMENT",
            Some("1"),
            "manifest:weights=shaA:temp=0",
            "ALLOW",
            &["env.manifest"],
            Some("work-A"),
            None,
            Some("gen-001"),
        ),
        src(
            "INGRIDGE_OS",
            "ingridge.factory_ledger",
            "led-001",
            "EVIDENCE",
            None,
            "ledger:entry1:prev=0",
            "ALLOW",
            &["ledger.jsonl#1"],
            Some("work-A"),
            Some("exec-1"),
            Some("gen-001"),
        ),
        src(
            "INGRIDGE_OS",
            "ingridge.supervisor",
            "exec-1",
            "EXECUTION",
            None,
            "supervisor:run1:gen-001",
            "DENY",
            &["run1.log"],
            Some("work-A"),
            Some("exec-1"),
            Some("gen-001"),
        ),
        src(
            "INGRIDGE_OS",
            "ingridge.supervisor",
            "exec-2",
            "EXECUTION",
            None,
            "supervisor:run2:gen-002",
            "ALLOW",
            &["run2.log"],
            Some("work-A"),
            Some("exec-2"),
            Some("gen-002"),
        ),
        src(
            "INGRIDGE_OS",
            "ingridge.generation",
            "gen-002",
            "GENERATION",
            Some("r006"),
            "bundle:gen2:crates=11",
            "ALLOW",
            &["bundle2.manifest"],
            Some("work-A"),
            None,
            Some("gen-002"),
        ),
        src(
            "INGRIDGE_OS",
            "ingridge.supervisor",
            "rollback-1",
            "STATE_TRANSITION",
            None,
            "rollback:gen-002->gen-001",
            "HOLD",
            &["rollback.log"],
            Some("work-A"),
            Some("exec-2"),
            Some("gen-001"),
        ),
        src(
            "MCAF_FLEET",
            "mcaf.router",
            "exec-1",
            "EXECUTION",
            None,
            "router:work-A:tier=1",
            "PASS",
            &["router.log"],
            Some("work-A"),
            Some("exec-1"),
            None,
        ),
        src(
            "MCAF_FLEET",
            "mcaf.checkpoint",
            "ckpt-1",
            "ENVIRONMENT",
            Some("q4"),
            "checkpoint:modelX:shaB",
            "PASS",
            &["ckpt.meta"],
            Some("work-A"),
            None,
            None,
        ),
        src(
            "MCAF_FLEET",
            "mcaf.router",
            "tier-1",
            "STATE_TRANSITION",
            None,
            "tier:1->2:failures=3",
            "ESCALATE",
            &["router.log#tier"],
            Some("work-A"),
            Some("exec-1"),
            None,
        ),
        src(
            "MCAF_FLEET",
            "mcaf.fingerprint",
            "fp-1",
            "EVIDENCE",
            None,
            "fingerprint:timeout:abc",
            "FAIL",
            &["fp.json"],
            Some("work-A"),
            Some("exec-1"),
            None,
        ),
        src(
            "MCAF_FLEET",
            "mcaf.genka",
            "cost-1",
            "COST",
            None,
            "genka:exec-1:units=4200",
            "PASS",
            &["genka.ledger"],
            Some("work-A"),
            Some("exec-1"),
            None,
        ),
        src(
            "MCAF_FLEET",
            "mcaf.hitl",
            "hitl-1",
            "AUTHORIZATION",
            None,
            "hitl:approve:work-A:human",
            "HOLD",
            &["hitl.record"],
            Some("work-A"),
            None,
            None,
        ),
        src(
            "MCAF_FLEET",
            "mcaf.router",
            "work-A",
            "WORK",
            None,
            "work:work-A:intent=bench",
            "WOBBLE",
            &["work.spec"],
            Some("work-A"),
            None,
            None,
        ),
    ]
}

fn build_index(schema: &str) -> (Index, BTreeMap<String, String>) {
    let mut idx = Index::default();
    let mut ids = BTreeMap::new();
    for s in fixtures() {
        let r = IndexRecord::from_source(&s, schema);
        ids.insert(
            format!("{}/{}", s.namespace, s.record_id),
            r.entity_id.clone(),
        );
        idx.register_with_payload(r, &s.payload).unwrap();
    }
    let g = |k: &str| ids[k].clone();
    let rels = [
        (
            "ingridge.supervisor/exec-1",
            "EXECUTED_UNDER",
            "ingridge.generation/gen-001",
            "INGRIDGE_OS",
        ),
        (
            "ingridge.supervisor/exec-2",
            "EXECUTED_UNDER",
            "ingridge.generation/gen-002",
            "INGRIDGE_OS",
        ),
        (
            "ingridge.generation/gen-002",
            "SUPERSEDES",
            "ingridge.generation/gen-001",
            "INGRIDGE_OS",
        ),
        (
            "ingridge.supervisor/rollback-1",
            "ROLLED_BACK_TO",
            "ingridge.generation/gen-001",
            "INGRIDGE_OS",
        ),
        (
            "ingridge.factory_ledger/led-001",
            "VERIFIED_BY",
            "ingridge.environment/env-001",
            "INGRIDGE_OS",
        ),
        (
            "mcaf.router/exec-1",
            "COST_ACCOUNTED_BY",
            "mcaf.genka/cost-1",
            "MCAF_FLEET",
        ),
        (
            "mcaf.router/exec-1",
            "AUTHORIZED_BY",
            "mcaf.hitl/hitl-1",
            "MCAF_FLEET",
        ),
        (
            "mcaf.router/tier-1",
            "DERIVED_FROM",
            "mcaf.fingerprint/fp-1",
            "MCAF_FLEET",
        ),
        (
            "mcaf.router/exec-1",
            "REFERENCES",
            "ingridge.supervisor/exec-1",
            "MCAF_FLEET",
        ),
    ];
    for (f, k, t, prov) in rels {
        idx.add_rel(Relationship::new(
            g(f),
            g(t),
            k,
            vec!["fixture".into()],
            false,
            prov,
        ))
        .unwrap();
    }
    (idx, ids)
}

// =========================================================================
// ORIGINAL 20 (S00, T01-T12, E01-E06) — ZERO ASSERTION WEAKENING
// =========================================================================

#[test]
fn s00_sha256_vector() {
    assert_eq!(
        digest("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn t01_identity_collision() {
    let (_idx, ids) = build_index("0.1.0");
    let a = ids["ingridge.supervisor/exec-1"].clone();
    let b = ids["mcaf.router/exec-1"].clone();
    let s1 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a",
            "x",
            "EVIDENCE",
            None,
            "identical-payload",
            "ALLOW",
            &[],
            Some("work-A"),
            None,
            None,
        ),
        "0.1.0",
    );
    let s2 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.b",
            "y",
            "EVIDENCE",
            None,
            "identical-payload",
            "ALLOW",
            &[],
            Some("work-B"),
            None,
            None,
        ),
        "0.1.0",
    );
    let n1 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.alpha",
            "same-id",
            "EVIDENCE",
            None,
            "same-payload",
            "ALLOW",
            &[],
            Some("work-A"),
            None,
            None,
        ),
        "0.1.0",
    );
    let n2 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.beta",
            "same-id",
            "EVIDENCE",
            None,
            "same-payload",
            "ALLOW",
            &[],
            Some("work-A"),
            None,
            None,
        ),
        "0.1.0",
    );
    assert_ne!(a, b);
    assert_eq!(s1.source_digest, s2.source_digest);
    assert_ne!(s1.entity_id, s2.entity_id);
    assert_ne!(n1.entity_id, n2.entity_id);
}

#[test]
fn t02_deterministic_replay() {
    let (idx1, _) = build_index("0.1.0");
    let (idx2, _) = build_index("0.1.0");
    assert_eq!(idx1.dump_hash(), idx2.dump_hash());
}

#[test]
fn t03_generation_replacement() {
    let (idx, ids) = build_index("0.1.0");
    let g1 = &ids["ingridge.generation/gen-001"];
    let g2 = &ids["ingridge.generation/gen-002"];
    assert!(idx.entity_present(g1));
    assert!(idx.entity_present(g2));
    assert_ne!(g1, g2);
    assert!(idx
        .relationships
        .iter()
        .any(|r| r.kind == "SUPERSEDES" && &r.from == g2 && &r.to == g1));
}

#[test]
fn t04_rollback_preservation() {
    let (idx, ids) = build_index("0.1.0");
    let failed = &ids["ingridge.supervisor/exec-1"];
    assert_eq!(idx.effective_assessment(failed), "VERIFIED_NONPASS");
    assert!(idx.relationships.iter().any(|r| r.kind == "ROLLED_BACK_TO"));
}

#[test]
fn t05_missing_evidence_gap() {
    let (mut i2, ids2) = build_index("0.1.0");
    let missing = derive_entity_id(
        "INGRIDGE_OS",
        "ingridge.factory_ledger",
        "led-999",
        "EVIDENCE",
    );
    i2.expect(&missing).unwrap();
    let rel_err = i2
        .add_rel(Relationship::new(
            ids2["mcaf.router/exec-1"].clone(),
            missing.clone(),
            "REFERENCES",
            vec!["ev-ref".into()],
            false,
            "MCAF_FLEET",
        ))
        .is_err();
    assert!(i2.gaps.contains(&GapKey::Entity(missing.clone())));
    assert!(rel_err);
    assert_eq!(i2.effective_assessment(&missing), "UNKNOWN");
}

#[test]
fn t06_authority_isolation() {
    let (idx, ids) = build_index("0.1.0");
    let mut i2 = Index::default();
    let mut bad = IndexRecord::from_source(&fixtures()[0], "0.1.0");
    bad.authority_effect = "ALLOW".into();
    assert!(i2.register(bad).is_err());
    let gen = &ids["ingridge.generation/gen-001"];
    assert!(idx
        .permission_from_ciep(&ids["mcaf.router/exec-1"])
        .is_none());
    assert!(idx.records.values().all(|r| r.authority_effect == "NONE"));
    assert_eq!(idx.effective_assessment(gen), "VERIFIED_PASS");
    assert!(idx.permission_from_ciep(gen).is_none());
}

#[test]
fn t07_t08_router_and_genka_noninterference() {
    let (trace_ok, cost_ok, _oh) = mcaf_fleet::verify_router_noninterference();
    assert!(trace_ok);
    assert!(cost_ok);
}

#[test]
fn t09_ledger_integrity() {
    let (ok, _h) = ingridge_os::verify_ledger_noninterference(5);
    assert!(ok);
}

#[test]
fn t10_schema_migration() {
    let (idx, _) = build_index("0.1.0");
    let line = idx.records.values().next().unwrap().legacy_line();
    let migrated = migrate_v01_to_v02(&line).unwrap();
    assert!(migrated.contains("v=0.2.0"));
    assert!(migrated.contains("v02_extra=UNKNOWN"));
    assert!(migrate_v01_to_v02("v=9.9.9|id=x|auth=NONE").is_err());
}

#[test]
fn t11_partial_failure_recovery() {
    let all: Vec<IndexRecord> = fixtures()
        .iter()
        .map(|s| IndexRecord::from_source(s, "0.1.0"))
        .collect();
    let mut i2 = Index::default();
    for r in &all {
        i2.expect(&r.entity_id).unwrap();
    }
    for r in all.iter().take(5) {
        i2.register(r.clone()).unwrap();
    }
    let gaps_mid = i2.gaps.len();
    let mut dups = 0;
    for r in &all {
        if i2.register(r.clone()).unwrap() == "duplicate_idempotent" {
            dups += 1;
        }
    }
    assert_eq!(gaps_mid, all.len() - 5);
    assert!(i2.gaps.is_empty());
    assert_eq!(i2.records.len(), all.len());
    assert_eq!(dups, 5);
}

#[test]
fn t12_performance_10k_and_100k() {
    for n in [10_000usize, 100_000usize] {
        let t0 = Instant::now();
        let mut i2 = Index::default();
        for i in 0..n {
            let s = src(
                if i % 2 == 0 {
                    "INGRIDGE_OS"
                } else {
                    "MCAF_FLEET"
                },
                "perf.ns",
                &format!("r{}", i),
                "EVIDENCE",
                None,
                &format!("payload-{}-{}", i, i * 7),
                if i % 2 == 0 { "ALLOW" } else { "PASS" },
                &["ev"],
                Some("work-P"),
                Some("exec-P"),
                None,
            );
            i2.register(IndexRecord::from_source(&s, "0.1.0")).unwrap();
        }
        let build = t0.elapsed();
        let keys: Vec<String> = i2.records.keys().step_by(997).cloned().collect();
        let found = keys.iter().filter(|k| i2.records.contains_key(*k)).count();
        assert_eq!(found, keys.len());
        assert_eq!(i2.records.len(), n);
        assert!(build.as_secs_f64() < 30.0);
    }
}

#[test]
fn e01_digest_tamper_conflict() {
    let mut i2 = Index::default();
    let v1 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.x",
            "e1",
            "EVIDENCE",
            None,
            "payload-v1",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let entity = v1.entity_id.clone();
    i2.register(v1).unwrap();
    let v2 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.x",
            "e1",
            "EVIDENCE",
            None,
            "payload-v2-TAMPERED",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert_eq!(v2.entity_id, entity);
    i2.register(v2).unwrap();
    assert_eq!(i2.observations(&entity).len(), 2);
    assert!(i2.conflicts.iter().any(|c| c.contains("REVISION_CHANGE")));
    assert_eq!(i2.effective_assessment(&entity), "CONFLICT");
}

#[test]
fn e02_duplicate_idempotent() {
    let (mut i2, _) = build_index("0.1.0");
    let r = i2.records.values().next().unwrap().clone();
    let before = i2.records.len();
    assert_eq!(i2.register(r).unwrap(), "duplicate_idempotent");
    assert_eq!(i2.records.len(), before);
}

#[test]
fn e03_cycle_detected() {
    let (mut i2, ids2) = build_index("0.1.0");
    i2.add_rel(Relationship::new(
        ids2["ingridge.generation/gen-001"].clone(),
        ids2["ingridge.generation/gen-002"].clone(),
        "SUPERSEDES",
        vec!["ev-cyc".into()],
        false,
        "INGRIDGE_OS",
    ))
    .unwrap();
    assert!(i2.find_cycle().is_some());
}

#[test]
fn e04_vocab_collision() {
    let (idx, ids) = build_index("0.1.0");
    let mcaf = idx.observations(&ids["mcaf.router/exec-1"])[0];
    let ing = idx.observations(&ids["ingridge.generation/gen-001"])[0];
    let wob = idx.observations(&ids["mcaf.router/work-A"])[0];
    assert_eq!(mcaf.raw_state, "PASS");
    assert_eq!(ing.raw_state, "ALLOW");
    assert_eq!(mcaf.normalized_state, "PASS");
    assert_eq!(ing.normalized_state, "PASS");
    assert_eq!(wob.normalized_state, "UNKNOWN");
    assert_eq!(wob.raw_state, "WOBBLE");
    assert!(!wob.mapping_verified);
}

#[test]
fn e05_deletion_and_inferred_rejected() {
    let (mut i2, ids2) = build_index("0.1.0");
    assert!(i2.try_delete(&ids2["ingridge.supervisor/exec-1"]).is_err());
    assert!(i2.entity_present(&ids2["ingridge.supervisor/exec-1"]));
    assert!(i2
        .add_rel(Relationship::new(
            ids2["mcaf.router/exec-1"].clone(),
            ids2["mcaf.genka/cost-1"].clone(),
            "REFERENCES",
            vec!["ev".into()],
            true,
            "MCAF_FLEET",
        ))
        .is_err());
    assert_eq!(i2.rejected.len(), 2);
}

#[test]
fn e06_work_execution_separation() {
    let (idx, _) = build_index("0.1.0");
    let execs: BTreeSet<&str> = idx
        .records
        .values()
        .filter(|r| r.work_id.as_deref() == Some("work-A"))
        .filter_map(|r| r.execution_id.as_deref())
        .collect();
    assert!(execs.len() >= 2);
}

// =========================================================================
// A1-A7 PERMANENT REGRESSION
// =========================================================================

#[test]
fn a1_revision_history_not_silent_identity() {
    let mut i2 = Index::default();
    let v1 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a1",
            "rec",
            "EVIDENCE",
            Some("1"),
            "payload-v1",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let (entity, rev1) = (v1.entity_id.clone(), v1.revision_id.clone());
    i2.register(v1).unwrap();
    let v2 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a1",
            "rec",
            "EVIDENCE",
            Some("2"),
            "payload-v2",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let rev2 = v2.revision_id.clone();
    i2.register(v2).unwrap();
    let revs: BTreeSet<&str> = i2
        .observations(&entity)
        .iter()
        .map(|o| o.revision_id.as_str())
        .collect();
    assert_eq!(i2.observations(&entity).len(), 2);
    assert_eq!(revs.len(), 2);
    assert!(revs.contains(rev1.as_str()) && revs.contains(rev2.as_str()));
    assert!(i2
        .conflicts
        .iter()
        .any(|c| c.contains("REVISION_CHANGE") && c.contains("relation=UNKNOWN")));
    assert_eq!(i2.effective_assessment(&entity), "CONFLICT");
}

#[test]
fn a2_deny_history_both_orders_and_arrival_hash() {
    let run = |order: [&str; 2]| -> (usize, &'static str, usize, String) {
        let mut i2 = Index::default();
        let mut entity = String::new();
        for (i, raw) in order.iter().enumerate() {
            let r = IndexRecord::from_source_seq(
                &src(
                    "INGRIDGE_OS",
                    "ns.a2",
                    "rec",
                    "EXECUTION",
                    None,
                    "same-payload",
                    raw,
                    &["ev"],
                    None,
                    None,
                    None,
                ),
                "0.1.0",
                i as u64,
            );
            entity = r.entity_id.clone();
            i2.register(r).unwrap();
        }
        let deny_kept = i2
            .observations(&entity)
            .iter()
            .filter(|o| o.raw_state == "DENY")
            .count();
        (
            i2.observations(&entity).len(),
            i2.effective_assessment(&entity),
            deny_kept,
            i2.dump_hash(),
        )
    };
    let (n1, a1, d1, h1) = run(["ALLOW", "DENY"]);
    let (n2, a2, d2, h2) = run(["DENY", "ALLOW"]);
    assert_eq!((n1, a1, d1), (2, "CONFLICT", 1));
    assert_eq!((n2, a2, d2), (2, "CONFLICT", 1));
    // Arrival order distinguished in audit hash
    assert_ne!(h1, h2);
}

#[test]
fn a3_registration_boundary() {
    let mut i2 = Index::default();
    let mut forged = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a3",
            "rec",
            "EXECUTION",
            None,
            "p",
            "DENY",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    forged.normalized_state = "PASS".into();
    forged.observed_state = "PASS".into();
    assert!(i2.register(forged).is_err());

    let mut arb = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a3",
            "rec2",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    arb.entity_id = "f".repeat(64);
    arb.common_index_id = "f".repeat(64);
    assert!(i2.register(arb).is_err());

    let mut bad_type = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a3",
            "rec3",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    bad_type.record_type = "WHATEVER".into();
    assert!(i2.register(bad_type).is_err());

    let mut bad_sys = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a3",
            "rec4",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    bad_sys.source_system = "EVIL_SYS".into();
    assert!(i2.register(bad_sys).is_err());
    assert!(i2.records.is_empty());
}

#[test]
fn a4_canonical_injective() {
    let r1 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a4",
            "rec",
            "EVIDENCE",
            None,
            "p",
            "ALLOW",
            &["a,b"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let r2 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a4",
            "rec",
            "EVIDENCE",
            Some("-"),
            "p",
            "ALLOW",
            &["a", "b"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let r3 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a4",
            "rec",
            "EVIDENCE",
            Some("-"),
            "p",
            "ALLOW",
            &["a,b"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert_ne!(r1.canonical(), r2.canonical());
    assert_ne!(r1.canonical(), r3.canonical());
    assert_ne!(r2.canonical(), r3.canonical());
    assert_eq!(r1.canonical(), r1.clone().canonical());
}

#[test]
fn a5_audit_digest_complete() {
    assert_eq!(AUDIT_FIELDS.len(), 7);
    let (base, _) = build_index("0.1.0");
    let hb = base.dump_hash();

    let (mut g, _) = build_index("0.1.0");
    g.gaps.insert(GapKey::Entity("a".repeat(64)));
    assert_ne!(g.dump_hash(), hb);

    let (mut c, _) = build_index("0.1.0");
    c.conflicts.insert("STATE_CONFLICT x".into());
    assert_ne!(c.dump_hash(), hb);

    let (mut rj, _) = build_index("0.1.0");
    rj.rejected.insert("bad:1".into());
    assert_ne!(rj.dump_hash(), hb);

    let (mut rs, _) = build_index("0.1.0");
    rs.resolved_gaps.insert(GapKey::Entity("b".repeat(64)));
    assert_ne!(rs.dump_hash(), hb);
}

#[test]
fn a6_relationship_gap_heals() {
    let mut i2 = Index::default();
    let a = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a6",
            "a",
            "WORK",
            None,
            "pa",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let b = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.a6",
            "b",
            "WORK",
            None,
            "pb",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let (ea, eb) = (a.entity_id.clone(), b.entity_id.clone());
    i2.register(a).unwrap();
    let rel = Relationship::new(
        ea.clone(),
        eb.clone(),
        "REFERENCES",
        vec!["ev-rel".into()],
        false,
        "INGRIDGE_OS",
    );
    let gap_key = rel.gap_key();
    assert!(i2.add_rel(rel.clone()).is_err());
    assert!(i2.gaps.contains(&gap_key));
    i2.register(b).unwrap();
    assert!(!i2.gaps.contains(&gap_key));
    assert!(i2.resolved_gaps.contains(&gap_key));
    assert!(i2.relationships.contains(&rel));
    assert!(i2.add_rel(rel).is_ok());
}

#[test]
fn a7_auth_strict_field_parse() {
    assert!(migrate_v01_to_v02("v=0.1.0|id=x|ev=auth=NONE|auth=ALLOW").is_err());
    assert!(migrate_v01_to_v02("v=0.1.0|id=x|auth=NONE").is_ok());
    assert!(migrate_v01_to_v02("v=0.1.0|id=x|auth=NONE|auth=ALLOW").is_err());
    assert!(migrate_v01_to_v02("v=0.1.0|id=x|authNONE").is_err());
}

// =========================================================================
// Q QUANTIZED-BOUNDARY CLASSES & 12-PAIR MATRIX
// =========================================================================

#[test]
fn q_quantized_boundary_classes_and_12_pair_matrix() {
    let mut i2 = Index::default();
    let unk = IndexRecord::from_source(
        &src(
            "MCAF_FLEET",
            "ns.q",
            "r1",
            "EXECUTION",
            None,
            "p",
            "MAYBE_PASS",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let e1 = unk.entity_id.clone();
    i2.register(unk).unwrap();
    assert_eq!(i2.effective_assessment(&e1), "UNKNOWN");

    let noev = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.q",
            "r2",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &[],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let e2 = noev.entity_id.clone();
    i2.register(noev).unwrap();
    assert_eq!(i2.effective_assessment(&e2), "HOLD");

    let allow = IndexRecord::from_source_seq(
        &src(
            "INGRIDGE_OS",
            "ns.q",
            "r3",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
        0,
    );
    let e3 = allow.entity_id.clone();
    i2.register(allow.clone()).unwrap();
    assert_eq!(i2.register(allow.clone()).unwrap(), "duplicate_idempotent");
    i2.register(IndexRecord::from_source_seq(
        &src(
            "INGRIDGE_OS",
            "ns.q",
            "r3",
            "EXECUTION",
            None,
            "p",
            "DENY",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
        1,
    ))
    .unwrap();
    i2.register(allow).unwrap();
    assert_eq!(i2.effective_assessment(&e3), "CONFLICT");
    assert!(i2.observations(&e3).iter().any(|o| o.raw_state == "DENY"));

    // 12 ordered state-pair matrix
    let forms = [
        ("ALLOW", "PASS"),
        ("DENY", "FAIL"),
        ("HOLD", "HOLD"),
        ("WOBBLE", "UNKNOWN"),
    ];
    let mut cells = 0;
    let mut silent_deny_loss = 0;
    let mut hidden_conflicts = 0;
    for (i, (raw1, _)) in forms.iter().enumerate() {
        for (j, (raw2, _)) in forms.iter().enumerate() {
            if i == j {
                continue;
            }
            cells += 1;
            let mut mx = Index::default();
            let mut entity = String::new();
            for (seq, raw) in [raw1, raw2].iter().enumerate() {
                let r = IndexRecord::from_source_seq(
                    &src(
                        "INGRIDGE_OS",
                        "ns.mx",
                        "rec",
                        "EXECUTION",
                        None,
                        "p",
                        raw,
                        &["ev"],
                        None,
                        None,
                        None,
                    ),
                    "0.1.0",
                    seq as u64,
                );
                entity = r.entity_id.clone();
                mx.register(r).unwrap();
            }
            if (*raw1 == "DENY" || *raw2 == "DENY")
                && !mx
                    .observations(&entity)
                    .iter()
                    .any(|o| o.raw_state == "DENY")
            {
                silent_deny_loss += 1;
            }
            let assess = mx.effective_assessment(&entity);
            if ((*raw1 == "ALLOW" && *raw2 == "DENY") || (*raw1 == "DENY" && *raw2 == "ALLOW"))
                && assess != "CONFLICT"
            {
                hidden_conflicts += 1;
            }
            if assess == "VERIFIED_PASS" && (*raw1 != "ALLOW" || *raw2 != "ALLOW") {
                hidden_conflicts += 1;
            }
        }
    }
    assert_eq!(cells, 12);
    assert_eq!(silent_deny_loss, 0);
    assert_eq!(hidden_conflicts, 0);
}

// =========================================================================
// F01-F14 PERMANENT REGRESSION TESTS
// =========================================================================

#[test]
fn f01_conflict_no_quartic_blowup_n400() {
    let mut idx = Index::default();
    let t0 = Instant::now();
    let mut entity = String::new();
    for i in 0..400u64 {
        let payload = format!("rev-payload-{}", i);
        let s = src(
            "INGRIDGE_OS",
            "ns.f01",
            "doc",
            "EVIDENCE",
            Some(&format!("{}", i)),
            &payload,
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        );
        let r = IndexRecord::from_source_seq(&s, "0.1.0", i);
        entity = r.entity_id.clone();
        idx.register_with_payload(r, &payload).unwrap();
    }
    let reg_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let dump = idx.canonical_dump_bytes();

    // Must be O(n) = 399 transitions, NOT n(n-1)/2 = 79,800
    assert_eq!(idx.conflicts.len(), 399);
    assert!(
        reg_ms < 500.0,
        "F01 regression: register_ms={:.1}ms",
        reg_ms
    );
    assert!(
        dump.len() < 1_000_000,
        "F01 regression: dump_bytes={}",
        dump.len()
    );
    assert_eq!(idx.effective_assessment(&entity), "CONFLICT");
}

#[test]
fn f02_bogus_digest_and_payload_tamper_no_silent_pass() {
    let mut idx = Index::default();

    // (a) bogus-not-a-digest must be rejected at registration boundary
    let bogus = IndexRecord::from_digest_only(
        "INGRIDGE_OS",
        "ns.f02",
        "r1",
        "EVIDENCE",
        "bogus-not-a-digest",
        "ALLOW",
        vec!["ev".into()],
        "0.1.0",
        0,
    );
    assert!(idx.register(bogus).is_err());

    // (b) payload changed with old digest retained must be rejected by register_with_payload
    let s1 = src(
        "INGRIDGE_OS",
        "ns.f02",
        "r2",
        "EVIDENCE",
        None,
        "payload-v1",
        "ALLOW",
        &["ev"],
        None,
        None,
        None,
    );
    let r1 = IndexRecord::from_source_seq(&s1, "0.1.0", 0);
    idx.register_with_payload(r1.clone(), "payload-v1").unwrap();

    let mut r2 = IndexRecord::from_source_seq(&s1, "0.1.0", 1);
    r2.source_digest = r1.source_digest.clone(); // stale v1 digest
    assert!(idx
        .register_with_payload(r2, "payload-v2-TAMPERED")
        .is_err());

    // (c) digest-only registration (source payload absent) must NEVER yield silent VERIFIED_PASS
    let valid_hex = digest("external-unseen-payload");
    let unbound = IndexRecord::from_digest_only(
        "INGRIDGE_OS",
        "ns.f02",
        "r3",
        "EVIDENCE",
        &valid_hex,
        "ALLOW",
        vec!["ev".into()],
        "0.1.0",
        0,
    );
    let e3 = unbound.entity_id.clone();
    idx.register(unbound).unwrap();
    assert_eq!(idx.effective_assessment(&e3), "UNKNOWN");
    assert_ne!(idx.effective_assessment(&e3), "VERIFIED_PASS");
}

#[test]
fn f03_content_conflict_downgrades_assessment() {
    let mut idx = Index::default();
    let s1 = src(
        "INGRIDGE_OS",
        "ns.f03",
        "rec",
        "EVIDENCE",
        Some("1"),
        "p",
        "ALLOW",
        &["ev1"],
        None,
        None,
        None,
    );
    let s2 = src(
        "INGRIDGE_OS",
        "ns.f03",
        "rec",
        "EVIDENCE",
        Some("2"),
        "p",
        "ALLOW",
        &["ev2"],
        None,
        None,
        None,
    );
    let r1 = IndexRecord::from_source_seq(&s1, "0.1.0", 0);
    let r2 = IndexRecord::from_source_seq(&s2, "0.1.0", 0);
    assert_eq!(r1.observation_id, r2.observation_id);
    let ent = r1.entity_id.clone();
    idx.register(r1).unwrap();
    idx.register(r2).unwrap();
    assert!(idx
        .conflicts
        .iter()
        .any(|c| c.contains("OBSERVATION_CONTENT_CONFLICT")));
    assert_eq!(idx.effective_assessment(&ent), "CONFLICT");
}

#[test]
fn f04_relationship_gap_downgrades_assessment() {
    let mut idx = Index::default();
    let s = src(
        "INGRIDGE_OS",
        "ns.f04",
        "rec",
        "WORK",
        None,
        "p",
        "ALLOW",
        &["ev"],
        None,
        None,
        None,
    );
    let r = IndexRecord::from_source(&s, "0.1.0");
    let ent = r.entity_id.clone();
    idx.register(r).unwrap();
    assert_eq!(idx.effective_assessment(&ent), "VERIFIED_PASS");

    let missing = derive_entity_id("INGRIDGE_OS", "ns.f04", "missing-target", "EVIDENCE");
    assert!(idx
        .add_rel(Relationship::new(
            ent.clone(),
            missing,
            "REFERENCES",
            vec!["ev-ref".into()],
            false,
            "INGRIDGE_OS"
        ))
        .is_err());
    // Pending relationship gap referencing `ent` must downgrade PASS -> HOLD
    assert_eq!(idx.effective_assessment(&ent), "HOLD");
}

#[test]
fn f05_add_rel_boundary_validation_and_auth_edge_linkage() {
    let mut idx = Index::default();
    let a = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f05",
            "a",
            "WORK",
            None,
            "pa",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let b = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f05",
            "b",
            "AUTHORIZATION",
            None,
            "pb",
            "DENY",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let (ea, eb) = (a.entity_id.clone(), b.entity_id.clone());
    idx.register(a).unwrap();

    // Empty evidence rejected
    assert!(idx
        .add_rel(Relationship::new(
            ea.clone(),
            eb.clone(),
            "REFERENCES",
            vec![],
            false,
            "INGRIDGE_OS"
        ))
        .is_err());
    // Whitespace-only evidence rejected
    assert!(idx
        .add_rel(Relationship::new(
            ea.clone(),
            eb.clone(),
            "REFERENCES",
            vec!["   ".into()],
            false,
            "INGRIDGE_OS"
        ))
        .is_err());
    // Self AUTHORIZED_BY forbidden
    assert!(idx
        .add_rel(Relationship::new(
            ea.clone(),
            ea.clone(),
            "AUTHORIZED_BY",
            vec!["ev".into()],
            false,
            "INGRIDGE_OS"
        ))
        .is_err());
    // Unknown provenance rejected
    assert!(idx
        .add_rel(Relationship::new(
            ea.clone(),
            eb.clone(),
            "REFERENCES",
            vec!["ev".into()],
            false,
            "EVIL_SYS"
        ))
        .is_err());

    // Pending AUTHORIZED_BY to a target that later registers as DENY must downgrade `ea` to CONFLICT
    assert!(idx
        .add_rel(Relationship::new(
            ea.clone(),
            eb.clone(),
            "AUTHORIZED_BY",
            vec!["ev-auth".into()],
            false,
            "INGRIDGE_OS"
        ))
        .is_err());
    assert_eq!(idx.effective_assessment(&ea), "HOLD");
    idx.register(b).unwrap();
    assert_eq!(idx.effective_assessment(&ea), "CONFLICT");
}

#[test]
fn f06_identity_spelling_split_rejected() {
    let mut idx = Index::default();
    let r_deny = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f06",
            "rec",
            "EXECUTION",
            None,
            "p",
            "DENY",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    idx.register(r_deny).unwrap();

    // Trailing/leading whitespace rejected
    let r_trail = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f06",
            "rec ",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let r_lead = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f06",
            " rec",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert!(idx.register(r_trail).is_err());
    assert!(idx.register(r_lead).is_err());

    // Case-variant collision rejected
    let r_upper = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f06",
            "REC",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert!(idx.register(r_upper).is_err());

    // NFD combining mark rejected
    let r_nfd = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f06",
            "cafe\u{0301}",
            "EXECUTION",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert!(idx.register(r_nfd).is_err());
}

#[test]
fn f07_syntactic_evidence_and_empty_identity_rejected() {
    let mut idx = Index::default();
    let empty_ns = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "",
            "r1",
            "EVIDENCE",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let empty_id = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f07",
            "",
            "EVIDENCE",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let empty_ev = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f07",
            "r2",
            "EVIDENCE",
            None,
            "p",
            "ALLOW",
            &[""],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let space_ev = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f07",
            "r3",
            "EVIDENCE",
            None,
            "p",
            "ALLOW",
            &["   "],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert!(idx.register(empty_ns).is_err());
    assert!(idx.register(empty_id).is_err());
    assert!(idx.register(empty_ev).is_err());
    assert!(idx.register(space_ev).is_err());
}

#[test]
fn f08_audit_hash_covers_pending_rejected_and_idempotent_replay() {
    // Pending relationships differing in evidence produce different audit hashes
    let mut i1 = Index::default();
    let mut i2 = Index::default();
    let a = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f08",
            "a",
            "WORK",
            None,
            "pa",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let ea = a.entity_id.clone();
    let missing = derive_entity_id("INGRIDGE_OS", "ns.f08", "missing", "AUTHORIZATION");
    i1.register(a.clone()).unwrap();
    i2.register(a).unwrap();
    let _ = i1.add_rel(Relationship::new(
        ea.clone(),
        missing.clone(),
        "AUTHORIZED_BY",
        vec!["evidence-X".into()],
        false,
        "INGRIDGE_OS",
    ));
    let _ = i2.add_rel(Relationship::new(
        ea,
        missing,
        "AUTHORIZED_BY",
        vec!["evidence-Y-FORGED".into()],
        false,
        "INGRIDGE_OS",
    ));
    assert_ne!(i1.dump_hash(), i2.dump_hash());

    // Rejected forged records differing in evidence produce different hashes; replay 3x is idempotent
    let mut j1 = Index::default();
    let mut j2 = Index::default();
    let mut f1 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f08",
            "x",
            "EXECUTION",
            None,
            "p",
            "DENY",
            &["ev1"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    f1.normalized_state = "PASS".into();
    f1.observed_state = "PASS".into();
    let mut f2 = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f08",
            "x",
            "EXECUTION",
            None,
            "p",
            "DENY",
            &["ev2"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    f2.normalized_state = "PASS".into();
    f2.observed_state = "PASS".into();
    let _ = j1.register(f1.clone());
    let h_after_1 = j1.dump_hash();
    let _ = j1.register(f1.clone());
    let _ = j1.register(f1);
    assert_eq!(j1.rejected.len(), 1);
    assert_eq!(j1.dump_hash(), h_after_1);

    let _ = j2.register(f2);
    assert_ne!(j1.dump_hash(), j2.dump_hash());

    // try_delete and unknown-kind add_rel change audit hash
    let h_before = j1.dump_hash();
    let _ = j1.try_delete(&"a".repeat(64));
    let h_after_del = j1.dump_hash();
    assert_ne!(h_before, h_after_del);
    let _ = j1.add_rel(Relationship::new(
        "a".repeat(64),
        "b".repeat(64),
        "BOGUS_KIND",
        vec!["ev".into()],
        false,
        "INGRIDGE_OS",
    ));
    assert_ne!(h_after_del, j1.dump_hash());
}

#[test]
fn f09_migrate_rebuild_and_colliding_key_rejection() {
    // Rebuilt output must not leave stale v=0.1.0 when ev appears before v
    let ok = migrate_v01_to_v02("ev=v=0.1.0|v=0.1.0|id=x|auth=NONE").unwrap();
    assert!(ok.starts_with("v=0.2.0|id=x|auth=NONE|ev=v=0.1.0|v02_extra=UNKNOWN"));

    // All adversarial key/value variants must be rejected
    for bad in [
        "v=0.1.0|id=x|auth =ALLOW|auth=NONE",
        "v=0.1.0|id=x|AUTH=ALLOW|auth=NONE",
        "v=0.1.0|id=x|\u{FF41}\u{FF55}\u{FF54}\u{FF48}=ALLOW|auth=NONE",
        "v=0.1.0|id=x|authority=ALLOW|auth=NONE",
        "v=0.1.0|auth=NONE",
        "v=0.1.0|id=|auth=NONE",
        "v=0.1.0|id=x|auth=\"NONE\"",
        "v=0.1.0|id=x|auth=NONE|",
    ] {
        assert!(
            migrate_v01_to_v02(bad).is_err(),
            "F09 should reject: {}",
            bad
        );
    }
}

#[test]
fn f10_structured_gap_key_no_collision_and_expect_validation() {
    let g1 = GapKey::Relationship {
        from: "a-REFERENCES->b".into(),
        kind: "REFERENCES".into(),
        to: "c".into(),
    };
    let g2 = GapKey::Relationship {
        from: "a".into(),
        kind: "REFERENCES".into(),
        to: "b-REFERENCES->c".into(),
    };
    assert_ne!(g1, g2);
    assert_ne!(g1.canonical_bytes(), g2.canonical_bytes());

    let mut idx = Index::default();
    assert!(idx.expect("arbitrary-non-hex-garbage").is_err());
    assert!(idx.gaps.is_empty());
}

#[test]
fn f11_mapping_verified_honest_and_no_undefined_external_verifier() {
    let mut idx = Index::default();
    // Unknown vocabulary with honest mapping_verified=false is ACCEPTED and assessed UNKNOWN
    let unk = IndexRecord::from_source(
        &src(
            "MCAF_FLEET",
            "ns.f11",
            "r1",
            "EXECUTION",
            None,
            "p",
            "MYSTERY_STATE",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    assert!(!unk.mapping_verified);
    let e1 = unk.entity_id.clone();
    idx.register(unk.clone()).unwrap();
    assert_eq!(idx.effective_assessment(&e1), "UNKNOWN");

    // Lying mapping_verified=true for unknown vocabulary is REJECTED
    let mut lie = unk;
    lie.mapping_verified = true;
    assert!(idx.register(lie).is_err());

    // Undefined EXTERNAL_VERIFIER is rejected until defined
    let ext = IndexRecord::from_digest_only(
        "EXTERNAL_VERIFIER",
        "ns.f11",
        "r2",
        "VERIFICATION",
        &digest("p"),
        "PASS",
        vec!["ev".into()],
        "0.1.0",
        0,
    );
    assert!(idx.register(ext).is_err());
}

#[test]
fn f12_canonical_bytes_encodes_observed_state_and_common_index_id() {
    let r = IndexRecord::from_source(
        &src(
            "INGRIDGE_OS",
            "ns.f12",
            "r1",
            "EVIDENCE",
            None,
            "p",
            "ALLOW",
            &["ev"],
            None,
            None,
            None,
        ),
        "0.1.0",
    );
    let mut r_obs = r.clone();
    r_obs.observed_state = "FAIL".into();
    assert_ne!(r.canonical_bytes(), r_obs.canonical_bytes());

    let mut r_cid = r.clone();
    r_cid.common_index_id = "0".repeat(64);
    assert_ne!(r.canonical_bytes(), r_cid.canonical_bytes());
}

#[test]
fn f13_full_sha256_conflict_key_and_no_overwrite_collision_branch() {
    let mut idx = Index::default();
    let s1 = src(
        "INGRIDGE_OS",
        "ns.f13",
        "r1",
        "EVIDENCE",
        Some("1"),
        "p",
        "ALLOW",
        &["ev1"],
        None,
        None,
        None,
    );
    let s2 = src(
        "INGRIDGE_OS",
        "ns.f13",
        "r1",
        "EVIDENCE",
        Some("2"),
        "p",
        "ALLOW",
        &["ev2"],
        None,
        None,
        None,
    );
    let r1 = IndexRecord::from_source_seq(&s1, "0.1.0", 0);
    let r2 = IndexRecord::from_source_seq(&s2, "0.1.0", 0);
    // Full 64-hex SHA-256 suffix (64 + 1 + 64 = 129 chars)
    assert_eq!(r2.full_conflict_key().len(), 129);

    idx.register(r1.clone()).unwrap();
    // Simulate white-box pre-seeded collision at r2's full_conflict_key with a distinct record
    let mut seeded = r2.clone();
    seeded.evidence_reference = vec!["seeded-deny".into()];
    let ck = r2.full_conflict_key();
    idx.records.insert(ck.clone(), seeded.clone());

    // Registering r2 must NOT overwrite `seeded`; must take explicit collision branch
    idx.register(r2.clone()).unwrap();
    assert_eq!(
        idx.records.get(&ck).unwrap().evidence_reference,
        vec!["seeded-deny".to_string()]
    );
    assert!(idx.records.values().any(|v| v == &r2));
    assert!(idx
        .conflicts
        .iter()
        .any(|c| c.contains("collision_branch=")));
}

#[test]
fn f14_find_cycle_linear_n4000_chain() {
    let mut idx = Index::default();
    let n = 4000usize;
    let ids: Vec<String> = (0..n).map(|i| digest(&format!("node-{}", i))).collect();
    for i in 0..(n - 1) {
        idx.relationships.push(Relationship::new(
            ids[i].clone(),
            ids[i + 1].clone(),
            "REFERENCES",
            vec!["ev".into()],
            false,
            "INGRIDGE_OS",
        ));
    }
    let t0 = Instant::now();
    assert!(idx.find_cycle().is_none());
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(ms < 250.0, "F14 regression: n=4000 chain took {:.1}ms", ms);

    // Close cycle and confirm detection
    idx.relationships.push(Relationship::new(
        ids[n - 1].clone(),
        ids[0].clone(),
        "REFERENCES",
        vec!["ev".into()],
        false,
        "INGRIDGE_OS",
    ));
    assert!(idx.find_cycle().is_some());
}

// =========================================================================
// MUTANT CHECKS (ALL 4 MUTANTS MUST BE KILLED)
// =========================================================================

#[test]
fn mutant_kills_all_four() {
    // Mutant 1: digest-in-entity-ID -> killed because entity_id MUST exclude content digest
    let s_v1 = src(
        "INGRIDGE_OS",
        "ns.mut",
        "rec",
        "EVIDENCE",
        None,
        "v1",
        "ALLOW",
        &["ev"],
        None,
        None,
        None,
    );
    let s_v2 = src(
        "INGRIDGE_OS",
        "ns.mut",
        "rec",
        "EVIDENCE",
        None,
        "v2",
        "ALLOW",
        &["ev"],
        None,
        None,
        None,
    );
    let mut m1 = IndexRecord::from_source(&s_v2, "0.1.0");
    let mutated_entity = hex(&sha256(&lp(&[
        "entity",
        s_v2.system,
        &s_v2.namespace,
        &s_v2.record_id,
        s_v2.record_type,
        &m1.source_digest,
    ])));
    m1.entity_id = mutated_entity.clone();
    m1.common_index_id = mutated_entity;
    let mut idx = Index::default();
    assert!(
        idx.register(m1).is_err(),
        "Mutant 1 (digest-in-entity-ID) must be killed"
    );
    assert_eq!(
        IndexRecord::from_source(&s_v1, "0.1.0").entity_id,
        IndexRecord::from_source(&s_v2, "0.1.0").entity_id
    );

    // Mutant 2: substring auth -> killed because ev=auth=NONE|auth=ALLOW is rejected
    assert!(
        migrate_v01_to_v02("v=0.1.0|id=m2|ev=auth=NONE|auth=ALLOW").is_err(),
        "Mutant 2 (substring auth) must be killed"
    );

    // Mutant 3: namespace-drop -> killed because dropping namespace changes entity_id and fails registration
    let mut m3 = IndexRecord::from_source(&s_v1, "0.1.0");
    let dropped_ns_entity = hex(&sha256(&lp(&[
        "entity",
        s_v1.system,
        &s_v1.record_id,
        s_v1.record_type,
    ])));
    m3.entity_id = dropped_ns_entity.clone();
    m3.common_index_id = dropped_ns_entity;
    assert!(
        idx.register(m3).is_err(),
        "Mutant 3 (namespace-drop) must be killed"
    );

    // Mutant 4: CIEP-as-permission -> killed because VERIFIED_PASS never grants permission and authority!=NONE rejected
    let r_pass = IndexRecord::from_source(&s_v1, "0.1.0");
    let ent = r_pass.entity_id.clone();
    idx.register(r_pass.clone()).unwrap();
    assert_eq!(idx.effective_assessment(&ent), "VERIFIED_PASS");
    assert!(
        idx.permission_from_ciep(&ent).is_none(),
        "Mutant 4 (CIEP-as-permission) must be killed"
    );
    let mut m4 = r_pass;
    m4.authority_effect = "ALLOW".into();
    assert!(idx.register(m4).is_err());
}

// =========================================================================
// PHASE 2 ASSET-SPECIFIC ADAPTERS (INGRIDGE OS & MCAF-FLEET)
// =========================================================================

#[test]
fn adapter_ingridge_os_rules_and_noninterference() {
    assert_eq!(ingridge_os::supported_record_types(), &RECORD_TYPES);
    assert_eq!(ingridge_os::UNKNOWN_SHELF.len(), 3);

    let mut idx = Index::default();
    // ENVIRONMENT digest change -> new revision + CONFLICT
    let env_ent = ingridge_os::index_environment(
        &mut idx,
        "ingridge.env",
        "env-1",
        "weights=shaA:temp=0",
        "ALLOW",
        vec!["env.json".into()],
        Some("work-1"),
        Some("gen-1"),
        0,
    )
    .unwrap();
    assert_eq!(idx.effective_assessment(&env_ent), "VERIFIED_PASS");
    let env_ent2 = ingridge_os::index_environment(
        &mut idx,
        "ingridge.env",
        "env-1",
        "weights=shaB:temp=0",
        "ALLOW",
        vec!["env2.json".into()],
        Some("work-1"),
        Some("gen-1"),
        1,
    )
    .unwrap();
    assert_eq!(env_ent, env_ent2);
    assert_eq!(idx.effective_assessment(&env_ent), "CONFLICT");

    // GATE: later ALLOW never erases prior DENY
    let gate_ent = ingridge_os::index_gate_observation(
        &mut idx,
        "ingridge.gate",
        "gate-1",
        "gate:check:1",
        "DENY",
        vec!["gate.log#1".into()],
        Some("work-1"),
        Some("exec-1"),
        Some("gen-1"),
        0,
    )
    .unwrap();
    ingridge_os::index_gate_observation(
        &mut idx,
        "ingridge.gate",
        "gate-1",
        "gate:check:1",
        "ALLOW",
        vec!["gate.log#2".into()],
        Some("work-1"),
        Some("exec-1"),
        Some("gen-1"),
        1,
    )
    .unwrap();
    assert_eq!(idx.effective_assessment(&gate_ent), "CONFLICT");
    assert!(idx
        .observations(&gate_ent)
        .iter()
        .any(|o| o.raw_state == "DENY"));

    // Ledger noninterference
    let (ledger_ok, _) = ingridge_os::verify_ledger_noninterference(10);
    assert!(ledger_ok);
}

#[test]
fn adapter_mcaf_fleet_rules_and_noninterference() {
    assert_eq!(mcaf_fleet::supported_record_types(), &RECORD_TYPES);
    assert_eq!(mcaf_fleet::UNKNOWN_SHELF.len(), 3);

    let mut idx = Index::default();
    // One Work -> many distinct Execution entities
    let mut exec_ids = BTreeSet::new();
    for i in 0..4 {
        let s = src(
            "MCAF_FLEET",
            "mcaf.router",
            &format!("exec-{}", i),
            "EXECUTION",
            None,
            &format!("run-{}", i),
            "PASS",
            &["router.log"],
            Some("work-X"),
            Some(&format!("exec-{}", i)),
            None,
        );
        let r = IndexRecord::from_source(&s, "0.1.0");
        exec_ids.insert(r.entity_id.clone());
        idx.register_with_payload(r, &s.payload).unwrap();
    }
    assert_eq!(exec_ids.len(), 4);

    // GENKA COST indexed as evidence without recomputing/replacing integer amounts
    let cost = mcaf_fleet::GenkaCostEntry {
        cost_id: "cost-99".into(),
        work_id: "work-X".into(),
        execution_id: "exec-0".into(),
        integer_units: 42_007,
        evidence_ref: "genka.ledger#99".into(),
    };
    let (cost_ent, units) = mcaf_fleet::index_genka_cost(&mut idx, &cost).unwrap();
    assert_eq!(units, 42_007);
    assert_eq!(idx.effective_assessment(&cost_ent), "VERIFIED_PASS");

    // Quantized-model emitted PASS when raw_state is FAIL/ESCALATE/UNKNOWN is rejected at boundary
    assert!(mcaf_fleet::submit_quantized_model_claim(
        &mut idx,
        "mcaf.quant",
        "q-1",
        "payload-q1",
        "FAIL",
        "PASS",
        vec!["q.log".into()],
        0
    )
    .is_err());
    assert!(mcaf_fleet::submit_quantized_model_claim(
        &mut idx,
        "mcaf.quant",
        "q-2",
        "payload-q2",
        "MAYBE_OK",
        "PASS",
        vec!["q.log".into()],
        0
    )
    .is_err());

    // Router noninterference
    let (trace_ok, cost_ok, _) = mcaf_fleet::verify_router_noninterference();
    assert!(trace_ok && cost_ok);
}
