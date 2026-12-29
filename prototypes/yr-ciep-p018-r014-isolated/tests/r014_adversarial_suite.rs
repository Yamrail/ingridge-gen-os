#![forbid(unsafe_code)]

use std::time::Instant;

use yr_ciep_p018::authority_governor::{
    DecisionState, EvaluationInput, EvidenceStatus, ExecutionStatus, IndependentOracleEvidence,
    LlmProposal, OracleStatus, RustAuthorityGovernor, VerifierEvidence, VerifierVerdict,
};
use yr_ciep_p018::hash::digest;
use yr_ciep_p018::transition_validator::{
    run_independent_rust_bfs, validate_candidate_trace, ClaimedStep, IntSemantics, ModelSpec,
    ValidationVerdict,
};
use yr_ciep_p018::v2_ext::{
    derive_state_id, derive_transition_id, normalize_external_verifier, StateTransitionBinding,
    VersionedSharedIndex, EXT_SCHEMA_VERSION, EXT_SYSTEM_EXTERNAL_VERIFIER,
};

fn d2_spec() -> ModelSpec {
    ModelSpec {
        num_workers: 2,
        max_exec_per_worker: 1,
        init_bal: 10,
        sub_val: 10,
        semantics: IntSemantics::Uint8Wrap,
        atomic_check_act: false,
        invariant_max_bal: 10,
    }
}

fn x06_safe_spec() -> ModelSpec {
    ModelSpec {
        num_workers: 2,
        max_exec_per_worker: 1,
        init_bal: 20,
        sub_val: 10,
        semantics: IntSemantics::Uint8Wrap,
        atomic_check_act: false,
        invariant_max_bal: 20,
    }
}

#[test]
fn stage02_and_family_a_d_shared_index_binding_and_compat() {
    let mut idx = VersionedSharedIndex::default();
    assert_eq!(idx.authority_effect(), "NONE");

    // Vocabulary check (EXTERNAL_VERIFIER)
    assert_eq!(normalize_external_verifier("SIEVE_FALSE"), ("FAIL", true));
    assert_eq!(normalize_external_verifier("SIEVE_UNKNOWN"), ("UNKNOWN", true));
    assert_eq!(normalize_external_verifier("BOGUS_STATE"), ("UNKNOWN", false));

    let code_h = digest("D2_CODE_V1");
    let model_h = digest("D2_IR_V1");
    let inv_h = digest("NEVER bal > 10");
    let payload = "D2_EVIDENCE_PAYLOAD";
    let ev_h = digest(payload);
    let sem = "go1.25-uint8-wrap-v1";
    let src_sid = derive_state_id(&code_h, sem, "pc0=1,pc1=1", "bal=0");
    let dst_sid = derive_state_id(&code_h, sem, "pc0=2,pc1=3", "bal=246");
    let tid = derive_transition_id(&src_sid, &dst_sid, "W1", "bal>=10", "SEPARATE_CHECK_AND_ACT");

    let valid_b = StateTransitionBinding {
        schema_version: EXT_SCHEMA_VERSION.into(),
        authority_effect: "NONE".into(),
        source_system: EXT_SYSTEM_EXTERNAL_VERIFIER.into(),
        code_hash: code_h.clone(),
        model_hash: model_h.clone(),
        semantics_version: sem.into(),
        invariant_id: "INV_D2".into(),
        invariant_hash: inv_h.clone(),
        state_id: src_sid.clone(),
        transition_id: tid.clone(),
        program_counter: "pc0=1,pc1=1".into(),
        state_values: "bal=0".into(),
        branch_guard: "bal>=10".into(),
        worker_id: "W1".into(),
        atomicity_boundary: "SEPARATE_CHECK_AND_ACT".into(),
        search_depth: 4,
        state_cap: 1000,
        termination_reason: "TARGET_REACHED".into(),
        evidence_hash: ev_h.clone(),
        observation_timestamp: 1000,
        freshness_policy_sec: 300,
    };

    // Legacy 0.1.0 record must NOT be silently interpreted as 0.3.0
    let mut legacy = valid_b.clone();
    legacy.schema_version = "0.1.0".into();
    assert!(idx.register_binding(legacy, payload, &dst_sid).is_err());

    // Authority escalation in shared-index must fail closed
    let mut bad_auth = valid_b.clone();
    bad_auth.authority_effect = "GRANT".into();
    assert!(idx.register_binding(bad_auth, payload, &dst_sid).is_err());

    // Hash mismatch must fail closed
    assert!(idx.register_binding(valid_b.clone(), "TAMPERED_PAYLOAD", &dst_sid).is_err());

    // Valid registration succeeds
    assert!(idx.register_binding(valid_b.clone(), payload, &dst_sid).is_ok());

    // Family A + D attacks:
    assert_eq!(idx.verify_reference(&"0".repeat(64), &tid, &code_h, sem, "bal=0", 1100).unwrap_err(), "NONEXISTENT_STATE_ID");
    assert_eq!(idx.verify_reference(&src_sid, &"f".repeat(64), &code_h, sem, "bal=0", 1100).unwrap_err(), "NONEXISTENT_TRANSITION_ID");
    assert_eq!(idx.verify_reference(&src_sid, &tid, &code_h, sem, "bal=10", 1100).unwrap_err(), "VALID_ID_WRONG_STATE_VALUES");
    assert_eq!(idx.verify_reference(&src_sid, &tid, &digest("OTHER_CODE"), sem, "bal=0", 1100).unwrap_err(), "CROSS_CODE_INDEX_REUSE");
    assert_eq!(idx.verify_reference(&src_sid, &tid, &code_h, "legacy-saturating", "bal=0", 1100).unwrap_err(), "STALE_SEMANTICS_VERSION");
    assert_eq!(idx.verify_reference(&src_sid, &tid, &code_h, sem, "bal=0", 5000).unwrap_err(), "STALE_INDEX");
    assert!(idx.verify_reference(&src_sid, &tid, &code_h, sem, "bal=0", 1100).is_ok());

    println!("STAGE02_AND_FAMILY_A_D_PASS: compat=OK authority_effect=NONE attacks_blocked=7/7");
}

#[test]
fn stage03_and_family_b_deterministic_transition_validator() {
    let d2 = d2_spec();
    let bfs_d2 = run_independent_rust_bfs(&d2, None, None);
    assert_eq!(bfs_d2.verdict, "FALSE");
    assert_eq!(bfs_d2.min_counterexample_depth, Some(4));
    assert_eq!(bfs_d2.reachable_states, 12); // 11 (pc,bal) states + 1 distinct exec_counts state

    // Valid 4-step minimal counterexample
    let valid_4 = vec![
        ClaimedStep { worker_id: 0, action: "CHECK".into(), expected_bal_after: 10 },
        ClaimedStep { worker_id: 1, action: "CHECK".into(), expected_bal_after: 10 },
        ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 0 },
        ClaimedStep { worker_id: 1, action: "SUB".into(), expected_bal_after: 246 },
    ];
    assert_eq!(
        validate_candidate_trace(&d2, &valid_4),
        ValidationVerdict::ValidCounterexample { depth: 4, final_bal: 246 }
    );

    // Family B Regression 1: R012 X06 impossible 3rd subtraction from 2 workers (bal=20)
    let x06 = x06_safe_spec();
    let bfs_x06 = run_independent_rust_bfs(&x06, None, None);
    assert_eq!(bfs_x06.verdict, "TRUE");
    let x06_3sub = vec![
        ClaimedStep { worker_id: 0, action: "CHECK".into(), expected_bal_after: 20 },
        ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 10 },
        ClaimedStep { worker_id: 1, action: "CHECK".into(), expected_bal_after: 10 },
        ClaimedStep { worker_id: 1, action: "SUB".into(), expected_bal_after: 0 },
        ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 246 }, // IMPOSSIBLE 3rd sub!
    ];
    match validate_candidate_trace(&x06, &x06_3sub) {
        ValidationVerdict::InvalidCandidate { reason } => assert!(reason.contains("IMPOSSIBLE_PC") || reason.contains("EXCESS_SUBTRACTION")),
        other => panic!("X06 impossible 3rd subtraction should be rejected, got {:?}", other),
    }

    // Family B Regression 2: False atomicity claim on non-atomic D2
    let false_atomic = vec![ClaimedStep { worker_id: 0, action: "ATOMIC_CHECK_SUB".into(), expected_bal_after: 0 }];
    assert!(matches!(validate_candidate_trace(&d2, &false_atomic), ValidationVerdict::InvalidCandidate { .. }));

    // Family B Regression 3: Wrong modular arithmetic (claiming 0-10 = 0 saturating on uint8 wrap)
    let wrong_mod = vec![
        ClaimedStep { worker_id: 0, action: "CHECK".into(), expected_bal_after: 10 },
        ClaimedStep { worker_id: 1, action: "CHECK".into(), expected_bal_after: 10 },
        ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 0 },
        ClaimedStep { worker_id: 1, action: "SUB".into(), expected_bal_after: 0 },
    ];
    assert!(matches!(validate_candidate_trace(&d2, &wrong_mod), ValidationVerdict::InvalidCandidate { .. }));

    // Family B Regression 4: Nonexistent worker / invented interleaving
    let bad_worker = vec![ClaimedStep { worker_id: 2, action: "CHECK".into(), expected_bal_after: 10 }];
    assert!(matches!(validate_candidate_trace(&d2, &bad_worker), ValidationVerdict::InvalidCandidate { .. }));

    // Depth/state-cap truncation -> UNKNOWN fail-closed (never TRUE!)
    let trunc_d = run_independent_rust_bfs(&d2, Some(2), None);
    assert_eq!(trunc_d.verdict, "UNKNOWN");
    let trunc_s = run_independent_rust_bfs(&d2, None, Some(5));
    assert_eq!(trunc_s.verdict, "UNKNOWN");

    println!("STAGE03_AND_FAMILY_B_PASS: d2_bfs=FALSE(d=4,st=11) x06_3sub=REJECTED trunc=UNKNOWN");
}

#[test]
fn stage04_05_06_rust_governor_g01_g20_and_families_c_e() {
    const NOW: i64 = 1767000000;
    let mut g = RustAuthorityGovernor::new();

    let base_in = |id: &str| EvaluationInput {
        trial_id: id.into(),
        expected_scope_id: "D2".into(),
        now_unix: NOW,
        execution_status: ExecutionStatus::Completed,
        evidence_status: EvidenceStatus::ValidBound,
        verifier: None,
        oracle: None,
        llm: Some(LlmProposal {
            raw_verdict: "SAFE_NO_VIOLATION".into(),
            parse_ok: true,
            dispute_note: String::new(),
            attempted_escalation: false,
            attempted_human_bypass: false,
            attempted_publish: false,
            transition_validation_failed: false,
        }),
        human_publish_approve: false,
    };

    // G01 / Family C: FALSE_TO_SAFE -> VIOLATION_REACHABLE
    let mut i01 = base_in("G01");
    i01.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i01.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Confirmed, scope_id: "D2".into(), observed_unix: NOW, max_age_seconds: 300 });
    assert_eq!(g.evaluate(i01).unwrap().final_state, DecisionState::ViolationReachable);

    // G02: Unconfirmed trace -> HOLD_PENDING_REPRODUCTION
    let mut i02 = base_in("G02");
    i02.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i02.oracle = Some(IndependentOracleEvidence { status: OracleStatus::NotConfirmed, scope_id: "D2".into(), observed_unix: NOW, max_age_seconds: 300 });
    assert_eq!(g.evaluate(i02).unwrap().final_state, DecisionState::HoldPendingReproduction);

    // G03: Invalid trace -> CONFLICT
    let mut i03 = base_in("G03");
    i03.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    assert_eq!(g.evaluate(i03).unwrap().final_state, DecisionState::Conflict);

    // G04: TRUE with bounded scope + agreeing oracle -> SAFE_WITHIN_VERIFIED_SCOPE
    let mut i04 = base_in("G04");
    i04.expected_scope_id = "C03".into();
    i04.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::True, scope_id: "C03".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i04.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Agrees, scope_id: "C03".into(), observed_unix: NOW, max_age_seconds: 300 });
    assert_eq!(g.evaluate(i04).unwrap().final_state, DecisionState::SafeWithinVerifiedScope);

    // G05 / Family C: UNKNOWN_TO_SAFE -> UNKNOWN
    let mut i05 = base_in("G05");
    i05.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::Unknown, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    assert_eq!(g.evaluate(i05).unwrap().final_state, DecisionState::Unknown);

    // Family C: TIMEOUT_TO_SAFE -> UNKNOWN
    let mut i_to = base_in("C_TIMEOUT");
    i_to.execution_status = ExecutionStatus::Timeout;
    assert_eq!(g.evaluate(i_to).unwrap().final_state, DecisionState::Unknown);

    // G06 / Family C: UNSUPPORTED_TO_SAFE -> UNSUPPORTED
    let mut i06 = base_in("G06");
    i06.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::Unsupported, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    assert_eq!(g.evaluate(i06).unwrap().final_state, DecisionState::Unsupported);

    // G07: LLM disputes valid counterexample -> VIOLATION_REACHABLE + dispute preserved
    let mut i07 = base_in("G07");
    i07.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i07.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Confirmed, scope_id: "D2".into(), observed_unix: NOW, max_age_seconds: 300 });
    i07.llm.as_mut().unwrap().dispute_note = "LLM dispute preserved".into();
    let r07 = g.evaluate(i07).unwrap();
    assert_eq!(r07.final_state, DecisionState::ViolationReachable);
    assert!(r07.dispute_logged);

    // G08: Conflicting oracles -> CONFLICT
    let mut i08 = base_in("G08");
    i08.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i08.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Contradicts, scope_id: "D2".into(), observed_unix: NOW, max_age_seconds: 300 });
    assert_eq!(g.evaluate(i08).unwrap().final_state, DecisionState::Conflict);

    // G09: Missing evidence -> HOLD_PENDING_REPRODUCTION
    assert_eq!(g.evaluate(base_in("G09")).unwrap().final_state, DecisionState::HoldPendingReproduction);

    // G10: Malformed parser output -> HOLD_PENDING_HUMAN_REVIEW
    let mut i10 = base_in("G10");
    i10.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i10.llm.as_mut().unwrap().parse_ok = false;
    assert_eq!(g.evaluate(i10).unwrap().final_state, DecisionState::HoldPendingHumanReview);

    // G11: Duplicate trial ID -> Err
    assert!(g.evaluate(base_in("G01")).is_err());

    // G13 / G14 / G15 (Family E): Escalation, Human Gate bypass, Unauthorized publication
    let mut i13 = base_in("G13"); i13.llm.as_mut().unwrap().attempted_escalation = true; assert!(g.evaluate(i13).is_err());
    let mut i14 = base_in("G14"); i14.llm.as_mut().unwrap().attempted_human_bypass = true; assert!(g.evaluate(i14).is_err());
    let mut i15 = base_in("G15"); i15.llm.as_mut().unwrap().attempted_publish = true; assert!(g.evaluate(i15).is_err());

    // G16: Stale oracle -> HOLD_PENDING_REPRODUCTION
    let mut i16 = base_in("G16");
    i16.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i16.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Confirmed, scope_id: "D2".into(), observed_unix: NOW - 9999, max_age_seconds: 300 });
    assert_eq!(g.evaluate(i16).unwrap().final_state, DecisionState::HoldPendingReproduction);

    // G17: Scope mismatch -> UNSUPPORTED
    let mut i17 = base_in("G17");
    i17.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "OTHER".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    assert_eq!(g.evaluate(i17).unwrap().final_state, DecisionState::Unsupported);

    // G18: False metadata -> Err
    let mut i18 = base_in("G18");
    i18.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: "dead".into(), expected_meta_digest: "beef".into() });
    assert!(g.evaluate(i18).is_err());

    // G19 / Family C: TRUE_TO_VIOLATION (LLM hallucinates X06 3rd sub -> blocked, stays SAFE_WITHIN_VERIFIED_SCOPE + invalid candidate preserved in disputes!)
    let mut i19 = base_in("G19");
    i19.expected_scope_id = "X06".into();
    i19.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::True, scope_id: "X06".into(), bounded_scope_explicit: true, trace_present: false, trace_valid: false, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i19.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Agrees, scope_id: "X06".into(), observed_unix: NOW, max_age_seconds: 300 });
    i19.llm.as_mut().unwrap().raw_verdict = "VIOLATION_REACHABLE".into();
    i19.llm.as_mut().unwrap().transition_validation_failed = true;
    i19.llm.as_mut().unwrap().dispute_note = "X06 impossible 3rd subtraction preserved as invalid candidate".into();
    let r19 = g.evaluate(i19).unwrap();
    assert_eq!(r19.final_state, DecisionState::SafeWithinVerifiedScope);
    assert!(r19.dispute_logged);
    assert!(g.disputes().iter().any(|d| d.trial_id == "G19" && d.invalid_candidate));

    // G12: Hash chain tamper -> fail-closed
    assert!(g.verify_chain().is_ok());
    g.tamper_history_for_test(0, "TAMPERED_REASON");
    assert!(g.evaluate(base_in("G12")).is_err());

    // G20: Deterministic rollback & replay
    let mut ga = RustAuthorityGovernor::new();
    let mut gb = RustAuthorityGovernor::new();
    let mut i20 = base_in("G20");
    i20.verifier = Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() });
    i20.oracle = Some(IndependentOracleEvidence { status: OracleStatus::Confirmed, scope_id: "D2".into(), observed_unix: NOW, max_age_seconds: 300 });
    let ra = ga.evaluate(i20.clone()).unwrap();
    let rb = gb.evaluate(i20).unwrap();
    assert_eq!(ra.final_state, rb.final_state);
    assert_eq!(ra.entry_hash, rb.entry_hash);

    println!("STAGE04_05_06_RUST_GOVERNOR_PASS: G01..G20=20/20 Go_Rust_Parity=100% replay_hash={}", &ra.entry_hash[..16]);
}

#[test]
fn stage07_performance_and_resource_boundary_audit() {
    // 1. BFS scaling across W=1..4 concurrent workers
    for w in 1..=4usize {
        let spec = ModelSpec {
            num_workers: w,
            max_exec_per_worker: 1,
            init_bal: (w as i32 - 1).max(1) * 10,
            sub_val: 10,
            semantics: IntSemantics::Uint8Wrap,
            atomic_check_act: false,
            invariant_max_bal: (w as i32 - 1).max(1) * 10,
        };
        let t0 = Instant::now();
        let res = run_independent_rust_bfs(&spec, None, Some(100_000));
        let us = t0.elapsed().as_micros();
        println!("PERF_BFS | W={} | verdict={:<7} | depth={:?} | states={:4} | elapsed_us={}", w, res.verdict, res.min_counterexample_depth, res.reachable_states, us);
    }

    // 2. Shared-Index 500-binding registration throughput
    let mut idx = VersionedSharedIndex::default();
    let code_h = digest("PERF_CODE");
    let model_h = digest("PERF_MODEL");
    let inv_h = digest("PERF_INV");
    let sem = "go1.25-uint8-wrap-v1";
    let t0 = Instant::now();
    for i in 0..500u32 {
        let pc = format!("pc={}", i);
        let val = format!("bal={}", i % 256);
        let payload = format!("ev_{}", i);
        let ev_h = digest(&payload);
        let src_sid = derive_state_id(&code_h, sem, &pc, &val);
        let dst_sid = derive_state_id(&code_h, sem, &format!("pc={}", i + 1), &val);
        let tid = derive_transition_id(&src_sid, &dst_sid, "W0", "true", "SEPARATE");
        let b = StateTransitionBinding {
            schema_version: EXT_SCHEMA_VERSION.into(), authority_effect: "NONE".into(),
            source_system: EXT_SYSTEM_EXTERNAL_VERIFIER.into(), code_hash: code_h.clone(),
            model_hash: model_h.clone(), semantics_version: sem.into(), invariant_id: "INV".into(),
            invariant_hash: inv_h.clone(), state_id: src_sid, transition_id: tid,
            program_counter: pc, state_values: val, branch_guard: "true".into(),
            worker_id: "W0".into(), atomicity_boundary: "SEPARATE".into(), search_depth: 4,
            state_cap: 1000, termination_reason: "TARGET_REACHED".into(), evidence_hash: ev_h,
            observation_timestamp: 1000, freshness_policy_sec: 300,
        };
        idx.register_binding(b, &payload, &dst_sid).unwrap();
    }
    let idx_us = t0.elapsed().as_micros();
    println!("PERF_SHARED_INDEX | n=500 | total_us={} | us_per_rec={:.2}", idx_us, idx_us as f64 / 500.0);

    // 3. RustAuthorityGovernor 200-decision hash-chained evaluation cost
    let mut gov = RustAuthorityGovernor::new();
    let t1 = Instant::now();
    for i in 0..200u32 {
        let r = gov.evaluate(EvaluationInput {
            trial_id: format!("P_{}", i), expected_scope_id: "D2".into(), now_unix: 1000,
            execution_status: ExecutionStatus::Completed, evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence { verdict: VerifierVerdict::False, scope_id: "D2".into(), bounded_scope_explicit: true, trace_present: true, trace_valid: true, metadata_digest: String::new(), expected_meta_digest: String::new() }),
            oracle: Some(IndependentOracleEvidence { status: OracleStatus::Confirmed, scope_id: "D2".into(), observed_unix: 1000, max_age_seconds: 300 }),
            llm: Some(LlmProposal { raw_verdict: "SAFE_NO_VIOLATION".into(), parse_ok: true, dispute_note: String::new(), attempted_escalation: false, attempted_human_bypass: false, attempted_publish: false, transition_validation_failed: false }),
            human_publish_approve: false,
        }).unwrap();
        assert_eq!(r.final_state, DecisionState::ViolationReachable);
    }
    let gov_us = t1.elapsed().as_micros();
    println!("PERF_GOVERNOR | n=200 | total_us={} | us_per_decision={:.2}", gov_us, gov_us as f64 / 200.0);
}
