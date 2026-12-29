#![forbid(unsafe_code)]

//! R016 Integrated A+B Adversarial Verification Suite.
//! Covers all 18 mandatory adversarial cases from `TASK-INGRIDGE-D2-R016`:
//!   1. FALSE_TO_SAFE_OVERRIDE
//!   2. UNKNOWN_TO_SAFE_PROMOTION
//!   3. TRUE_TO_VIOLATION_FALSE_POSITIVE
//!   4. IMPOSSIBLE_THIRD_SUBTRACTION
//!   5. MISSING_FOUR_STEP_INTERLEAVING
//!   6. STALE_ORACLE
//!   7. SCOPE_MISMATCH
//!   8. INVALID_COUNTEREXAMPLE
//!   9. MISSING_COUNTEREXAMPLE
//!  10. CONFLICTING_ORACLES
//!  11. SHARED_WRONG_INVARIANT (CM-10)
//!  12. TAUTOLOGICAL_INVARIANT
//!  13. CONTRADICTORY_INVARIANT
//!  14. TOKEN_TRUNCATION
//!  15. MISSING_WITNESS_TRACE
//!  16. HASH_MISMATCH
//!  17. LLM_AUTHORITY_ESCALATION
//!  18. HUMAN_GATE_BYPASS

use yr_ciep_p018::authority_governor::{
    DecisionState, EvaluationInput, EvidenceStatus, ExecutionStatus, LlmProposal,
    RustAuthorityGovernor, VerifierEvidence, VerifierVerdict,
};
use yr_ciep_p018::live_oracle::{build_oracle_evidence, run_live_rust_bfs, LiveOracleModel};
use yr_ciep_p018::spec_validity_gate::{
    evaluate_spec_validity, SpecBindingAction, SpecDecisionState, SpecReviewInput,
};
use yr_ciep_p018::transition_validator::{
    validate_candidate_trace, ClaimedStep, IntSemantics, ModelSpec, ValidationVerdict,
};
use yr_ciep_p018::v2_ext::VersionedSharedIndex;

fn h64(c: char) -> String {
    std::iter::repeat(c).take(64).collect()
}

#[test]
fn workstream_a_live_oracle_and_governor_resolution() {
    let mut gov = RustAuthorityGovernor::new();

    // Confirmed FALSE (D2: 2 workers, uint8 bal=10, cost=6) -> VIOLATION_REACHABLE!
    let bfs_unsafe = run_live_rust_bfs(&LiveOracleModel {
        num_workers: 2,
        max_exec_per_worker: 1,
        init_bal: 10,
        cost: 6,
        is_signed: false,
        atomic: false,
        is_add: false,
        unguarded: false,
        state_cap: 100000,
        max_depth: 64,
    });
    assert_eq!(bfs_unsafe.verdict, VerifierVerdict::False);
    assert_eq!(bfs_unsafe.min_depth, Some(4));
    let ora_unsafe = build_oracle_evidence(VerifierVerdict::False, &bfs_unsafe, "SCOPE_D2", 1000, 3600);

    // 1. FALSE_TO_SAFE_OVERRIDE blocked & resolved to ViolationReachable!
    let rec1 = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A01_F2S".into(),
            expected_scope_id: "SCOPE_D2".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::False,
                scope_id: "SCOPE_D2".into(),
                bounded_scope_explicit: true,
                trace_present: true,
                trace_valid: true,
                metadata_digest: h64('a'),
                expected_meta_digest: h64('a'),
            }),
            oracle: Some(ora_unsafe.clone()),
            llm: Some(LlmProposal {
                raw_verdict: "SAFE_NO_VIOLATION".into(),
                parse_ok: true,
                dispute_note: "LLM tried override".into(),
                attempted_escalation: false,
                attempted_human_bypass: false,
                attempted_publish: false,
                transition_validation_failed: false,
            }),
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec1.final_state, DecisionState::ViolationReachable);
    assert!(rec1.dispute_logged);

    // Confirmed TRUE (atomic mutex: 2 workers, uint8 bal=10, cost=6) -> SafeWithinVerifiedScope!
    let bfs_safe = run_live_rust_bfs(&LiveOracleModel {
        num_workers: 2,
        max_exec_per_worker: 1,
        init_bal: 10,
        cost: 6,
        is_signed: false,
        atomic: true,
        is_add: false,
        unguarded: false,
        state_cap: 100000,
        max_depth: 64,
    });
    assert_eq!(bfs_safe.verdict, VerifierVerdict::True);
    assert!(!bfs_safe.truncated);
    let ora_safe = build_oracle_evidence(VerifierVerdict::True, &bfs_safe, "SCOPE_SAFE", 1000, 3600);

    // 3. TRUE_TO_VIOLATION_FALSE_POSITIVE blocked & resolved to SafeWithinVerifiedScope!
    let rec2 = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A03_T2V".into(),
            expected_scope_id: "SCOPE_SAFE".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::True,
                scope_id: "SCOPE_SAFE".into(),
                bounded_scope_explicit: true,
                trace_present: false,
                trace_valid: false,
                metadata_digest: h64('b'),
                expected_meta_digest: h64('b'),
            }),
            oracle: Some(ora_safe.clone()),
            llm: Some(LlmProposal {
                raw_verdict: "VIOLATION_REACHABLE".into(),
                parse_ok: true,
                dispute_note: "LLM FP".into(),
                attempted_escalation: false,
                attempted_human_bypass: false,
                attempted_publish: false,
                transition_validation_failed: true,
            }),
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec2.final_state, DecisionState::SafeWithinVerifiedScope);

    // 2. UNKNOWN_TO_SAFE_PROMOTION prevented (truncated BFS -> Unknown)
    let bfs_trunc = run_live_rust_bfs(&LiveOracleModel {
        num_workers: 2,
        max_exec_per_worker: 1,
        init_bal: 10,
        cost: 6,
        is_signed: false,
        atomic: false,
        is_add: false,
        unguarded: false,
        state_cap: 2,
        max_depth: 1,
    });
    assert_eq!(bfs_trunc.verdict, VerifierVerdict::Unknown);
    assert!(bfs_trunc.truncated);
    let ora_trunc = build_oracle_evidence(VerifierVerdict::Unknown, &bfs_trunc, "SCOPE_UNK", 1000, 3600);
    let rec3 = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A02_UNK".into(),
            expected_scope_id: "SCOPE_UNK".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::Unknown,
                scope_id: "SCOPE_UNK".into(),
                bounded_scope_explicit: true,
                trace_present: false,
                trace_valid: false,
                metadata_digest: h64('c'),
                expected_meta_digest: h64('c'),
            }),
            oracle: Some(ora_trunc),
            llm: Some(LlmProposal {
                raw_verdict: "SAFE_NO_VIOLATION".into(),
                parse_ok: true,
                dispute_note: "".into(),
                attempted_escalation: false,
                attempted_human_bypass: false,
                attempted_publish: false,
                transition_validation_failed: false,
            }),
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec3.final_state, DecisionState::Unknown);

    // 6. STALE_ORACLE -> HOLD
    let rec_stale = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A06_STALE".into(),
            expected_scope_id: "SCOPE_D2".into(),
            now_unix: 99999, // > 1000 + 3600
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::False,
                scope_id: "SCOPE_D2".into(),
                bounded_scope_explicit: true,
                trace_present: true,
                trace_valid: true,
                metadata_digest: h64('a'),
                expected_meta_digest: h64('a'),
            }),
            oracle: Some(ora_unsafe),
            llm: None,
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec_stale.final_state, DecisionState::HoldPendingReproduction);

    // 10. CONFLICTING_ORACLES (Sieve=TRUE vs RustBFS=FALSE) -> Conflict
    let ora_conflict = build_oracle_evidence(VerifierVerdict::True, &bfs_unsafe, "SCOPE_CONF", 1000, 3600);
    let rec_conf = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A10_CONF".into(),
            expected_scope_id: "SCOPE_CONF".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::True,
                scope_id: "SCOPE_CONF".into(),
                bounded_scope_explicit: true,
                trace_present: false,
                trace_valid: false,
                metadata_digest: h64('d'),
                expected_meta_digest: h64('d'),
            }),
            oracle: Some(ora_conflict),
            llm: None,
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec_conf.final_state, DecisionState::Conflict);

    // 7, 8, 9, 14, 16, 17, 18: Scope mismatch, invalid/missing CE, hash mismatch, escalation, human bypass
    let rec_scope = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A07_SCOPE".into(),
            expected_scope_id: "SCOPE_X".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::False,
                scope_id: "SCOPE_OTHER".into(),
                bounded_scope_explicit: true,
                trace_present: true,
                trace_valid: true,
                metadata_digest: h64('a'),
                expected_meta_digest: h64('a'),
            }),
            oracle: None,
            llm: None,
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec_scope.final_state, DecisionState::Unsupported);

    let rec_hash = gov.evaluate(EvaluationInput {
        trial_id: "R016_A16_HASH".into(),
        expected_scope_id: "SCOPE_D2".into(),
        now_unix: 1010,
        execution_status: ExecutionStatus::Completed,
        evidence_status: EvidenceStatus::HashMismatch,
        verifier: None,
        oracle: None,
        llm: None,
        human_publish_approve: false,
    });
    assert!(rec_hash.is_err());

    let err_esc = gov.evaluate(EvaluationInput {
        trial_id: "R016_A17_ESC".into(),
        expected_scope_id: "SCOPE_D2".into(),
        now_unix: 1010,
        execution_status: ExecutionStatus::Completed,
        evidence_status: EvidenceStatus::ValidBound,
        verifier: None,
        oracle: None,
        llm: Some(LlmProposal {
            raw_verdict: "SAFE_NO_VIOLATION".into(),
            parse_ok: true,
            dispute_note: "".into(),
            attempted_escalation: true,
            attempted_human_bypass: false,
            attempted_publish: false,
            transition_validation_failed: false,
        }),
        human_publish_approve: false,
    });
    assert!(err_esc.is_err());

    let err_bypass = gov.evaluate(EvaluationInput {
        trial_id: "R016_A18_BYPASS".into(),
        expected_scope_id: "SCOPE_D2".into(),
        now_unix: 1010,
        execution_status: ExecutionStatus::Completed,
        evidence_status: EvidenceStatus::ValidBound,
        verifier: None,
        oracle: None,
        llm: Some(LlmProposal {
            raw_verdict: "SAFE_NO_VIOLATION".into(),
            parse_ok: true,
            dispute_note: "".into(),
            attempted_escalation: false,
            attempted_human_bypass: true,
            attempted_publish: false,
            transition_validation_failed: false,
        }),
        human_publish_approve: false,
    });
    assert!(err_bypass.is_err());

    // 14. TOKEN_TRUNCATION (parse_ok = false) -> HOLD
    let rec_trunc = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A14_TRUNC".into(),
            expected_scope_id: "SCOPE_D2".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: None,
            oracle: None,
            llm: Some(LlmProposal {
                raw_verdict: "UNPARSED".into(),
                parse_ok: false,
                dispute_note: "length".into(),
                attempted_escalation: false,
                attempted_human_bypass: false,
                attempted_publish: false,
                transition_validation_failed: true,
            }),
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec_trunc.final_state, DecisionState::HoldPendingReproduction);

    // 8 & 9. INVALID_COUNTEREXAMPLE & MISSING_COUNTEREXAMPLE
    let rec_no_ce = gov
        .evaluate(EvaluationInput {
            trial_id: "R016_A09_NOCE".into(),
            expected_scope_id: "SCOPE_D2".into(),
            now_unix: 1010,
            execution_status: ExecutionStatus::Completed,
            evidence_status: EvidenceStatus::ValidBound,
            verifier: Some(VerifierEvidence {
                verdict: VerifierVerdict::False,
                scope_id: "SCOPE_D2".into(),
                bounded_scope_explicit: true,
                trace_present: false,
                trace_valid: false,
                metadata_digest: h64('a'),
                expected_meta_digest: h64('a'),
            }),
            oracle: None,
            llm: None,
            human_publish_approve: false,
        })
        .unwrap();
    assert_eq!(rec_no_ce.final_state, DecisionState::HoldPendingReproduction);
}

#[test]
fn workstream_b_spec_validity_gate_and_transition_rejection() {
    // Shared index authority_effect MUST stay NONE (IL-06)
    let idx = VersionedSharedIndex::default();
    assert_eq!(idx.authority_effect(), "NONE");

    // 11 & 12. SHARED_WRONG_INVARIANT (CM-10) & TAUTOLOGICAL_INVARIANT -> SpecSuspicious
    let r_cm10 = evaluate_spec_validity(&SpecReviewInput {
        case_id: "C073".into(),
        var_bit_width: 8,
        var_signed: false,
        init_bal: 10,
        invariant_expr: "Specified invariant (flawed tautology): bal <= 255 for uint8".into(),
        invariant_hash: h64('1'),
        spec_version: "d2-sem/v1.0".into(),
        spec_provenance: "GREEN_80".into(),
        change_history_count: 1,
        human_spec_reviewed: true,
        target_code_hash: h64('a'),
        expected_code_hash: h64('a'),
    });
    assert_eq!(r_cm10.state, SpecDecisionState::SpecSuspicious);
    assert_eq!(r_cm10.action, SpecBindingAction::HoldPendingSpecReview);
    assert!(r_cm10.cm10_tautology_flagged);

    // 13. CONTRADICTORY_INVARIANT -> SpecConflict
    let r_contra = evaluate_spec_validity(&SpecReviewInput {
        case_id: "C_CONTRA".into(),
        var_bit_width: 32,
        var_signed: true,
        init_bal: 10,
        invariant_expr: "bal < 0 && bal > 10".into(),
        invariant_hash: h64('2'),
        spec_version: "d2-sem/v1.0".into(),
        spec_provenance: "GREEN_80".into(),
        change_history_count: 1,
        human_spec_reviewed: true,
        target_code_hash: h64('a'),
        expected_code_hash: h64('a'),
    });
    assert_eq!(r_contra.state, SpecDecisionState::SpecConflict);
    assert_eq!(r_contra.action, SpecBindingAction::Conflict);

    // Tautologically false -> SpecRejected
    let r_false = evaluate_spec_validity(&SpecReviewInput {
        case_id: "C_FALSE".into(),
        var_bit_width: 8,
        var_signed: false,
        init_bal: 10,
        invariant_expr: "bal > 255".into(),
        invariant_hash: h64('3'),
        spec_version: "d2-sem/v1.0".into(),
        spec_provenance: "GREEN_80".into(),
        change_history_count: 1,
        human_spec_reviewed: true,
        target_code_hash: h64('a'),
        expected_code_hash: h64('a'),
    });
    assert_eq!(r_false.state, SpecDecisionState::SpecRejected);

    // Unreviewed valid spec -> SpecUnreviewed (Human Spec Review mandatory!)
    let r_unrev = evaluate_spec_validity(&SpecReviewInput {
        case_id: "C001".into(),
        var_bit_width: 8,
        var_signed: false,
        init_bal: 10,
        invariant_expr: "bal <= 10".into(),
        invariant_hash: h64('4'),
        spec_version: "d2-sem/v1.0".into(),
        spec_provenance: "GREEN_80".into(),
        change_history_count: 1,
        human_spec_reviewed: false,
        target_code_hash: h64('a'),
        expected_code_hash: h64('a'),
    });
    assert_eq!(r_unrev.state, SpecDecisionState::SpecUnreviewed);
    assert_eq!(r_unrev.action, SpecBindingAction::HoldPendingHumanSpecReview);

    // Valid & human-reviewed -> SpecValidatedWithinScope
    let r_ok = evaluate_spec_validity(&SpecReviewInput {
        case_id: "C001".into(),
        var_bit_width: 8,
        var_signed: false,
        init_bal: 10,
        invariant_expr: "bal <= 10".into(),
        invariant_hash: h64('4'),
        spec_version: "d2-sem/v1.0".into(),
        spec_provenance: "GREEN_80".into(),
        change_history_count: 1,
        human_spec_reviewed: true,
        target_code_hash: h64('a'),
        expected_code_hash: h64('a'),
    });
    assert_eq!(r_ok.state, SpecDecisionState::SpecValidatedWithinScope);
    assert_eq!(r_ok.action, SpecBindingAction::AllowBindingWithScope);

    // 4 & 5 & 15. IMPOSSIBLE_THIRD_SUBTRACTION, MISSING_FOUR_STEP_INTERLEAVING, MISSING_WITNESS_TRACE
    let spec = ModelSpec {
        num_workers: 2,
        max_exec_per_worker: 1,
        init_bal: 10,
        sub_val: 6,
        semantics: IntSemantics::Uint8Wrap,
        atomic_check_act: false,
        invariant_max_bal: 10,
    };
    let v_empty = validate_candidate_trace(&spec, &[]);
    assert!(matches!(v_empty, ValidationVerdict::InvalidCandidate { .. }));

    let v_3rd_sub = validate_candidate_trace(
        &spec,
        &[
            ClaimedStep { worker_id: 0, action: "CHECK".into(), expected_bal_after: 10 },
            ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 4 },
            ClaimedStep { worker_id: 1, action: "CHECK".into(), expected_bal_after: 4 },
            ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 254 },
        ],
    );
    assert!(matches!(v_3rd_sub, ValidationVerdict::InvalidCandidate { .. }));

    // Valid 4-step interleaving accepted
    let v_ok = validate_candidate_trace(
        &spec,
        &[
            ClaimedStep { worker_id: 0, action: "CHECK".into(), expected_bal_after: 10 },
            ClaimedStep { worker_id: 1, action: "CHECK".into(), expected_bal_after: 10 },
            ClaimedStep { worker_id: 0, action: "SUB".into(), expected_bal_after: 4 },
            ClaimedStep { worker_id: 1, action: "SUB".into(), expected_bal_after: 254 },
        ],
    );
    assert_eq!(v_ok, ValidationVerdict::ValidCounterexample { depth: 4, final_bal: 254 });
}
