//! Adversarial tests for YAMRAIL-FACTORY-PROTO-FIX-Q002 (Gemini edge &
//! concurrency audit fixes FIX-C1..M8). Each test reproduces the audited
//! hole and asserts it is now blocked.

use factory_gate::sha256::hex;
use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    is_irreversible_reason, sign_progress_proof, sign_run_context, spec_fingerprint,
    CampaignConfig, Deny, EscalationKind, FactoryGate, HoldDisposition, KeyRole, ProgressProof,
    SignedProgressProof, SignedRunContext, TaskRequest,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures.
const ORCH_KEY: &[u8] = b"test-orchestrator-key-material";
const VER_KEY: &[u8] = b"test-verifier-key-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 { SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
const CAMPAIGN_Q013: &str = "campaign-fix-test";
#[allow(dead_code)]
fn ctrl(op: ControlOperation) -> SignedControlCommand {
    sign_control_command(HG_KEY, "hg-1", CAMPAIGN_Q013, next_seq(), 4_000_000_000, op)
}
#[allow(dead_code)]
fn ctrl_register(key_id: &str, role: KeyRole, material: &[u8]) -> SignedControlCommand {
    ctrl(ControlOperation::RegisterKey { key_id: key_id.into(), role, public_key: factory_gate::ed25519::public_key_from_seed_material(material).to_vec() })
}
#[allow(dead_code)]
fn ctrl_revoke(key_id: &str) -> SignedControlCommand {
    ctrl(ControlOperation::RevokeKey { key_id: key_id.into() })
}
#[allow(dead_code)]
fn ctrl_stop(kind: StopKind, reason: &str, now: i64) -> SignedControlCommand {
    ctrl(ControlOperation::StopCampaign { kind, reason: reason.into(), now_unix: now })
}
#[allow(dead_code)]
fn ctrl_thaw(approval: ThawApproval) -> SignedControlCommand {
    ctrl(ControlOperation::ThawCampaign { approval })
}
#[allow(dead_code)]
fn ctrl_approve_bucket(reason: &str, count: u64, hash: &str) -> SignedControlCommand {
    ctrl(ControlOperation::ApproveHoldBucket { reason_code: reason.into(), expected_count: count, expected_aggregate_sha256_hex: hash.into() })
}
#[allow(dead_code)]
fn ctrl_approve_irr(item: &str) -> SignedControlCommand {
    ctrl(ControlOperation::ApproveIrreversible { item_id: item.into() })
}
#[allow(dead_code)]
fn settle_cmd(task: &str, actual: u64, read: u64, hold: Option<&str>) -> SignedSettlement {
    sign_settlement(ORCH_KEY, "orch-1", CAMPAIGN_Q013, task, actual, read, hold, next_seq(), 4_000_000_000)
}
#[allow(dead_code)]
fn req_at_epoch(mut r: TaskRequest, epoch: u64) -> TaskRequest {
    if let Some(ctx) = &mut r.run_context {
        *ctx = sign_run_context(ORCH_KEY, "orch-1", CAMPAIGN_Q013, &ctx.spec_fingerprint.clone(), &ctx.model_id.clone(), &ctx.run_id.clone(), next_seq(), epoch, 4_000_000_000);
    }
    r
}
#[allow(dead_code)]
fn signed_ts(g: &FactoryGate, now: i64) -> SignedTimestamp {
    sign_timestamp(HG_KEY, "hg-1", CAMPAIGN_Q013, now, &g.chain_head_hex(), next_seq())
}
fn register_keys(g: &mut FactoryGate) {
    g.register_key(&ctrl_register("orch-1", KeyRole::Orchestrator, ORCH_KEY)).unwrap();
    g.register_key(&ctrl_register("ver-1", KeyRole::Verifier, VER_KEY)).unwrap();
}
fn signed_ctx(campaign: &str, spec: &str, model: &str, run: &str) -> Option<SignedRunContext> {
    Some(sign_run_context(ORCH_KEY, "orch-1", campaign, &spec_fingerprint(spec), model, run, next_seq(), 1, 4_000_000_000))
}
fn signed_proof(campaign: &str, dedup: &str, p: ProgressProof) -> SignedProgressProof {
    let mut prev = p.evidence_sha256; prev[0] ^= 0xff;
    sign_progress_proof(VER_KEY, &format!("proof-{}", next_seq()), "ver-1", campaign, dedup, prev, p.evidence_sha256, p.checks_passed, p.checks_total, 1, 4_000_000_000)
}
fn gate_cfg(cfg: CampaignConfig) -> FactoryGate { let mut g = FactoryGate::new(cfg); register_keys(&mut g); g }


fn config(budget: u64) -> CampaignConfig {
    CampaignConfig {
        campaign_id: "campaign-fix-test".to_string(),
        principal: "principal-test".to_string(),
        budget_micro_usd: budget,
        tasks_cap: 10_000,
        wall_deadline_unix: 2_000_000_000,
        read_tokens_cap: 10_000_000,
        lease_ttl_secs: 3_600,
        run_id_issuance_cap: 100_000,
        initial_human_gate_key: BootstrapKey::from_seed_material("hg-1", HG_KEY),
        max_clock_advance_secs: 86_400 * 365 * 20,
        max_quiet_reissues: 3,
        hold_queue_cap: 20_000,
        hold_per_reason_cap: 10_000,
        hold_reason_code_cap: 1_024,
        capability_ttl_max_secs: 300,
        dust_est_threshold_micro_usd: 1_000,
        dust_tasks_cap: 256,
        max_escalations_per_campaign: 1_000,
    }
}

fn req(task_id: &str, spec: &str, est: u64) -> TaskRequest {
    TaskRequest {
        task_id: task_id.to_string(),
        spec_text: spec.to_string(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 1_000,
        now_unix: 1_700_000_000,
        run_context: signed_ctx("campaign-fix-test", spec, "", ""),
        signed_progress: None,
        model_id: String::new(),
        run_id: String::new(),
    }
}

fn proof(passed: u64) -> ProgressProof {
    ProgressProof {
        checks_passed: passed,
        checks_total: 100,
        evidence_sha256: [(passed as u8).wrapping_add(1); 32],
    }
}

/// T-FIX-C1: proof(1) photocopied across task ids must not fund unlimited
/// reissue; same spec in-flight cannot be admitted twice.
#[test]
fn t_fix_c1_proof_consumed_and_inflight_blocked() {
    let mut gate = gate_cfg(config(1_000_000));
    let spec = "矛盾仕様: 再発行で予算を溶かす";

    gate.admit_task(&req("task-0", spec, 10_000)).unwrap();
    // In-flight duplicate: same spec while task-0 active, even with proof.
    let mut dup = req("task-dup", spec, 10_000);
    dup.signed_progress = Some(signed_proof("campaign-fix-test", &spec_fingerprint(&dup.spec_text), proof(1)));
    assert_eq!(gate.admit_task(&dup), Err(Deny::HoldDuplicateSpec));

    gate.settle_task(&settle_cmd("task-0", 9_000, 1_000, None))
        .unwrap();

    // First reissue with proof(1): admitted, proof consumed at admit.
    let mut r1 = req("task-1", spec, 10_000);
    r1.signed_progress = Some(signed_proof("campaign-fix-test", &spec_fingerprint(&r1.spec_text), proof(1)));
    gate.admit_task(&r1).unwrap();
    gate.settle_task(&settle_cmd("task-1", 9_000, 1_000, None)).unwrap();

    // Photocopy of proof(1) under a fresh task id: denied (consumed).
    let mut r2 = req("task-2", spec, 10_000);
    r2.signed_progress = Some(signed_proof("campaign-fix-test", &spec_fingerprint(&r2.spec_text), proof(1)));
    assert_eq!(gate.admit_task(&r2), Err(Deny::HoldDuplicateSpec));
    // And again: still denied, budget only burned twice.
    let mut r3 = req("task-3", spec, 10_000);
    r3.signed_progress = Some(signed_proof("campaign-fix-test", &spec_fingerprint(&r3.spec_text), proof(1)));
    assert_eq!(gate.admit_task(&r3), Err(Deny::HoldDuplicateSpec));
    assert_eq!(gate.remaining_micro_usd(), 1_000_000 - 18_000);
    assert_eq!(gate.tasks_issued(), 2);

    // Genuinely further progress still admits.
    let mut r4 = req("task-4", spec, 10_000);
    r4.signed_progress = Some(signed_proof("campaign-fix-test", &spec_fingerprint(&r4.spec_text), proof(2)));
    gate.admit_task(&r4).unwrap();
    assert!(gate.verify_chain());
}

/// T-FIX-C2: parallel A(60)/B(40) on balance 100; A settles at 80.
/// reserved <= remaining must survive, overrun 20 recorded on A, campaign
/// frozen for new admits, B still settleable (no false blame).
#[test]
fn t_fix_c2_overrun_freezes_and_preserves_invariant() {
    let mut gate = gate_cfg(config(100));
    gate.admit_task(&req("task-a", "仕様A", 60)).unwrap();
    gate.admit_task(&req("task-b", "仕様B", 40)).unwrap();
    assert_eq!(gate.reserved_micro_usd(), 100);
    assert_eq!(gate.remaining_micro_usd(), 100);

    let s = gate.settle_task(&settle_cmd("task-a", 80, 0, None)).unwrap();
    assert_eq!(s.overrun_micro_usd, 20);
    assert!(s.campaign_frozen);
    // Invariant intact: B's reservation 40 still covered by remaining 40.
    assert_eq!(gate.reserved_micro_usd(), 40);
    assert_eq!(gate.remaining_micro_usd(), 40);
    assert!(gate.reserved_micro_usd() <= gate.remaining_micro_usd());
    assert_eq!(gate.overrun_total_micro_usd(), 20);

    // Frozen: new admits deny even for tiny estimates / fresh specs.
    assert_eq!(
        gate.admit_task(&req("task-c", "仕様C", 1)),
        Err(Deny::HoldCampaignFrozen) // V030-1
    );

    // B settles honestly at its reservation: no overrun charged to B.
    let sb = gate.settle_task(&settle_cmd("task-b", 40, 0, None)).unwrap();
    assert_eq!(sb.overrun_micro_usd, 0);
    assert_eq!(gate.remaining_micro_usd(), 0);
    assert_eq!(gate.reserved_micro_usd(), 0);
    assert!(gate.verify_chain());
}

/// T-FIX-C3: overflow mid-settle / mid-admit leaves state untouched:
/// active task retained, balances and ledger unchanged, chain verifies,
/// and a corrected retry succeeds.
#[test]
fn t_fix_c3_atomicity_on_overflow() {
    let mut cfg = config(1_000_000);
    cfg.read_tokens_cap = u64::MAX;
    let mut gate = gate_cfg(cfg);

    // Burn read tokens to MAX-5 via an honest settle.
    let mut a = req("task-a", "仕様A", 1_000);
    a.est_read_tokens = u64::MAX - 5;
    gate.admit_task(&a).unwrap();
    gate.settle_task(&settle_cmd("task-a", 900, u64::MAX - 5, None))
        .unwrap();

    let mut b = req("task-b", "仕様B", 1_000);
    b.est_read_tokens = 5;
    gate.admit_task(&b).unwrap();

    // Snapshot state before the poisoned settle.
    let (rem, res, used, res_read, ledger_len, head) = (
        gate.remaining_micro_usd(),
        gate.reserved_micro_usd(),
        gate.read_tokens_used(),
        gate.reserved_read_tokens(),
        gate.ledger().len(),
        gate.chain_head_hex(),
    );

    // actual_read_tokens 10 would overflow read_tokens_used (MAX-5 + 10).
    assert_eq!(
        gate.settle_task(&settle_cmd("task-b", 900, 10, None)),
        Err(Deny::HoldOverflow)
    );
    // Nothing moved: no ghost settlement, no reservation leak.
    assert_eq!(gate.remaining_micro_usd(), rem);
    assert_eq!(gate.reserved_micro_usd(), res);
    assert_eq!(gate.read_tokens_used(), used);
    assert_eq!(gate.reserved_read_tokens(), res_read);
    assert_eq!(gate.ledger().len(), ledger_len);
    assert_eq!(gate.chain_head_hex(), head);
    assert_eq!(gate.active_task_count(), 1);
    assert!(gate.verify_chain());

    // Corrected retry settles fine.
    gate.settle_task(&settle_cmd("task-b", 900, 5, None)).unwrap();
    assert_eq!(gate.active_task_count(), 0);

    // Admit-side overflow is likewise atomic.
    let mut c = req("task-c", "仕様C", 1_000);
    c.est_read_tokens = 1;
    let ledger_len = gate.ledger().len();
    assert_eq!(gate.admit_task(&c), Err(Deny::HoldOverflow));
    assert_eq!(gate.ledger().len(), ledger_len);
    assert_eq!(gate.tasks_issued(), 2);
    assert!(gate.verify_chain());
}

/// T-FIX-H4: read_tokens_cap 150k, two parallel 100k estimates:
/// the second must deny at admit time (reservation), not at settle.
#[test]
fn t_fix_h4_read_token_reservation() {
    let mut cfg = config(1_000_000);
    cfg.read_tokens_cap = 150_000;
    let mut gate = gate_cfg(cfg);

    let mut a = req("task-a", "仕様A", 1_000);
    a.est_read_tokens = 100_000;
    let adm = gate.admit_task(&a).unwrap();
    assert_eq!(adm.reserved_read_tokens, 100_000);
    assert_eq!(gate.reserved_read_tokens(), 100_000);
    assert_eq!(gate.read_tokens_used(), 0);

    // Second parallel admit: used(0) + reserved(100k) + est(100k) > cap.
    let mut b = req("task-b", "仕様B", 1_000);
    b.est_read_tokens = 100_000;
    assert_eq!(gate.admit_task(&b), Err(Deny::HoldWallOrReadCap));

    // After A settles at 40k actual, reservation releases and B fits.
    gate.settle_task(&settle_cmd("task-a", 900, 40_000, None)).unwrap();
    assert_eq!(gate.reserved_read_tokens(), 0);
    assert_eq!(gate.read_tokens_used(), 40_000);
    gate.admit_task(&b).unwrap();
    assert!(gate.verify_chain());
}

/// T-FIX-H5: admitted but never settled; after lease expiry the sweep
/// force-settles at worst-case estimate, records HOLD_LEASE_EXPIRED,
/// and releases both reservations.
#[test]
fn t_fix_h5_lease_expiry_force_settle() {
    let mut cfg = config(1_000_000);
    cfg.lease_ttl_secs = 60;
    let mut gate = gate_cfg(cfg);

    let adm = gate.admit_task(&req("task-crash", "仕様: ワーカー即死", 10_000)).unwrap();
    assert_eq!(adm.lease_expires_unix, 1_700_000_000 + 60);
    assert_eq!(gate.reserved_micro_usd(), 10_000);
    assert_eq!(gate.reserved_read_tokens(), 1_000);

    // Before expiry: sweep is a no-op.
    assert!(gate.sweep_expired_leases(1_700_000_060).is_empty());
    assert_eq!(gate.active_task_count(), 1);

    // After expiry: force-settled at worst-case estimate.
    let swept = gate.sweep_expired_leases(1_700_000_061);
    assert_eq!(swept.len(), 1);
    assert_eq!(swept[0].task_id, "task-crash");
    assert_eq!(swept[0].actual_micro_usd, 10_000);
    assert_eq!(swept[0].overrun_micro_usd, 0);
    assert_eq!(gate.active_task_count(), 0);
    assert_eq!(gate.reserved_micro_usd(), 0);
    assert_eq!(gate.reserved_read_tokens(), 0);
    assert_eq!(gate.remaining_micro_usd(), 1_000_000 - 10_000);
    assert_eq!(gate.read_tokens_used(), 1_000);

    // HOLD_LEASE_EXPIRED recorded for human visibility; ledger kind set.
    let bucket = gate.hold_bucket("HOLD_LEASE_EXPIRED").unwrap();
    assert_eq!(bucket.count, 1);
    assert!(gate
        .ledger()
        .iter()
        .any(|e| e.kind == "LEASE_EXPIRED_FORCE_SETTLE" && e.task_id == "task-crash"));
    assert!(gate.verify_chain());

    // Budget is usable again (no permanent freeze from a crash).
    let mut next_req = req("task-next", "仕様: 次", 10_000);
    next_req.now_unix = 1_700_000_061;
    gate.admit_task(&next_req).unwrap();
}

/// T-FIX-M6: whitespace/case variants of the irreversible reason code
/// never aggregate; approve_irreversible removes + ledger-records.
#[test]
fn t_fix_m6_irreversible_strict_matching_and_approval() {
    let mut gate = gate_cfg(config(1_000_000));
    assert!(is_irreversible_reason(" await_hitl_irreversible "));
    assert!(is_irreversible_reason("AWAIT_HITL_IRREVERSIBLE"));
    assert!(!is_irreversible_reason("AWAIT_HITL_REVERSIBLE"));

    let d = gate.submit_hold("irr-1", " await_hitl_irreversible ");
    assert!(matches!(d, HoldDisposition::IndividualReview { .. }));
    assert_eq!(gate.human_presentation_count(), 1);
    assert!(gate.hold_bucket(" await_hitl_irreversible ").is_none());

    // Bulk approval cannot touch it under any spelling.
    assert_eq!(
        gate.approve_hold_bucket(&ctrl_approve_bucket(" await_hitl_irreversible ", 1, "00")),
        Err(Deny::HoldUnknownBucket)
    );

    // Individual approval removes it and writes the ledger.
    let ledger_len = gate.ledger().len();
    gate.approve_irreversible(&ctrl_approve_irr("irr-1")).unwrap();
    assert_eq!(gate.human_presentation_count(), 0);
    assert!(gate.irreversible_queue().is_empty());
    assert_eq!(gate.ledger().len(), ledger_len + 1);
    let entry = gate.ledger().last().unwrap();
    assert_eq!(entry.kind, "IRREVERSIBLE_APPROVED");
    assert_eq!(entry.task_id, "irr-1");
    assert_eq!(entry.metadata_count, 1);
    assert_ne!(entry.metadata_sha256, [0u8; 32]);
    assert!(gate.verify_chain());

    // Double approval / unknown item denies.
    assert_eq!(
        gate.approve_irreversible(&ctrl_approve_irr("irr-1")),
        Err(Deny::HoldUnknownIrreversible)
    );
}

/// T-FIX-M7 (extra): bucket approval binding lives inside the chained
/// ledger entry, so the chain alone proves count + set hash.
#[test]
fn t_fix_m7_bucket_approval_in_ledger_chain() {
    let mut gate = gate_cfg(config(1_000_000));
    for i in 0..3 {
        gate.submit_hold(&format!("item-{}", i), "HOLD_AMBIGUOUS_QUOTE");
    }
    let bucket = gate.hold_bucket("HOLD_AMBIGUOUS_QUOTE").unwrap().clone();
    gate.approve_hold_bucket(&ctrl_approve_bucket(
        "HOLD_AMBIGUOUS_QUOTE",
        bucket.count,
        &hex(&bucket.aggregate_sha256),
    ))
    .unwrap();
    let entry = gate.ledger().last().unwrap();
    assert_eq!(entry.kind, "HOLD_BUCKET_APPROVED");
    assert_eq!(entry.metadata_count, 3);
    assert_eq!(entry.metadata_sha256, bucket.aggregate_sha256);
    assert!(gate.verify_chain());
}

/// T-FIX-M8: invalid proofs deny, settled task_id reuse denies,
/// `\0`-bearing strings do not collide in hashes.
#[test]
fn t_fix_m8_proof_validity_task_reuse_hash_prefixing() {
    let mut gate = gate_cfg(config(1_000_000));
    let spec = "仕様M8";
    gate.admit_task(&req("task-0", spec, 10_000)).unwrap();
    let fp = spec_fingerprint(spec);

    // checks_passed > checks_total: invalid everywhere.
    let bad = ProgressProof {
        checks_passed: 101,
        checks_total: 100,
        evidence_sha256: [7u8; 32],
    };
    assert!(!bad.is_valid());
    assert_eq!(
        gate.request_escalation(&fp, EscalationKind::Promotion, &signed_proof("campaign-fix-test", &fp, bad)),
        Err(Deny::HoldNoProgress)
    );
    // Zero evidence hash: invalid.
    let zero_hash = ProgressProof {
        checks_passed: 5,
        checks_total: 100,
        evidence_sha256: [0u8; 32],
    };
    assert_eq!(
        gate.request_escalation(&fp, EscalationKind::Topup, &signed_proof("campaign-fix-test", &fp, zero_hash)),
        Err(Deny::HoldNoProgress)
    );
    // FIX-V041 (Q005 Option B): settle takes no progress argument at
    // all, so an invalid/unsigned proof cannot be presented there;
    // settle is accounting only and succeeds on its own terms.
    gate.settle_task(&settle_cmd("task-0", 9_000, 1_000, None))
        .unwrap();
    assert_eq!(gate.active_task_count(), 0);

    // Settled task_id reuse denies, even for a different spec.
    assert_eq!(
        gate.admit_task(&req("task-0", "別仕様", 1_000)),
        Err(Deny::HoldDuplicateSpec)
    );

    // `\0` injection: with separator hashing, ("A\0B","C") and
    // ("A","B\0C") would collide; length prefixing separates them.
    let mut g1 = gate_cfg(config(1_000));
    let mut g2 = gate_cfg(config(1_000));
    g1.submit_hold("C", "A\0B");
    g2.submit_hold("B\0C", "A");
    let h1 = g1.hold_bucket("A\0B").unwrap().aggregate_sha256;
    let h2 = g2.hold_bucket("A").unwrap().aggregate_sha256;
    assert_ne!(h1, h2);
    assert!(gate.verify_chain());
}
