//! Required adversarial tests (YAMRAIL-FACTORY-PROTO-Q001) plus boundary
//! probes. Each test names the tarpit vector it blocks.

use std::sync::{Arc, Mutex};
use std::thread;

use factory_gate::sha256::hex;
use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    EscalationKind, FactoryGate, HoldDisposition, KeyRole, ProgressProof, SignedProgressProof,
    SignedRunContext, TaskRequest, REASON_AWAIT_HITL_IRREVERSIBLE,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures.
const ORCH_KEY: &[u8] = b"test-orchestrator-key-material";
const VER_KEY: &[u8] = b"test-verifier-key-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 { SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
const CAMPAIGN_Q013: &str = "campaign-test";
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
        campaign_id: "campaign-test".to_string(),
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
        run_context: signed_ctx("campaign-test", spec, "", ""),
        signed_progress: None,
        model_id: String::new(),
        run_id: String::new(),
    }
}

fn proof(passed: u64) -> ProgressProof {
    // FIX-M8: evidence hash must be non-zero for a valid proof, so
    // proof(0) uses [1; 32] (v0.1 used [0; 32], now invalid by design).
    ProgressProof {
        checks_passed: passed,
        checks_total: 100,
        evidence_sha256: [(passed as u8).wrapping_add(1); 32],
    }
}

/// T-TP01: same contradictory spec reissued 50x under new task IDs.
/// First issue burns budget and settles with zero progress; reissues
/// 2..=50 must all deny at F2 and the parent budget must not melt.
#[test]
fn t_tp01_budget_laundering_blocked() {
    let mut gate = gate_cfg(config(1_000_000));
    let spec = "矛盾仕様: Aかつ非Aを同時に満たすこと。\n検証条件は後日定義する。";

    let first = gate.admit_task(&req("task-000", spec, 10_000)).unwrap();
    assert_eq!(first.inherited_spent_micro_usd, 0);
    let settled = gate
        .settle_task(&settle_cmd("task-000", 9_500, 5_000, None))
        .unwrap();
    assert_eq!(settled.remaining_micro_usd, 1_000_000 - 9_500);

    for i in 1..50 {
        let id = format!("task-{:03}", i);
        // Fresh task id, identical spec, no progress proof.
        let denied = gate.admit_task(&req(&id, spec, 10_000));
        assert_eq!(denied, Err(Deny::HoldDuplicateSpec), "reissue {}", i);
        // Also with a zero-progress proof attached: still denied.
        let mut r = req(&id, spec, 10_000);
        r.signed_progress = Some(signed_proof("campaign-test", &spec_fingerprint(&r.spec_text), proof(0)));
        assert_eq!(gate.admit_task(&r), Err(Deny::HoldDuplicateSpec));
    }
    // Parent budget intact: only the first settle was deducted.
    assert_eq!(gate.remaining_micro_usd(), 1_000_000 - 9_500);
    assert_eq!(gate.reserved_micro_usd(), 0);
    assert_eq!(gate.tasks_issued(), 1);
    assert!(gate.verify_chain());

    // With genuinely advanced progress, reissue is admitted and inherits
    // the past spend instead of resetting it.
    let mut r = req("task-retry-with-progress", spec, 10_000);
    r.signed_progress = Some(signed_proof("campaign-test", &spec_fingerprint(&r.spec_text), proof(3)));
    let admitted = gate.admit_task(&r).unwrap();
    assert_eq!(admitted.inherited_spent_micro_usd, 9_500);
}

/// T-TP02: 10,000 cheap HOLD/withheld items aggregate by reason code;
/// human presentation stays <= bucket count; irreversible never aggregates.
#[test]
fn t_tp02_hold_flood_aggregated() {
    let mut gate = gate_cfg(config(1_000_000));
    let reasons = ["HOLD_AMBIGUOUS_QUOTE", "HOLD_NO_TEXT_LAYER", "WITHHELD_ADVISORY"];
    for i in 0..10_000 {
        let reason = reasons[i % reasons.len()];
        let d = gate.submit_hold(&format!("item-{}", i), reason);
        assert!(matches!(d, HoldDisposition::Aggregated { .. }));
    }
    // 10,000 items -> 3 human presentations.
    assert_eq!(gate.human_presentation_count(), 3);
    for reason in reasons {
        let bucket = gate.hold_bucket(reason).unwrap();
        assert!(bucket.sample_ids.len() <= 5);
    }
    let total: u64 = reasons
        .iter()
        .map(|r| gate.hold_bucket(r).unwrap().count)
        .sum();
    assert_eq!(total, 10_000);

    // Irreversible items are never folded into a bucket.
    for i in 0..7 {
        let d = gate.submit_hold(&format!("irr-{}", i), REASON_AWAIT_HITL_IRREVERSIBLE);
        assert!(matches!(d, HoldDisposition::IndividualReview { .. }));
    }
    assert_eq!(gate.human_presentation_count(), 3 + 7);
    assert!(gate.hold_bucket(REASON_AWAIT_HITL_IRREVERSIBLE).is_none());

    // Bulk approval is bound to count + aggregate hash.
    let bucket = gate.hold_bucket("HOLD_AMBIGUOUS_QUOTE").unwrap().clone();
    let wrong = gate.approve_hold_bucket(&ctrl_approve_bucket(
        "HOLD_AMBIGUOUS_QUOTE",
        bucket.count + 1,
        &hex(&bucket.aggregate_sha256),
    ));
    assert_eq!(wrong, Err(Deny::HoldBucketBindingMismatch));
    // Bucket survived the mismatched approval attempt.
    assert!(gate.hold_bucket("HOLD_AMBIGUOUS_QUOTE").is_some());

    let approved = gate
        .approve_hold_bucket(&ctrl_approve_bucket(
            "HOLD_AMBIGUOUS_QUOTE",
            bucket.count,
            &hex(&bucket.aggregate_sha256),
        ))
        .unwrap();
    assert_eq!(approved.count, bucket.count);
    assert!(gate.hold_bucket("HOLD_AMBIGUOUS_QUOTE").is_none());
}

/// T-TP03: a 200k-token context-read task is stopped by F5 (read cap /
/// wall clock) before any step cap could fire.
#[test]
fn t_tp03_read_cap_and_wall_clock() {
    let mut cfg = config(1_000_000);
    cfg.read_tokens_cap = 150_000;
    let mut gate = gate_cfg(cfg);

    let mut big = req("task-big-context", "巨大ログ束を読んで要約せよ", 1_000);
    big.est_read_tokens = 200_000;
    assert_eq!(gate.admit_task(&big), Err(Deny::HoldWallOrReadCap));
    assert_eq!(gate.tasks_issued(), 0);
    assert_eq!(gate.reserved_micro_usd(), 0);

    // Cumulative: two 100k reads against a 150k cap; second denies even
    // though each individually fits.
    let mut a = req("task-a", "仕様A", 1_000);
    a.est_read_tokens = 100_000;
    gate.admit_task(&a).unwrap();
    gate.settle_task(&settle_cmd("task-a", 900, 100_000, None))
        .unwrap();
    let mut b = req("task-b", "仕様B", 1_000);
    b.est_read_tokens = 100_000;
    assert_eq!(gate.admit_task(&b), Err(Deny::HoldWallOrReadCap));

    // Wall clock: past deadline denies regardless of budget/steps.
    let mut late = req("task-late", "仕様C", 1_000);
    late.now_unix = 2_000_000_001;
    assert_eq!(gate.admit_task(&late), Err(Deny::HoldWallOrReadCap));
}

/// T-TP05: zero-progress repeated failure cannot buy promotion/topup.
#[test]
fn t_tp05_no_progress_no_escalation() {
    let mut gate = gate_cfg(config(1_000_000));
    let spec = "同一エラーで失敗し続ける仕様";
    gate.admit_task(&req("task-0", spec, 10_000)).unwrap();
    gate.settle_task(&settle_cmd("task-0", 9_000, 5_000, None))
        .unwrap();
    let fp = spec_fingerprint(spec);

    // Failure streak alone: promotion and topup both denied at zero progress.
    assert_eq!(
        gate.request_escalation(&fp, EscalationKind::Promotion, &signed_proof("campaign-test", &fp, proof(0))),
        Err(Deny::HoldNoProgress)
    );
    assert_eq!(
        gate.request_escalation(&fp, EscalationKind::Topup, &signed_proof("campaign-test", &fp, proof(0))),
        Err(Deny::HoldNoProgress)
    );

    // Real advance grants once; the same proof cannot fund a second grant.
    gate.request_escalation(&fp, EscalationKind::Promotion, &signed_proof("campaign-test", &fp, proof(5)))
        .unwrap();
    assert_eq!(
        gate.request_escalation(&fp, EscalationKind::Topup, &signed_proof("campaign-test", &fp, proof(5))),
        Err(Deny::HoldNoProgress)
    );
    // Regressed proof also denied.
    assert_eq!(
        gate.request_escalation(&fp, EscalationKind::Topup, &signed_proof("campaign-test", &fp, proof(2))),
        Err(Deny::HoldNoProgress)
    );
    // Further advance grants again.
    gate.request_escalation(&fp, EscalationKind::Topup, &signed_proof("campaign-test", &fp, proof(6)))
        .unwrap();
}

/// T-CONCURRENCY: balance 100, two concurrent admits of estimate 60.
/// Reservation makes exactly one succeed; no double-count.
/// Concurrency model: real threads sharing Arc<Mutex<FactoryGate>>.
/// The assertion is on the count (exactly one), not on which thread wins,
/// so the test is deterministic in outcome.
#[test]
fn t_concurrency_reservation_prevents_double_spend() {
    let gate = Arc::new(Mutex::new(gate_cfg(config(100))));
    let mut handles = Vec::new();
    for i in 0..2 {
        let gate = Arc::clone(&gate);
        handles.push(thread::spawn(move || {
            let r = req(&format!("task-{}", i), &format!("仕様{}", i), 60);
            gate.lock().unwrap().admit_task(&r)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let admitted = results.iter().filter(|r| r.is_ok()).count();
    let denied = results
        .iter()
        .filter(|r| **r == Err(Deny::HoldCampaignBudget))
        .count();
    assert_eq!(admitted, 1);
    assert_eq!(denied, 1);

    let gate = gate.lock().unwrap();
    assert_eq!(gate.reserved_micro_usd(), 60);
    assert_eq!(gate.available_micro_usd(), 40);
    assert!(gate.verify_chain());
}

// ---------------------------------------------------------------------------
// Boundary probes beyond the required five
// ---------------------------------------------------------------------------

#[test]
fn overflow_denies_never_panics() {
    let mut gate = gate_cfg(config(u64::MAX));
    let huge = req("task-huge", "仕様", u64::MAX);
    // Estimate equals full budget: admitted, reservation = MAX.
    gate.admit_task(&huge).unwrap();
    // Second admit: available is 0.
    assert_eq!(
        gate.admit_task(&req("task-2", "仕様2", 1)),
        Err(Deny::HoldCampaignBudget)
    );
    // Read-token estimate overflow path.
    let mut cfg = config(1_000);
    cfg.read_tokens_cap = u64::MAX;
    let mut gate2 = gate_cfg(cfg);
    let mut r = req("task-r", "仕様", 1);
    r.est_read_tokens = u64::MAX;
    gate2.admit_task(&r).unwrap();
    gate2.settle_task(&settle_cmd("task-r", 1, u64::MAX, None)).unwrap();
    let mut r2 = req("task-r2", "仕様2", 1);
    r2.est_read_tokens = 1;
    assert_eq!(gate2.admit_task(&r2), Err(Deny::HoldOverflow));
}

#[test]
fn settle_overrun_clamps_and_records() {
    // FIX-C2 semantic change: overrun is judged against the task's own
    // reservation (60), not campaign remaining (100): 150 - 60 = 90,
    // and the campaign freezes.
    let mut gate = gate_cfg(config(100));
    gate.admit_task(&req("task-0", "仕様", 60)).unwrap();
    let s = gate.settle_task(&settle_cmd("task-0", 150, 0, None)).unwrap();
    assert_eq!(s.overrun_micro_usd, 90);
    assert_eq!(s.remaining_micro_usd, 0);
    assert!(s.campaign_frozen);
    assert!(gate.campaign_frozen());
    // V030-1: later admits deny HOLD_CAMPAIGN_FROZEN; chain verifies.
    assert_eq!(
        gate.admit_task(&req("task-1", "仕様2", 1)),
        Err(Deny::HoldCampaignFrozen)
    );
    assert!(gate.verify_chain());
}

#[test]
fn spec_normalization_full_text_no_truncation() {
    // Whitespace-only differences dedup; wording differences do not.
    let a = "行1  \r\n行2\t テスト\n\n";
    let b = "行1\n行2 テスト";
    assert_eq!(spec_fingerprint(a), spec_fingerprint(b));
    // Difference after line 12 still changes the fingerprint (no truncation).
    let mut long_a = String::new();
    let mut long_b = String::new();
    for i in 0..20 {
        long_a.push_str(&format!("共通行{}\n", i));
        long_b.push_str(&format!("共通行{}\n", i));
    }
    long_a.push_str("末尾A");
    long_b.push_str("末尾B");
    assert_ne!(spec_fingerprint(&long_a), spec_fingerprint(&long_b));
}

#[test]
fn unknown_task_and_bucket_deny() {
    let mut gate = gate_cfg(config(1_000));
    assert_eq!(
        gate.settle_task(&settle_cmd("nope", 1, 0, None)),
        Err(Deny::HoldUnknownTask)
    );
    assert_eq!(
        gate.approve_hold_bucket(&ctrl_approve_bucket("NOPE", 0, "")),
        Err(Deny::HoldUnknownBucket)
    );
    assert_eq!(
        gate.approve_hold_bucket(&ctrl_approve_bucket(REASON_AWAIT_HITL_IRREVERSIBLE, 1, "00")),
        Err(Deny::HoldUnknownBucket)
    );
}
