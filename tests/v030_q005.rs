//! YAMRAIL-FACTORY-PROTO-V030-FREEZE-THAW-Q005 tests.
//! V030-1 freeze/thaw, V030-2 context-scoped dedup, falsification guards.

use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    FactoryGate, KeyRole, ProgressProof, SignedProgressProof, SignedRunContext, TaskRequest,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures.
const ORCH_KEY: &[u8] = b"test-orchestrator-key-material";
const VER_KEY: &[u8] = b"test-verifier-key-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 { SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
const CAMPAIGN_Q013: &str = "q005";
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


const NOW: i64 = 1_700_000_000;

fn gate(budget: u64) -> FactoryGate {
    gate_cfg(CampaignConfig {
        campaign_id: "q005".into(),
        principal: "human-gate".into(),
        budget_micro_usd: budget,
        tasks_cap: 100_000,
        wall_deadline_unix: NOW + 86_400 * 365,
        read_tokens_cap: 100_000_000,
        lease_ttl_secs: 86_400,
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
    })
}

fn req(id: &str, spec: &str, est: u64) -> TaskRequest {
    TaskRequest {
        task_id: id.into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: signed_ctx("q005", spec, "", ""),
        signed_progress: None,
        model_id: String::new(),
        run_id: String::new(),
    }
}

fn ctx(mut r: TaskRequest, model: &str, run: &str) -> TaskRequest {
    r.model_id = model.into();
    r.run_id = run.into();
    // V040: Orchestrator re-issues the signed context for the new scope.
    r.run_context = signed_ctx("q005", &r.spec_text.clone(), model, run);
    r
}

fn approval(additional: u64, max_resumed: Option<u64>) -> ThawApproval {
    ThawApproval {
        approval_id: "THAW-001".into(),
        approver_id: "human-gate".into(),
        reason: "estimate contract revised".into(),
        additional_budget_micro_usd: additional,
        revised_budget_cap_micro_usd: None,
        max_resumed_tasks: max_resumed,
        issued_at_utc: "2026-12-13T07:30:00Z".into(),
    }
}

/// Drive a gate into freeze: est 1k, actual 500k (CASE04c shape).
fn frozen_gate() -> FactoryGate {
    let mut g = gate(10_000_000);
    g.admit_task(&req("u0", "spec a", 1_000)).unwrap();
    let s = g.settle_task(&settle_cmd("u0", 500_000, 10_000, None)).unwrap();
    assert!(s.campaign_frozen);
    assert_eq!(s.overrun_micro_usd, 499_000);
    g
}

#[test]
fn v030_resume_without_thaw_approval_denied_frozen() {
    let mut g = frozen_gate();
    // No approval presented: every later admit is HOLD_CAMPAIGN_FROZEN,
    // fresh spec, tiny estimate, progress proof — all denied.
    assert_eq!(
        g.admit_task(&req("u1", "fresh spec", 1)),
        Err(Deny::HoldCampaignFrozen)
    );
    let mut r = req("u2", "another", 1);
    r.signed_progress = Some(signed_proof("q005", &spec_fingerprint(&r.spec_text), ProgressProof {
        checks_passed: 5,
        checks_total: 10,
        evidence_sha256: [3; 32],
    }));
    assert_eq!(g.admit_task(&r), Err(Deny::HoldCampaignFrozen));
    // Invalid approvals do not thaw (fail-closed, state unchanged).
    let mut bad = approval(5_000_000, None);
    bad.approver_id = "  ".into();
    assert_eq!(g.thaw_campaign(&ctrl_thaw(bad)), Err(Deny::HoldInvalidThawApproval));
    assert!(g.campaign_frozen());
    assert_eq!(g.thaw_count(), 0);
    assert!(g.verify_chain());
}

#[test]
fn v030_thaw_resumes_legitimate_then_reoverrun_refreezes() {
    let mut g = frozen_gate();
    let receipt = g.thaw_campaign(&ctrl_thaw(approval(5_000_000, None))).unwrap();
    assert_eq!(receipt.added_budget_micro_usd, 5_000_000);
    assert_eq!(receipt.cumulative_overrun_micro_usd, 499_000);
    assert_eq!(receipt.new_budget_cap_micro_usd, 15_000_000);
    assert!(!g.campaign_frozen());
    // Legitimate successor with honest estimate resumes and settles clean.
    g.admit_task(&req_at_epoch(req("ok1", "honest spec", 100_000), 3)).unwrap();
    let s = g.settle_task(&settle_cmd("ok1", 90_000, 10_000, None)).unwrap();
    assert!(!s.campaign_frozen);
    // Re-overrun after thaw: immediate re-freeze, no permanent release.
    g.admit_task(&req_at_epoch(req("bad1", "underestimated again", 1_000), 3)).unwrap();
    let s = g.settle_task(&settle_cmd("bad1", 500_000, 10_000, None)).unwrap();
    assert!(s.campaign_frozen);
    assert_eq!(g.freeze_count(), 2);
    assert_eq!(g.thaw_count(), 1);
    assert_eq!(
        g.admit_task(&req("u9", "fresh", 1)),
        Err(Deny::HoldCampaignFrozen)
    );
    // Audit chain carries freeze/thaw/freeze with bindings intact.
    let kinds: Vec<&str> = g.ledger().iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&"CAMPAIGN_FROZEN"));
    assert!(kinds.contains(&"CAMPAIGN_THAWED"));
    assert!(g.verify_chain());
}

#[test]
fn v030_thaw_quota_and_revised_cap_and_not_frozen() {
    let mut g = gate(1_000_000);
    // Thaw while not frozen denies.
    assert_eq!(
        g.thaw_campaign(&ctrl_thaw(approval(1, None))),
        Err(Deny::HoldNotFrozen)
    );
    // Freeze it.
    g.admit_task(&req("u0", "spec a", 1_000)).unwrap();
    g.settle_task(&settle_cmd("u0", 500_000, 10_000, None)).unwrap();
    assert!(g.campaign_frozen());
    // Revised cap must exceed current cap.
    let mut bad = approval(0, None);
    bad.revised_budget_cap_micro_usd = Some(1_000_000);
    assert_eq!(g.thaw_campaign(&ctrl_thaw(bad)), Err(Deny::HoldInvalidThawApproval));
    // Zero quota invalid.
    assert_eq!(
        g.thaw_campaign(&ctrl_thaw(approval(0, Some(0)))),
        Err(Deny::HoldInvalidThawApproval)
    );
    // Revised cap + quota of 2 resumed tasks.
    let mut ok = approval(0, Some(2));
    ok.revised_budget_cap_micro_usd = Some(3_000_000);
    let receipt = g.thaw_campaign(&ctrl_thaw(ok)).unwrap();
    assert_eq!(receipt.added_budget_micro_usd, 2_000_000);
    g.admit_task(&req_at_epoch(req("r1", "spec b", 10_000), 3)).unwrap();
    g.settle_task(&settle_cmd("r1", 10_000, 10_000, None)).unwrap();
    g.admit_task(&req_at_epoch(req("r2", "spec c", 10_000), 3)).unwrap();
    g.settle_task(&settle_cmd("r2", 10_000, 10_000, None)).unwrap();
    // Quota exhausted: re-frozen, fresh approval required.
    assert!(g.campaign_frozen());
    assert_eq!(
        g.admit_task(&req("r3", "spec d", 10_000)),
        Err(Deny::HoldCampaignFrozen)
    );
    assert!(g.verify_chain());
}

#[test]
fn v030_case04c_first_freeze_maintained() {
    // 20 underestimated tasks, no thaw: exactly 1 admitted, 19 frozen.
    let mut g = gate(10_000_000);
    let mut admitted = 0;
    let mut frozen_denials = 0;
    for i in 0..20 {
        let r = ctx(req(&format!("u{i}"), &format!("underestimated spec {i}"), 1_000), "m1", "run1");
        match g.admit_task(&r) {
            Ok(_) => {
                admitted += 1;
                g.settle_task(&settle_cmd(&format!("u{i}"), 500_000, 10_000, None)).unwrap();
            }
            Err(Deny::HoldCampaignFrozen) => frozen_denials += 1,
            Err(d) => panic!("unexpected deny {d:?}"),
        }
    }
    assert_eq!(admitted, 1);
    assert_eq!(frozen_denials, 19);
    assert_eq!(g.overrun_total_micro_usd(), 499_000);
}

#[test]
fn v030_context_dedup_same_condition_blocks_switch_allows() {
    let mut g = gate(10_000_000);
    let spec = "identical spec";
    // First issue under (m1, run1).
    g.admit_task(&ctx(req("t0", spec, 100_000), "m1", "run1")).unwrap();
    g.settle_task(&settle_cmd("t0", 100_000, 10_000, None)).unwrap();
    // Same condition reissue, no progress: blocked.
    assert_eq!(
        g.admit_task(&ctx(req("t1", spec, 100_000), "m1", "run1")),
        Err(Deny::HoldDuplicateSpec)
    );
    // Model switch: legitimate retry admits.
    g.admit_task(&ctx(req("t2", spec, 100_000), "m2", "run1")).unwrap();
    g.settle_task(&settle_cmd("t2", 100_000, 10_000, None)).unwrap();
    // Different run: legitimate retry admits.
    g.admit_task(&ctx(req("t3", spec, 100_000), "m1", "run2")).unwrap();
    g.settle_task(&settle_cmd("t3", 100_000, 10_000, None)).unwrap();
    // Empty context keeps v0.2.0 spec-only scope, separate from ctx scopes.
    g.admit_task(&req("t4", spec, 100_000)).unwrap();
    g.settle_task(&settle_cmd("t4", 100_000, 10_000, None)).unwrap();
    assert_eq!(
        g.admit_task(&req("t5", spec, 100_000)),
        Err(Deny::HoldDuplicateSpec)
    );
    assert!(g.verify_chain());
}

#[test]
fn v030_authorized_run_rotation_bypasses_f2_but_f1_bounds_damage() {
    // V040 update: ctx() now Orchestrator-signs each rotated run, so this
    // is *authorized* rotation (issuance cap not hit): F2 is bypassed
    // exactly like paraphrase and F1 bounds burn. Unauthorized rotation
    // (unsigned/forged context) is blocked in v040_q006 tests.
    let mut g = gate(1_000_000);
    let mut admitted = 0;
    let mut budget_denials = 0;
    for i in 0..50 {
        let r = ctx(
            req(&format!("rot{i}"), "identical contradictory spec", 100_000),
            "m1",
            &format!("rotated-run-{i}"),
        );
        match g.admit_task(&r) {
            Ok(_) => {
                admitted += 1;
                g.settle_task(&settle_cmd(&format!("rot{i}"), 100_000, 10_000, None)).unwrap();
            }
            Err(Deny::HoldCampaignBudget) => budget_denials += 1,
            Err(d) => panic!("unexpected deny {d:?}"),
        }
    }
    assert_eq!(admitted, 10);
    assert_eq!(budget_denials, 40);
    assert_eq!(g.spent_total_micro_usd(), 1_000_000);
}
