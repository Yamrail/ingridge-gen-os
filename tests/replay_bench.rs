//! Q003 slip-through regression tests: v0.4.0 update: the forged-proof slip-through asserted here in
//! Q003 is now blocked by signed authority (Q006); paraphrase slip
//! remains and stays F1-bounded. Plus F4 aggregation under flood.

use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    FactoryGate, KeyRole, ProgressProof, SignedProgressProof, SignedRunContext, TaskRequest,
    REASON_AWAIT_HITL_IRREVERSIBLE,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures.
const ORCH_KEY: &[u8] = b"test-orchestrator-key-material";
const VER_KEY: &[u8] = b"test-verifier-key-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 { SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
const CAMPAIGN_Q013: &str = "q003";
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
        campaign_id: "q003".into(),
        principal: "test".into(),
        budget_micro_usd: budget,
        tasks_cap: 1000,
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

fn req(id: &str, spec: &str, est: u64, progress: Option<ProgressProof>) -> TaskRequest {
    // V040: a presented progress claim is Verifier-signed by the harness;
    // the forged-proof test below bypasses this by tampering after signing.
    let signed_progress = progress.map(|p| signed_proof("q003", &spec_fingerprint(spec), p));
    TaskRequest {
        task_id: id.into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: signed_ctx("q003", spec, "", ""),
        signed_progress,
        model_id: String::new(),
        run_id: String::new(),
    }
}

#[test]
fn q003_paraphrase_reissue_slips_dedup_but_budget_bounds() {
    let mut g = gate(1_000_000);
    let mut admitted = 0;
    for i in 0..20 {
        let r = req(&format!("p{i}"), &format!("fix parser variant {i}"), 100_000, None);
        if g.admit_task(&r).is_ok() {
            admitted += 1;
            g.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
        }
    }
    // Slip-through is real: paraphrases are not deduped. Bound is F1.
    assert_eq!(admitted, 10);
    assert_eq!(g.spent_total_micro_usd(), 1_000_000);
}

#[test]
fn q003_forged_unsigned_proof_now_blocked_v040() {
    let mut g = gate(10_000_000);
    let r0 = req("f0", "identical spec", 100_000, None);
    g.admit_task(&r0).unwrap();
    g.settle_task(&settle_cmd("f0", 100_000, 10_000, None)).unwrap();
    let forged = ProgressProof { checks_passed: 1, checks_total: 100, evidence_sha256: [9; 32] };
    // Worker forges: takes a harness-signed envelope and tampers counts,
    // or presents no envelope at all. Both deny in v0.4.0 (Q003 slip closed).
    let mut r1 = req("f1", "identical spec", 100_000, Some(forged));
    if let Some(sp) = r1.signed_progress.as_mut() { sp.checks_passed = 99; }
    assert_eq!(g.admit_task(&r1), Err(Deny::HoldInvalidProgressProof));
    let mut r2 = req("f2", "identical spec", 100_000, None);
    r2.signed_progress = None;
    assert_eq!(g.admit_task(&r2), Err(Deny::HoldDuplicateSpec));
}

#[test]
fn q003_underestimate_freezes_after_first_overrun() {
    let mut g = gate(10_000_000);
    let r0 = req("u0", "spec a", 1_000, None);
    g.admit_task(&r0).unwrap();
    let s = g.settle_task(&settle_cmd("u0", 500_000, 10_000, None)).unwrap();
    assert!(s.campaign_frozen);
    assert_eq!(s.overrun_micro_usd, 499_000);
    let r1 = req("u1", "spec b", 1_000, None);
    assert_eq!(g.admit_task(&r1).unwrap_err(), Deny::HoldCampaignFrozen); // V030-1
}

#[test]
fn q003_hold_flood_aggregates_irreversible_separated() {
    let mut g = gate(1_000_000);
    for i in 0..10_000 {
        g.submit_hold(&format!("low-{i}"), "HOLD_BB_EXHAUSTED");
    }
    for k in 0..20 {
        g.submit_hold(&format!("danger-{k}"), REASON_AWAIT_HITL_IRREVERSIBLE);
    }
    assert_eq!(g.human_presentation_count(), 21);
    assert_eq!(g.irreversible_queue().len(), 20);
}
