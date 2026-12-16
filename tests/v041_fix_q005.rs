//! YAMRAIL-FACTORY-PROTO-FIX-Q005 regression tests (Option B).
//!
//! v0.4.0 `settle_task` accepted an unsigned `Option<ProgressProof>`;
//! a poisoned `checks_passed = u64::MAX` raised the dedup context's
//! progress baseline beyond any legitimate proof and permanently
//! locked reissue for that spec+model+run context. Option B removes
//! the progress parameter from settle entirely: the poison claim is
//! unrepresentable at the type level, and progress baselines move
//! only via Verifier-signed proofs at reissue admit / escalation.

use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    dedup_key, sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    EscalationKind, FactoryGate, KeyRole, SignedProgressProof, SignedRunContext, TaskRequest,
};

const NOW: i64 = 1_700_000_000;
const ORCH_KEY: &[u8] = b"orchestrator-secret-material";
const VER_KEY: &[u8] = b"verifier-secret-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 {
    SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
}

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
const CAMPAIGN_Q013: &str = "q005-fix";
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

fn gate() -> FactoryGate {
    let mut g = FactoryGate::new(CampaignConfig {
        campaign_id: "q005-fix".into(),
        principal: "human-gate".into(),
        budget_micro_usd: 10_000_000,
        tasks_cap: 100_000,
        wall_deadline_unix: NOW + 86_400 * 365,
        read_tokens_cap: 100_000_000,
        lease_ttl_secs: 86_400,
        run_id_issuance_cap: 100,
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
    });
    g.register_key(&ctrl_register("orch-1", KeyRole::Orchestrator, ORCH_KEY)).unwrap();
    g.register_key(&ctrl_register("ver-1", KeyRole::Verifier, VER_KEY)).unwrap();
    g
}

fn ctx(spec: &str, model: &str, run: &str) -> SignedRunContext {
    sign_run_context(
        ORCH_KEY,
        "orch-1",
        "q005-fix",
        &spec_fingerprint(spec),
        model,
        run,
        next_seq(), 1, 4_000_000_000)
}

fn req(id: &str, spec: &str, model: &str, run: &str) -> TaskRequest {
    TaskRequest {
        task_id: id.into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: 100_000,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: Some(ctx(spec, model, run)),
        signed_progress: None,
        model_id: model.into(),
        run_id: run.into(),
    }
}

fn signed_proof(dedup: &str, passed: u64, seed: u8) -> SignedProgressProof {
    sign_progress_proof(
        VER_KEY,
        &format!("proof-{}", next_seq()),
        "ver-1",
        "q005-fix",
        dedup,
        [seed.wrapping_add(100); 32],
        [seed; 32],
        passed,
        100, 1, 4_000_000_000)
}

/// FIX-V041-02: the exact v0.4.0 poison scenario, inverted. Settle
/// (accounting only, no progress argument exists to poison) leaves
/// the baseline at zero; a legitimate Verifier-signed 50/100 proof
/// then reissues the same spec+model+run context without issue.
#[test]
fn v041_settle_cannot_poison_progress_baseline() {
    let mut g = gate();
    let spec = "poison regression spec";
    let dkey = dedup_key(&spec_fingerprint(spec), "m1", "run1");

    g.admit_task(&req("t0", spec, "m1", "run1")).unwrap();
    // No progress parameter exists here: nothing a caller (trusted
    // Orchestrator, or a buggy one forwarding worker output) passes
    // to settle can raise the progress baseline.
    g.settle_task(&settle_cmd("t0", 90_000, 10_000, None)).unwrap();

    let record = g.spec_record(&dkey).unwrap();
    assert_eq!(record.last_progress.checks_passed, 0);
    assert_eq!(record.escalation_baseline.checks_passed, 0);
    assert_eq!(record.spent_micro_usd, 90_000);

    // Legitimate signed reissue in the same context: admitted, spend
    // inherited, baseline consumed from the signed proof only.
    let mut r = req("t1", spec, "m1", "run1");
    r.signed_progress = Some(signed_proof(&dkey, 50, 7));
    let adm = g.admit_task(&r).unwrap();
    assert_eq!(adm.inherited_spent_micro_usd, 90_000);
    assert_eq!(g.spec_record(&dkey).unwrap().last_progress.checks_passed, 50);
    g.settle_task(&settle_cmd("t1", 90_000, 10_000, None)).unwrap();
    // Settle again leaves the baseline exactly where the signed
    // proof put it.
    assert_eq!(g.spec_record(&dkey).unwrap().last_progress.checks_passed, 50);

    // Reissue without further signed advance still denies (F2 intact).
    let r2 = req("t2", spec, "m1", "run1");
    assert_eq!(g.admit_task(&r2), Err(Deny::HoldDuplicateSpec));
    // Escalation likewise consumes only signed advance: first grant
    // at 50, the same level cannot fund a second grant.
    g.request_escalation(&dkey, EscalationKind::Topup, &signed_proof(&dkey, 50, 8))
        .unwrap();
    assert_eq!(
        g.request_escalation(&dkey, EscalationKind::Topup, &signed_proof(&dkey, 50, 10)),
        Err(Deny::HoldNoProgress)
    );
    g.request_escalation(&dkey, EscalationKind::Topup, &signed_proof(&dkey, 60, 9))
        .unwrap();
    assert!(g.verify_chain());
}
