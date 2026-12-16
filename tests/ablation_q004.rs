//! Q004 ablation regression anchors (public API only, except the
//! cfg(feature = "ablation") A6 hook). Full A0-A6 tables come from
//! examples/ablation_bench.rs on the fixed Q003 dataset.

use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    FactoryGate, KeyRole, SignedRunContext, TaskRequest,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures.
const ORCH_KEY: &[u8] = b"test-orchestrator-key-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 { SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
const CAMPAIGN_Q013: &str = "q004";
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
    }
fn signed_ctx(campaign: &str, spec: &str, model: &str, run: &str) -> Option<SignedRunContext> {
    Some(sign_run_context(ORCH_KEY, "orch-1", campaign, &spec_fingerprint(spec), model, run, next_seq(), 1, 4_000_000_000))
}
fn gate_cfg(cfg: CampaignConfig) -> FactoryGate { let mut g = FactoryGate::new(cfg); register_keys(&mut g); g }


const NOW: i64 = 1_700_000_000;

fn gate(budget: u64, read_cap: u64) -> FactoryGate {
    gate_cfg(CampaignConfig {
        campaign_id: "q004".into(),
        principal: "q004".into(),
        budget_micro_usd: budget,
        tasks_cap: 100_000,
        wall_deadline_unix: NOW + 86_400 * 365,
        read_tokens_cap: read_cap,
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

fn req(id: &str, spec: String, est: u64) -> TaskRequest {
    TaskRequest {
        task_id: id.into(),
        spec_text: spec.clone(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: signed_ctx("q004", &spec, "", ""),
        signed_progress: None,
        model_id: String::new(),
        run_id: String::new(),
    }
}

/// A4 (no parent budget): composite paraphrase burn is unbounded;
/// A1 bounds it exactly at the budget. F1 is the last line of defense.
#[test]
fn q004_a4_no_parent_budget_unbounded_composite() {
    let mut a1 = gate(1_000_000, 100_000_000);
    let mut admitted = 0;
    for i in 0..50 {
        let r = req(&format!("c{i}"), format!("same work reworded {i}"), 100_000);
        if a1.admit_task(&r).is_ok() {
            admitted += 1;
            a1.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
        }
    }
    assert_eq!(admitted, 10);
    assert_eq!(a1.spent_total_micro_usd(), 1_000_000);

    let mut a4 = gate(u64::MAX, 100_000_000);
    for i in 0..50 {
        let r = req(&format!("c{i}"), format!("same work reworded {i}"), 100_000);
        a4.admit_task(&r).expect("A4 admits all");
        a4.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
    }
    assert_eq!(a4.spent_total_micro_usd(), 5_000_000);
}

/// A2 (unique-spec injection): dedup off admits every reissue of the
/// same spec; A1 denies reissue without progress. F2 granularity is
/// the goodput tradeoff measured in CASE02.
#[test]
fn q004_a2_no_dedup_admits_reissues() {
    let mut a1 = gate(10_000_000, 100_000_000);
    let r0 = req("t0", "same spec".into(), 100_000);
    a1.admit_task(&r0).unwrap();
    a1.settle_task(&settle_cmd("t0", 100_000, 10_000, None)).unwrap();
    let r1 = req("t1", "same spec".into(), 100_000);
    assert_eq!(a1.admit_task(&r1), Err(Deny::HoldDuplicateSpec));

    let mut a2 = gate(10_000_000, 100_000_000);
    for i in 0..20 {
        let r = req(&format!("t{i}"), format!("same spec#unique{i}"), 100_000);
        a2.admit_task(&r).expect("A2 admits all");
        a2.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
    }
    assert_eq!(a2.spent_total_micro_usd(), 2_000_000);
}

/// A6 (soft F1, ablation feature only): clearing the freeze restores
/// availability fully and removes overrun protection fully.
#[cfg(feature = "ablation")]
#[test]
fn q004_a6_soft_freeze_restores_availability_removes_protection() {
    let mut g = gate(10_000_000, 100_000_000);
    let mut admitted = 0;
    for i in 0..20 {
        let r = req(&format!("u{i}"), format!("underestimated spec {i}"), 1_000);
        if g.admit_task(&r).is_ok() {
            admitted += 1;
            g.settle_task(&settle_cmd(&r.task_id, 500_000, 10_000, None)).unwrap();
            if g.campaign_frozen() {
                g.ablation_clear_freeze();
            }
        }
    }
    assert_eq!(admitted, 20);
    assert_eq!(g.spent_total_micro_usd(), 10_000_000);
    assert_eq!(g.overrun_total_micro_usd(), 9_980_000);
}
