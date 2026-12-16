//! YAMRAIL-FACTORY-PROTO-V050-STOP-DESIGN-Q008 adversarial tests.
//!
//! Stop design from 2.5ch thread 5733 takeaways, cross-checked
//! against v0.4.1: (1) revival-path inventory enumerated, stop
//! confirmation closes only when clear for the kind; (2) quiet-window
//! check fires exactly once after the would-have-run instant;
//! (3) stop kinds pause / retire / emergency-stop declare what may
//! remain and are enforced at every revival entry point.

use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    dedup_key, sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    EscalationKind, FactoryGate, KeyRole, QuietOutcome, RevivalPath, SignedProgressProof,
    SignedRunContext, TaskRequest,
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
const CAMPAIGN_Q013: &str = "q008-stop";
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
        campaign_id: "q008-stop".into(),
        principal: "human-gate".into(),
        budget_micro_usd: 10_000_000,
        tasks_cap: 100_000,
        wall_deadline_unix: NOW + 86_400 * 365,
        read_tokens_cap: 100_000_000,
        lease_ttl_secs: 3_600,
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
        "q008-stop",
        &spec_fingerprint(spec),
        model,
        run,
        next_seq(), 1, 4_000_000_000)
}

fn req(id: &str, spec: &str) -> TaskRequest {
    TaskRequest {
        task_id: id.into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: 100_000,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: Some(ctx(spec, "m1", "run1")),
        signed_progress: None,
        model_id: "m1".into(),
        run_id: "run1".into(),
    }
}

fn signed_proof(dedup: &str, passed: u64, seed: u8) -> SignedProgressProof {
    sign_progress_proof(
        VER_KEY,
        &format!("proof-{}", next_seq()),
        "ver-1",
        "q008-stop",
        dedup,
        [seed.wrapping_add(100); 32],
        [seed; 32],
        passed,
        100, 1, 4_000_000_000)
}

fn thaw() -> ThawApproval {
    ThawApproval {
        approval_id: "appr-1".into(),
        approver_id: "human".into(),
        reason: "reviewed".into(),
        additional_budget_micro_usd: 1_000_000,
        revised_budget_cap_micro_usd: None,
        max_resumed_tasks: None,
        issued_at_utc: "2026-12-13T00:00:00Z".into(),
    }
}

/// V050-1: inventory enumerates all paths; running is never clear;
/// pause confirmation closes with reservations/queue/keys remaining.
#[test]
fn v050_inventory_and_pause_confirmation() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a")).unwrap();
    g.submit_hold("item-1", "HOLD_SOMETHING");
    let inv = g.revival_inventory();
    assert_eq!(inv.paths.len(), 8);
    assert!(!inv.clear, "running campaign must not confirm as stopped");
    assert_eq!(g.confirm_stop().unwrap_err(), Deny::HoldNotFrozen);

    let receipt = g.stop_campaign(&ctrl_stop(StopKind::Pause, "operator pause", NOW)).unwrap();
    assert_eq!(receipt.kind, StopKind::Pause);
    // Quiet due = latest lease expiry (NOW + TTL), the would-have-run
    // instant, not stop time.
    assert_eq!(receipt.quiet_check_due_unix, NOW + 3_600);
    let inv = g.revival_inventory();
    assert!(inv.clear, "pause permits reservations/queue/keys to remain: {inv:?}");
    let entry = inv.paths.iter().find(|p| p.path == RevivalPath::EntryPoint).unwrap();
    assert_eq!(entry.count, 0);
    let res = inv
        .paths
        .iter()
        .find(|p| p.path == RevivalPath::ActiveReservations)
        .unwrap();
    assert_eq!(res.count, 1);
    assert!(res.may_remain && !res.blocks_confirmation);
    let conf = g.confirm_stop().unwrap();
    assert_eq!(conf.kind, StopKind::Pause);
    assert!(g.stop_confirmed());
    // Idempotent: second confirmation adds no ledger entry.
    let ledger_len = g.ledger().len();
    g.confirm_stop().unwrap();
    assert_eq!(g.ledger().len(), ledger_len);
    assert!(g.verify_chain());
}

/// V050-3 retire: confirmation blocked until reservations drain and
/// keys are revoked; terminal against thaw/admit/key issuance.
#[test]
fn v050_retire_blocks_until_drained_and_revoked() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a")).unwrap();
    g.stop_campaign(&ctrl_stop(StopKind::Retire, "campaign done", NOW)).unwrap();
    assert_eq!(g.confirm_stop().unwrap_err(), Deny::HoldRevivalPathsOpen);
    // Drain reservation; keys still block.
    g.settle_task(&settle_cmd("t0", 90_000, 10_000, None)).unwrap();
    assert_eq!(g.confirm_stop().unwrap_err(), Deny::HoldRevivalPathsOpen);
    let inv = g.revival_inventory();
    let keys = inv.paths.iter().find(|p| p.path == RevivalPath::ActiveKeys).unwrap();
    assert_eq!(keys.count, 2);
    assert!(keys.blocks_confirmation);
    g.revoke_key(&ctrl_revoke("orch-1")).unwrap();
    g.revoke_key(&ctrl_revoke("ver-1")).unwrap();
    assert!(g.revival_inventory().clear);
    g.confirm_stop().unwrap();
    // Terminal: thaw, admit, new keys all deny as retired.
    assert_eq!(g.thaw_campaign(&ctrl_thaw(thaw())).unwrap_err(), Deny::HoldCampaignRetired);
    assert_eq!(
        g.admit_task(&req("t1", "spec b")).unwrap_err(),
        Deny::HoldCampaignRetired
    );
    assert_eq!(
        g.register_key(&ctrl_register("orch-2", KeyRole::Orchestrator, ORCH_KEY)).unwrap_err(),
        Deny::HoldCampaignRetired
    );
    // Q013 H4 + Q014 P1: thaw + register are attributed, and the
    // admit under the REVOKED orch key is now also attributed
    // (public key retained for attribution), not a probe.
    assert!(g.revival_attempts() >= 3);
    assert_eq!(g.unauthenticated_probes(), 0);
    assert!(g.verify_chain());
}

/// V050-2/3 emergency: queue frozen, escalation denied, thaw gated on
/// confirmation + quiet; after drain/revoke/confirm/quiet it thaws.
#[test]
fn v050_emergency_gates_thaw_on_confirmation_and_quiet() {
    let mut g = gate();
    let spec = "spec a";
    let dkey = dedup_key(&spec_fingerprint(spec), "m1", "run1");
    g.admit_task(&req("t0", spec)).unwrap();
    g.submit_hold("item-1", "HOLD_SOMETHING");
    let receipt = g
        .stop_campaign(&ctrl_stop(StopKind::EmergencyStop, "incident", NOW))
        .unwrap();
    // Revival attempts via every entry point deny and are counted.
    assert_eq!(
        g.admit_task(&req("t1", "spec b")).unwrap_err(),
        Deny::HoldEmergencyStopped
    );
    assert_eq!(
        g.request_escalation(&dkey, EscalationKind::Topup, &signed_proof(&dkey, 50, 3))
            .unwrap_err(),
        Deny::HoldEmergencyStopped
    );
    let bucket = g.hold_bucket("HOLD_SOMETHING").unwrap().clone();
    assert_eq!(
        g.approve_hold_bucket(&ctrl_approve_bucket(
            "HOLD_SOMETHING",
            bucket.count,
            &factory_gate::sha256::hex(&bucket.aggregate_sha256),
        ))
        .unwrap_err(),
        Deny::HoldEmergencyStopped,
        "emergency freezes the HOLD queue"
    );
    assert_eq!(g.revival_attempts(), 3);
    // Thaw before confirmation/quiet denies.
    assert_eq!(
        g.thaw_campaign(&ctrl_thaw(thaw())).unwrap_err(),
        Deny::HoldEmergencyStopped
    );
    // Drain + revoke, confirm, then quiet check at due instant. The
    // earlier revival attempts make the outcome not-quiet, so thaw
    // still denies: attempts during the window are on record.
    g.settle_task(&settle_cmd("t0", 90_000, 10_000, None)).unwrap();
    g.revoke_key(&ctrl_revoke("orch-1")).unwrap();
    g.revoke_key(&ctrl_revoke("ver-1")).unwrap();
    g.confirm_stop().unwrap();
    assert_eq!(
        g.run_quiet_check(&signed_ts(&g, receipt.quiet_check_due_unix - 1)).unwrap_err(),
        Deny::HoldQuietCheckPending,
        "early check denies and is not consumed"
    );
    assert_eq!(
        g.run_quiet_check(&signed_ts(&g, receipt.quiet_check_due_unix)).unwrap(),
        QuietOutcome::RevivalAttempted { attempts: 4 }
    );
    assert_eq!(
        g.run_quiet_check(&signed_ts(&g, receipt.quiet_check_due_unix + 10)).unwrap_err(),
        Deny::HoldQuietCheckPending,
        "quiet check fires exactly once, never becomes a watcher"
    );
    assert_eq!(
        g.thaw_campaign(&ctrl_thaw(thaw())).unwrap_err(),
        Deny::HoldEmergencyStopped,
        "non-quiet window keeps emergency thaw closed"
    );
    assert!(g.verify_chain());
}

/// V050-2 clean path: no revival attempts -> Quiet recorded once ->
/// emergency thaw succeeds after confirmation.
#[test]
fn v050_quiet_window_clean_emergency_thaw() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a")).unwrap();
    let receipt = g
        .stop_campaign(&ctrl_stop(StopKind::EmergencyStop, "incident", NOW))
        .unwrap();
    g.settle_task(&settle_cmd("t0", 90_000, 10_000, None)).unwrap();
    g.revoke_key(&ctrl_revoke("orch-1")).unwrap();
    g.revoke_key(&ctrl_revoke("ver-1")).unwrap();
    g.confirm_stop().unwrap();
    assert_eq!(
        g.run_quiet_check(&signed_ts(&g, receipt.quiet_check_due_unix)).unwrap(),
        QuietOutcome::Quiet
    );
    // Keys are revoked, so thaw reopens the entry point but admits
    // still need fresh Human Gate keys: no silent full revival.
    g.thaw_campaign(&ctrl_thaw(thaw())).unwrap();
    assert_eq!(g.stop_kind(), None);
    assert!(!g.campaign_frozen());
    let mut late_req = req("t1", "spec b");
    late_req.now_unix = receipt.quiet_check_due_unix;
    assert_eq!(
        g.admit_task(&late_req).unwrap_err(),
        Deny::HoldInvalidRunContext
    );
    assert!(g.verify_chain());
}

/// V050-3: stop kinds upgrade only; downgrade and same-kind deny;
/// pause thaw still works (V030-1 semantics preserved).
#[test]
fn v050_stop_kind_upgrade_only() {
    let mut g = gate();
    g.stop_campaign(&ctrl_stop(StopKind::Pause, "pause", NOW)).unwrap();
    assert_eq!(
        g.stop_campaign(&ctrl_stop(StopKind::Pause, "again", NOW)).unwrap_err(),
        Deny::HoldCampaignPaused
    );
    g.stop_campaign(&ctrl_stop(StopKind::EmergencyStop, "escalate", NOW)).unwrap();
    assert_eq!(g.stop_kind(), Some(StopKind::EmergencyStop));
    assert_eq!(
        g.stop_campaign(&ctrl_stop(StopKind::Pause, "downgrade", NOW)).unwrap_err(),
        Deny::HoldEmergencyStopped
    );
    g.stop_campaign(&ctrl_stop(StopKind::Retire, "terminal", NOW)).unwrap();
    assert_eq!(
        g.stop_campaign(&ctrl_stop(StopKind::EmergencyStop, "leave retire", NOW))
            .unwrap_err(),
        Deny::HoldCampaignRetired
    );

    let mut g2 = gate();
    g2.stop_campaign(&ctrl_stop(StopKind::Pause, "pause", NOW)).unwrap();
    assert_eq!(
        g2.admit_task(&req("t0", "spec a")).unwrap_err(),
        Deny::HoldCampaignPaused
    );
    g2.thaw_campaign(&ctrl_thaw(thaw())).unwrap();
    g2.admit_task(&req_at_epoch(req("t0", "spec a"), 3)).unwrap();
}

/// V050-1: overrun freeze maps to Pause; escalation while frozen is a
/// denied, counted revival path (previously unfenced); quiet check
/// can be scheduled for the clockless freeze path.
#[test]
fn v050_overrun_freeze_is_pause_and_fences_escalation() {
    let mut g = gate();
    let spec = "spec a";
    let dkey = dedup_key(&spec_fingerprint(spec), "m1", "run1");
    g.admit_task(&req("t0", spec)).unwrap();
    let s = g.settle_task(&settle_cmd("t0", 200_000, 10_000, None)).unwrap();
    assert!(s.campaign_frozen);
    assert_eq!(g.stop_kind(), Some(StopKind::Pause));
    assert_eq!(
        g.request_escalation(&dkey, EscalationKind::Promotion, &signed_proof(&dkey, 50, 5))
            .unwrap_err(),
        Deny::HoldCampaignFrozen
    );
    assert_eq!(g.revival_attempts(), 1);
    // No active leases: due = now + one TTL cycle.
    let due = g.schedule_quiet_check(&signed_ts(&g, NOW)).unwrap();
    assert_eq!(due, NOW + 3_600);
    assert_eq!(g.schedule_quiet_check(&signed_ts(&g, NOW + 10)).unwrap(), due, "kept, not rescheduled");
    // Pause confirmation closes (keys/queue/dedup may remain).
    g.confirm_stop().unwrap();
    // Thaw semantics unchanged for overrun pause.
    g.thaw_campaign(&ctrl_thaw(thaw())).unwrap();
    assert_eq!(g.stop_kind(), None);
    assert!(g.verify_chain());
}

/// V050-2: quiet due tracks the latest lease, and a lease sweep after
/// stop drains reservations so retire confirmation can close.
#[test]
fn v050_quiet_due_latest_lease_and_sweep_drains() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a")).unwrap();
    let mut r = req("t1", "spec b");
    r.now_unix = NOW + 1_000;
    g.admit_task(&r).unwrap();
    let receipt = g.stop_campaign(&ctrl_stop(StopKind::Retire, "done", NOW + 2_000)).unwrap();
    assert_eq!(receipt.quiet_check_due_unix, NOW + 1_000 + 3_600);
    assert_eq!(g.confirm_stop().unwrap_err(), Deny::HoldRevivalPathsOpen);
    // Sweep past both leases: force-settle drains reservations.
    let settled = g.sweep_expired_leases(NOW + 1_000 + 3_601);
    assert_eq!(settled.len(), 2);
    g.revoke_key(&ctrl_revoke("orch-1")).unwrap();
    g.revoke_key(&ctrl_revoke("ver-1")).unwrap();
    assert!(g.revival_inventory().clear);
    g.confirm_stop().unwrap();
    assert_eq!(
        g.run_quiet_check(&signed_ts(&g, NOW + 1_000 + 3_601)).unwrap(),
        QuietOutcome::Quiet
    );
    assert!(g.verify_chain());
}
