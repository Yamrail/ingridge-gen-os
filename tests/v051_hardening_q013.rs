//! Q013 v0.5.1 hardening proofs: every Q012 attack vector is now
//! rejected or detected. Q012 PoCs (v0.5.0 exploitable behavior)
//! are archived at docs/archive/crypto_redteam_q012_v050.rs;
//! findings in docs/CRYPTO_REDTEAM_AUDIT_Q012.yaml.

use factory_gate::{
    dedup_key, sign_control_command, sign_progress_proof, sign_run_context, sign_settlement,
    sign_timestamp, spec_fingerprint, BootstrapKey, CampaignConfig, ControlOperation, Deny,
    EscalationKind, FactoryGate, KeyRole, ProgressProof, QuietOutcome, SecretKeyBytes,
    SignedControlCommand, SignedProgressProof, SignedRunContext, SignedSettlement, SignedTimestamp,
    StopKind, TaskRequest, ThawApproval,
};
use std::sync::atomic::{AtomicU64, Ordering};

const NOW: i64 = 1_700_000_000;
const HG_KEY: &[u8] = b"human-gate-secret-material";
const ORCH_KEY: &[u8] = b"orchestrator-secret-material";
const VER_KEY: &[u8] = b"verifier-secret-material";
const ATK_KEY: &[u8] = b"attacker-invented-material";
const CAMP: &str = "q013";

static SEQ: AtomicU64 = AtomicU64::new(1);
fn next_seq() -> u64 {
    SEQ.fetch_add(1, Ordering::SeqCst)
}

fn config(campaign: &str, budget: u64, max_reissues: u64) -> CampaignConfig {
    CampaignConfig {
        campaign_id: campaign.into(),
        principal: "q013".into(),
        budget_micro_usd: budget,
        tasks_cap: 1000,
        wall_deadline_unix: NOW + 86_400 * 365,
        read_tokens_cap: 100_000_000,
        lease_ttl_secs: 3_600,
        run_id_issuance_cap: 100_000,
        initial_human_gate_key: BootstrapKey::from_seed_material("hg-1", HG_KEY),
        max_clock_advance_secs: 86_400 * 30,
        max_quiet_reissues: max_reissues,
        hold_queue_cap: 20_000,
        hold_per_reason_cap: 10_000,
        hold_reason_code_cap: 1_024,
        capability_ttl_max_secs: 300,
        dust_est_threshold_micro_usd: 1_000,
        dust_tasks_cap: 256,
        max_escalations_per_campaign: 1_000,
    }
}

fn ctrl_as(key: &[u8], key_id: &str, campaign: &str, op: ControlOperation) -> SignedControlCommand {
    sign_control_command(key, key_id, campaign, next_seq(), 4_000_000_000, op)
}
fn ctrl(op: ControlOperation) -> SignedControlCommand {
    ctrl_as(HG_KEY, "hg-1", CAMP, op)
}
fn ctrl_register(key_id: &str, role: KeyRole, material: &[u8]) -> SignedControlCommand {
    ctrl(ControlOperation::RegisterKey {
        key_id: key_id.into(),
        role,
        public_key: factory_gate::ed25519::public_key_from_seed_material(material).to_vec(),
    })
}
fn thaw_approval(added: u64) -> ThawApproval {
    ThawApproval {
        approval_id: format!("appr-{}", next_seq()),
        approver_id: "human".into(),
        reason: "human approved".into(),
        additional_budget_micro_usd: added,
        revised_budget_cap_micro_usd: None,
        max_resumed_tasks: None,
        issued_at_utc: "2026-12-14T00:00:00Z".into(),
    }
}
fn ctrl_thaw(added: u64) -> SignedControlCommand {
    ctrl(ControlOperation::ThawCampaign { approval: thaw_approval(added) })
}
fn settle_as(key: &[u8], key_id: &str, task: &str, actual: u64, read: u64) -> SignedSettlement {
    sign_settlement(key, key_id, CAMP, task, actual, read, None, next_seq(), 4_000_000_000)
}
fn settle(task: &str, actual: u64, read: u64) -> SignedSettlement {
    settle_as(ORCH_KEY, "orch-1", task, actual, read)
}
fn ts(g: &FactoryGate, now: i64) -> SignedTimestamp {
    sign_timestamp(HG_KEY, "hg-1", CAMP, now, &g.chain_head_hex(), next_seq())
}
fn ctx(spec: &str, epoch: u64, expires: i64) -> Option<SignedRunContext> {
    Some(sign_run_context(
        ORCH_KEY, "orch-1", CAMP, &spec_fingerprint(spec), "m1", "run1", next_seq(), epoch, expires,
    ))
}
fn proof(dkey: &str, passed: u64, epoch: u64, expires: i64) -> SignedProgressProof {
    let p = ProgressProof { checks_passed: passed, checks_total: 100, evidence_sha256: [7; 32] };
    sign_progress_proof(
        VER_KEY, &format!("proof-{}", next_seq()), "ver-1", CAMP, dkey, p.evidence_sha256,
        [9; 32], p.checks_passed, p.checks_total, epoch, expires,
    )
}
fn req(task: &str, spec: &str, est: u64) -> TaskRequest {
    TaskRequest {
        task_id: task.into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: ctx(spec, 1, 4_000_000_000),
        signed_progress: None,
        model_id: "m1".into(),
        run_id: "run1".into(),
    }
}
fn gate() -> FactoryGate {
    gate_cfg(CAMP, 10_000_000, 3)
}
fn gate_cfg(campaign: &str, budget: u64, max_reissues: u64) -> FactoryGate {
    let mut g = FactoryGate::new(config(campaign, budget, max_reissues));
    let reg = |key_id: &str, role: KeyRole, material: &[u8]| {
        sign_control_command(
            HG_KEY, "hg-1", campaign, next_seq(), 4_000_000_000,
            ControlOperation::RegisterKey {
                key_id: key_id.into(), role, public_key: factory_gate::ed25519::public_key_from_seed_material(material).to_vec(),
            },
        )
    };
    g.register_key(&reg("orch-1", KeyRole::Orchestrator, ORCH_KEY)).unwrap();
    g.register_key(&reg("ver-1", KeyRole::Verifier, VER_KEY)).unwrap();
    g
}
fn freeze(g: &mut FactoryGate) {
    g.admit_task(&req("u0", "underestimated", 1_000)).unwrap();
    let s = g.settle_task(&settle("u0", 500_000, 10_000)).unwrap();
    assert!(s.campaign_frozen);
}

/// H1: bootstrap HumanGate key is mandatory at construction.
#[test]
fn q013_bootstrap_key_required() {
    let mut c = config(CAMP, 1_000_000, 3);
    c.initial_human_gate_key = BootstrapKey::new("hg-1", b"");
    assert!(matches!(FactoryGate::try_new(c), Err(Deny::HoldInvalidKey)));
    let mut c = config(CAMP, 1_000_000, 3);
    c.initial_human_gate_key = BootstrapKey::new("", HG_KEY);
    assert!(matches!(FactoryGate::try_new(c), Err(Deny::HoldInvalidKey)));
}

/// H1 / Q012 V5-1: unsigned/forged/wrong-role control plane is dead:
/// attacker key registration, legit-key revocation, budget-minting
/// thaw, forced retire, replayed and cross-campaign commands.
#[test]
fn q013_forged_control_plane_rejected() {
    let mut g = gate();
    // Attacker registers own orchestrator (Q012 chain step 1).
    let atk_reg = ctrl_as(ATK_KEY, "hg-1", CAMP, ControlOperation::RegisterKey {
        key_id: "atk-orch".into(), role: KeyRole::Orchestrator,
        public_key: factory_gate::ed25519::public_key_from_seed_material(ATK_KEY).to_vec(),
    });
    assert_eq!(g.register_key(&atk_reg), Err(Deny::HoldInvalidControlCommand));
    // Orchestrator key cannot sign control commands (role separation).
    let orch_reg = ctrl_as(ORCH_KEY, "orch-1", CAMP, ControlOperation::RegisterKey {
        key_id: "atk-2".into(), role: KeyRole::Orchestrator,
        public_key: factory_gate::ed25519::public_key_from_seed_material(ATK_KEY).to_vec(),
    });
    assert_eq!(g.register_key(&orch_reg), Err(Deny::HoldInvalidControlCommand));
    // Attacker revokes legitimate keys (Q012 chain step 3).
    let atk_revoke = ctrl_as(ATK_KEY, "hg-1", CAMP, ControlOperation::RevokeKey {
        key_id: "orch-1".into(),
    });
    assert_eq!(g.revoke_key(&atk_revoke), Err(Deny::HoldInvalidControlCommand));
    // Forced retire by attacker.
    let atk_stop = ctrl_as(ATK_KEY, "hg-1", CAMP, ControlOperation::StopCampaign {
        kind: StopKind::Retire, reason: "kill".into(), now_unix: NOW,
    });
    assert_eq!(g.stop_campaign(&atk_stop), Err(Deny::HoldInvalidControlCommand));
    assert_eq!(g.stop_kind(), None);
    // Cross-campaign replay of a genuine command.
    let foreign = ctrl_as(HG_KEY, "hg-1", "other-campaign", ControlOperation::RevokeKey {
        key_id: "orch-1".into(),
    });
    assert_eq!(g.revoke_key(&foreign), Err(Deny::HoldInvalidControlCommand));
    // Replayed control_seq: same signed command twice.
    let reg = ctrl_register("orch-2", KeyRole::Orchestrator, ORCH_KEY);
    g.register_key(&reg).unwrap();
    assert_eq!(g.register_key(&reg), Err(Deny::HoldInvalidControlCommand));
    // Budget-minting thaw by attacker after a freeze (Q012 step 4).
    freeze(&mut g);
    let atk_thaw = ctrl_as(ATK_KEY, "hg-1", CAMP, ControlOperation::ThawCampaign {
        approval: thaw_approval(5_000_000),
    });
    assert_eq!(g.thaw_campaign(&atk_thaw), Err(Deny::HoldInvalidControlCommand));
    assert!(g.campaign_frozen());
    // Legitimate HumanGate thaw still works.
    g.thaw_campaign(&ctrl_thaw(5_000_000)).unwrap();
    assert!(!g.campaign_frozen());
    assert!(g.verify_chain());
}

/// H1: last active HumanGate key cannot be revoked (no lockout);
/// with a second HumanGate key, rotation works.
#[test]
fn q013_last_human_gate_key_protected() {
    let mut g = gate();
    let revoke_hg = ctrl(ControlOperation::RevokeKey { key_id: "hg-1".into() });
    assert_eq!(g.revoke_key(&revoke_hg), Err(Deny::HoldInvalidKey));
    g.register_key(&ctrl_register("hg-2", KeyRole::HumanGate, b"second-human-gate-material"))
        .unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "hg-1".into() })).unwrap();
    // Old key no longer authenticates; new key does.
    assert_eq!(
        g.register_key(&ctrl_register("orch-9", KeyRole::Orchestrator, ORCH_KEY)),
        Err(Deny::HoldInvalidControlCommand)
    );
    let by_hg2 = ctrl_as(b"second-human-gate-material", "hg-2", CAMP,
        ControlOperation::RegisterKey {
            key_id: "orch-9".into(), role: KeyRole::Orchestrator,
            public_key: factory_gate::ed25519::public_key_from_seed_material(ORCH_KEY).to_vec(),
        });
    g.register_key(&by_hg2).unwrap();
}

/// H1: settlement requires Orchestrator/Verifier signature; forged,
/// wrong-role, and replayed settlements are denied. (Unsigned
/// settle no longer exists in the API — compile-time removal.)
#[test]
fn q013_signed_settlement_required() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    assert_eq!(
        g.settle_task(&settle_as(ATK_KEY, "orch-1", "t0", 1, 1)),
        Err(Deny::HoldInvalidSettlement)
    );
    assert_eq!(
        g.settle_task(&settle_as(HG_KEY, "hg-1", "t0", 1, 1)),
        Err(Deny::HoldInvalidSettlement)
    );
    let good = settle("t0", 90_000, 10_000);
    g.settle_task(&good).unwrap();
    // Replay of the identical signed settlement.
    assert_eq!(g.settle_task(&good), Err(Deny::HoldInvalidSettlement));
    assert!(g.verify_chain());
}

/// H2 / Q012 V4: tokens issued before/during a freeze are fenced
/// after thaw by funding_epoch; expired tokens are denied.
#[test]
fn q013_epoch_fencing_and_expiry() {
    let mut g = gate();
    let dkey = dedup_key(&spec_fingerprint("spec a"), "m1", "run1");
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    let old_proof = proof(&dkey, 5, 1, 4_000_000_000);
    let old_ctx_req = req("t1", "spec b", 100_000);
    freeze(&mut g);
    assert_eq!(g.funding_epoch(), 2);
    g.thaw_campaign(&ctrl_thaw(5_000_000)).unwrap();
    assert_eq!(g.funding_epoch(), 3);
    // Pre-freeze proof delayed until after thaw: fenced.
    assert_eq!(
        g.request_escalation(&dkey, EscalationKind::Topup, &old_proof),
        Err(Deny::HoldInvalidProgressProof)
    );
    // Pre-freeze run context: fenced.
    assert_eq!(g.admit_task(&old_ctx_req), Err(Deny::HoldInvalidRunContext));
    // Fresh epoch-3 proof works; expired epoch-3 proof does not.
    let expired = proof(&dkey, 6, 3, NOW - 1);
    assert_eq!(
        g.request_escalation(&dkey, EscalationKind::Topup, &expired),
        Err(Deny::HoldInvalidProgressProof)
    );
    let fresh = proof(&dkey, 6, 3, 4_000_000_000);
    g.request_escalation(&dkey, EscalationKind::Topup, &fresh).unwrap();
    // Expired run context denied.
    let mut r = req("t2", "spec c", 100_000);
    r.run_context = ctx("spec c", 3, NOW - 1);
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidRunContext));
}

/// H2 / Q012 V4 Err-oracle: unknown scope, invalid proof, and
/// expired proof are indistinguishable.
#[test]
fn q013_escalation_error_oracle_unified() {
    let mut g = gate();
    let dkey = dedup_key(&spec_fingerprint("spec a"), "m1", "run1");
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    let unknown_scope = proof("nonexistent-scope", 5, 1, 4_000_000_000);
    let mut bad_sig = proof(&dkey, 5, 1, 4_000_000_000);
    bad_sig.checks_passed += 1;
    let expired = proof(&dkey, 5, 1, NOW - 1);
    let e1 = g.request_escalation("nonexistent-scope", EscalationKind::Topup, &unknown_scope);
    let e2 = g.request_escalation(&dkey, EscalationKind::Topup, &bad_sig);
    let e3 = g.request_escalation(&dkey, EscalationKind::Topup, &expired);
    assert_eq!(e1, Err(Deny::HoldInvalidProgressProof));
    assert_eq!(e1, e2);
    assert_eq!(e2, e3);
}

/// H3 / Q012 V5 future-time: rollback and excessive future jumps
/// are clock anomalies; a denied jump does not poison the watermark.
#[test]
fn q013_clock_watermark() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let mut back = req("t1", "spec b", 100_000);
    back.now_unix = NOW - 1;
    assert_eq!(g.admit_task(&back), Err(Deny::HoldClockAnomaly));
    let mut far = req("t2", "spec c", 100_000);
    far.now_unix = NOW + 86_400 * 31;
    assert_eq!(g.admit_task(&far), Err(Deny::HoldClockAnomaly));
    // Watermark unpoisoned: normal time still admits.
    let mut ok = req("t3", "spec d", 100_000);
    ok.now_unix = NOW + 10;
    g.admit_task(&ok).unwrap();
    assert_eq!(g.last_observed_unix(), Some(NOW + 10));
}

/// H3: quiet check requires a signed timestamp; i64::MAX, unsigned,
/// and backdated timestamps cannot manufacture a 0-second window.
#[test]
fn q013_signed_timestamp_quiet_check() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    let receipt = g
        .stop_campaign(&ctrl(ControlOperation::StopCampaign {
            kind: StopKind::Pause, reason: "pause".into(), now_unix: NOW,
        }))
        .unwrap();
    // 0-second window attempt at stop time: not due.
    assert_eq!(g.run_quiet_check(&ts(&g, NOW)), Err(Deny::HoldQuietCheckPending));
    // i64::MAX future jump (Q012 V5): clock anomaly.
    assert_eq!(g.run_quiet_check(&ts(&g, i64::MAX)), Err(Deny::HoldClockAnomaly));
    // Unsigned timestamp.
    let mut unsigned = ts(&g, receipt.quiet_check_due_unix);
    unsigned.signature_hex = "00".repeat(32);
    assert_eq!(g.run_quiet_check(&unsigned), Err(Deny::HoldInvalidTimestamp));
    // Backdated timestamp (before watermark).
    assert_eq!(g.run_quiet_check(&ts(&g, NOW - 100)), Err(Deny::HoldClockAnomaly));
    // None of the failures consumed the check: legit due check works.
    assert_eq!(
        g.run_quiet_check(&ts(&g, receipt.quiet_check_due_unix)).unwrap(),
        QuietOutcome::Quiet
    );
}

/// H4 / Q012 V5 brick: garbage and revoked-key packets during
/// EmergencyStop are probes, not revival attempts; the campaign
/// still recovers through confirm + quiet + thaw.
#[test]
fn q013_garbage_packets_do_not_brick() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let receipt = g
        .stop_campaign(&ctrl(ControlOperation::StopCampaign {
            kind: StopKind::EmergencyStop, reason: "incident".into(), now_unix: NOW,
        }))
        .unwrap();
    // Garbage: forged ctx admit, forged escalation, forged thaw,
    // forged registration.
    let mut garbage = req("gx", "spec x", 100_000);
    garbage.run_context = Some(sign_run_context(
        ATK_KEY, "orch-1", CAMP, &spec_fingerprint("spec x"), "m1", "run1", next_seq(), 1,
        4_000_000_000,
    ));
    assert!(g.admit_task(&garbage).is_err());
    let dkey = dedup_key(&spec_fingerprint("spec a"), "m1", "run1");
    let forged_proof = sign_progress_proof(
        ATK_KEY, "atk-proof", "ver-1", CAMP, &dkey, [1; 32], [2; 32], 9, 100, 1, 4_000_000_000,
    );
    assert!(g.request_escalation(&dkey, EscalationKind::Topup, &forged_proof).is_err());
    let atk_thaw = ctrl_as(ATK_KEY, "hg-1", CAMP, ControlOperation::ThawCampaign {
        approval: thaw_approval(5_000_000),
    });
    assert!(g.thaw_campaign(&atk_thaw).is_err());
    // Drain + revoke, then a revoked-key packet.
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "orch-1".into() })).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "ver-1".into() })).unwrap();
    assert!(g.admit_task(&req("t1", "spec b", 100_000)).is_err());
    // Q014 P1 semantic change (explicit): garbage packets above are
    // probes, but the revoked-key packet is now ATTRIBUTED revival
    // (public key retained), so the window records RevivalAttempted
    // and recovery goes through HumanGate reissue, not silent Quiet.
    assert_eq!(g.revival_attempts(), 1);
    assert!(g.unauthenticated_probes() >= 3);
    g.confirm_stop().unwrap();
    assert_eq!(
        g.run_quiet_check(&ts(&g, receipt.quiet_check_due_unix)).unwrap(),
        QuietOutcome::RevivalAttempted { attempts: 1 }
    );
    let due = g
        .reissue_quiet_window(&ctrl(ControlOperation::ReissueQuietWindow {
            reason: "revoked-key attempt investigated".into(),
            now_unix: receipt.quiet_check_due_unix,
        }))
        .unwrap();
    assert_eq!(
        g.run_quiet_check(&ts(&g, due)).unwrap(),
        QuietOutcome::Quiet
    );
    g.thaw_campaign(&ctrl_thaw(0)).unwrap();
    assert_eq!(g.stop_kind(), None);
    assert!(g.verify_chain());
}

/// H4: attributed attempts set RevivalAttempted; HumanGate reissue
/// within cap recovers; beyond cap only Retire remains.
#[test]
fn q013_attributed_attempt_and_reissue_cap() {
    let mut g = gate_cfg(CAMP, 10_000_000, 1);
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let receipt = g
        .stop_campaign(&ctrl(ControlOperation::StopCampaign {
            kind: StopKind::EmergencyStop, reason: "incident".into(), now_unix: NOW,
        }))
        .unwrap();
    // Attributed: valid orch ctx admit during emergency stop.
    assert!(g.admit_task(&req("t1", "spec b", 100_000)).is_err());
    assert_eq!(g.revival_attempts(), 1);
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "orch-1".into() })).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "ver-1".into() })).unwrap();
    g.confirm_stop().unwrap();
    assert_eq!(
        g.run_quiet_check(&ts(&g, receipt.quiet_check_due_unix)).unwrap(),
        QuietOutcome::RevivalAttempted { attempts: 1 }
    );
    // Reissue within cap after investigation.
    let reissue = ctrl(ControlOperation::ReissueQuietWindow {
        reason: "attributed attempt investigated: stale worker".into(),
        now_unix: receipt.quiet_check_due_unix,
    });
    let receipt2 = g.reissue_quiet_window(&reissue).unwrap();
    assert_eq!(g.quiet_reissues(), 1);
    assert_eq!(g.revival_attempts(), 0);
    // Another attributed attempt (HumanGate-signed registration
    // during emergency stop), then quiet fails again and the cap
    // (1) blocks a second reissue.
    assert!(g.register_key(&ctrl_register("orch-2", KeyRole::Orchestrator, ORCH_KEY)).is_err());
    assert_eq!(g.revival_attempts(), 1);
    assert_eq!(
        g.run_quiet_check(&ts(&g, receipt2)).unwrap(),
        QuietOutcome::RevivalAttempted { attempts: 1 }
    );
    let reissue2 = ctrl(ControlOperation::ReissueQuietWindow {
        reason: "again".into(), now_unix: receipt2,
    });
    assert_eq!(g.reissue_quiet_window(&reissue2), Err(Deny::HoldInvalidControlCommand));
    // Retire remains available.
    g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
        kind: StopKind::Retire, reason: "cap exhausted".into(),
        now_unix: receipt2,
    }))
    .unwrap();
    assert_eq!(g.stop_kind(), Some(StopKind::Retire));
    assert!(g.verify_chain());
}

/// H5 / Q012 V3+V6: genesis and bindings are campaign-bound;
/// identical operations in campaigns A/B diverge; ADMIT/SETTLE
/// metadata is bound (non-zero, distinct).
#[test]
fn q013_campaign_binding_and_metadata() {
    let mut a = gate_cfg("camp-a", 10_000_000, 3);
    let mut b = gate_cfg("camp-b", 10_000_000, 3);
    assert_ne!(a.chain_head_hex(), b.chain_head_hex());
    for (g, camp) in [(&mut a, "camp-a"), (&mut b, "camp-b")] {
        let mut r = req("t0", "spec a", 100_000);
        r.run_context = Some(sign_run_context(
            ORCH_KEY, "orch-1", camp, &spec_fingerprint("spec a"), "m1", "run1", next_seq(), 1,
            4_000_000_000,
        ));
        g.admit_task(&r).unwrap();
        let s = sign_settlement(
            ORCH_KEY, "orch-1", camp, "t0", 90_000, 10_000, None, next_seq(), 4_000_000_000,
        );
        g.settle_task(&s).unwrap();
    }
    assert_ne!(a.chain_head_hex(), b.chain_head_hex());
    let admit = a.ledger().iter().find(|e| e.kind == "ADMIT_RESERVE").unwrap();
    let settle_e = a.ledger().iter().find(|e| e.kind == "SETTLE").unwrap();
    assert_ne!(admit.metadata_sha256, [0u8; 32]);
    assert_ne!(settle_e.metadata_sha256, [0u8; 32]);
    assert_ne!(admit.metadata_sha256, settle_e.metadata_sha256);
}

/// H5 / Q012 V6: external anchor detects truncation, fork, and
/// cross-campaign substitution.
#[test]
fn q013_anchor_detects_truncation_fork_cross_campaign() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    let cp = g.export_checkpoint();
    g.verify_chain_against_anchor(&cp).unwrap();
    // Truncated: fresh gate (genesis + key registrations only)
    // cannot satisfy a later checkpoint.
    let truncated = gate();
    assert_eq!(
        truncated.verify_chain_against_anchor(&cp),
        Err(Deny::HoldAnchorMismatch)
    );
    // Forked: same campaign, divergent history at the same seq.
    let mut fork = gate();
    fork.admit_task(&req("t0", "different spec", 100_000)).unwrap();
    fork.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    assert_eq!(fork.export_checkpoint().seq, cp.seq);
    assert_eq!(fork.verify_chain_against_anchor(&cp), Err(Deny::HoldAnchorMismatch));
    // Cross-campaign.
    let other = gate_cfg("camp-b", 10_000_000, 3);
    assert_eq!(other.verify_chain_against_anchor(&cp), Err(Deny::HoldAnchorMismatch));
    // Older anchor still verifies after further legitimate entries.
    g.admit_task(&req("t1", "spec b", 100_000)).unwrap();
    g.verify_chain_against_anchor(&cp).unwrap();
}

/// H6: SecretKeyBytes zeroization is explicit and observable;
/// clones are independent.
#[test]
fn q013_secret_key_zeroization() {
    let mut k = SecretKeyBytes::new(b"material");
    assert!(!k.is_zeroized());
    let mut clone = k.clone();
    k.zeroize();
    assert!(k.is_zeroized());
    assert!(k.as_slice().iter().all(|b| *b == 0));
    assert!(!clone.is_zeroized());
    clone.zeroize();
    assert!(clone.is_zeroized());
}

/// H6: HOLD bucket approval hash comparison is case-normalized.
#[test]
fn q013_hold_bucket_hash_case_normalized() {
    let mut g = gate();
    g.submit_hold("h1", "HOLD_SOMETHING");
    g.submit_hold("h2", "HOLD_SOMETHING");
    let bucket = g.hold_bucket("HOLD_SOMETHING").unwrap().clone();
    let upper: String = bucket.aggregate_sha256.iter().map(|b| format!("{b:02X}")).collect();
    let cmd = ctrl(ControlOperation::ApproveHoldBucket {
        reason_code: "HOLD_SOMETHING".into(), expected_count: bucket.count,
        expected_aggregate_sha256_hex: upper,
    });
    g.approve_hold_bucket(&cmd).unwrap();
    assert!(g.hold_bucket("HOLD_SOMETHING").is_none());
}
