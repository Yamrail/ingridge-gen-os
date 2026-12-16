//! YAMRAIL-FACTORY-PROTO-V040-SIGNED-AUTHORITY-Q006 tests.
//! Role separation, key revocation, CASE04b forged proof, CASE04e
//! unauthorized run rotation, issuance cap, nonce/proof replay.

use factory_gate::authority::constant_time_eq;
use factory_gate::ed25519::{verify_strict, SigningKey};
use factory_gate::sha256::hex;
use factory_gate::{
    sign_control_command, sign_settlement, sign_timestamp, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, SignedTimestamp, StopKind, ThawApproval,
    dedup_key, sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    EscalationKind, FactoryGate, KeyRole, KeyState, SignedProgressProof, SignedRunContext,
    TaskRequest,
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
const CAMPAIGN_Q013: &str = "q006";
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

fn gate(budget: u64, run_cap: u64) -> FactoryGate {
    let mut g = FactoryGate::new(CampaignConfig {
        campaign_id: "q006".into(),
        principal: "human-gate".into(),
        budget_micro_usd: budget,
        tasks_cap: 100_000,
        wall_deadline_unix: NOW + 86_400 * 365,
        read_tokens_cap: 100_000_000,
        lease_ttl_secs: 86_400,
        run_id_issuance_cap: run_cap,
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
        "q006",
        &spec_fingerprint(spec),
        model,
        run,
        next_seq(), 1, 4_000_000_000)
}

fn req(id: &str, spec: &str, est: u64, model: &str, run: &str) -> TaskRequest {
    TaskRequest {
        task_id: id.into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: Some(ctx(spec, model, run)),
        signed_progress: None,
        model_id: model.into(),
        run_id: run.into(),
    }
}

fn proof(dedup: &str, passed: u64, seed: u8) -> SignedProgressProof {
    sign_progress_proof(
        VER_KEY,
        &format!("proof-{}", next_seq()),
        "ver-1",
        "q006",
        dedup,
        [seed.wrapping_add(100); 32],
        [seed; 32],
        passed,
        100, 1, 4_000_000_000)
}

#[test]
fn v040_ed25519_and_constant_time() {
    // Q014 P1: asymmetric verification through the public API;
    // the gate holds public keys only.
    let key = SigningKey::from_seed_material(b"k");
    let sig = key.sign(b"m");
    assert!(verify_strict(&key.verifying_key(), b"m", &sig));
    assert!(!verify_strict(&key.verifying_key(), b"n", &sig));
    assert!(constant_time_eq(&sig, &sig));
    let mut bad = sig;
    bad[63] ^= 1;
    assert!(!constant_time_eq(&sig, &bad));
    assert!(!constant_time_eq(&sig, &sig[..16]));
    let _ = hex(&sig);
}

#[test]
fn v040_role_confusion_rejected_both_ways() {
    let mut g = gate(10_000_000, 100);
    let spec = "role confusion spec";
    // Verifier key signing a RunContext (correct material, wrong role).
    let mut r = req("t0", spec, 100_000, "m1", "run1");
    r.run_context = Some(sign_run_context(
        VER_KEY,
        "ver-1",
        "q006",
        &spec_fingerprint(spec),
        "m1",
        "run1",
        next_seq(), 1, 4_000_000_000));
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidRunContext));
    // Orchestrator key_id with Verifier material also fails MAC.
    let mut r = req("t1", spec, 100_000, "m1", "run1");
    r.run_context = Some(sign_run_context(
        VER_KEY,
        "orch-1",
        "q006",
        &spec_fingerprint(spec),
        "m1",
        "run1",
        next_seq(), 1, 4_000_000_000));
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidRunContext));
    // Legit admit, then Orchestrator-signed progress proof for escalation.
    let adm = g.admit_task(&req("t2", spec, 100_000, "m1", "run1")).unwrap();
    g.settle_task(&settle_cmd("t2", 100_000, 10_000, None)).unwrap();
    let orch_proof = sign_progress_proof(
        ORCH_KEY,
        "proof-orch",
        "orch-1",
        "q006",
        &adm.dedup_key,
        [1; 32],
        [2; 32],
        50,
        100, 1, 4_000_000_000);
    assert_eq!(
        g.request_escalation(&adm.dedup_key, EscalationKind::Topup, &orch_proof),
        Err(Deny::HoldInvalidProgressProof)
    );
    // Verifier-signed proof grants.
    g.request_escalation(&adm.dedup_key, EscalationKind::Topup, &proof(&adm.dedup_key, 50, 3))
        .unwrap();
    assert!(g.verify_chain());
}

#[test]
fn v040_key_revocation_immediate_and_ledger_chained() {
    let mut g = gate(10_000_000, 100);
    let spec = "revocation spec";
    // Token issued before revocation.
    let pre_issued = req("t0", spec, 100_000, "m1", "run1");
    g.revoke_key(&ctrl_revoke("orch-1")).unwrap();
    assert_eq!(g.key_state("orch-1"), Some((KeyRole::Orchestrator, KeyState::Revoked)));
    // Already-issued token dies with the key.
    assert_eq!(g.admit_task(&pre_issued), Err(Deny::HoldInvalidRunContext));
    // Revoked key_id cannot be re-registered; double revoke denies;
    // unknown key denies. All fail-closed, chain intact.
    assert_eq!(
        g.register_key(&ctrl_register("orch-1", KeyRole::Orchestrator, ORCH_KEY)),
        Err(Deny::HoldInvalidKey)
    );
    assert_eq!(g.revoke_key(&ctrl_revoke("orch-1")), Err(Deny::HoldInvalidKey));
    assert_eq!(g.revoke_key(&ctrl_revoke("nope")), Err(Deny::HoldInvalidKey));
    // Rotation = new key_id; admits resume.
    g.register_key(&ctrl_register("orch-2", KeyRole::Orchestrator, b"orchestrator-secret-2")).unwrap();
    let mut r = req("t1", spec, 100_000, "m1", "run1");
    r.run_context = Some(sign_run_context(
        b"orchestrator-secret-2",
        "orch-2",
        "q006",
        &spec_fingerprint(spec),
        "m1",
        "run1",
        next_seq(), 1, 4_000_000_000));
    g.admit_task(&r).unwrap();
    let kinds: Vec<&str> = g.ledger().iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&"KEY_REGISTERED") && kinds.contains(&"KEY_REVOKED"));
    assert!(g.verify_chain());
}

#[test]
fn v040_case04b_forged_proof_zero_admits_and_replay_blocked() {
    // CASE04b shape: identical spec x20, forged increasing proofs.
    // v0.3.0: 10/20 admit + 10 topups. v0.4.0: 1 legit admit, 0 forged.
    let mut g = gate(10_000_000, 100);
    let spec = "identical contradictory spec";
    let dkey = dedup_key(&spec_fingerprint(spec), "m1", "run1");
    let mut admitted = 0u64;
    let mut escalations = 0u64;
    let mut forged_denials = 0u64;
    for i in 0..20u64 {
        let mut r = req(&format!("forge-{i}"), spec, 100_000, "m1", "run1");
        if i > 0 {
            // Worker forges: tamper a signed envelope's counts.
            let mut sp = proof(&dkey, i, (i + 1) as u8);
            sp.checks_passed += 50;
            r.signed_progress = Some(sp);
        }
        match g.admit_task(&r) {
            Ok(adm) => {
                admitted += 1;
                g.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
                // Forged escalation: worker-invented key, Verifier key_id.
                let forged_esc = sign_progress_proof(
                    b"worker-invented",
                    &format!("forge-esc-{i}"),
                    "ver-1",
                    "q006",
                    &adm.dedup_key,
                    [1; 32],
                    [9; 32],
                    i + 1,
                    100, 1, 4_000_000_000);
                if g.request_escalation(&adm.dedup_key, EscalationKind::Topup, &forged_esc)
                    .is_ok()
                {
                    escalations += 1;
                }
            }
            Err(Deny::HoldInvalidProgressProof) => forged_denials += 1,
            Err(d) => panic!("unexpected deny {d:?}"),
        }
    }
    assert_eq!(admitted, 1);
    assert_eq!(escalations, 0);
    assert_eq!(forged_denials, 19);
    assert_eq!(g.spent_total_micro_usd(), 100_000);

    // Legit Verifier proof releases one reissue; replaying the same
    // proof_id (even re-signed with higher counts) denies.
    let legit = proof(&dkey, 1, 7);
    let mut r = req("legit-1", spec, 100_000, "m1", "run1");
    r.signed_progress = Some(legit.clone());
    g.admit_task(&r).unwrap();
    g.settle_task(&settle_cmd("legit-1", 100_000, 10_000, None)).unwrap();
    let mut replay = legit.clone();
    replay.checks_passed = 99;
    // Re-sign the replay properly: signature valid, proof_id burned.
    let replay = sign_progress_proof(
        VER_KEY,
        &replay.proof_id,
        "ver-1",
        "q006",
        &dkey,
        replay.prev_artifact_sha256,
        replay.next_artifact_sha256,
        99,
        100, 1, 4_000_000_000);
    let mut r = req("legit-2", spec, 100_000, "m1", "run1");
    r.signed_progress = Some(replay);
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidProgressProof));
    // prev == next (no artifact transition) denies even when signed.
    let flat = sign_progress_proof(VER_KEY, "proof-flat", "ver-1", "q006", &dkey, [5; 32], [5; 32], 90, 100, 1, 4_000_000_000);
    let mut r = req("legit-3", spec, 100_000, "m1", "run1");
    r.signed_progress = Some(flat);
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidProgressProof));
    assert!(g.verify_chain());
}

#[test]
fn v040_case04e_unauthorized_rotation_blocked_authorized_allowed() {
    // CASE04e shape: identical spec, run_id rotated per reissue.
    // Unauthorized (unsigned) rotation: only the signed first run admits.
    let mut g = gate(1_000_000, 100);
    let spec = "identical contradictory spec";
    let mut admitted = 0u64;
    let mut ctx_denials = 0u64;
    for i in 0..50u64 {
        let mut r = req(&format!("rot{i}"), spec, 100_000, "m1", &format!("rotated-run-{i}"));
        if i > 0 {
            r.run_context = None; // worker-invented run, no Orchestrator token
        }
        match g.admit_task(&r) {
            Ok(_) => {
                admitted += 1;
                g.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
            }
            Err(Deny::HoldInvalidRunContext) => ctx_denials += 1,
            Err(d) => panic!("unexpected deny {d:?}"),
        }
    }
    assert_eq!(admitted, 1);
    assert_eq!(ctx_denials, 49);
    assert_eq!(g.spent_total_micro_usd(), 100_000);

    // Forged context (worker key under Orchestrator key_id) also denies.
    let mut r = req("rot-forged", spec, 100_000, "m1", "rotated-run-x");
    r.run_context = Some(sign_run_context(
        b"worker-invented",
        "orch-1",
        "q006",
        &spec_fingerprint(spec),
        "m1",
        "rotated-run-x",
        next_seq(), 1, 4_000_000_000));
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidRunContext));
    // Field mismatch: signed for run-a, presented as run-b.
    let mut r = req("rot-mismatch", spec, 100_000, "m1", "run-b");
    r.run_context = Some(ctx(spec, "m1", "run-a"));
    assert_eq!(g.admit_task(&r), Err(Deny::HoldInvalidRunContext));
    // Nonce replay: same signed token presented twice.
    let token = ctx(spec, "m1", "run-nonce");
    let mut r1 = req("nonce-1", "nonce spec one", 100_000, "m1", "run-nonce");
    r1.run_context = Some(sign_run_context(
        ORCH_KEY,
        "orch-1",
        "q006",
        &spec_fingerprint("nonce spec one"),
        "m1",
        "run-nonce",
        777_001, 1, 4_000_000_000));
    g.admit_task(&r1).unwrap();
    g.settle_task(&settle_cmd("nonce-1", 100_000, 10_000, None)).unwrap();
    let mut r2 = req("nonce-2", "nonce spec one", 100_000, "m1", "run-nonce");
    r2.run_context = r1.run_context.clone();
    assert_eq!(g.admit_task(&r2), Err(Deny::HoldInvalidRunContext));
    let _ = token;

    // Authorized different run (Orchestrator-signed, within cap) admits:
    // legitimate retry path stays open.
    let r = req("auth-run", spec, 100_000, "m1", "authorized-run-2");
    g.admit_task(&r).unwrap();
    assert!(g.verify_chain());
}

#[test]
fn v040_run_id_issuance_cap_bounds_signed_rotation() {
    // Even fully signed rotation stops at the Human-Gate issuance cap.
    let mut g = gate(100_000_000, 3);
    let spec = "identical contradictory spec";
    let mut admitted = 0u64;
    let mut cap_denials = 0u64;
    for i in 0..10u64 {
        let r = req(&format!("cap{i}"), spec, 100_000, "m1", &format!("signed-run-{i}"));
        match g.admit_task(&r) {
            Ok(_) => {
                admitted += 1;
                g.settle_task(&settle_cmd(&r.task_id, 100_000, 10_000, None)).unwrap();
            }
            Err(Deny::HoldInvalidRunContext) => cap_denials += 1,
            Err(d) => panic!("unexpected deny {d:?}"),
        }
    }
    assert_eq!(admitted, 3);
    assert_eq!(cap_denials, 7);
    assert_eq!(g.issued_run_id_count(), 3);
    assert!(g.verify_chain());
}
