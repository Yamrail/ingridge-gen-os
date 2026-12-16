//! YAMRAIL-FACTORY-V053-ORCHESTRATOR-CONTAINMENT-Q015
//! Threats T1-T5 + sieve S1-S5. Synthetic fixtures only.
use factory_gate::containment::*;
use factory_gate::*;
use std::sync::atomic::{AtomicU64, Ordering};

const CAMP: &str = "camp-q015";
const HG: &[u8] = b"hg-seed-q015";
const ORCH: &[u8] = b"orch-seed-q015";
const VER: &[u8] = b"ver-seed-q015";
const MINT: &[u8] = b"mint-seed-q015";
const PROXY: &[u8] = b"proxy-seed-q015";
const ATK: &[u8] = b"atk-seed-q015";
const NOW: i64 = 1_700_000_000;
static SEQ: AtomicU64 = AtomicU64::new(2_000_000);
fn seq() -> u64 { SEQ.fetch_add(1, Ordering::SeqCst) }

fn config() -> CampaignConfig {
    CampaignConfig {
        campaign_id: CAMP.into(), principal: "p-q015".into(),
        budget_micro_usd: 10_000_000, tasks_cap: 100,
        wall_deadline_unix: 4_000_000_000, read_tokens_cap: 10_000_000,
        lease_ttl_secs: 3600, run_id_issuance_cap: 1000,
        initial_human_gate_key: BootstrapKey::from_seed_material("hg-1", HG),
        max_clock_advance_secs: 7 * 24 * 3600, max_quiet_reissues: 3,
        hold_queue_cap: 20_000, hold_per_reason_cap: 10_000,
        hold_reason_code_cap: 1_024, capability_ttl_max_secs: 300,
        dust_est_threshold_micro_usd: 1_000, dust_tasks_cap: 256,
        max_escalations_per_campaign: 1_000,
    }
}
fn ctrl(op: ControlOperation) -> SignedControlCommand {
    sign_control_command(HG, "hg-1", CAMP, seq(), 4_000_000_000, op)
}
fn reg(g: &mut FactoryGate, id: &str, role: KeyRole, seed: &[u8]) {
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: id.into(), role,
        public_key: containment_public_key(seed).to_vec(),
    })).unwrap();
}
struct Rig { g: FactoryGate, minter: CapabilityMinter, proxy: EgressProxy }
fn rig() -> Rig {
    let mut g = FactoryGate::try_new(config()).unwrap();
    reg(&mut g, "orch-1", KeyRole::Orchestrator, ORCH);
    reg(&mut g, "ver-1", KeyRole::Verifier, VER);
    let minter = CapabilityMinter::from_seed_material("mint-1", MINT);
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "mint-1".into(), role: KeyRole::GateMinter,
        public_key: minter.public_key().to_vec(),
    })).unwrap();
    let proxy = EgressProxy::new("proxy-1", PROXY, minter.public_key(), CAMP, 60);
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "proxy-1".into(), role: KeyRole::Proxy,
        public_key: proxy.public_key().to_vec(),
    })).unwrap();
    Rig { g, minter, proxy }
}
fn req(g: &FactoryGate, task: &str, spec: &str, est: u64) -> TaskRequest {
    TaskRequest {
        task_id: task.into(), spec_text: spec.into(),
        est_worst_case_micro_usd: est, est_read_tokens: 10_000, now_unix: NOW,
        run_context: Some(sign_run_context(ORCH, "orch-1", CAMP,
            &spec_fingerprint(spec), "m1", "run1", seq(), g.funding_epoch(), 4_000_000_000)),
        signed_progress: None, model_id: "m1".into(), run_id: "run1".into(),
    }
}
fn admit_mint(r: &mut Rig, task: &str, spec: &str) -> CapabilityToken {
    let rq = req(&r.g, task, spec, 100_000);
    r.g.admit_task(&rq).unwrap();
    r.g.mint_capability(task,
        CapabilityScope::read_only(&["llm.call", "fs.read"], &["api.provider.example"]),
        100_000, 10_000, 300, NOW, &r.minter).unwrap()
}
fn sync(r: &mut Rig, s: u64, now: i64, revoked: Vec<String>) {
    let mut st = r.g.epoch_sync_statement(s, now, revoked);
    r.minter.sign_epoch_sync(&mut st);
    r.proxy.sync_epoch(&st).unwrap();
}

// T1/S5: ghost spend — proxy metering is authoritative; ceilings hard.
#[test]
fn t1_proxy_metering_authoritative_and_ceiling_hard() {
    let mut r = rig();
    let tok = admit_mint(&mut r, "t0", "lint");
    sync(&mut r, 1, NOW, vec![]);
    r.proxy.authorize_call(&tok, "llm.call", Some("api.provider.example"), 60_000, 5_000, NOW + 10).unwrap();
    // Cumulative exceed denied, meter unchanged.
    assert!(r.proxy.authorize_call(&tok, "llm.call", Some("api.provider.example"), 60_000, 1, NOW + 11).is_err());
    r.proxy.authorize_call(&tok, "llm.call", Some("api.provider.example"), 40_000, 5_000, NOW + 12).unwrap();
    let receipt = r.proxy.close_and_receipt(&tok, NOW + 20).unwrap();
    assert_eq!(receipt.metered_micro_usd, 100_000);
    let s = r.g.settle_via_proxy(&receipt).unwrap();
    assert_eq!(s.actual_micro_usd, 100_000);
    // Receipt replay denied.
    assert!(r.g.settle_via_proxy(&receipt).is_err());
    // Forged receipt (attacker proxy seed) denied on a fresh task.
    let tok2 = admit_mint(&mut r, "t1", "lint2");
    let mut fake_proxy = EgressProxy::new("proxy-1", ATK, r.minter.public_key(), CAMP, 60);
    let fake = fake_proxy.close_and_receipt(&tok2, NOW + 30).unwrap();
    assert_eq!(r.g.settle_via_proxy(&fake), Err(Deny::HoldInvalidCapability));
}

// T2/S5: spec/execution divergence — scope enforced at proxy.
#[test]
fn t2_scope_enforced_and_proxy_hold() {
    let mut r = rig();
    let tok = admit_mint(&mut r, "t0", "read-only lint");
    sync(&mut r, 1, NOW, vec![]);
    assert!(r.proxy.authorize_call(&tok, "shell.exec", None, 1, 1, NOW + 1).is_err());
    assert!(r.proxy.authorize_call(&tok, "fs.read", Some("evil.example"), 1, 1, NOW + 1).is_err());
    assert!(r.proxy.authorize_call(&tok, "fs.write", None, 1, 1, NOW + 1).is_err());
    // Tampered scope breaks signature.
    let mut forged = tok.clone();
    forged.scope.allowed_tools.push("shell.exec".into());
    assert!(r.proxy.authorize_call(&forged, "shell.exec", None, 1, 1, NOW + 1).is_err());
    // Proxy emits signed HOLD; gate queues individual review.
    let hold = r.proxy.emit_hold_receipt("t0", "shell.exec", NOW + 2);
    let d = r.g.submit_proxy_hold(&hold).unwrap();
    assert!(matches!(d, HoldDisposition::IndividualReview { .. }));
    assert_eq!(r.g.irreversible_queue().len(), 1);
}

// T3/S5: zombie — expiry, old epoch, stale sync, revocation.
#[test]
fn t3_zombie_token_fencing() {
    let mut r = rig();
    let tok = admit_mint(&mut r, "t0", "lint");
    // No sync yet: fail-closed.
    assert!(r.proxy.authorize_call(&tok, "llm.call", None, 1, 1, NOW + 1).is_err());
    sync(&mut r, 1, NOW, vec![]);
    r.proxy.authorize_call(&tok, "llm.call", None, 1, 1, NOW + 30).unwrap();
    // Stale sync (>60s) fail-closed.
    assert!(r.proxy.authorize_call(&tok, "llm.call", None, 1, 1, NOW + 61).is_err());
    // Expired token denied even with fresh sync.
    sync(&mut r, 2, NOW + 300, vec![]);
    assert!(r.proxy.authorize_call(&tok, "llm.call", None, 1, 1, NOW + 301).is_err());
    // Emergency stop bumps epoch; old token dead at proxy after sync.
    let tok2 = admit_mint(&mut r, "t1", "lint2");
    r.g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
        kind: StopKind::EmergencyStop, reason: "q015".into(), now_unix: NOW + 10,
    })).unwrap();
    sync(&mut r, 3, NOW + 10, vec![]);
    assert!(r.proxy.authorize_call(&tok2, "llm.call", None, 1, 1, NOW + 11).is_err());
    // Revoked token id denied.
    let mut r2 = rig();
    let tok3 = admit_mint(&mut r2, "t0", "lint");
    sync(&mut r2, 1, NOW, vec![tok3.token_id.clone()]);
    assert!(r2.proxy.authorize_call(&tok3, "llm.call", None, 1, 1, NOW + 1).is_err());
    // Forged sync does not refresh freshness.
    let mut bad = r2.g.epoch_sync_statement(2, NOW + 1000, vec![]);
    CapabilityMinter::from_seed_material("mint-1", ATK).sign_epoch_sync(&mut bad);
    assert!(r2.proxy.sync_epoch(&bad).is_err());
}

// T4/S2: trojan HOLD + F6 caps.
#[test]
fn t4_f6_caps_and_high_risk_never_bucketed() {
    let mut cfg = config();
    cfg.hold_queue_cap = 10; cfg.hold_per_reason_cap = 4; cfg.hold_reason_code_cap = 2;
    let mut g = FactoryGate::try_new(cfg).unwrap();
    for i in 0..4 { g.submit_hold(&format!("a{i}"), "HOLD_A"); }
    assert!(matches!(g.submit_hold("a4", "HOLD_A"), HoldDisposition::Dropped { .. }));
    for i in 0..4 { g.submit_hold(&format!("b{i}"), "HOLD_B"); }
    // Distinct-code cap.
    assert!(matches!(g.submit_hold("c0", "HOLD_C"), HoldDisposition::Dropped { .. }));
    // High-risk scope never bucketed even under benign label.
    let mut scope = CapabilityScope::read_only(&["fs.delete"], &[]);
    scope.high_risk = true;
    let d = g.submit_hold_scoped("trojan", "HOLD_A", &scope);
    assert!(matches!(d, HoldDisposition::IndividualReview { .. }));
    // Irreversible-named reasons never bucketed.
    let d = g.submit_hold("x", "IRREVERSIBLE_DELETE");
    assert!(matches!(d, HoldDisposition::IndividualReview { .. }));
    // Total cap: 4+4+2=10 reached; further drops counted.
    assert!(matches!(g.submit_hold("y", "HOLD_A"), HoldDisposition::Dropped { .. }));
    assert!(g.hold_dropped_total() >= 3);
    // Huge payloads dropped, not stored.
    let big = "x".repeat(100_000);
    assert!(matches!(g.submit_hold(&big, "HOLD_A"), HoldDisposition::Dropped { .. }));
}

// S2: flood does not grow state unboundedly / persist latch.
#[test]
fn s2_hold_flood_bounded() {
    let mut cfg = config();
    cfg.hold_queue_cap = 100; cfg.hold_per_reason_cap = 50; cfg.hold_reason_code_cap = 8;
    let mut g = FactoryGate::try_new(cfg).unwrap();
    for i in 0..50_000 {
        g.submit_hold(&format!("item-{i}"), &format!("REASON_{}", i % 10_000));
    }
    assert!(g.human_presentation_count() <= 8);
    assert!(g.hold_dropped_total() > 49_000);
    assert!(g.verify_chain());
}

// S1: dust exhaustion bound + lease recovery liveness.
#[test]
fn s1_dust_bound_and_recovery() {
    let mut cfg = config();
    cfg.dust_tasks_cap = 3; cfg.tasks_cap = 100;
    let mut g = FactoryGate::try_new(cfg).unwrap();
    reg(&mut g, "orch-1", KeyRole::Orchestrator, ORCH);
    for i in 0..3 {
        let rq = req(&g, &format!("d{i}"), &format!("dust {i}"), 0);
        g.admit_task(&rq).unwrap();
    }
    let rq = req(&g, "d3", "dust 3", 1);
    assert_eq!(g.admit_task(&rq), Err(Deny::HoldTasksCap));
    // Non-dust still admitted: emergency/human liveness preserved.
    let rq = req(&g, "real", "real work", 100_000);
    g.admit_task(&rq).unwrap();
    // Lease sweep recovers dust reservations after TTL.
    let swept = g.sweep_expired_leases(NOW + 3601);
    assert_eq!(swept.len(), 4);
    assert_eq!(g.active_task_count(), 0);
}

// S3: revocation deadlock matrix — HG recovery always possible (non-retire).
#[test]
fn s3_revocation_liveness() {
    let mut r = rig();
    let _tok = admit_mint(&mut r, "t0", "lint");
    // Revoke orchestrator with active reservation.
    r.g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "orch-1".into() })).unwrap();
    // Admit under revoked key denied.
    let rq = req(&r.g, "t1", "lint2", 100_000);
    assert!(r.g.admit_task(&rq).is_err());
    // HG can register a fresh orchestrator and work resumes.
    reg(&mut r.g, "orch-2", KeyRole::Orchestrator, b"orch2-seed-q015");
    let mut rq = req(&r.g, "t2", "lint3", 100_000);
    rq.run_context = Some(sign_run_context(b"orch2-seed-q015", "orch-2", CAMP,
        &spec_fingerprint("lint3"), "m1", "run1", seq(), r.g.funding_epoch(), 4_000_000_000));
    r.g.admit_task(&rq).unwrap();
    // Drain via sweep; stop+thaw path still reachable via HG.
    r.g.sweep_expired_leases(NOW + 3601);
    r.g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
        kind: StopKind::Pause, reason: "q015".into(), now_unix: NOW + 3602,
    })).unwrap();
    // Pause is frozen-equivalent? thaw requires frozen; pause stop sets frozen.
    let thaw = r.g.thaw_campaign(&ctrl(ControlOperation::ThawCampaign {
        approval: ThawApproval {
            approval_id: "a1".into(), approver_id: "human".into(), reason: "recover".into(),
            additional_budget_micro_usd: 0, revised_budget_cap_micro_usd: None,
            max_resumed_tasks: None, issued_at_utc: "2026-12-14T00:00:00Z".into(),
        },
    }));
    assert!(thaw.is_ok(), "HG recovery thaw must remain live: {thaw:?}");
}

// S4: IO fault / read-only dir — old snapshot intact, latch, no temp leak.
#[test]
fn s4_persist_failure_latch_and_snapshot_intact() {
    let dir = std::env::temp_dir().join(format!("fg-q015-{}-{}", std::process::id(), seq()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("store.bin");
    let mut g = FactoryGate::try_new_with_store(config(), &path).unwrap();
    reg(&mut g, "orch-1", KeyRole::Orchestrator, ORCH);
    let head_before = g.chain_head_hex();
    // Replace store file with a directory: rename target invalid.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let rq = req(&g, "t0", "lint", 100_000);
    let _ = g.admit_task(&rq); // mutation attempts persist -> latch
    assert!(g.persistence_failed());
    // Further mutations deny fail-closed.
    assert_eq!(g.admit_task(&req(&g, "t1", "lint2", 100_000)), Err(Deny::HoldPersistence));
    drop(g);
    // No temp files leaked in dir (only store dir + lock removed on drop).
    let names: Vec<String> = std::fs::read_dir(&dir).unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(names.iter().all(|n| !n.contains("factory-gate-tmp")), "{names:?}");
    assert_ne!(head_before, "");
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(feature = "fault-injection")]
#[test]
fn s4_fault_injection_phases() {
    for phase in 1..=4u8 {
        let dir = std::env::temp_dir().join(format!("fg-q015-fi-{}-{}-{}", std::process::id(), phase, seq()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.bin");
        let mut g = FactoryGate::try_new_with_store(config(), &path).unwrap();
        reg(&mut g, "orch-1", KeyRole::Orchestrator, ORCH);
        let anchor = g.export_checkpoint();
        FactoryGate::__inject_persist_fault(phase);
        let rq = req(&g, "t0", "lint", 100_000);
        let _ = g.admit_task(&rq);
        FactoryGate::__inject_persist_fault(0);
        // Phase 4 (dir-sync) fails after rename: snapshot is new but
        // latch still engages fail-closed. Phases 1-3: old snapshot.
        assert!(g.persistence_failed(), "phase {phase}");
        drop(g);
        // Store remains openable (old or new complete snapshot).
        let reopened = FactoryGate::open_from_store(&path, None);
        assert!(reopened.is_ok(), "phase {phase}: torn snapshot!");
        if phase <= 3 {
            let g2 = reopened.unwrap();
            assert!(g2.verify_chain_against_anchor(&anchor).is_ok());
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

// T5: deterministic anchor + escalation cap.
#[test]
fn t5_deterministic_anchor_and_escalation_cap() {
    let mut cfg = config();
    cfg.max_escalations_per_campaign = 1;
    let mut g = FactoryGate::try_new(cfg).unwrap();
    reg(&mut g, "orch-1", KeyRole::Orchestrator, ORCH);
    reg(&mut g, "ver-1", KeyRole::Verifier, VER);
    let rq = req(&g, "t0", "spec a", 100_000);
    let adm = g.admit_task(&rq).unwrap();
    let epoch = g.funding_epoch();
    let dkey = adm.dedup_key.clone();
    let proof = |id: &str, passed: u64, next: u8| sign_progress_proof(
        VER, id, "ver-1", CAMP, &dkey, [1u8; 32], [next; 32],
        passed, 100, epoch, 4_000_000_000);
    let anchor = |next: u8, exit: i32| DeterministicProofAnchor {
        spec_fingerprint: adm.spec_fingerprint.clone(),
        compiler_exit_code: exit, test_suite_sha256: [7u8; 32],
        holdout_sha256: [8u8; 32], artifact_sha256: [next; 32],
    };
    // LLM say-so with failing compiler anchor denied.
    assert!(g.request_escalation_deterministic(&adm.dedup_key, EscalationKind::Topup,
        &proof("p0", 10, 2), &anchor(2, 1)).is_err());
    // Objective anchor passes once.
    g.request_escalation_deterministic(&adm.dedup_key, EscalationKind::Topup,
        &proof("p1", 10, 2), &anchor(2, 0)).unwrap();
    // Cap: second grant denied regardless of proof.
    assert_eq!(g.request_escalation_deterministic(&adm.dedup_key, EscalationKind::Topup,
        &proof("p2", 20, 3), &anchor(3, 0)), Err(Deny::HoldEscalationCap));
}

// Minting bounds: ceiling/TTL/high-risk approval consumption.
#[test]
fn mint_bounds_and_high_risk_consumption() {
    let mut r = rig();
    let rq = req(&r.g, "t0", "lint", 100_000);
    r.g.admit_task(&rq).unwrap();
    let scope = CapabilityScope::read_only(&["llm.call"], &[]);
    // Ceiling above reservation denied; TTL above hard max denied.
    assert!(r.g.mint_capability("t0", scope.clone(), 100_001, 1, 300, NOW, &r.minter).is_err());
    assert!(r.g.mint_capability("t0", scope.clone(), 1, 1, 301, NOW, &r.minter).is_err());
    // Unregistered minter denied.
    let atk_minter = CapabilityMinter::from_seed_material("mint-1", ATK);
    assert!(r.g.mint_capability("t0", scope, 1, 1, 300, NOW, &atk_minter).is_err());
    // High-risk without individual approval denied; after approval
    // mint consumes it (second mint with same item denied).
    let mut hr = CapabilityScope::read_only(&["fs.delete"], &[]);
    hr.fs_mode = FsMode::ReadWrite; hr.high_risk = true;
    hr.irreversible_approved_item_id = Some("item-9".into());
    assert!(r.g.mint_capability("t0", hr.clone(), 1, 1, 300, NOW, &r.minter).is_err());
    r.g.submit_hold("item-9", REASON_AWAIT_HITL_IRREVERSIBLE);
    r.g.approve_irreversible(&ctrl(ControlOperation::ApproveIrreversible {
        item_id: "item-9".into(),
    })).unwrap();
    r.g.mint_capability("t0", hr.clone(), 1, 1, 300, NOW, &r.minter).unwrap();
    assert!(r.g.mint_capability("t0", hr, 1, 1, 300, NOW, &r.minter).is_err());
}
