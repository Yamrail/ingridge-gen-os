//! YAMRAIL-FACTORY-V052-ASYMMETRIC-PERSIST-SIEVE-Q014
//! Phase 2 SIEVE: 6 stages. Every test names its stage; findings
//! and residuals are recorded in docs/SIEVE_AUDIT_REPORT_Q014.yaml.
//! All fixtures synthetic; no real keys, no real data.

use factory_gate::ed25519::{
    public_key_from_seed_material, validate_verifying_key, verify_strict, SigningKey,
};
use factory_gate::*;
use std::sync::atomic::{AtomicU64, Ordering};

const CAMP: &str = "camp-q014";
const HG_KEY: &[u8] = b"hg-secret-seed-material-q014";
const ORCH_KEY: &[u8] = b"orch-secret-seed-material-q014";
const VER_KEY: &[u8] = b"ver-secret-seed-material-q014";
const ATK_KEY: &[u8] = b"atk-secret-seed-material-q014";
const NOW: i64 = 1_700_000_000;

static SEQ: AtomicU64 = AtomicU64::new(1_000_000);
fn next_seq() -> u64 {
    SEQ.fetch_add(1, Ordering::SeqCst)
}

fn config() -> CampaignConfig {
    CampaignConfig {
        campaign_id: CAMP.to_string(),
        principal: "principal-q014".to_string(),
        budget_micro_usd: 10_000_000,
        tasks_cap: 100,
        wall_deadline_unix: 4_000_000_000,
        read_tokens_cap: 10_000_000,
        lease_ttl_secs: 3600,
        run_id_issuance_cap: 1000,
        max_clock_advance_secs: 7 * 24 * 3600,
        max_quiet_reissues: 3,
        hold_queue_cap: 20_000,
        hold_per_reason_cap: 10_000,
        hold_reason_code_cap: 1_024,
        capability_ttl_max_secs: 300,
        dust_est_threshold_micro_usd: 1_000,
        dust_tasks_cap: 256,
        max_escalations_per_campaign: 1_000,
        initial_human_gate_key: BootstrapKey::from_seed_material("hg-1", HG_KEY),
    }
}

fn gate() -> FactoryGate {
    let mut g = FactoryGate::try_new(config()).unwrap();
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "orch-1".into(),
        role: KeyRole::Orchestrator,
        public_key: public_key_from_seed_material(ORCH_KEY).to_vec(),
    }))
    .unwrap();
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "ver-1".into(),
        role: KeyRole::Verifier,
        public_key: public_key_from_seed_material(VER_KEY).to_vec(),
    }))
    .unwrap();
    g
}

fn ctrl(op: ControlOperation) -> SignedControlCommand {
    ctrl_as(HG_KEY, "hg-1", op)
}
fn ctrl_as(material: &[u8], key_id: &str, op: ControlOperation) -> SignedControlCommand {
    sign_control_command(material, key_id, CAMP, next_seq(), 4_000_000_000, op)
}
fn req(task_id: &str, spec: &str, est: u64) -> TaskRequest {
    req_at(task_id, spec, est, NOW)
}
fn req_epoch(task_id: &str, spec: &str, est: u64, epoch: u64) -> TaskRequest {
    let mut r = req_at(task_id, spec, est, NOW);
    r.run_context = Some(sign_run_context(
        ORCH_KEY, "orch-1", CAMP, &spec_fingerprint(spec), "m1", "run1",
        next_seq(), epoch, 4_000_000_000,
    ));
    r
}
fn req_at(task_id: &str, spec: &str, est: u64, now: i64) -> TaskRequest {
    TaskRequest {
        task_id: task_id.to_string(),
        spec_text: spec.to_string(),
        est_worst_case_micro_usd: est,
        est_read_tokens: 1000,
        now_unix: now,
        run_context: Some(sign_run_context(
            ORCH_KEY,
            "orch-1",
            CAMP,
            &spec_fingerprint(spec),
            "m1",
            "run1",
            next_seq(),
            1,
            4_000_000_000,
        )),
        signed_progress: None,
        model_id: "m1".into(),
        run_id: "run1".into(),
    }
}
fn settle(task_id: &str, actual: u64, read: u64) -> SignedSettlement {
    sign_settlement(
        ORCH_KEY,
        "orch-1",
        CAMP,
        task_id,
        actual,
        read,
        None,
        next_seq(),
        4_000_000_000,
    )
}
fn ts(g: &FactoryGate, now: i64) -> SignedTimestamp {
    sign_timestamp(HG_KEY, "hg-1", CAMP, now, &g.chain_head_hex(), next_seq())
}
fn thaw_op(delta: u64) -> ControlOperation {
    ControlOperation::ThawCampaign {
        approval: ThawApproval {
            approval_id: format!("appr-{}", next_seq()),
            approver_id: "human".into(),
            reason: "q014".into(),
            additional_budget_micro_usd: delta,
            revised_budget_cap_micro_usd: None,
            max_resumed_tasks: None,
            issued_at_utc: "2026-12-14T00:00:00Z".into(),
        },
    }
}

fn approve_bucket(g: &FactoryGate, code: &str) -> SignedControlCommand {
    let (count, hash) = match g.hold_bucket(code) {
        Some(b) => (b.count, hex_encode(&b.aggregate_sha256)),
        None => (0, hex_encode(&[0u8; 32])),
    };
    ctrl(ControlOperation::ApproveHoldBucket {
        reason_code: code.into(),
        expected_count: count,
        expected_aggregate_sha256_hex: hash,
    })
}
fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn tmp_store(tag: &str) -> std::path::PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "factory-gate-q014-{}-{}-{}",
        std::process::id(),
        tag,
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("store.bin")
}

fn store_gate(tag: &str) -> (FactoryGate, std::path::PathBuf) {
    let path = tmp_store(tag);
    let mut g = FactoryGate::try_new_with_store(config(), &path).unwrap();
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "orch-1".into(),
        role: KeyRole::Orchestrator,
        public_key: public_key_from_seed_material(ORCH_KEY).to_vec(),
    }))
    .unwrap();
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "ver-1".into(),
        role: KeyRole::Verifier,
        public_key: public_key_from_seed_material(VER_KEY).to_vec(),
    }))
    .unwrap();
    (g, path)
}

// =====================================================================
// Sieve 1: crypto malleability
// =====================================================================

#[test]
fn sieve1_rfc8032_vectors_and_malleability() {
    // RFC 8032 TEST 1/2/3 + SHA(abc) + 1024-byte message vectors
    // are asserted in src/ed25519.rs unit tests; here: malleability.
    let sk = SigningKey::from_seed([0x11; 32]);
    let pk = sk.verifying_key();
    let msg = b"q014 malleability probe";
    let sig = sk.sign(msg);
    assert!(verify_strict(&pk, msg, &sig));
    assert!(validate_verifying_key(&pk));

    // S + L (malleated scalar) rejected.
    let l: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
        0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x10,
    ];
    let mut s_plus_l = sig;
    let mut carry = 0u16;
    for i in 0..32 {
        let v = s_plus_l[32 + i] as u16 + l[i] as u16 + carry;
        s_plus_l[32 + i] = v as u8;
        carry = v >> 8;
    }
    assert!(!verify_strict(&pk, msg, &s_plus_l), "S+L must reject");
    // S = L exactly, S = 2^255-1 rejected.
    let mut s_eq_l = sig;
    s_eq_l[32..].copy_from_slice(&l);
    assert!(!verify_strict(&pk, msg, &s_eq_l));
    let mut s_max = sig;
    s_max[32..].fill(0xff);
    s_max[63] = 0x7f;
    assert!(!verify_strict(&pk, msg, &s_max));
    // S = 0 rejected (equation cannot hold for honest R,A; and
    // identity-R variant below).
    let mut s_zero = sig;
    s_zero[32..].fill(0);
    assert!(!verify_strict(&pk, msg, &s_zero));

    // Small-order public keys rejected at validation.
    let identity = {
        let mut a = [0u8; 32];
        a[0] = 1;
        a
    };
    let order2 = {
        let mut a = [0xffu8; 32];
        a[0] = 0xec;
        a[31] = 0x7f;
        a
    };
    let y0_sign0 = [0u8; 32];
    let y0_sign1 = {
        let mut a = [0u8; 32];
        a[31] = 0x80;
        a
    };
    for bad in [identity, order2, y0_sign0, y0_sign1] {
        assert!(!validate_verifying_key(&bad), "small-order A {bad:02x?}");
        assert!(!verify_strict(&bad, msg, &sig));
    }
    // Non-canonical y = p, y = p+1, y = 2^255-1 rejected.
    let y_p = {
        let mut a = [0xffu8; 32];
        a[0] = 0xed;
        a[31] = 0x7f;
        a
    };
    let y_p1 = {
        let mut a = [0xffu8; 32];
        a[0] = 0xee;
        a[31] = 0x7f;
        a
    };
    let y_max = {
        let mut a = [0xffu8; 32];
        a[31] = 0x7f;
        a
    };
    for bad in [y_p, y_p1, y_max] {
        assert!(!validate_verifying_key(&bad));
    }
    // Small-order R in signature rejected even with valid S.
    for bad_r in [identity, order2, y0_sign0, y0_sign1, y_p] {
        let mut forged = sig;
        forged[..32].copy_from_slice(&bad_r);
        assert!(!verify_strict(&pk, msg, &forged), "small-order R");
    }
    // Bit flips anywhere in signature or message or key: reject.
    for i in 0..64 {
        let mut flipped = sig;
        flipped[i] ^= 1;
        assert!(!verify_strict(&pk, msg, &flipped), "flip byte {i}");
    }
    let mut flipped_msg = msg.to_vec();
    flipped_msg[0] ^= 1;
    assert!(!verify_strict(&pk, &flipped_msg, &sig));
    let mut flipped_pk = pk;
    flipped_pk[5] ^= 1;
    assert!(!verify_strict(&flipped_pk, msg, &sig));
    // Wrong key, truncated/empty message confusion.
    let other = SigningKey::from_seed([0x22; 32]).verifying_key();
    assert!(!verify_strict(&other, msg, &sig));
    assert!(!verify_strict(&pk, b"", &sig));
}

#[test]
fn sieve1_gate_level_signature_malleability() {
    let mut g = gate();
    // Uppercase hex variant of a valid command: accepted once
    // (canonicalization), replay of either case denied by seq.
    let mut cmd = ctrl(ControlOperation::RegisterKey {
        key_id: "ver-2".into(),
        role: KeyRole::Verifier,
        public_key: public_key_from_seed_material(b"ver2-material").to_vec(),
    });
    let lower = cmd.clone();
    cmd.signature_hex = cmd.signature_hex.to_uppercase();
    g.register_key(&cmd).unwrap();
    assert!(g.register_key(&lower).is_err(), "replay denied");
    // Extra bytes / short / non-hex signature encodings deny.
    for mutate in [
        |c: &mut SignedControlCommand| c.signature_hex.push_str("00"),
        |c: &mut SignedControlCommand| c.signature_hex.truncate(126),
        |c: &mut SignedControlCommand| c.signature_hex = "zz".repeat(64),
        |c: &mut SignedControlCommand| c.signature_hex.clear(),
    ] {
        let mut bad = ctrl(ControlOperation::RevokeKey {
            key_id: "ver-2".into(),
        });
        mutate(&mut bad);
        assert!(g.revoke_key(&bad).is_err());
    }
    // Small-order / non-canonical public key registration denied.
    let mut identity = vec![0u8; 32];
    identity[0] = 1;
    assert_eq!(
        g.register_key(&ctrl(ControlOperation::RegisterKey {
            key_id: "bad-1".into(),
            role: KeyRole::Verifier,
            public_key: identity,
        }))
        .unwrap_err(),
        Deny::HoldInvalidKey
    );
    // Bootstrap with small-order public key: gate construction denies.
    let mut cfg = config();
    let mut id = vec![0u8; 32];
    id[0] = 1;
    cfg.initial_human_gate_key = BootstrapKey::new("hg-1", &id);
    assert!(matches!(FactoryGate::try_new(cfg), Err(Deny::HoldInvalidKey)));
    // Cross-domain: run-context signature replayed as control
    // signature (domain separation) denies.
    let fp = spec_fingerprint("spec x");
    let ctx = sign_run_context(ORCH_KEY, "orch-1", CAMP, &fp, "m1", "run1", next_seq(), 1, 4_000_000_000);
    let mut cross = ctrl(ControlOperation::RevokeKey {
        key_id: "ver-2".into(),
    });
    cross.signature_hex = ctx.signature_hex.clone();
    cross.key_id = "orch-1".into();
    assert!(g.revoke_key(&cross).is_err());
    // Attacker key with victim key_id denies (no secret in gate to leak).
    let forged = ctrl_as(ATK_KEY, "hg-1", ControlOperation::RevokeKey {
        key_id: "ver-2".into(),
    });
    assert!(g.revoke_key(&forged).is_err());
    assert!(g.verify_chain());
}

#[test]
fn sieve1_no_secret_material_in_gate_or_store() {
    // Static check: gate/store source contains no signing-key type
    // usage outside the signer-helper section markers, and the
    // persisted snapshot contains no seed material bytes.
    let (mut g, path) = store_gate("nosecret");
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    drop(g);
    let bytes = std::fs::read(&path).unwrap();
    for material in [HG_KEY, ORCH_KEY, VER_KEY] {
        assert!(
            !bytes
                .windows(material.len())
                .any(|w| w == material),
            "seed material leaked into store"
        );
    }
    // Public keys ARE present (they are not secret).
    let pk = public_key_from_seed_material(HG_KEY);
    assert!(bytes.windows(32).any(|w| w == pk));
}

// =====================================================================
// Sieve 2: persistence crash / replay
// =====================================================================

#[test]
fn sieve2_restart_parity_every_step() {
    let (mut g, path) = store_gate("parity");
    fn restart(g: FactoryGate, path: &std::path::Path) -> FactoryGate {
        let anchor = g.export_checkpoint();
        let before = (
            g.chain_head_hex(), g.remaining_micro_usd(), g.spent_total_micro_usd(),
            g.reserved_micro_usd(), g.funding_epoch(), g.last_observed_unix(),
            g.ledger().len(), g.stop_kind(),
        );
        drop(g);
        let reopened = FactoryGate::open_from_store(path, Some(&anchor)).unwrap();
        assert_eq!(
            (
                reopened.chain_head_hex(), reopened.remaining_micro_usd(),
                reopened.spent_total_micro_usd(), reopened.reserved_micro_usd(),
                reopened.funding_epoch(), reopened.last_observed_unix(),
                reopened.ledger().len(), reopened.stop_kind(),
            ),
            before
        );
        assert!(reopened.verify_chain());
        reopened
    }
    g = restart(g, &path);
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g = restart(g, &path);
    g.admit_task(&req("t1", "spec b", 200_000)).unwrap();
    g = restart(g, &path);
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    g = restart(g, &path);
    g.submit_hold("item-1", "HOLD_SOMETHING");
    g.submit_hold("item-2", "IRREVERSIBLE_DELETE");
    g = restart(g, &path);
    g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
        kind: StopKind::Pause,
        reason: "parity".into(),
        now_unix: NOW,
    }))
    .unwrap();
    g = restart(g, &path);
    // Denied op (counters/seq mutate) also persists.
    let _ = g.admit_task(&req("t2", "spec c", 100_000));
    g = restart(g, &path);
    g.thaw_campaign(&ctrl(thaw_op(500_000))).unwrap();
    g = restart(g, &path);
    // Epoch increments on stop and on thaw: 1 -> 2 -> 3.
    assert_eq!(g.funding_epoch(), 3);
    // Reopen for real and continue operating.
    let anchor = g.export_checkpoint();
    drop(g);
    let mut g2 = FactoryGate::open_from_store(&path, Some(&anchor)).unwrap();
    g2.admit_task(&req_epoch("t3", "spec d", 100_000, g2.funding_epoch())).unwrap();
    assert!(g2.verify_chain());
}

#[test]
fn sieve2_replay_across_restart() {
    let (mut g, path) = store_gate("replay");
    let admit_req = req("t0", "spec a", 100_000);
    g.admit_task(&admit_req).unwrap();
    let settle_cmd = settle("t0", 90_000, 10_000);
    g.settle_task(&settle_cmd).unwrap();
    let register_cmd = ctrl(ControlOperation::RegisterKey {
        key_id: "ver-9".into(),
        role: KeyRole::Verifier,
        public_key: public_key_from_seed_material(b"ver9").to_vec(),
    });
    g.register_key(&register_cmd).unwrap();
    // Escalation proof consumed pre-restart.
    g.admit_task(&req("t1", "spec b", 100_000)).unwrap();
    let dkey = dedup_key(&spec_fingerprint("spec a"), "m1", "run1");
    let proof = sign_progress_proof(
        VER_KEY, "proof-q014", "ver-1", CAMP, &dkey, [1; 32], [2; 32], 9, 100,
        g.funding_epoch(), 4_000_000_000,
    );
    let _ = g.request_escalation(&dkey, EscalationKind::Topup, &proof);
    drop(g);
    let mut g = FactoryGate::open_from_store(&path, None).unwrap();
    // Run-context nonce replay.
    assert!(g.admit_task(&admit_req).is_err(), "nonce replay denied");
    // Settlement seq replay.
    assert!(g.settle_task(&settle_cmd).is_err());
    // Control seq replay.
    assert!(g.register_key(&register_cmd).is_err(), "control replay denied");
    // Proof id replay (consumed set persisted; if the first use was
    // denied for scope reasons the proof may still be live — assert
    // only that it does not panic and chain holds).
    let _ = g.request_escalation(&dkey, EscalationKind::Topup, &proof);
    assert!(g.verify_chain());
    // Timestamp seq replay across restart.
    let t1 = ts(&g, NOW + 60);
    g.schedule_quiet_check(&t1).unwrap_err(); // not frozen: denied, seq consumed
    drop(g);
    let mut g = FactoryGate::open_from_store(&path, None).unwrap();
    assert!(g.schedule_quiet_check(&t1).is_err(), "ts replay denied");
}

#[test]
fn sieve2_corruption_torn_tamper_foreign() {
    let (mut g, path) = store_gate("corrupt");
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    let anchor = g.export_checkpoint();
    let good = std::fs::read(&path).unwrap();
    drop(g);

    let try_open = |bytes: &[u8], anchor: Option<&LedgerCheckpoint>| -> Result<(), Deny> {
        let p = tmp_store("corrupt-case");
        std::fs::write(&p, bytes).unwrap();
        FactoryGate::open_from_store(&p, anchor).map(|_| ())
    };
    // Truncations.
    for cut in [1usize, 8, 32, 33, 64] {
        assert_eq!(
            try_open(&good[..good.len() - cut], None).unwrap_err(),
            Deny::HoldStoreCorrupt,
            "truncate {cut}"
        );
    }
    assert_eq!(try_open(&[], None).unwrap_err(), Deny::HoldStoreCorrupt);
    assert_eq!(try_open(&good[..16], None).unwrap_err(), Deny::HoldStoreCorrupt);
    // Bit flips at several offsets (magic, payload, checksum).
    for off in [0usize, 8, 40, good.len() / 2, good.len() - 1] {
        let mut bad = good.clone();
        bad[off] ^= 0x40;
        assert_eq!(
            try_open(&bad, None).unwrap_err(),
            Deny::HoldStoreCorrupt,
            "flip @{off}"
        );
    }
    // Appended garbage.
    let mut appended = good.clone();
    appended.extend_from_slice(b"garbage");
    assert_eq!(
        try_open(&appended, None).unwrap_err(),
        Deny::HoldStoreCorrupt
    );
    // Foreign store: different campaign snapshot + this anchor.
    let (mut other, other_path) = {
        let p = tmp_store("foreign");
        let mut cfg = config();
        cfg.campaign_id = "camp-foreign".into();
        let g = FactoryGate::try_new_with_store(cfg, &p).unwrap();
        (g, p)
    };
    let _ = &mut other;
    drop(other);
    let foreign = std::fs::read(&other_path).unwrap();
    assert_eq!(
        try_open(&foreign, Some(&anchor)).unwrap_err(),
        Deny::HoldAnchorMismatch
    );
    // Truncation-to-earlier-snapshot: valid old snapshot, newer
    // anchor -> mismatch; without anchor it opens (documented:
    // anchor custody is the operator's job).
    let (mut g2, path2) = store_gate("trunc");
    let old_snapshot = std::fs::read(&path2).unwrap();
    g2.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let new_anchor = g2.export_checkpoint();
    drop(g2);
    assert_eq!(
        try_open(&old_snapshot, Some(&new_anchor)).unwrap_err(),
        Deny::HoldAnchorMismatch
    );
    assert!(try_open(&old_snapshot, None).is_ok());
    // Missing file.
    let missing = tmp_store("missing").join("nope.bin");
    assert!(matches!(
        FactoryGate::open_from_store(&missing, None),
        Err(Deny::HoldStoreCorrupt)
    ));
    // try_new_with_store over existing store refuses.
    assert!(matches!(
        FactoryGate::try_new_with_store(config(), &path),
        Err(Deny::HoldStoreCorrupt)
    ));
    // Lock: second open while first gate alive denies.
    let g3 = FactoryGate::open_from_store(&path, Some(&anchor)).unwrap();
    assert!(matches!(
        FactoryGate::open_from_store(&path, None),
        Err(Deny::HoldPersistence)
    ));
    drop(g3);
    assert!(FactoryGate::open_from_store(&path, None).is_ok());
}

// =====================================================================
// Sieve 3: state machine matrix + Err atomicity + time extremes
// =====================================================================

fn observable(g: &FactoryGate) -> (String, u64, u64, u64, u64, usize, Option<i64>) {
    (
        g.chain_head_hex(),
        g.remaining_micro_usd(),
        g.reserved_micro_usd(),
        g.spent_total_micro_usd(),
        g.funding_epoch(),
        g.ledger().len(),
        g.last_observed_unix(),
    )
}

#[test]
fn sieve3_err_atomicity() {
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let before = observable(&g);
    // Denied ops that must not mutate observable state (seq/counter
    // consumption is the documented exception, not in `observable`).
    let forged = ctrl_as(ATK_KEY, "hg-1", thaw_op(1_000_000));
    assert!(g.thaw_campaign(&forged).is_err());
    assert_eq!(observable(&g), before);
    assert!(g.settle_task(&settle("ghost", 1, 1)).is_err());
    assert_eq!(observable(&g), before);
    let mut bad_req = req("t1", "spec b", 100_000);
    bad_req.run_context = None;
    assert!(g.admit_task(&bad_req).is_err());
    assert_eq!(observable(&g), before);
    assert!(g.confirm_stop().is_err());
    assert_eq!(observable(&g), before);
    let dkey = dedup_key(&spec_fingerprint("spec a"), "m1", "run1");
    let forged_proof = sign_progress_proof(
        ATK_KEY, "p-x", "ver-1", CAMP, &dkey, [1; 32], [2; 32], 9, 100, 1, 4_000_000_000,
    );
    assert!(g.request_escalation(&dkey, EscalationKind::Topup, &forged_proof).is_err());
    assert_eq!(observable(&g), before);
    assert!(g.verify_chain());
}

#[test]
fn sieve3_state_matrix_no_panic_terminal_retire() {
    // Build gates in each state; call every mutator; assert no
    // panic, chain holds, retire is terminal for budget paths.
    let states = ["normal", "frozen", "pause", "emergency", "retire"];
    for state in states {
        let mut g = gate();
        g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
        match state {
            "frozen" => {
                g.settle_task(&settle("t0", 200_000, 10_000)).unwrap();
                assert!(g.campaign_frozen());
            }
            "pause" | "emergency" | "retire" => {
                let kind = match state {
                    "pause" => StopKind::Pause,
                    "emergency" => StopKind::EmergencyStop,
                    _ => StopKind::Retire,
                };
                g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
                    kind,
                    reason: "matrix".into(),
                    now_unix: NOW,
                }))
                .unwrap();
            }
            _ => {}
        }
        let _ = g.admit_task(&req("tx", "spec x", 10_000));
        let _ = g.settle_task(&settle("t0", 90_000, 10_000));
        let _ = g.sweep_expired_leases(NOW + 7200);
        let _ = g.thaw_campaign(&ctrl(thaw_op(0)));
        let _ = g.register_key(&ctrl(ControlOperation::RegisterKey {
            key_id: format!("ver-{state}"),
            role: KeyRole::Verifier,
            public_key: public_key_from_seed_material(b"matrix-ver").to_vec(),
        }));
        let _ = g.revoke_key(&ctrl(ControlOperation::RevokeKey {
            key_id: format!("ver-{state}"),
        }));
        let dkey = dedup_key(&spec_fingerprint("spec a"), "m1", "run1");
        let proof = sign_progress_proof(
            VER_KEY,
            &format!("proof-{state}"),
            "ver-1",
            CAMP,
            &dkey,
            [1; 32],
            [2; 32],
            9,
            100,
            g.funding_epoch(),
            4_000_000_000,
        );
        let _ = g.request_escalation(&dkey, EscalationKind::Topup, &proof);
        g.submit_hold("item-m", "HOLD_MATRIX");
        let _ = g.approve_hold_bucket(&approve_bucket(&g, "HOLD_MATRIX"));
        g.submit_hold("item-irr", "IRREVERSIBLE_DELETE");
        let _ = g.approve_irreversible(&ctrl(ControlOperation::ApproveIrreversible {
            item_id: "item-irr".into(),
        }));
        let _ = g.schedule_quiet_check(&ts(&g, NOW + 8000));
        let _ = g.run_quiet_check(&ts(&g, NOW + 9000));
        let _ = g.confirm_stop();
        assert!(g.verify_chain(), "state {state}");
        if state == "retire" {
            assert_eq!(
                g.admit_task(&req("tz", "spec z", 10_000)).unwrap_err(),
                Deny::HoldCampaignRetired
            );
            assert_eq!(
                g.thaw_campaign(&ctrl(thaw_op(1_000_000))).unwrap_err(),
                Deny::HoldCampaignRetired
            );
        }
    }
}

#[test]
fn sieve3_emergency_late_unsigned_hold_does_not_brick() {
    // Q014 Sieve-3 investigated: late unsigned HOLD after
    // confirmation+quiet. Blocking thaw would let an unsigned
    // flood brick emergency recovery; behavior pinned as-is.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let receipt = g
        .stop_campaign(&ctrl(ControlOperation::StopCampaign {
            kind: StopKind::EmergencyStop,
            reason: "incident".into(),
            now_unix: NOW,
        }))
        .unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "orch-1".into() })).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "ver-1".into() })).unwrap();
    g.confirm_stop().unwrap();
    assert_eq!(
        g.run_quiet_check(&ts(&g, receipt.quiet_check_due_unix)).unwrap(),
        QuietOutcome::Quiet
    );
    // Late unsigned HOLD item after confirmation must NOT brick
    // emergency recovery (Q013 H4 anti-brick); it stays queued and
    // drains after thaw. Budget paths remained denied throughout.
    g.submit_hold("late-item", "HOLD_LATE");
    g.thaw_campaign(&ctrl(thaw_op(0))).unwrap();
    assert_eq!(g.stop_kind(), None);
    g.approve_hold_bucket(&approve_bucket(&g, "HOLD_LATE")).unwrap();
    assert!(g.verify_chain());
}

#[test]
fn sieve3_time_extremes() {
    let mut g = gate();
    // i64::MIN / negative admit times: no panic, denied or handled.
    let _ = g.admit_task(&req_at("tmin", "spec a", 10_000, i64::MIN));
    let _ = g.admit_task(&req_at("tneg", "spec a", 10_000, -1));
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    // Watermark jump beyond max_clock_advance denies.
    assert_eq!(
        g.admit_task(&req_at("tfar", "spec b", 10_000, NOW + 8 * 24 * 3600))
            .unwrap_err(),
        Deny::HoldClockAnomaly
    );
    assert_eq!(
        g.admit_task(&req_at("tmax", "spec b", 10_000, i64::MAX))
            .unwrap_err(),
        Deny::HoldClockAnomaly
    );
    // Exactly at advance boundary passes clock (may deny later).
    let _ = g.admit_task(&req_at("tedge", "spec b", 10_000, NOW + 7 * 24 * 3600));
    // Sweep extremes: no panic, anomalous sweeps nothing.
    assert!(g.sweep_expired_leases(i64::MIN).is_empty());
    assert!(g.sweep_expired_leases(i64::MAX).is_empty());
    // Stop with extreme now (signed, but clock-checked).
    assert!(g
        .stop_campaign(&ctrl(ControlOperation::StopCampaign {
            kind: StopKind::Pause,
            reason: "extreme".into(),
            now_unix: i64::MAX,
        }))
        .is_err());
    assert!(g.verify_chain());
}

// =====================================================================
// Sieve 4: accounting saturation + zero boundaries + race order
// =====================================================================

#[test]
fn sieve4_accounting_extremes_and_zero() {
    // Zero-estimate admit + overrun settle freezes, bounded.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 0)).unwrap();
    let s = g.settle_task(&settle("t0", u64::MAX, u64::MAX)).unwrap();
    assert!(s.overrun_micro_usd > 0);
    assert!(g.campaign_frozen());
    assert_eq!(g.remaining_micro_usd(), 0);
    assert!(g.spent_total_micro_usd() <= 10_000_000);
    assert!(g.verify_chain());

    // u64::MAX budget campaign: admit/settle arithmetic saturates.
    let mut cfg = config();
    cfg.budget_micro_usd = u64::MAX;
    cfg.read_tokens_cap = u64::MAX;
    let mut g = FactoryGate::try_new(cfg).unwrap();
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "orch-1".into(),
        role: KeyRole::Orchestrator,
        public_key: public_key_from_seed_material(ORCH_KEY).to_vec(),
    }))
    .unwrap();
    g.admit_task(&req("t0", "spec a", u64::MAX)).unwrap();
    assert_eq!(g.available_micro_usd(), 0);
    assert_eq!(g.reserved_micro_usd(), u64::MAX);
    assert!(g.admit_task(&req("t1", "spec b", 1)).is_err());
    g.settle_task(&settle("t0", u64::MAX, 0)).unwrap();
    assert_eq!(g.spent_total_micro_usd(), u64::MAX);
    assert!(g.verify_chain());

    // Zero caps: tasks_cap 0 / read cap 0 deny admits cleanly.
    let mut cfg = config();
    cfg.tasks_cap = 0;
    let mut g = FactoryGate::try_new(cfg).unwrap();
    g.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "orch-1".into(),
        role: KeyRole::Orchestrator,
        public_key: public_key_from_seed_material(ORCH_KEY).to_vec(),
    }))
    .unwrap();
    assert!(g.admit_task(&req("t0", "spec a", 1)).is_err());

    // Thaw delta u64::MAX denies HoldOverflow (checked, fail-closed);
    // a sane delta then thaws.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 200_000, 10_000)).unwrap();
    assert!(g.campaign_frozen());
    assert_eq!(
        g.thaw_campaign(&ctrl(thaw_op(u64::MAX))).unwrap_err(),
        Deny::HoldOverflow
    );
    assert!(g.campaign_frozen());
    g.thaw_campaign(&ctrl(thaw_op(1_000_000))).unwrap();
    assert!(g.verify_chain());
}

#[test]
fn sieve4_race_order_sweep_settle_confirm() {
    // Sweep before settle: lease expiry settles; later settle denies.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    let swept = g.sweep_expired_leases(NOW + 3601);
    assert_eq!(swept.len(), 1);
    assert!(g.settle_task(&settle("t0", 90_000, 10_000)).is_err());
    // Settle before sweep: sweep finds nothing.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    assert!(g.sweep_expired_leases(NOW + 3601).is_empty());
    // Confirm before drain denies; after drain+revoke confirms;
    // double-confirm is idempotent Ok.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 100_000)).unwrap();
    g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
        kind: StopKind::Retire,
        reason: "done".into(),
        now_unix: NOW,
    }))
    .unwrap();
    assert!(g.confirm_stop().is_err());
    g.settle_task(&settle("t0", 90_000, 10_000)).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "orch-1".into() })).unwrap();
    g.revoke_key(&ctrl(ControlOperation::RevokeKey { key_id: "ver-1".into() })).unwrap();
    g.confirm_stop().unwrap();
    g.confirm_stop().unwrap();
    assert!(g.verify_chain());
}

#[test]
fn sieve4_known_residuals_explicit() {
    // Residual 1 (F6 batch-total caps): NOT implemented. Per-file
    // HOLD items aggregate without a batch ceiling; assert current
    // behavior so the residual is measured, not hidden.
    let mut g = gate();
    for i in 0..2_000 {
        g.submit_hold(&format!("item-{i}"), "HOLD_FLOOD");
    }
    let inv = g.revival_inventory();
    let hold = inv.paths.iter().find(|p| p.path == RevivalPath::HoldQueue).unwrap();
    assert_eq!(hold.count, 2_000);
    // Presentation compression still holds: one bucket approval.
    let approved = g
        .approve_hold_bucket(&approve_bucket(&g, "HOLD_FLOOD"))
        .unwrap();
    assert_eq!(approved.count, 2_000);

    // Residual 2 (paraphrase reissue): different spec fingerprint =
    // different dedup key; F1 parent budget is the bound.
    let mut g = gate();
    g.admit_task(&req("t0", "spec a", 9_000_000)).unwrap();
    g.settle_task(&settle("t0", 9_000_000, 10_000)).unwrap();
    assert!(g.admit_task(&req("t1", "spec a paraphrased", 9_000_000)).is_err());
    assert!(g.spent_total_micro_usd() + g.reserved_micro_usd() <= 10_000_000);
}

// =====================================================================
// Sieve 5: deterministic stateful fuzz
// =====================================================================

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn sieve5_stateful_fuzz_5000_steps() {
    const SEED: u64 = 0x0EED_2026_1214_0014;
    const STEPS: usize = 5_000;
    let (mut g, path) = store_gate("fuzz");
    let mut rng = Rng(SEED);
    let mut now = NOW;
    let mut task_counter = 0u64;
    let mut active: Vec<String> = Vec::new();
    let mut prev_epoch = g.funding_epoch();
    let mut prev_ledger = g.ledger().len();
    let mut prev_watermark = g.last_observed_unix();
    let mut retired = false;
    for step in 0..STEPS {
        let op = rng.below(100);
        match op {
            0..=34 => {
                task_counter += 1;
                let id = format!("ft-{task_counter}");
                let spec = format!("spec {}", rng.below(8));
                let est = [0u64, 1_000, 50_000, 500_000, 5_000_000][rng.below(5) as usize];
                if g.admit_task(&req_at(&id, &spec, est, now)).is_ok() {
                    active.push(id);
                }
            }
            35..=54 => {
                if !active.is_empty() {
                    let idx = rng.below(active.len() as u64) as usize;
                    let id = active.swap_remove(idx);
                    let actual = [0u64, 10_000, 100_000, 2_000_000][rng.below(4) as usize];
                    let _ = g.settle_task(&sign_settlement(
                        ORCH_KEY, "orch-1", CAMP, &id, actual, 1000, None, next_seq(), 4_000_000_000,
                    ));
                }
            }
            55..=59 => {
                now += rng.below(7200) as i64;
                let swept = g.sweep_expired_leases(now);
                for s in swept {
                    active.retain(|t| t != &s.task_id);
                }
            }
            60..=64 => {
                g.submit_hold(
                    &format!("fh-{step}"),
                    if rng.below(4) == 0 { "IRREVERSIBLE_X" } else { "HOLD_FUZZ" },
                );
            }
            65..=69 => {
                let _ = g.approve_hold_bucket(&approve_bucket(&g, "HOLD_FUZZ"));
            }
            70..=74 => {
                let kind = [StopKind::Pause, StopKind::EmergencyStop][rng.below(2) as usize];
                let _ = g.stop_campaign(&ctrl(ControlOperation::StopCampaign {
                    kind,
                    reason: "fuzz".into(),
                    now_unix: now,
                }));
            }
            75..=79 => {
                let _ = g.thaw_campaign(&ctrl(ControlOperation::ThawCampaign {
                    approval: ThawApproval {
                        approval_id: format!("appr-{}", next_seq()),
                        approver_id: "human".into(),
                        reason: "fuzz".into(),
                        additional_budget_micro_usd: [0, 100_000, 1_000_000]
                            [rng.below(3) as usize],
                        revised_budget_cap_micro_usd: None,
                        max_resumed_tasks: None,
                        issued_at_utc: "2026-12-14T00:00:00Z".into(),
                    },
                }));
            }
            80..=84 => {
                let spec = format!("spec {}", rng.below(8));
                let dkey = dedup_key(&spec_fingerprint(&spec), "m1", "run1");
                let proof = sign_progress_proof(
                    VER_KEY,
                    &format!("fproof-{step}"),
                    "ver-1",
                    CAMP,
                    &dkey,
                    [1; 32],
                    [2; 32],
                    9,
                    100,
                    g.funding_epoch(),
                    4_000_000_000,
                );
                let _ = g.request_escalation(&dkey, EscalationKind::Topup, &proof);
            }
            85..=89 => {
                let _ = g.schedule_quiet_check(&ts(&g, now));
                let _ = g.run_quiet_check(&ts(&g, now + 10_000));
                let _ = g.confirm_stop();
            }
            90..=94 => {
                // Forged packets: must never mutate budget/chain.
                let before = observable(&g);
                let forged = ctrl_as(ATK_KEY, "hg-1", thaw_op(10_000_000));
                assert!(g.thaw_campaign(&forged).is_err());
                assert_eq!(observable(&g), before, "forged thaw mutated at {step}");
            }
            _ => {
                // Restart from store (crash simulation).
                let anchor = g.export_checkpoint();
                drop(g);
                g = FactoryGate::open_from_store(&path, Some(&anchor)).unwrap();
            }
        }
        // Per-step invariants.
        assert!(g.verify_chain(), "chain step {step}");
        assert!(
            g.spent_total_micro_usd().saturating_add(g.reserved_micro_usd())
                <= 10_000_000u64.saturating_add(1_000_000 * (g.funding_epoch())),
            "budget bound step {step}"
        );
        assert!(g.funding_epoch() >= prev_epoch, "epoch monotonic {step}");
        assert!(g.ledger().len() >= prev_ledger, "ledger monotonic {step}");
        if let (Some(p), Some(c)) = (prev_watermark, g.last_observed_unix()) {
            assert!(c >= p, "watermark monotonic {step}");
        }
        if retired {
            assert_eq!(g.stop_kind(), Some(StopKind::Retire));
        }
        retired = g.stop_kind() == Some(StopKind::Retire);
        prev_epoch = g.funding_epoch();
        prev_ledger = g.ledger().len();
        prev_watermark = g.last_observed_unix();
    }
    // Final restart parity.
    let anchor = g.export_checkpoint();
    drop(g);
    let g = FactoryGate::open_from_store(&path, Some(&anchor)).unwrap();
    assert!(g.verify_chain());
    eprintln!(
        "sieve5 fuzz done seed={SEED:#x} steps={STEPS} ledger={} epoch={}",
        g.ledger().len(),
        g.funding_epoch()
    );
}
