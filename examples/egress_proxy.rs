//! Q015 Egress/Execution Proxy boundary demo (separate binary).
//! Production: separate process/host holding provider API keys;
//! Orchestrator holds none and can only present capability tokens.
//! This demo wires gate -> minter -> proxy -> authoritative receipt
//! in one process to prove the boundary types; isolation is deployment.
use factory_gate::containment::*;
use factory_gate::*;

fn main() {
    let hg = b"hg-seed-demo";
    let orch = b"orch-seed-demo";
    let mint_seed = b"mint-seed-demo";
    let proxy_seed = b"proxy-seed-demo";
    let camp = "camp-proxy-demo";
    let mut gate = FactoryGate::try_new(CampaignConfig {
        campaign_id: camp.into(),
        principal: "demo".into(),
        budget_micro_usd: 1_000_000,
        tasks_cap: 10,
        wall_deadline_unix: 4_000_000_000,
        read_tokens_cap: 1_000_000,
        lease_ttl_secs: 3600,
        run_id_issuance_cap: 10,
        initial_human_gate_key: BootstrapKey::from_seed_material("hg-1", hg),
        max_clock_advance_secs: 7 * 24 * 3600,
        max_quiet_reissues: 3,
        hold_queue_cap: 20_000,
        hold_per_reason_cap: 10_000,
        hold_reason_code_cap: 1_024,
        capability_ttl_max_secs: 300,
        dust_est_threshold_micro_usd: 1_000,
        dust_tasks_cap: 256,
        max_escalations_per_campaign: 1_000,
    })
    .unwrap();
    let mut seq = 0u64;
    let mut ctrl = |op: ControlOperation| {
        seq += 1;
        sign_control_command(hg, "hg-1", camp, seq, 4_000_000_000, op)
    };
    gate.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "orch-1".into(),
        role: KeyRole::Orchestrator,
        public_key: containment_public_key(orch).to_vec(),
    }))
    .unwrap();
    let minter = CapabilityMinter::from_seed_material("mint-1", mint_seed);
    gate.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "mint-1".into(),
        role: KeyRole::GateMinter,
        public_key: minter.public_key().to_vec(),
    }))
    .unwrap();
    let mut proxy = EgressProxy::new("proxy-1", proxy_seed, minter.public_key(), camp, 60);
    gate.register_key(&ctrl(ControlOperation::RegisterKey {
        key_id: "proxy-1".into(),
        role: KeyRole::Proxy,
        public_key: proxy.public_key().to_vec(),
    }))
    .unwrap();
    let now = 1_700_000_000i64;
    let spec = "read-only lint";
    gate.admit_task(&TaskRequest {
        task_id: "t0".into(),
        spec_text: spec.into(),
        est_worst_case_micro_usd: 100_000,
        est_read_tokens: 10_000,
        now_unix: now,
        run_context: Some(sign_run_context(
            orch, "orch-1", camp, &spec_fingerprint(spec), "m1", "run1", 1, 1, 4_000_000_000,
        )),
        signed_progress: None,
        model_id: "m1".into(),
        run_id: "run1".into(),
    })
    .unwrap();
    let tok = gate
        .mint_capability(
            "t0",
            CapabilityScope::read_only(&["llm.call"], &["api.provider.example"]),
            100_000,
            10_000,
            300,
            now,
            &minter,
        )
        .unwrap();
    let mut sync = gate.epoch_sync_statement(1, now, vec![]);
    minter.sign_epoch_sync(&mut sync);
    proxy.sync_epoch(&sync).unwrap();
    let call = proxy
        .authorize_call(&tok, "llm.call", Some("api.provider.example"), 42_000, 5_000, now + 10)
        .unwrap();
    println!("metered cumulative={} remaining={}", call.cumulative_micro_usd, call.remaining_micro_usd);
    let receipt = proxy.close_and_receipt(&tok, now + 20).unwrap();
    let settled = gate.settle_via_proxy(&receipt).unwrap();
    println!("settled actual={} remaining={}", settled.actual_micro_usd, settled.remaining_micro_usd);
}
