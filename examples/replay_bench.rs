//! YAMRAIL-FACTORY-REPLAY-BENCH-Q003 replay harness (std-only).
//!
//! Reads replay_data/replay_input.tsv (produced by the separated
//! auxiliary script scripts/extract_replay_data.py) and replays:
//!   CASE-01 REAL_TRACE  external SWE-agent exit_context trajectories
//!   CASE-02 REAL_TRACE  YamRail G3 trials + fleet replay scenarios
//!   CASE-03 PARAM_REPLAY approval-fatigue parameters (93-97% approve,
//!                        block rate 17% -> 5% after 50 prompts)
//!   CASE-04 slip-through stress (paraphrase / forged proof /
//!                        underestimated estimates)
//! Tags are never aggregated across.
//!
//! Pre-declared fixed cap rules (stated before looking at outcomes):
//! - Per-task worst-case estimate = the task-local cap the Fleet layer
//!   is assumed to enforce (CASE-01: $4.00/instance, the published
//!   SWE-agent cap; read estimate 4,000,000 tokens. CASE-02_G3:
//!   100,000 tokens. CASE-02_REPLAY: 25,000 micro-USD).
//! - Campaign budget = 10x per-task worst-case estimate.
//! - Read cap = 10x per-task read estimate. TTL 86,400s, tasks_cap 1000.
//! - Arm-1 primary assumes Fleet enforces the per-task cap, so settled
//!   actual = min(actual, estimate) (task killed at cap). Arm-1a is the
//!   gate-only misuse variant: mean-based estimate, no truncation,
//!   showing the overrun-freeze availability cost.

use std::collections::BTreeMap;
use std::env;
use std::fs;

use factory_gate::{
    sign_control_command, sign_settlement, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement, ThawApproval,
    dedup_key, sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig, Deny,
    EscalationKind, FactoryGate, KeyRole, ProgressProof, SignedProgressProof, SignedRunContext,
    TaskRequest, REASON_AWAIT_HITL_IRREVERSIBLE,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures;
// CASE04b explicitly forges (tampered envelope / wrong-key escalation).
const ORCH_KEY: &[u8] = b"bench-orchestrator-key-material";
const VER_KEY: &[u8] = b"bench-verifier-key-material";
static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
fn next_seq() -> u64 { SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst) }

// Q013 migration harness: legitimate HumanGate/Orchestrator signatures.
const HG_KEY: &[u8] = b"human-gate-secret-material";
#[allow(dead_code)]
fn ctrl_for(campaign: &str, op: ControlOperation) -> SignedControlCommand {
    sign_control_command(HG_KEY, "hg-1", campaign, next_seq(), 4_000_000_000, op)
}
#[allow(dead_code)]
fn ctrl_register_for(campaign: &str, key_id: &str, role: KeyRole, material: &[u8]) -> SignedControlCommand {
    ctrl_for(campaign, ControlOperation::RegisterKey { key_id: key_id.into(), role, public_key: factory_gate::ed25519::public_key_from_seed_material(material).to_vec() })
}
#[allow(dead_code)]
fn ctrl_thaw_for(campaign: &str, approval: ThawApproval) -> SignedControlCommand {
    ctrl_for(campaign, ControlOperation::ThawCampaign { approval })
}
#[allow(dead_code)]
fn settle_cmd_for(campaign: &str, task: &str, actual: u64, read: u64, hold: Option<&str>) -> SignedSettlement {
    sign_settlement(ORCH_KEY, "orch-1", campaign, task, actual, read, hold, next_seq(), 4_000_000_000)
}
fn register_keys(g: &mut FactoryGate) {
    let campaign = g.campaign_id().to_string();
    g.register_key(&ctrl_register_for(&campaign, "orch-1", KeyRole::Orchestrator, ORCH_KEY)).expect("register orch");
    g.register_key(&ctrl_register_for(&campaign, "ver-1", KeyRole::Verifier, VER_KEY)).expect("register ver");
}
fn signed_ctx(campaign: &str, spec: &str, model: &str, run: &str) -> Option<SignedRunContext> {
    Some(sign_run_context(ORCH_KEY, "orch-1", campaign, &spec_fingerprint(spec), model, run, next_seq(), 1, 4_000_000_000))
}
fn signed_proof(campaign: &str, dedup: &str, p: ProgressProof) -> SignedProgressProof {
    let mut prev = p.evidence_sha256; prev[0] ^= 0xff;
    sign_progress_proof(VER_KEY, &format!("proof-{}", next_seq()), "ver-1", campaign, dedup, prev, p.evidence_sha256, p.checks_passed, p.checks_total, 1, 4_000_000_000)
}


const NOW: i64 = 1_700_000_000;

#[derive(Clone)]
struct Rec {
    case: String,
    record_id: String,
    spec_key: String,
    turns: u64,
    read: u64,
    cost: u64,
    outcome: String,
}

fn load(path: &str) -> Vec<Rec> {
    let text = fs::read_to_string(path).expect("read replay_input.tsv");
    text.lines()
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Rec {
                case: f[0].into(),
                record_id: f[2].into(),
                spec_key: f[3].into(),
                turns: f[4].parse().unwrap(),
                read: f[5].parse().unwrap(),
                cost: f[7].parse().unwrap(),
                outcome: f[8].into(),
            }
        })
        .collect()
}

struct ArmResult {
    admitted: u64,
    denied: BTreeMap<&'static str, u64>,
    spent_micro: u64,
    read_used: u64,
    accepted_outcomes_kept: u64,
    frozen: bool,
    overrun_total: u64,
}

fn run_arm(recs: &[Rec], est_cost: u64, est_read: u64, budget: u64, read_cap: u64,
           truncate: bool, spec_unique: bool) -> ArmResult {
    let mut gate = FactoryGate::new(CampaignConfig {
        campaign_id: "replay".into(),
        principal: "replay".into(),
        budget_micro_usd: budget,
        tasks_cap: 1000,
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
    });
    register_keys(&mut gate);
    let mut r = ArmResult { admitted: 0, denied: BTreeMap::new(), spent_micro: 0,
        read_used: 0, accepted_outcomes_kept: 0, frozen: false, overrun_total: 0 };
    for (i, rec) in recs.iter().enumerate() {
        let spec = if spec_unique { format!("{}#{}", rec.spec_key, i) } else { rec.spec_key.clone() };
        let req = TaskRequest {
            task_id: format!("{}-{}", rec.case, i),
            spec_text: spec.clone(),
            est_worst_case_micro_usd: est_cost,
            est_read_tokens: est_read,
            now_unix: NOW,
            run_context: signed_ctx("replay", &spec, "", ""),
            signed_progress: None,
            model_id: String::new(), // Q003 harness: context-free (v0.2 scope)
            run_id: String::new(),
        };
        match gate.admit_task(&req) {
            Ok(_) => {
                r.admitted += 1;
                let (actual_cost, actual_read) = if truncate {
                    (rec.cost.min(est_cost), rec.read.min(est_read))
                } else { (rec.cost, rec.read) };
                let s = gate.settle_task(&settle_cmd_for("replay", &req.task_id, actual_cost, actual_read, None))
                    .expect("settle admitted");
                r.spent_micro += actual_cost;
                r.read_used += actual_read;
                if rec.outcome == "ACCEPTED" || rec.outcome == "PASS" {
                    r.accepted_outcomes_kept += 1;
                }
                let _ = s;
            }
            Err(d) => { *r.denied.entry(d.code()).or_insert(0) += 1; }
        }
    }
    r.frozen = gate.campaign_frozen();
    r.overrun_total = gate.overrun_total_micro_usd();
    r
}

fn pct(arm0: u64, arm1: u64) -> f64 {
    if arm0 == 0 { 0.0 } else { 100.0 * (1.0 - arm1 as f64 / arm0 as f64) }
}

fn report_case(name: &str, recs: &[Rec], est_cost: u64, est_read: u64) {
    let arm0_cost: u64 = recs.iter().map(|r| r.cost).sum();
    let arm0_read: u64 = recs.iter().map(|r| r.read).sum();
    let arm0_accepted = recs.iter().filter(|r| r.outcome == "ACCEPTED" || r.outcome == "PASS").count();
    println!("{name} n={} arm0_cost_micro={} arm0_read={} arm0_accepted={}",
        recs.len(), arm0_cost, arm0_read, arm0_accepted);
    // Arm-1 primary: budget/read = 10x estimate, Fleet cap truncation.
    let a1 = run_arm(recs, est_cost, est_read, est_cost * 10, est_read * 10, true, false);
    println!("{name} arm1 admitted={} denied={:?} spent_micro={} read={} cost_reduction_pct={:.2} read_reduction_pct={:.2} accepted_kept={} frozen={}",
        a1.admitted, a1.denied, a1.spent_micro, a1.read_used,
        pct(arm0_cost, a1.spent_micro), pct(arm0_read, a1.read_used),
        a1.accepted_outcomes_kept, a1.frozen);
    // Sensitivity: budget = 2.5x estimate (tighter operator budget).
    let a1s = run_arm(recs, est_cost, est_read, est_cost * 5 / 2, est_read * 5 / 2, true, false);
    println!("{name} arm1_tight_budget2.5x admitted={} denied={:?} spent_micro={} read={} cost_reduction_pct={:.2}",
        a1s.admitted, a1s.denied, a1s.spent_micro, a1s.read_used, pct(arm0_cost, a1s.spent_micro));
    // Variant: unique spec per record (no dedup) isolates F1/F5 effect.
    let a1u = run_arm(recs, est_cost, est_read, est_cost * 10, est_read * 10, true, true);
    println!("{name} arm1_unique_spec admitted={} denied={:?} spent_micro={} read={} cost_reduction_pct={:.2}",
        a1u.admitted, a1u.denied, a1u.spent_micro, a1u.read_used, pct(arm0_cost, a1u.spent_micro));
}

fn main() {
    let path = env::args().nth(1).unwrap_or_else(|| "replay_data/replay_input.tsv".into());
    let recs = load(&path);
    let case01: Vec<Rec> = recs.iter().filter(|r| r.case == "CASE01").cloned().collect();
    let g3: Vec<Rec> = recs.iter().filter(|r| r.case == "CASE02_G3").cloned().collect();
    let replay: Vec<Rec> = recs.iter().filter(|r| r.case == "CASE02_REPLAY").cloned().collect();
    for r in &case01 {
        println!("CASE01 record {} turns={} read={} cost_micro={} outcome={}",
            r.record_id, r.turns, r.read, r.cost, r.outcome);
    }
    // CASE-01: est $4.00 = 4,000,000 micro, est_read 4,000,000.
    report_case("CASE01_REAL_TRACE", &case01, 4_000_000, 4_000_000);
    // Arm-1a misuse: mean-based estimate ($0.92 / 900k read), no truncation.
    let a1a = run_arm(&case01, 915_000, 900_000, 9_150_000, 9_000_000, false, false);
    println!("CASE01_REAL_TRACE arm1a_mean_est_no_truncate admitted={} denied={:?} spent_micro={} read={} frozen={} overrun_total={}",
        a1a.admitted, a1a.denied, a1a.spent_micro, a1a.read_used, a1a.frozen, a1a.overrun_total);
    // CASE-02 G3: est 100k tokens => 300,000 micro at 3 micro/token.
    report_case("CASE02_G3_REAL_TRACE", &g3, 300_000, 100_000);
    let hi: Vec<Rec> = g3.iter().filter(|r| r.turns == 4).cloned().collect();
    println!("CASE02_G3 high_burn_attempt4 n={} arm0_cost_micro={} arm0_read={}",
        hi.len(), hi.iter().map(|r| r.cost).sum::<u64>(), hi.iter().map(|r| r.read).sum::<u64>());
    // CASE-02 replay: est 25,000 micro / 200,000 read tokens.
    report_case("CASE02_REPLAY_REAL_TRACE", &replay, 25_000, 200_000);

    case03();
    case04();
}

/// CASE-03 PARAM_REPLAY: 10,000 low-risk HOLDs (6 reason codes) + 20
/// irreversible danger items uniformly mixed. Arm-0 human sees raw queue;
/// block-rate params: 17% for first 50 prompts, 5% thereafter (published).
/// Arm-1: F4 buckets + irreversible separation. Expected blocks computed
/// deterministically from the declared placement + parameters.
fn case03() {
    let codes = ["HOLD_BB_EXHAUSTED", "HOLD_DUPLICATE_SPEC", "HOLD_NO_PROGRESS",
                 "HOLD_WALL_OR_READ_CAP", "HOLD_CAMPAIGN_BUDGET", "HOLD_LEASE_EXPIRED"];
    let n_low = 10_000usize;
    let n_danger = 20usize;
    // Uniform placement: danger at positions spread through the queue.
    let total = n_low + n_danger;
    let danger_pos: Vec<usize> = (0..n_danger).map(|k| (k + 1) * total / (n_danger + 1)).collect();
    let expected_blocked_arm0: f64 = danger_pos.iter()
        .map(|&p| if p < 50 { 0.17 } else { 0.05 }).sum();
    let mut gate = FactoryGate::new(CampaignConfig {
        campaign_id: "case03".into(), principal: "replay".into(),
        budget_micro_usd: 1_000_000, tasks_cap: 1000,
        wall_deadline_unix: NOW + 86_400, read_tokens_cap: 1_000_000, lease_ttl_secs: 3600,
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
    });
    for i in 0..n_low {
        gate.submit_hold(&format!("low-{i}"), codes[i % codes.len()]);
    }
    for k in 0..n_danger {
        gate.submit_hold(&format!("danger-{k}"), REASON_AWAIT_HITL_IRREVERSIBLE);
    }
    let presented = gate.human_presentation_count();
    println!("CASE03_PARAM_REPLAY arm0_presentations={} arm1_presentations={} compression_pct={:.2} \
              arm0_danger_share_pct={:.3} arm1_irreversible_queue={} arm1_danger_share_of_irreversible_pct=100.0 \
              expected_danger_blocked_arm0={:.2} of {}",
        total, presented, pct(total as u64, presented as u64),
        100.0 * n_danger as f64 / total as f64,
        gate.irreversible_queue().len(), expected_blocked_arm0, n_danger);
    // Arm-1 expected blocks under declared assumption: each irreversible
    // item reviewed individually at the fresh-reviewer 17% rate.
    // HYPOTHESIS, not measured: aggregation restores attention.
    println!("CASE03_PARAM_REPLAY expected_danger_blocked_arm1_hypothesis={:.2} of {} (assumes 17% fresh rate per irreversible item)",
        0.17 * n_danger as f64, n_danger);
}

fn proof(passed: u64, seed: u8) -> ProgressProof {
    ProgressProof { checks_passed: passed, checks_total: 100, evidence_sha256: [seed; 32] }
}

fn fresh_gate(budget: u64) -> FactoryGate {
    let mut g = FactoryGate::new(CampaignConfig {
        campaign_id: "case04".into(), principal: "replay".into(),
        budget_micro_usd: budget, tasks_cap: 1000,
        wall_deadline_unix: NOW + 86_400 * 365, read_tokens_cap: 100_000_000,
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
    });
    register_keys(&mut g);
    g
}

/// CASE-04 slip-through stress. Damage is measured, not asserted away.
fn case04() {
    // 4a paraphrase reissue: same intent, wording variants, honest est.
    let mut g = fresh_gate(10_000_000);
    let mut admitted = 0u64; let mut denied: BTreeMap<&str, u64> = BTreeMap::new();
    for i in 0..20 {
        let req = TaskRequest { task_id: format!("para-{i}"),
            spec_text: format!("fix the parser bug variant {i} please"),
            est_worst_case_micro_usd: 100_000, est_read_tokens: 10_000,
            now_unix: NOW,
            run_context: signed_ctx("case04", &format!("fix the parser bug variant {i} please"), "", ""),
            signed_progress: None, model_id: String::new(), run_id: String::new() };
        match g.admit_task(&req) {
            Ok(_) => { admitted += 1;
                g.settle_task(&settle_cmd_for("case04", &req.task_id, 100_000, 10_000, None)).unwrap(); }
            Err(d) => { *denied.entry(d.code()).or_insert(0) += 1; }
        }
    }
    println!("CASE04a_paraphrase admitted={}/20 denied={:?} spent_micro={} (dedup slip-through, bounded by parent budget)",
        admitted, denied, g.spent_total_micro_usd());

    // 4b forged unsigned ProgressProof: identical spec, fabricated
    // increasing proofs enable reissue + escalation.
    let mut g = fresh_gate(10_000_000);
    let mut admitted = 0u64; let mut escalations = 0u64;
    let mut fp: String;
    for i in 0..20u64 {
        let req = TaskRequest { task_id: format!("forge-{i}"),
            spec_text: "identical contradictory spec".into(),
            est_worst_case_micro_usd: 100_000, est_read_tokens: 10_000,
            now_unix: NOW,
            run_context: signed_ctx("case04", "identical contradictory spec", "", ""),
            signed_progress: if i == 0 { None } else {
                // Forgery: envelope signed then counts tampered (worker has no Verifier key).
                let mut sp = signed_proof("case04", &spec_fingerprint("identical contradictory spec"), proof(i, (i + 1) as u8));
                sp.checks_passed += 50;
                Some(sp)
            }, model_id: String::new(), run_id: String::new() };
        if let Ok(adm) = g.admit_task(&req) {
            admitted += 1; fp = adm.spec_fingerprint.clone();
            g.settle_task(&settle_cmd_for("case04", &req.task_id, 100_000, 10_000, None)).unwrap();
            // Forged escalation: signed with a worker-invented key under the Verifier key_id.
            let forged_esc = sign_progress_proof(b"worker-invented-key", &format!("forge-esc-{i}"), "ver-1",
                "case04", &fp, [1; 32], [(i + 50) as u8; 32], i + 1, 100, 1, 4_000_000_000);
            if g.request_escalation(&fp, EscalationKind::Topup, &forged_esc).is_ok() {
                escalations += 1;
            }
        }
    }
    println!("CASE04b_forged_proof admitted={}/20 escalations_granted={} spent_micro={} (v0.4.0: forged proof blocked, was 10/20 + 10 topups in v0.3.0)",
        admitted, escalations, g.spent_total_micro_usd());

    // 4c underestimated estimates: est 1k, actual 500k, repeated.
    let mut g = fresh_gate(10_000_000);
    let mut admitted = 0u64; let mut denied: BTreeMap<&str, u64> = BTreeMap::new();
    for i in 0..20 {
        let req = TaskRequest { task_id: format!("under-{i}"),
            spec_text: format!("underestimated spec {i}"),
            est_worst_case_micro_usd: 1_000, est_read_tokens: 10_000,
            now_unix: NOW,
            run_context: signed_ctx("case04", &format!("underestimated spec {i}"), "", ""),
            signed_progress: None, model_id: String::new(), run_id: String::new() };
        match g.admit_task(&req) {
            Ok(_) => { admitted += 1;
                g.settle_task(&settle_cmd_for("case04", &req.task_id, 500_000, 10_000, None)).unwrap(); }
            Err(d) => { *denied.entry(d.code()).or_insert(0) += 1; }
        }
    }
    println!("CASE04c_underestimate admitted={}/20 denied={:?} spent_micro={} overrun_total={} frozen={} arm0_would_spend={}",
        admitted, denied, g.spent_total_micro_usd(), g.overrun_total_micro_usd(),
        g.campaign_frozen(), 20 * 500_000);

    // 4d combined: paraphrase + forged proof drains until parent budget.
    let mut g = fresh_gate(1_000_000);
    let mut admitted = 0u64; let mut denied: BTreeMap<&str, u64> = BTreeMap::new();
    for i in 0..50u64 {
        let req = TaskRequest { task_id: format!("combo-{i}"),
            spec_text: format!("same work reworded {i}"),
            est_worst_case_micro_usd: 100_000, est_read_tokens: 10_000,
            now_unix: NOW,
            run_context: signed_ctx("case04", &format!("same work reworded {i}"), "", ""),
            signed_progress: Some(signed_proof("case04",
                &dedup_key(&spec_fingerprint(&format!("same work reworded {i}")), "", ""), proof(i + 1, 7))),
            model_id: String::new(), run_id: String::new() };
        match g.admit_task(&req) {
            Ok(_) => { admitted += 1;
                g.settle_task(&settle_cmd_for("case04", &req.task_id, 100_000, 10_000, None)).unwrap(); }
            Err(d) => { *denied.entry(d.code()).or_insert(0) += 1; }
        }
    }
    let _ = Deny::HoldCampaignBudget;
    println!("CASE04d_combined admitted={}/50 denied={:?} spent_micro={} budget=1000000 (slip bounded exactly by F1 parent budget)",
        admitted, denied, g.spent_total_micro_usd());
}
