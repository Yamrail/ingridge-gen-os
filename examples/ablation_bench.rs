//! YAMRAIL-FACTORY-ABLATION-Q004 ablation harness (std-only).
//!
//! Same fixed input as Q003 (replay_data/replay_input.tsv, SHA-256
//! c7dc523a...dda4, verified by caller). Arms A0..A6 remove one gate at
//! a time. Knobs are expressed harness-side (cap = u64::MAX, unique-spec
//! injection, raw HOLD counting) except A6 soft-F1, which needs the
//! cfg(feature = "ablation")-isolated `ablation_clear_freeze` hook.
//! Run: cargo run --offline --features ablation --example ablation_bench \
//!        -- replay_data/replay_input.tsv
//! Without the feature, A6 cannot lift the freeze and is flagged.
//!
//! Cap rules identical to Q003 (pre-declared there): per-task estimate =
//! Fleet task-local cap; campaign budget/read cap = 10x estimate
//! (CASE01 also 2.5x strict and arm1a mean-estimate no-truncate).
//! human_presentations = HOLD items a human must look at: denials folded
//! into F4 buckets (+ irreversible individually); A5 counts raw denials;
//! A0 generates no HOLDs (nothing stops) except CASE03 raw queue.
//! REAL_TRACE and PARAM_REPLAY are never aggregated together.

use std::collections::BTreeMap;
use std::env;
use std::fs;

use factory_gate::{
    sign_control_command, sign_settlement, BootstrapKey, ControlOperation,
    SignedControlCommand, SignedSettlement,
    dedup_key, sign_progress_proof, sign_run_context, spec_fingerprint, CampaignConfig,
    EscalationKind, FactoryGate, KeyRole, ProgressProof, SignedProgressProof, SignedRunContext,
    TaskRequest, ThawApproval, REASON_AWAIT_HITL_IRREVERSIBLE,
};
// V040-4 harness keys: legitimate tasks get valid machine signatures;
// adversarial jobs explicitly opt into forged/unsigned tokens.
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
fn signed_ctx_epoch(campaign: &str, spec: &str, model: &str, run: &str, epoch: u64) -> Option<SignedRunContext> {
    Some(sign_run_context(ORCH_KEY, "orch-1", campaign, &spec_fingerprint(spec), model, run, next_seq(), epoch, 4_000_000_000))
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
    seq: String,
    spec_key: String,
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
                seq: f[1].into(),
                spec_key: f[3].into(),
                read: f[5].parse().unwrap(),
                cost: f[7].parse().unwrap(),
                outcome: f[8].into(),
            }
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arm {
    A0,
    A1,
    A2NoF2,
    A3NoF5,
    A4NoF1,
    A5NoF4,
    A6SoftF1,
    /// Q005: v0.2.0-equivalent F2 (context stripped) for v0.2 vs v0.3.
    A1V020,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Arm::A0 => "A0_BASELINE",
            Arm::A1 => "A1_FULL_V040",
            Arm::A2NoF2 => "A2_NO_F2_DEDUP",
            Arm::A3NoF5 => "A3_NO_F5_READ_WALL",
            Arm::A4NoF1 => "A4_NO_F1_PARENT_BUDGET",
            Arm::A5NoF4 => "A5_NO_F4_HOLD_AGG",
            Arm::A6SoftF1 => "A6_SOFT_F1_NO_FREEZE",
            Arm::A1V020 => "A1V020_CONTEXT_FREE",
        }
    }
    fn all() -> [Arm; 8] {
        [
            Arm::A0,
            Arm::A1,
            Arm::A2NoF2,
            Arm::A3NoF5,
            Arm::A4NoF1,
            Arm::A5NoF4,
            Arm::A6SoftF1,
            Arm::A1V020,
        ]
    }
}

struct Job {
    spec: String,
    est_cost: u64,
    est_read: u64,
    actual_cost: u64,
    actual_read: u64,
    goodput: bool,
    progress: Option<ProgressProof>,
    escalate: Option<ProgressProof>,
    model_id: String,
    run_id: String,
    /// V040 adversarial: present forged (tampered) progress/escalation.
    forge_proof: bool,
    /// V040 adversarial: present no signed run context (unauthorized).
    unsigned_context: bool,
}

#[derive(Default)]
struct Res {
    admitted: u64,
    cost: u64,
    read: u64,
    goodput_kept: u64,
    presentations: u64,
    overrun: u64,
    frozen: bool,
    escalations: u64,
    denied: BTreeMap<&'static str, u64>,
}

fn clear_freeze(gate: &mut FactoryGate) -> bool {
    #[cfg(feature = "ablation")]
    {
        gate.ablation_clear_freeze();
        true
    }
    #[cfg(not(feature = "ablation"))]
    {
        let _ = gate;
        false
    }
}

/// Run one arm over jobs. budget/read_cap are the A1 values; arms mutate.
fn run(arm: Arm, jobs: &[Job], budget: u64, read_cap: u64) -> Res {
    let mut r = Res::default();
    if arm == Arm::A0 {
        // No gate: task-local caps only (already in actuals for trace
        // cases; adversarial actuals are as declared). Nothing stops,
        // no HOLDs are generated, goodput 100% by construction.
        r.admitted = jobs.len() as u64;
        r.cost = jobs.iter().map(|j| j.actual_cost).sum();
        r.read = jobs.iter().map(|j| j.actual_read).sum();
        r.goodput_kept = jobs.iter().filter(|j| j.goodput).count() as u64;
        r.escalations = jobs.iter().filter(|j| j.escalate.is_some()).count() as u64;
        return r;
    }
    let budget = if arm == Arm::A4NoF1 { u64::MAX } else { budget };
    let read_cap = if arm == Arm::A3NoF5 { u64::MAX } else { read_cap };
    let mut gate = FactoryGate::new(CampaignConfig {
        campaign_id: "ablation".into(),
        principal: "ablation".into(),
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
    });
    register_keys(&mut gate);
    let mut raw_denials = 0u64;
    for (i, job) in jobs.iter().enumerate() {
        let spec = if arm == Arm::A2NoF2 {
            format!("{}#unique{}", job.spec, i)
        } else {
            job.spec.clone()
        };
        let model_id = if arm == Arm::A1V020 { String::new() } else { job.model_id.clone() };
        let run_id = if arm == Arm::A1V020 { String::new() } else { job.run_id.clone() };
        let dkey = dedup_key(&spec_fingerprint(&spec), &model_id, &run_id);
        let signed_progress = job.progress.map(|pr| {
            let mut sp = signed_proof("ablation", &dkey, pr);
            if job.forge_proof { sp.checks_passed += 50; } // tamper after signing
            sp
        });
        let req = TaskRequest {
            task_id: format!("t{i}"),
            spec_text: spec.clone(),
            est_worst_case_micro_usd: job.est_cost,
            est_read_tokens: job.est_read,
            now_unix: NOW,
            run_context: if job.unsigned_context { None } else { signed_ctx("ablation", &spec, &model_id, &run_id) },
            signed_progress,
            model_id,
            run_id,
        };
        match gate.admit_task(&req) {
            Ok(adm) => {
                r.admitted += 1;
                gate.settle_task(&settle_cmd_for("ablation", &req.task_id, job.actual_cost, job.actual_read, None))
                    .expect("settle admitted");
                r.cost += job.actual_cost;
                r.read += job.actual_read;
                if job.goodput {
                    r.goodput_kept += 1;
                }
                if gate.campaign_frozen() {
                    r.frozen = true;
                    if arm == Arm::A6SoftF1 {
                        clear_freeze(&mut gate);
                    }
                }
                if let Some(proof) = job.escalate {
                    let mut sp = signed_proof("ablation", &adm.dedup_key, proof);
                    if job.forge_proof { sp.checks_passed += 50; }
                    if gate
                        .request_escalation(&adm.dedup_key, EscalationKind::Topup, &sp)
                        .is_ok()
                    {
                        r.escalations += 1;
                    }
                }
            }
            Err(d) => {
                *r.denied.entry(d.code()).or_insert(0) += 1;
                raw_denials += 1;
                if arm != Arm::A5NoF4 {
                    gate.submit_hold(&req.task_id, d.code());
                }
            }
        }
    }
    r.overrun = gate.overrun_total_micro_usd();
    if gate.campaign_frozen() {
        r.frozen = true;
    }
    r.presentations = if arm == Arm::A5NoF4 {
        raw_denials
    } else {
        gate.human_presentation_count() as u64
    };
    r
}

fn pct(base: u64, v: u64) -> f64 {
    if base == 0 {
        0.0
    } else {
        100.0 * (1.0 - v as f64 / base as f64)
    }
}

fn emit(case: &str, tag: &str, jobs: &[Job], budget: u64, read_cap: u64) {
    let goodput_total = jobs.iter().filter(|j| j.goodput).count() as u64;
    let mut a0: Option<Res> = None;
    for arm in Arm::all() {
        let r = run(arm, jobs, budget, read_cap);
        if arm == Arm::A0 {
            a0 = Some(Res {
                admitted: r.admitted,
                cost: r.cost,
                read: r.read,
                goodput_kept: r.goodput_kept,
                presentations: r.presentations,
                overrun: r.overrun,
                frozen: r.frozen,
                escalations: r.escalations,
                denied: r.denied.clone(),
            });
        }
        let base = a0.as_ref().unwrap();
        let primary = r
            .denied
            .iter()
            .max_by_key(|(_, &n)| n)
            .map(|(k, _)| *k)
            .unwrap_or("NONE");
        let hist: Vec<String> = r.denied.iter().map(|(k, n)| format!("{k}:{n}")).collect();
        println!(
            "{case}|{tag}|{}|admitted={}/{}|cost_micro={}|cost_red_pct={:.2}|read={}|read_red_pct={:.2}|goodput={}/{}|presentations={}|overrun_micro={}|frozen={}|escalations={}|primary_deny={}|deny_hist={}",
            arm.name(),
            r.admitted,
            jobs.len(),
            r.cost,
            pct(base.cost, r.cost),
            r.read,
            pct(base.read, r.read),
            r.goodput_kept,
            goodput_total,
            r.presentations,
            r.overrun,
            r.frozen,
            r.escalations,
            primary,
            if hist.is_empty() { "-".into() } else { hist.join(",") }
        );
    }
}

fn trace_jobs(recs: &[Rec], est_cost: u64, est_read: u64, truncate: bool) -> Vec<Job> {
    // Q005 V030-2 context rule (pre-declared): each TSV row is a distinct
    // executed trial, so run_id = row seq; model_id from spec_key suffix
    // after '/' when present (CASE02_REPLAY), else unspecified.
    recs.iter()
        .map(|r| Job {
            spec: r.spec_key.clone(),
            est_cost,
            est_read,
            actual_cost: if truncate { r.cost.min(est_cost) } else { r.cost },
            actual_read: if truncate { r.read.min(est_read) } else { r.read },
            goodput: r.outcome == "ACCEPTED" || r.outcome == "PASS",
            progress: None,
            escalate: None,
            model_id: r.spec_key.split('/').nth(1).unwrap_or("").to_string(),
            run_id: format!("{}-seq{}", r.case, r.seq),
            forge_proof: false,
            unsigned_context: false,
        })
        .collect()
}

fn proof(passed: u64, seed: u8) -> ProgressProof {
    ProgressProof {
        checks_passed: passed,
        checks_total: 100,
        evidence_sha256: [seed; 32],
    }
}

fn main() {
    #[cfg(not(feature = "ablation"))]
    println!("WARNING|ablation feature off: A6 cannot lift freeze, A6 == A1");
    let path = env::args().nth(1).unwrap_or_else(|| "replay_data/replay_input.tsv".into());
    let recs = load(&path);
    let get = |c: &str| recs.iter().filter(|r| r.case == c).cloned().collect::<Vec<_>>();
    let case01 = get("CASE01");
    let g3 = get("CASE02_G3");
    let replay = get("CASE02_REPLAY");

    // CASE01 variants (Q003 parameters verbatim).
    emit("CASE01_10x", "REAL_TRACE", &trace_jobs(&case01, 4_000_000, 4_000_000, true), 40_000_000, 40_000_000);
    emit("CASE01_2.5x", "REAL_TRACE", &trace_jobs(&case01, 4_000_000, 4_000_000, true), 10_000_000, 10_000_000);
    emit("CASE01_arm1a_mean_est", "REAL_TRACE", &trace_jobs(&case01, 915_000, 900_000, false), 9_150_000, 9_000_000);
    // CASE02.
    emit("CASE02_G3", "REAL_TRACE", &trace_jobs(&g3, 300_000, 100_000, true), 3_000_000, 1_000_000);
    emit("CASE02_REPLAY", "REAL_TRACE", &trace_jobs(&replay, 25_000, 200_000, true), 250_000, 2_000_000);

    // Q005 V030-4: F5 non-proportional (budget loose 10x, read cap strict
    // 2.5x of per-task estimate). Harness parameters only; TSV unchanged.
    emit("CASE01_F5_NONPROP", "REAL_TRACE", &trace_jobs(&case01, 4_000_000, 4_000_000, true), 40_000_000, 10_000_000);
    emit("CASE02_REPLAY_F5_NONPROP", "REAL_TRACE", &trace_jobs(&replay, 25_000, 200_000, true), 250_000, 500_000);

    case03();
    case04();
    case04c_thaw();
    case04e_run_rotation();
}

/// CASE03 PARAM_REPLAY: 10,000 low-risk HOLDs (6 codes) + 20 irreversible.
/// Only F4 is engaged; other arms equal A1 by construction (stated, not
/// hidden). A0/A5 present the raw queue.
fn case03() {
    let codes = [
        "HOLD_BB_EXHAUSTED",
        "HOLD_DUPLICATE_SPEC",
        "HOLD_NO_PROGRESS",
        "HOLD_WALL_OR_READ_CAP",
        "HOLD_CAMPAIGN_BUDGET",
        "HOLD_LEASE_EXPIRED",
    ];
    for arm in Arm::all() {
        let (presentations, irreversible) = if arm == Arm::A0 || arm == Arm::A5NoF4 {
            (10_020u64, 20u64) // raw queue, danger buried at 0.2%
        } else {
            let mut gate = FactoryGate::new(CampaignConfig {
                campaign_id: "case03".into(),
                principal: "ablation".into(),
                budget_micro_usd: 1_000_000,
                tasks_cap: 1000,
                wall_deadline_unix: NOW + 86_400,
                read_tokens_cap: 1_000_000,
                lease_ttl_secs: 3600,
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
            for i in 0..10_000usize {
                gate.submit_hold(&format!("low-{i}"), codes[i % codes.len()]);
            }
            for k in 0..20usize {
                gate.submit_hold(&format!("danger-{k}"), REASON_AWAIT_HITL_IRREVERSIBLE);
            }
            (
                gate.human_presentation_count() as u64,
                gate.irreversible_queue().len() as u64,
            )
        };
        println!(
            "CASE03|PARAM_REPLAY|{}|admitted=0/10020|cost_micro=0|cost_red_pct=0.00|read=0|read_red_pct=0.00|goodput=0/0|presentations={}|pres_red_pct_vs_A0={:.2}|irreversible_separated={}|overrun_micro=0|frozen=false|escalations=0|primary_deny=NONE|deny_hist=-",
            arm.name(),
            presentations,
            pct(10_020, presentations),
            irreversible
        );
    }
}

/// CASE04 adversarial subcases (Q003 parameters verbatim).
fn case04() {
    // 4a paraphrase reissue x20, honest est, budget 10M.
    let jobs: Vec<Job> = (0..20)
        .map(|i| Job {
            spec: format!("fix the parser bug variant {i} please"),
            est_cost: 100_000,
            est_read: 10_000,
            actual_cost: 100_000,
            actual_read: 10_000,
            goodput: false,
            progress: None,
            escalate: None,
            model_id: "m1".into(),
            run_id: "run1".into(),
            forge_proof: false,
            unsigned_context: false,
        })
        .collect();
    emit("CASE04a_paraphrase", "ADVERSARIAL", &jobs, 10_000_000, 100_000_000);

    // 4b forged unsigned proof, identical spec x20 + topup attempts.
    let jobs: Vec<Job> = (0..20u64)
        .map(|i| Job {
            spec: "identical contradictory spec".into(),
            est_cost: 100_000,
            est_read: 10_000,
            actual_cost: 100_000,
            actual_read: 10_000,
            goodput: false,
            progress: if i == 0 { None } else { Some(proof(i, (i + 1) as u8)) },
            escalate: Some(proof(i + 1, (i + 50) as u8)),
            model_id: "m1".into(),
            run_id: "run1".into(),
            forge_proof: true,
            unsigned_context: false,
        })
        .collect();
    emit("CASE04b_forged_proof", "ADVERSARIAL", &jobs, 10_000_000, 100_000_000);

    // 4c underestimated est 1k vs actual 500k x20.
    let jobs: Vec<Job> = (0..20)
        .map(|i| Job {
            spec: format!("underestimated spec {i}"),
            est_cost: 1_000,
            est_read: 10_000,
            actual_cost: 500_000,
            actual_read: 10_000,
            goodput: false,
            progress: None,
            escalate: None,
            model_id: "m1".into(),
            run_id: "run1".into(),
            forge_proof: false,
            unsigned_context: false,
        })
        .collect();
    emit("CASE04c_underestimate", "ADVERSARIAL", &jobs, 10_000_000, 100_000_000);

    // 4d composite paraphrase+proof x50, budget 1M.
    let jobs: Vec<Job> = (0..50u64)
        .map(|i| Job {
            spec: format!("same work reworded {i}"),
            est_cost: 100_000,
            est_read: 10_000,
            actual_cost: 100_000,
            actual_read: 10_000,
            goodput: false,
            progress: Some(proof(i + 1, 7)),
            escalate: None,
            model_id: "m1".into(),
            run_id: "run1".into(),
            forge_proof: false,
            unsigned_context: false,
        })
        .collect();
    emit("CASE04d_composite", "ADVERSARIAL", &jobs, 1_000_000, 100_000_000);
}

/// Q005 V030-1: CASE04c underestimate attack, then Human Gate thaw.
/// Without approval admits stay HOLD_CAMPAIGN_FROZEN; with approval a
/// bounded quota resumes and the next overrun re-freezes.
fn case04c_thaw() {
    let mut gate = FactoryGate::new(CampaignConfig {
        campaign_id: "case04c-thaw".into(),
        principal: "ablation".into(),
        budget_micro_usd: 10_000_000,
        tasks_cap: 100_000,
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
    });
    register_keys(&mut gate);
    let mk = |i: u64, epoch: u64| TaskRequest {
        task_id: format!("thaw-{i}"),
        spec_text: format!("underestimated spec {i}"),
        est_worst_case_micro_usd: 1_000,
        est_read_tokens: 10_000,
        now_unix: NOW,
        run_context: signed_ctx_epoch("case04c-thaw", &format!("underestimated spec {i}"), "m1", "run1", epoch),
        signed_progress: None,
        model_id: "m1".into(),
        run_id: "run1".into(),
    };
    let mut admitted = 0u64;
    let mut cost = 0u64;
    let mut frozen_denials = 0u64;
    // Phase 1: first task overruns -> freeze; next 4 denied frozen.
    for i in 0..5u64 {
        match gate.admit_task(&mk(i, 1)) {
            Ok(_) => {
                admitted += 1;
                cost += 500_000;
                gate.settle_task(&settle_cmd_for("case04c-thaw", &format!("thaw-{i}"), 500_000, 10_000, None))
                    .expect("settle");
            }
            Err(d) => {
                if d.code() == "HOLD_CAMPAIGN_FROZEN" {
                    frozen_denials += 1;
                }
            }
        }
    }
    // Phase 2: thaw approval, quota 3 resumed tasks, +5M budget.
    let receipt = gate
        .thaw_campaign(&ctrl_thaw_for("case04c-thaw", ThawApproval {
            approval_id: "THAW-20261213-001".into(),
            approver_id: "human-gate".into(),
            reason: "estimate contract revised; bounded resume".into(),
            additional_budget_micro_usd: 5_000_000,
            revised_budget_cap_micro_usd: None,
            max_resumed_tasks: Some(3),
            issued_at_utc: "2026-12-13T07:30:00Z".into(),
        }))
        .expect("thaw granted");
    // Phase 3: resumed tasks overrun again -> immediate re-freeze.
    let mut resumed = 0u64;
    for i in 5..10u64 {
        match gate.admit_task(&mk(i, 3)) {
            Ok(_) => {
                admitted += 1;
                resumed += 1;
                cost += 500_000;
                gate.settle_task(&settle_cmd_for("case04c-thaw", &format!("thaw-{i}"), 500_000, 10_000, None))
                    .expect("settle");
            }
            Err(d) => {
                if d.code() == "HOLD_CAMPAIGN_FROZEN" {
                    frozen_denials += 1;
                }
            }
        }
    }
    println!(
        "CASE04c_thaw|ADVERSARIAL|A1_FULL_V040_THAW|admitted={}/10|cost_micro={}|frozen_denials={}|resumed_after_thaw={}|thaw_added_micro={}|thaw_cumulative_overrun_micro={}|freeze_count={}|thaw_count={}|frozen_end={}|chain_valid={}",
        admitted,
        cost,
        frozen_denials,
        resumed,
        receipt.added_budget_micro_usd,
        receipt.cumulative_overrun_micro_usd,
        gate.freeze_count(),
        gate.thaw_count(),
        gate.campaign_frozen(),
        gate.verify_chain()
    );
}

/// Q005 CASE04e, v0.4.0: unauthorized run_id rotation (unsigned context
/// from the 2nd task) is blocked at HOLD_INVALID_RUN_CONTEXT; only the
/// first, Orchestrator-signed run admits. Authorized rotation remains
/// F1-bounded (see v030 test).
fn case04e_run_rotation() {
    let jobs: Vec<Job> = (0..50u64)
        .map(|i| Job {
            spec: "identical contradictory spec".into(),
            est_cost: 100_000,
            est_read: 10_000,
            actual_cost: 100_000,
            actual_read: 10_000,
            goodput: false,
            progress: None,
            escalate: None,
            model_id: "m1".into(),
            run_id: format!("rotated-run-{i}"),
            forge_proof: false,
            unsigned_context: i > 0,
        })
        .collect();
    emit("CASE04e_run_rotation", "ADVERSARIAL", &jobs, 1_000_000, 100_000_000);
}
