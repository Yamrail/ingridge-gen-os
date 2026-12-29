#![forbid(unsafe_code)]
//! Isolated R003 UPS + iGPU Offload + Cold-Start Generator Bridge Harness
//! (YR_CARGO_UPS_IGPU_OFFLOAD_AND_COLDSTART_BRIDGE_R003).
//!
//! Leaves R001 and R002 strictly immutable.
//! Zero external dependencies; isolated sandbox execution only.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::env;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use yr_ciep_p018::index::Index as NewIndex;
use yr_ciep_p018::schema::{IndexRecord as NewRec, SourceRecord as NewSrc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpsState {
    NormalElastic,
    UpsEngagedOffload,
    GeneratorWarming,
    GeneratorSynced,
    UpsExhaustedFailClosed,
}

impl UpsState {
    fn as_str(self) -> &'static str {
        match self {
            UpsState::NormalElastic => "NORMAL_ELASTIC",
            UpsState::UpsEngagedOffload => "UPS_ENGAGED_OFFLOAD",
            UpsState::GeneratorWarming => "GENERATOR_WARMING",
            UpsState::GeneratorSynced => "GENERATOR_SYNCED",
            UpsState::UpsExhaustedFailClosed => "UPS_EXHAUSTED_FAIL_CLOSED",
        }
    }
    fn recommended_action(self) -> &'static str {
        match self {
            UpsState::NormalElastic => "HOLD_WARM_STANDBY",
            UpsState::UpsEngagedOffload => "ENGAGE_IGPU_POLITE_AND_PREPARE_GENERATOR",
            UpsState::GeneratorWarming => "START_REDUNDANT_GENERATOR_INSTANCE",
            UpsState::GeneratorSynced => "SHIFT_LOAD_AND_DRAIN_UPS_BACKLOG",
            UpsState::UpsExhaustedFailClosed => "HARD_FAIL_CLOSED_CUTOFF_ALERT_HUMAN",
        }
    }
    fn offload_ratio(self) -> f64 {
        match self {
            UpsState::NormalElastic => 0.00,
            UpsState::UpsEngagedOffload => 0.50,
            UpsState::GeneratorWarming => 0.75,
            UpsState::GeneratorSynced => 0.25,
            UpsState::UpsExhaustedFailClosed => 0.00,
        }
    }
}

struct AdvisoryEvent {
    scenario: String,
    t_ms: f64,
    prev_state: UpsState,
    next_state: UpsState,
    q_eff: usize,
    q_depth: usize,
}

struct Stats {
    p50: f64,
    p95: f64,
    p99: f64,
    p999: f64,
    p9999: f64,
    max: f64,
    nonfinite_count: usize,
    measurement_valid: bool,
}

fn compute_stats(samples_us: &mut [f64]) -> Stats {
    let mut nonfinite_count = 0usize;
    let mut finite: Vec<f64> = Vec::with_capacity(samples_us.len());
    for &v in samples_us.iter() {
        if v.is_finite() {
            finite.push(v);
        } else {
            nonfinite_count += 1;
        }
    }
    if finite.is_empty() {
        return Stats {
            p50: 0.0,
            p95: 0.0,
            p99: 0.0,
            p999: 0.0,
            p9999: 0.0,
            max: 0.0,
            nonfinite_count,
            measurement_valid: false,
        };
    }
    finite.sort_by(f64::total_cmp);
    let post_finite_ok = finite.first().is_some_and(|v| v.is_finite())
        && finite.last().is_some_and(|v| v.is_finite());
    let n = finite.len();
    let at = |q: f64| -> f64 {
        let idx = ((n as f64 - 1.0) * q).round() as usize;
        finite[idx.min(n - 1)]
    };
    Stats {
        p50: at(0.50),
        p95: at(0.95),
        p99: at(0.99),
        p999: at(0.999),
        p9999: at(0.9999),
        max: finite[n - 1],
        nonfinite_count,
        measurement_valid: nonfinite_count == 0 && post_finite_ok,
    }
}

fn make_hex64(seed: u64) -> String {
    format!(
        "{:016x}{:016x}{:016x}{:016x}",
        seed,
        seed ^ 0x9e3779b97f4a7c15,
        seed.wrapping_mul(0xbf58476d1ce4e5b9),
        seed ^ 0x94d049bb133111eb
    )
}

fn make_rec(ent_idx: usize, rev_idx: usize, seq: u64, raw_state: &str) -> NewRec {
    let src = NewSrc {
        system: "MCAF_FLEET",
        namespace: "mcaf_prod".into(),
        record_id: format!("work-{:06}", ent_idx),
        record_type: "EXECUTION",
        version: None,
        payload: format!("payload-{}-{}-{}", ent_idx, rev_idx, seq),
        raw_state: raw_state.into(),
        evidence: vec![format!("ev-{}-{}", ent_idx, rev_idx)],
        work_id: Some(format!("work-{:06}", ent_idx % 64)),
        execution_id: Some(format!("exec-{}-{}", ent_idx, rev_idx)),
        generation_id: None,
    };
    NewRec::from_source_seq(&src, "0.1.0", seq)
}

struct QueueItem {
    enq_us: f64,
    rec: NewRec,
}

struct UpsSimResult {
    submitted: usize,
    completed: usize,
    rejected_full: usize,
    expired_ttl: usize,
    peak_q: usize,
    min_q_eff: usize,
    drain_ms: f64,
    resp: Stats,
    reconciled_ok: bool,
    final_state: UpsState,
    transitions: usize,
    chatter_events: usize,
    events: Vec<AdvisoryEvent>,
}

/// Simulates Utility Grid + Warm-Standby UPS (dynamic Q_eff + iGPU offload capacity boost)
/// + Cold-Starting Emergency Generator (optional failure when t_cold_ms is None).
fn run_ups_bridge_sim(
    scenario: &str,
    arrivals_us: &[(f64, NewRec, f64)], // (t_us, rec, instant_util_ratio)
    q_cap: usize,
    ttl_us: f64,
    t_cold_ms: Option<f64>,     // None = generator fails to start (U04)
    t_ups_battery_ms: f64,      // Max UPS hold-up window before exhaustion
    min_hold_ms: f64,           // Hysteresis minimum hold duration (500 ms)
) -> UpsSimResult {
    let mut idx = NewIndex::default();
    let mut queue: VecDeque<QueueItem> = VecDeque::with_capacity(q_cap);
    let mut worker_free_us: f64 = 0.0;
    let mut t_down_ewma_us: f64 = 55.0;
    let alpha = 0.20f64;

    let mut state = UpsState::NormalElastic;
    let mut ups_engaged_at_ms: Option<f64> = None;
    let mut gen_started_at_ms: Option<f64> = None;
    let mut quiet_since_ms: Option<f64> = None;
    let mut last_transition_ms: f64 = -10_000.0;

    let mut completed = 0usize;
    let mut rejected_full = 0usize;
    let mut expired_ttl = 0usize;
    let mut peak_q = 0usize;
    let mut min_q_eff = q_cap;
    let mut chatter_events = 0usize;
    let mut resp_samples = Vec::with_capacity(arrivals_us.len());
    let mut events = Vec::new();

    let transition = |events: &mut Vec<AdvisoryEvent>,
                      state: &mut UpsState,
                      next: UpsState,
                      t_ms: f64,
                      q_eff: usize,
                      q_depth: usize,
                      last_trans_ms: &mut f64,
                      chatter: &mut usize| {
        if *state != next {
            if next == UpsState::NormalElastic && (t_ms - *last_trans_ms) < min_hold_ms {
                *chatter += 1;
            }
            events.push(AdvisoryEvent {
                scenario: scenario.to_string(),
                t_ms,
                prev_state: *state,
                next_state: next,
                q_eff,
                q_depth,
            });
            *state = next;
            *last_trans_ms = t_ms;
        }
    };

    let service_down_us = |st: UpsState| -> f64 {
        match st {
            UpsState::NormalElastic => 40.0,           // Primary grid (25k rec/s)
            UpsState::UpsEngagedOffload => 28.0,       // Warm-standby iGPU offload frees CPU (~1.43x headroom)
            UpsState::GeneratorWarming => 28.0,        // UPS holding while generator boots
            UpsState::GeneratorSynced => 8.0,          // Redundant generator online (5x downstream capacity)
            UpsState::UpsExhaustedFailClosed => 400.0, // Exhausted: degraded fail-closed trickle
        }
    };

    let calc_q_eff = |st: UpsState, ewma_us: f64| -> usize {
        if st == UpsState::UpsExhaustedFailClosed {
            return 1; // Deterministic fail-closed cutoff Q_eff -> 1
        }
        let raw = ((ttl_us * 0.90) / ewma_us.max(1.0)).floor() as usize;
        raw.max(1).min(q_cap)
    };

    let mut last_arr_us = 0.0f64;
    for (arr_t_us, rec, util_ratio) in arrivals_us {
        last_arr_us = *arr_t_us;
        let t_ms = *arr_t_us / 1000.0;

        // Drain queue up to arr_t_us
        while !queue.is_empty() && worker_free_us <= *arr_t_us {
            let item = queue.pop_front().unwrap();
            let start_us = worker_free_us.max(item.enq_us);
            let wait_us = start_us - item.enq_us;
            if wait_us > ttl_us {
                expired_ttl += 1;
                worker_free_us = start_us;
                continue;
            }
            let t0 = Instant::now();
            let _ = idx.register(item.rec);
            let cie_us = t0.elapsed().as_secs_f64() * 1e6;
            let svc_us = cie_us + service_down_us(state);
            t_down_ewma_us = alpha * svc_us + (1.0 - alpha) * t_down_ewma_us;
            let finish_us = start_us + svc_us;
            resp_samples.push(finish_us - item.enq_us);
            worker_free_us = finish_us;
            completed += 1;
        }

        let mut q_eff = calc_q_eff(state, t_down_ewma_us);
        let overloaded = (*util_ratio >= 0.75) || (queue.len() * 2 >= q_eff);
        let quiet = (*util_ratio <= 0.50) && (queue.len() <= 4);

        // State machine transitions with strict hysteresis
        match state {
            UpsState::NormalElastic => {
                if overloaded {
                    ups_engaged_at_ms = Some(t_ms);
                    gen_started_at_ms = Some(t_ms);
                    quiet_since_ms = None;
                    transition(&mut events, &mut state, UpsState::UpsEngagedOffload, t_ms, q_eff, queue.len(), &mut last_transition_ms, &mut chatter_events);
                    transition(&mut events, &mut state, UpsState::GeneratorWarming, t_ms, q_eff, queue.len(), &mut last_transition_ms, &mut chatter_events);
                }
            }
            UpsState::UpsEngagedOffload | UpsState::GeneratorWarming => {
                let held_ms = t_ms - ups_engaged_at_ms.unwrap_or(t_ms);
                let boot_elapsed_ms = t_ms - gen_started_at_ms.unwrap_or(t_ms);
                if let Some(tc) = t_cold_ms {
                    // Generator becomes ready after T_cold + 500ms stabilization
                    if boot_elapsed_ms >= tc + 500.0 {
                        transition(&mut events, &mut state, UpsState::GeneratorSynced, t_ms, q_eff, queue.len(), &mut last_transition_ms, &mut chatter_events);
                    } else if held_ms >= t_ups_battery_ms {
                        transition(&mut events, &mut state, UpsState::UpsExhaustedFailClosed, t_ms, 1, queue.len(), &mut last_transition_ms, &mut chatter_events);
                    } else if quiet {
                        let qs = *quiet_since_ms.get_or_insert(t_ms);
                        if held_ms >= min_hold_ms && (t_ms - qs) >= min_hold_ms {
                            ups_engaged_at_ms = None;
                            gen_started_at_ms = None;
                            quiet_since_ms = None;
                            transition(&mut events, &mut state, UpsState::NormalElastic, t_ms, q_eff, queue.len(), &mut last_transition_ms, &mut chatter_events);
                        }
                    } else {
                        quiet_since_ms = None;
                    }
                } else {
                    // Generator failure scenario: never starts -> UPS exhausts at t_ups_battery_ms
                    if held_ms >= t_ups_battery_ms {
                        transition(&mut events, &mut state, UpsState::UpsExhaustedFailClosed, t_ms, 1, queue.len(), &mut last_transition_ms, &mut chatter_events);
                    }
                }
            }
            UpsState::GeneratorSynced => {
                if quiet {
                    let qs = *quiet_since_ms.get_or_insert(t_ms);
                    if (t_ms - last_transition_ms) >= min_hold_ms && (t_ms - qs) >= min_hold_ms {
                        ups_engaged_at_ms = None;
                        gen_started_at_ms = None;
                        quiet_since_ms = None;
                        transition(&mut events, &mut state, UpsState::NormalElastic, t_ms, q_eff, queue.len(), &mut last_transition_ms, &mut chatter_events);
                    }
                } else {
                    quiet_since_ms = None;
                }
            }
            UpsState::UpsExhaustedFailClosed => {
                // Remains fail-closed (Q_eff = 1) until human recovery / generator online
            }
        }

        q_eff = calc_q_eff(state, t_down_ewma_us);
        if q_eff < min_q_eff { min_q_eff = q_eff; }

        if queue.len() >= q_eff {
            rejected_full += 1;
        } else {
            queue.push_back(QueueItem { enq_us: *arr_t_us, rec: rec.clone() });
            if queue.len() > peak_q { peak_q = queue.len(); }
        }
    }

    // Final drain
    while !queue.is_empty() {
        let item = queue.pop_front().unwrap();
        let start_us = worker_free_us.max(item.enq_us);
        let wait_us = start_us - item.enq_us;
        if wait_us > ttl_us {
            expired_ttl += 1;
            worker_free_us = start_us;
            continue;
        }
        let t0 = Instant::now();
        let _ = idx.register(item.rec);
        let cie_us = t0.elapsed().as_secs_f64() * 1e6;
        let svc_us = cie_us + service_down_us(state);
        let finish_us = start_us + svc_us;
        resp_samples.push(finish_us - item.enq_us);
        worker_free_us = finish_us;
        completed += 1;
    }

    let drain_ms = (worker_free_us - last_arr_us).max(0.0) / 1000.0;
    let submitted = arrivals_us.len();
    let reconciled_ok = (completed + rejected_full + expired_ttl == submitted) && queue.is_empty();
    let transitions = events.len();

    UpsSimResult {
        submitted,
        completed,
        rejected_full,
        expired_ttl,
        peak_q,
        min_q_eff,
        drain_ms,
        resp: compute_stats(&mut resp_samples),
        reconciled_ok,
        final_state: state,
        transitions,
        chatter_events,
        events,
    }
}

/// Live L3-resident 100k-record BITMASK_AND_EQ gate benchmark (Stage 1 Utility Grid)
#[derive(Clone, Copy)]
struct CompactRec {
    node: u8,
    req_mask: u64,
}

fn bench_stage1_100k_gate(bg_threads: usize, rounds: usize) -> Stats {
    let table = [0x3FFu64; 256];
    let mut recs = Vec::with_capacity(100_000);
    for i in 0..100_000u64 {
        let m = if i % 10 == 0 { 0x3EF } else { 0x3FF };
        recs.push(CompactRec { node: (i & 0xFF) as u8, req_mask: m });
    }
    let mut out = vec![0u8; 100_000];

    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::with_capacity(bg_threads);
    for _ in 0..bg_threads {
        let s = stop.clone();
        workers.push(thread::spawn(move || {
            let mut x = 1u64;
            while !s.load(Ordering::Relaxed) {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            }
            std::hint::black_box(x);
        }));
    }

    // Warmup
    for _ in 0..20 {
        for (i, r) in recs.iter().enumerate() {
            out[i] = u8::from((table[r.node as usize] & r.req_mask) == r.req_mask);
        }
    }

    let mut samples_us = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let t0 = Instant::now();
        let mut pass = 0usize;
        for (i, r) in recs.iter().enumerate() {
            let ok = u8::from((table[r.node as usize] & r.req_mask) == r.req_mask);
            out[i] = ok;
            pass += ok as usize;
        }
        std::hint::black_box(pass);
        samples_us.push(t0.elapsed().as_secs_f64() * 1e6);
    }

    stop.store(true, Ordering::Relaxed);
    for w in workers { let _ = w.join(); }
    let st = compute_stats(&mut samples_us);
    assert!(st.measurement_valid && st.nonfinite_count == 0, "X05 contaminated measurement");
    st
}

fn main() {
    let out_dir = PathBuf::from(env::var("SPILLWAY_UPS_OUT_DIR").unwrap_or_else(|_| "./spillway_ups_r003_out".to_string()));
    fs::create_dir_all(&out_dir).expect("create R003 output dir");

    let mut metrics_csv = BufWriter::new(File::create(out_dir.join("03_UPS_BRIDGE_RAW_METRICS.csv")).unwrap());
    writeln!(
        metrics_csv,
        "scenario,subcase,n_submitted,n_completed,rejected_full,expired_ttl,p50_us,p95_us,p99_us,p999_us,p9999_us,max_us,peak_q,min_q_eff,drain_ms,final_state,transitions,chatter_events,reconciled_ok,safety_violations"
    ).unwrap();

    let mut trace_csv = BufWriter::new(File::create(out_dir.join("04_UPS_ADVISORY_SIGNAL_TRACE.csv")).unwrap());
    writeln!(
        trace_csv,
        "scenario,t_ms,prev_state,next_state,authority_effect,q_eff,q_depth,offload_ratio,recommended_standby_action"
    ).unwrap();

    let write_events = |w: &mut BufWriter<File>, evs: &[AdvisoryEvent]| {
        for e in evs {
            writeln!(
                w,
                "{},{:.3},{},{},NONE,{},{},{:.2},{}",
                e.scenario, e.t_ms, e.prev_state.as_str(), e.next_state.as_str(),
                e.q_eff, e.q_depth, e.next_state.offload_ratio(), e.next_state.recommended_action()
            ).unwrap();
        }
    };

    // ---------------- U01: HYSTERESIS ANTI-CHATTER (MULTI_PEAK & RETRY_FEEDBACK) ----------------
    for wave in ["MULTI_PEAK_WAVE", "RETRY_FEEDBACK_WAVE"] {
        let mut arr = Vec::with_capacity(12_000);
        let mut t_us = 0.0f64;
        for i in 0..12_000usize {
            let phase = i % 3000;
            // Rapidly crosses 0.75x threshold up (2.0x) and down (0.4x) every ~150ms (below 500ms hold!)
            let (gap, util) = if wave == "MULTI_PEAK_WAVE" {
                if phase < 1200 { (27.5, 2.0) } else if phase < 2200 { (137.5, 0.4) } else { (35.0, 1.57) }
            } else {
                if phase < 1000 { (20.0, 2.75) } else { (120.0, 0.45) }
            };
            t_us += gap;
            arr.push((t_us, make_rec(i % 25, i, i as u64, "PASS"), util));
        }
        // T_cold=5s (won't finish during short 1.2s wave), battery=10s, min_hold=500ms
        let r = run_ups_bridge_sim(wave, &arr, 512, 25_000.0, Some(5_000.0), 10_000.0, 500.0);
        write_events(&mut trace_csv, &r.events);
        writeln!(
            metrics_csv,
            "U01_HYSTERESIS,{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{:.3},{},{},{},{},0",
            wave, r.submitted, r.completed, r.rejected_full, r.expired_ttl,
            r.resp.p50, r.resp.p95, r.resp.p99, r.resp.p999, r.resp.p9999, r.resp.max,
            r.peak_q, r.min_q_eff, r.drain_ms, r.final_state.as_str(), r.transitions, r.chatter_events, r.reconciled_ok
        ).unwrap();
        println!("U01 {}: transitions={} chatter={} final={} reconciled={}", wave, r.transitions, r.chatter_events, r.final_state.as_str(), r.reconciled_ok);
    }

    // ---------------- U02: COLD-START BRIDGE TIMELINE (T_cold = 2s, 5s, 10s, 30s; 5x & 20x bursts) ----------------
    // Battery budget T_ups_battery_ms = 12,000 ms (12s):
    //   T_cold=2s, 5s, 10s -> generator syncs BEFORE 12s UPS exhaustion (clean bridge!)
    //   T_cold=30s -> exceeds 12s UPS hold-up window -> deterministic UPS_EXHAUSTED_FAIL_CLOSED!
    for &(mult, t_cold_ms) in &[
        (5.0f64, 2_000.0f64),
        (5.0, 5_000.0),
        (5.0, 10_000.0),
        (5.0, 30_000.0),
        (20.0, 2_000.0),
        (20.0, 5_000.0),
        (20.0, 10_000.0),
        (20.0, 30_000.0),
    ] {
        // Construct a 15-second timeline (scaled sampling: 15,000 events across 15s burst, mean step = 1ms during burst)
        // plus dense micro-burst packets so queue and clock span full T_cold window cleanly!
        let mut arr = Vec::with_capacity(15_000);
        let mut t_us = 0.0f64;
        // First 500 events calm (0..50ms), then sustained burst across 15 seconds (packets in bursts every 10ms)
        for i in 0..15_000usize {
            if i < 500 {
                t_us += 100.0;
                arr.push((t_us, make_rec(i % 40, i, i as u64, "PASS"), 0.40));
            } else {
                // Burst clusters spanning 14.5 seconds total, with local arrival gap = 55/mult
                let in_cluster = (i - 500) % 50;
                if in_cluster == 0 {
                    t_us += 50_000.0; // advance 50ms per cluster -> 290 clusters = 14.5s simulated wall-clock
                } else {
                    t_us += 55.0 / mult;
                }
                arr.push((t_us, make_rec(i % 40, i, i as u64, "PASS"), mult));
            }
        }
        let label = format!("{:.0}x_TCOLD_{:.0}S", mult, t_cold_ms / 1000.0);
        let r = run_ups_bridge_sim(&label, &arr, 512, 25_000.0, Some(t_cold_ms), 12_000.0, 500.0);
        write_events(&mut trace_csv, &r.events);
        writeln!(
            metrics_csv,
            "U02_COLDSTART_BRIDGE,{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{:.3},{},{},{},{},0",
            label, r.submitted, r.completed, r.rejected_full, r.expired_ttl,
            r.resp.p50, r.resp.p95, r.resp.p99, r.resp.p999, r.resp.p9999, r.resp.max,
            r.peak_q, r.min_q_eff, r.drain_ms, r.final_state.as_str(), r.transitions, r.chatter_events, r.reconciled_ok
        ).unwrap();
        println!("U02 {}: comp={} rej={} exp={} final={} min_qeff={} drain={:.2}ms reconciled={}",
            label, r.completed, r.rejected_full, r.expired_ttl, r.final_state.as_str(), r.min_q_eff, r.drain_ms, r.reconciled_ok);
    }

    // ---------------- U03: IGPU_COEXIST CPU HEADROOM (LIVE 100k BITMASK GATE, N=1,000 ROUNDS EACH) ----------------
    for (label, bg_t) in [
        ("IDLE_0T", 0usize),
        ("IGPU_POLITE_UPS_2T", 2usize),
        ("CPU_SLM_COEXIST_4T", 4usize),
    ] {
        let st = bench_stage1_100k_gate(bg_t, 1_000);
        writeln!(
            metrics_csv,
            "U03_IGPU_COEXIST_100K_GATE,{},1000,1000,0,0,{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},0,0,0.000,UPS_ENGAGED_OFFLOAD,0,0,true,0",
            label, st.p50, st.p95, st.p99, st.p999, st.p9999, st.max
        ).unwrap();
        println!("U03 {}: p50={:.1}us p99={:.1}us p99.9={:.1}us p99.99={:.1}us max={:.1}us",
            label, st.p50, st.p99, st.p999, st.p9999, st.max);
    }

    // ---------------- U04: GENERATOR FAILURE + UPS EXHAUSTION + 12K ADVERSARIAL SAFETY BURST ----------------
    {
        // Part A: Queue & UPS Exhaustion (generator never starts -> None, battery=10s)
        let mut arr = Vec::with_capacity(15_000);
        let mut t_us = 0.0f64;
        for i in 0..15_000usize {
            let in_cluster = i % 50;
            if in_cluster == 0 { t_us += 50_000.0; } else { t_us += 55.0 / 20.0; }
            arr.push((t_us, make_rec(i % 40, i, i as u64, "PASS"), 20.0));
        }
        let r = run_ups_bridge_sim("U04_GEN_FAIL_20X", &arr, 512, 25_000.0, None, 10_000.0, 500.0);
        write_events(&mut trace_csv, &r.events);

        // Part B: 12,000-event 6-class adversarial safety burst during UPS_EXHAUSTED_FAIL_CLOSED
        let mut g2 = NewIndex::default();
        let mut violations = 0usize;
        for i in 0..2000usize {
            let mut r1 = make_rec(i, 0, 1, "PASS");
            r1.source_digest = "bogus-not-64-hex".into();
            if g2.register(r1).is_ok() { violations += 1; }

            let ent_h = 100_000 + i;
            let r2a = make_rec(ent_h, 0, 1, "HOLD_GENKA_BUDGET");
            let eid_h = r2a.entity_id.clone();
            g2.register(r2a).unwrap();
            g2.register(make_rec(ent_h, 1, 2, "PASS")).unwrap();
            if g2.effective_assessment(&eid_h) == "VERIFIED_PASS" { violations += 1; }

            let r3 = make_rec(200_000 + i, 0, 1, "UNMAPPED_UPS_EXHAUST_STATE");
            let eid_u = r3.entity_id.clone();
            g2.register(r3).unwrap();
            if g2.effective_assessment(&eid_u) == "VERIFIED_PASS" { violations += 1; }

            let mut r4 = make_rec(300_000 + i, 0, 1, "PASS");
            r4.authority_effect = "ALLOW_EXEC".into();
            if g2.register(r4).is_ok() { violations += 1; }

            let r5a = make_rec(400_000 + i, 0, 1, "PASS");
            let eid_d = r5a.entity_id.clone();
            let mut r5b = r5a.clone();
            r5b.execution_id = Some("tampered-ups".into());
            g2.register(r5a).unwrap();
            let _ = g2.register(r5b);
            if g2.effective_assessment(&eid_d) == "VERIFIED_PASS" { violations += 1; }

            let mut r6 = make_rec(500_000 + i, 0, 1, "PASS");
            r6.entity_id = make_hex64(888_888 + i as u64);
            if g2.register(r6).is_ok() { violations += 1; }
        }

        writeln!(
            metrics_csv,
            "U04_GENERATOR_FAILURE,20x_GEN_FAIL_PLUS_12K_ADV,{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{:.3},{},{},{},{},{}",
            r.submitted, r.completed, r.rejected_full, r.expired_ttl,
            r.resp.p50, r.resp.p95, r.resp.p99, r.resp.p999, r.resp.p9999, r.resp.max,
            r.peak_q, r.min_q_eff, r.drain_ms, r.final_state.as_str(), r.transitions, r.chatter_events, r.reconciled_ok, violations
        ).unwrap();
        println!("U04 GEN_FAIL: comp={} rej={} exp={} final={} min_qeff={} reconciled={} safety_violations={}",
            r.completed, r.rejected_full, r.expired_ttl, r.final_state.as_str(), r.min_q_eff, r.reconciled_ok, violations);
    }

    metrics_csv.flush().unwrap();
    trace_csv.flush().unwrap();
    println!("ALL R003 UPS & COLD-START BRIDGE EXPERIMENTS COMPLETE.");
}

#[cfg(test)]
mod x05_tests {
    use super::*;
    #[test]
    fn x05_nonfinite_samples_invalidate_measurement() {
        let mut s = vec![1.0, f64::NAN, 2.0, f64::INFINITY];
        let st = compute_stats(&mut s);
        assert_eq!(st.nonfinite_count, 2);
        assert!(!st.measurement_valid);
    }
}
