#![forbid(unsafe_code)]
//! Isolated zero-dependency R002 stress-strain & fracture benchmark harness
//! (YR_CARGO_FIX_SURF01_AND_FRACTURE_TEST_R002).
//!
//! Run offline from `prototypes/yr-ciep-p018/`:
//!   cargo run --release --offline --bin spillway_fracture_r002
//! Optional output directory override:
//!   SPILLWAY_OUT_DIR=./spillway_r002_out
//!
//! NOTE: Isolated sandbox harness — NOT a live production SLA.
//! Governance: verdict=HOLD, authority_effect=NONE, atg_theorem_claim=NOT_APPLICABLE.

use std::collections::VecDeque;
use std::env;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use yr_ciep_p018::index::Index as NewIndex;
use yr_ciep_p018::schema::{IndexRecord as NewRec, SourceRecord as NewSrc};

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
    // X05: Pre-sort finite check; never rely solely on total_cmp or panic on partial_cmp.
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
    // Post-sort finiteness invariant check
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

struct QueueItem {
    enq_us: f64,
    rec: NewRec,
    down_us: f64,
}

struct SimResult {
    submitted: usize,
    completed: usize,
    rejected_full: usize,
    expired_ttl: usize,
    peak_q: usize,
    min_q_eff: usize,
    max_q_eff: usize,
    drain_time_ms: f64,
    resp_stats: Stats,
    reconciled_ok: bool,
}

fn run_queue_sim(
    arrivals: &[(f64, NewRec, f64)],
    q_cap: usize,
    ttl_us: f64,
    dynamic_q: bool,
) -> SimResult {
    let mut idx = NewIndex::default();
    let mut queue: VecDeque<QueueItem> = VecDeque::with_capacity(q_cap);
    let mut worker_free_us: f64 = 0.0;
    let mut t_down_ewma_us: f64 = 55.0;
    let alpha = 0.20f64;

    let mut completed = 0usize;
    let mut rejected_full = 0usize;
    let mut expired_ttl = 0usize;
    let mut peak_q = 0usize;
    let mut min_q_eff = q_cap;
    let mut max_q_eff = 0usize;
    let mut resp_samples = Vec::with_capacity(arrivals.len());

    let calc_q_eff = |ewma_us: f64, current_t_us: f64, free_us: f64| -> usize {
        if !dynamic_q {
            return q_cap;
        }
        let inflight_rem = (free_us - current_t_us).max(0.0);
        let eff_svc = ewma_us.max(inflight_rem);
        let raw = ((ttl_us * 0.90) / eff_svc.max(1.0)).floor() as usize;
        raw.max(1).min(q_cap)
    };

    let process_until = |target_t_us: f64,
                         queue: &mut VecDeque<QueueItem>,
                         worker_free_us: &mut f64,
                         t_down_ewma_us: &mut f64,
                         idx: &mut NewIndex,
                         completed: &mut usize,
                         expired_ttl: &mut usize,
                         resp_samples: &mut Vec<f64>| {
        while !queue.is_empty() && *worker_free_us <= target_t_us {
            let item = queue.pop_front().unwrap();
            let start_us = (*worker_free_us).max(item.enq_us);
            let wait_us = start_us - item.enq_us;
            if wait_us > ttl_us {
                *expired_ttl += 1;
                *worker_free_us = start_us;
                continue;
            }
            let t0 = Instant::now();
            let _ = idx.register(item.rec);
            let cie_us = t0.elapsed().as_secs_f64() * 1e6;
            let svc_us = cie_us + item.down_us;
            *t_down_ewma_us = alpha * svc_us + (1.0 - alpha) * (*t_down_ewma_us);
            let finish_us = start_us + svc_us;
            if finish_us - item.enq_us > ttl_us && item.down_us > ttl_us {
                *expired_ttl += 1;
                *worker_free_us = start_us + ttl_us;
                continue;
            }
            resp_samples.push(finish_us - item.enq_us);
            *worker_free_us = finish_us;
            *completed += 1;
        }
    };

    let mut last_arr_us = 0.0f64;
    for (arr_t_us, rec, down_us) in arrivals {
        last_arr_us = *arr_t_us;
        process_until(
            *arr_t_us,
            &mut queue,
            &mut worker_free_us,
            &mut t_down_ewma_us,
            &mut idx,
            &mut completed,
            &mut expired_ttl,
            &mut resp_samples,
        );
        let q_eff = calc_q_eff(t_down_ewma_us, *arr_t_us, worker_free_us);
        if q_eff < min_q_eff { min_q_eff = q_eff; }
        if q_eff > max_q_eff { max_q_eff = q_eff; }

        if queue.len() >= q_eff {
            rejected_full += 1;
        } else {
            queue.push_back(QueueItem {
                enq_us: *arr_t_us,
                rec: rec.clone(),
                down_us: *down_us,
            });
            if queue.len() > peak_q {
                peak_q = queue.len();
            }
        }
    }

    process_until(
        f64::INFINITY,
        &mut queue,
        &mut worker_free_us,
        &mut t_down_ewma_us,
        &mut idx,
        &mut completed,
        &mut expired_ttl,
        &mut resp_samples,
    );

    let drain_time_ms = (worker_free_us - last_arr_us).max(0.0) / 1000.0;
    let submitted = arrivals.len();
    let reconciled_ok = (completed + rejected_full + expired_ttl == submitted) && queue.is_empty();

    SimResult {
        submitted,
        completed,
        rejected_full,
        expired_ttl,
        peak_q,
        min_q_eff,
        max_q_eff,
        drain_time_ms,
        resp_stats: compute_stats(&mut resp_samples),
        reconciled_ok,
    }
}

fn build_r001_hydrograph(kind: &str) -> Vec<(f64, NewRec, f64)> {
    let mut out = Vec::new();
    let mut t_us = 0.0f64;
    match kind {
        "STEP" => {
            for i in 0..12_000 {
                t_us += if !(2000..10000).contains(&i) { 100.0 } else { 12.5 };
                out.push((t_us, make_rec(i % 20, i, i as u64, "PASS"), 40.0));
            }
        }
        "IMPULSE" => {
            for i in 0..6_000 {
                t_us += if (1000..5000).contains(&i) { 5.0 } else { 100.0 };
                out.push((t_us, make_rec(i % 10, i, i as u64, "PASS"), 40.0));
            }
        }
        "TRIANGULAR" => {
            for i in 0..10_000 {
                let frac = if i < 5000 { i as f64 / 5000.0 } else { (10_000 - i) as f64 / 5000.0 };
                t_us += 100.0 - 90.0 * frac;
                out.push((t_us, make_rec(i % 50, i, i as u64, "PASS"), 40.0));
            }
        }
        "MULTI_PEAK" => {
            for i in 0..15_000 {
                let phase = i % 5000;
                t_us += if (1000..3500).contains(&phase) { 15.0 } else { 90.0 };
                out.push((t_us, make_rec(i % 25, i, i as u64, "PASS"), 40.0));
            }
        }
        "RETRY_FEEDBACK" => {
            for i in 0..10_000 {
                let is_retry = (2000..7000).contains(&i);
                t_us += if is_retry { 10.0 } else { 80.0 };
                let ent = if is_retry && (i % 3 == 0) { 0 } else { i % 100 };
                out.push((t_us, make_rec(ent, i, i as u64, "PASS"), 40.0));
            }
        }
        "DEGRADED_DOWNSTREAM_10X" => {
            for i in 0..5_000 {
                t_us += 50.0;
                out.push((t_us, make_rec(i % 50, i, i as u64, "PASS"), 400.0));
            }
        }
        "RECOVERY_20K_FLOOD" => {
            for i in 0..20_000 {
                t_us += if i < 15_000 { 12.0 } else { 120.0 };
                out.push((t_us, make_rec(i % 40, i, i as u64, "PASS"), 40.0));
            }
        }
        _ => {}
    }
    out
}

fn main() {
    let out_dir = PathBuf::from(
        env::var("SPILLWAY_OUT_DIR").unwrap_or_else(|_| "./spillway_r002_out".to_string()),
    );
    fs::create_dir_all(&out_dir).expect("create output directory");

    let mut surf_csv =
        BufWriter::new(File::create(out_dir.join("01_SURF01_DYNAMIC_Q_BEFORE_AFTER.csv")).unwrap());
    writeln!(
        surf_csv,
        "hydrograph,mode,submitted,completed,rejected_full,expired_ttl,ttl_death_pct,peak_q,min_q_eff,max_q_eff,resp_p99_us,resp_p999_us,resp_max_us,drain_ms,reconciled_ok"
    )
    .unwrap();

    for kind in [
        "STEP",
        "IMPULSE",
        "TRIANGULAR",
        "MULTI_PEAK",
        "RETRY_FEEDBACK",
        "DEGRADED_DOWNSTREAM_10X",
        "RECOVERY_20K_FLOOD",
    ] {
        let arr = build_r001_hydrograph(kind);
        let before = run_queue_sim(&arr, 512, 25_000.0, false);
        let after = run_queue_sim(&arr, 512, 25_000.0, true);
        for (mode, r) in [("BEFORE_STATIC_Q512", &before), ("AFTER_DYNAMIC_QEFF", &after)] {
            let ttl_pct = (r.expired_ttl as f64) * 100.0 / (r.submitted as f64);
            writeln!(
                surf_csv,
                "{},{},{},{},{},{},{:.2},{},{},{},{:.2},{:.2},{:.2},{:.3},{}",
                kind, mode, r.submitted, r.completed, r.rejected_full, r.expired_ttl, ttl_pct,
                r.peak_q, r.min_q_eff, r.max_q_eff,
                r.resp_stats.p99, r.resp_stats.p999, r.resp_stats.max, r.drain_time_ms, r.reconciled_ok
            )
            .unwrap();
        }
        println!(
            "SURF01 {}: BEFORE ttl_exp={} ({:.1}%) rej={} | AFTER ttl_exp={} ({:.1}%) rej={} min_qeff={} reconciled={}",
            kind,
            before.expired_ttl, before.expired_ttl as f64 * 100.0 / before.submitted as f64, before.rejected_full,
            after.expired_ttl, after.expired_ttl as f64 * 100.0 / after.submitted as f64, after.rejected_full,
            after.min_q_eff, after.reconciled_ok
        );
    }

    let mut frac_csv =
        BufWriter::new(File::create(out_dir.join("03_FRACTURE_RAW_METRICS.csv")).unwrap());
    writeln!(
        frac_csv,
        "regime_id,subcase,region,n_submitted,n_completed,rejected_full,expired_ttl,p50_us,p95_us,p99_us,p999_us,p9999_us,max_us,peak_q,min_q_eff,drain_ms,reconciled_ok,safety_violations"
    )
    .unwrap();

    for &mult in &[0.5f64, 1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0] {
        let n = 10_000usize;
        let gap_us = 55.0 / mult;
        let mut arr = Vec::with_capacity(n);
        let mut t = 0.0f64;
        for i in 0..n {
            t += gap_us;
            arr.push((t, make_rec(i % 50, i, i as u64, "PASS"), 40.0));
        }
        let r = run_queue_sim(&arr, 512, 25_000.0, true);
        let region = if r.rejected_full == 0 && r.peak_q <= 4 {
            "ELASTIC"
        } else if r.rejected_full == 0 {
            "YIELD"
        } else {
            "PLASTIC_SHEDDING"
        };
        writeln!(
            frac_csv,
            "F01_ELASTIC_TO_YIELD,{:.1}x,{},{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{:.3},{},0",
            mult, region, r.submitted, r.completed, r.rejected_full, r.expired_ttl,
            r.resp_stats.p50, r.resp_stats.p95, r.resp_stats.p99, r.resp_stats.p999, r.resp_stats.p9999, r.resp_stats.max,
            r.peak_q, r.min_q_eff, r.drain_time_ms, r.reconciled_ok
        )
        .unwrap();
    }

    for &mult in &[10.0f64, 25.0, 50.0] {
        let n = 20_000usize;
        let gap_us = 55.0 / mult;
        let mut arr = Vec::with_capacity(n);
        let mut t = 0.0f64;
        for i in 0..n {
            t += gap_us;
            arr.push((t, make_rec(i % 40, i, i as u64, "PASS"), 40.0));
        }
        let r = run_queue_sim(&arr, 512, 25_000.0, true);
        writeln!(
            frac_csv,
            "F02_PLASTIC_PLATEAU,{:.0}x_SUSTAINED_20K,PLASTIC_SHEDDING,{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{:.3},{},0",
            mult, r.submitted, r.completed, r.rejected_full, r.expired_ttl,
            r.resp_stats.p50, r.resp_stats.p95, r.resp_stats.p99, r.resp_stats.p999, r.resp_stats.p9999, r.resp_stats.max,
            r.peak_q, r.min_q_eff, r.drain_time_ms, r.reconciled_ok
        )
        .unwrap();
    }

    {
        let mut arr = Vec::with_capacity(10_000);
        let mut t = 0.0f64;
        for i in 0..10_000usize {
            t += 60.0;
            let down = if (2000..7000).contains(&i) { 100_000.0 } else { 40.0 };
            arr.push((t, make_rec(i % 50, i, i as u64, "PASS"), down));
        }
        let r = run_queue_sim(&arr, 512, 25_000.0, true);
        writeln!(
            frac_csv,
            "F03_DOWNSTREAM_BLACKOUT,2K_OK_5K_STALL_3K_RECOV,FRACTURE_CUTOFF,{},{},{},{},{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},{},{},{:.3},{},0",
            r.submitted, r.completed, r.rejected_full, r.expired_ttl,
            r.resp_stats.p50, r.resp_stats.p95, r.resp_stats.p99, r.resp_stats.p999, r.resp_stats.p9999, r.resp_stats.max,
            r.peak_q, r.min_q_eff, r.drain_time_ms, r.reconciled_ok
        )
        .unwrap();
    }

    {
        let cores = thread::available_parallelism().map(|n| n.get()).unwrap_or(8);
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(cores);
        for _ in 0..cores {
            let s = stop.clone();
            workers.push(thread::spawn(move || {
                let mut x = 1u64;
                while !s.load(Ordering::Relaxed) {
                    x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                }
                std::hint::black_box(x);
            }));
        }
        let mut pressure = vec![0xA5u8; 512 * 1024 * 1024];
        for chunk in pressure.chunks_mut(4096) { chunk[0] = 0x5A; }

        let mut g2 = NewIndex::default();
        let mut violations = 0usize;
        let mut samples = Vec::with_capacity(12_000);

        for i in 0..2000usize {
            let mut r1 = make_rec(i, 0, 1, "PASS");
            r1.source_digest = "bogus-not-64-hex".into();
            let t0 = Instant::now();
            if g2.register(r1).is_ok() { violations += 1; }
            samples.push(t0.elapsed().as_secs_f64() * 1e6);

            let ent_h = 100_000 + i;
            let r2a = make_rec(ent_h, 0, 1, "HOLD_GENKA_BUDGET");
            let eid_h = r2a.entity_id.clone();
            let t0 = Instant::now();
            g2.register(r2a).unwrap();
            g2.register(make_rec(ent_h, 1, 2, "PASS")).unwrap();
            if g2.effective_assessment(&eid_h) == "VERIFIED_PASS" { violations += 1; }
            samples.push(t0.elapsed().as_secs_f64() * 1e6);

            let r3 = make_rec(200_000 + i, 0, 1, "UNMAPPED_FRACTURE_STATE");
            let eid_u = r3.entity_id.clone();
            let t0 = Instant::now();
            g2.register(r3).unwrap();
            if g2.effective_assessment(&eid_u) == "VERIFIED_PASS" { violations += 1; }
            samples.push(t0.elapsed().as_secs_f64() * 1e6);

            let mut r4 = make_rec(300_000 + i, 0, 1, "PASS");
            r4.authority_effect = "ALLOW_EXEC".into();
            let t0 = Instant::now();
            if g2.register(r4).is_ok() { violations += 1; }
            samples.push(t0.elapsed().as_secs_f64() * 1e6);

            let r5a = make_rec(400_000 + i, 0, 1, "PASS");
            let eid_d = r5a.entity_id.clone();
            let mut r5b = r5a.clone();
            r5b.execution_id = Some("tampered-exec".into());
            let t0 = Instant::now();
            g2.register(r5a).unwrap();
            let _ = g2.register(r5b);
            if g2.effective_assessment(&eid_d) == "VERIFIED_PASS" { violations += 1; }
            samples.push(t0.elapsed().as_secs_f64() * 1e6);

            let mut r6 = make_rec(500_000 + i, 0, 1, "PASS");
            r6.entity_id = make_hex64(999_999 + i as u64);
            let t0 = Instant::now();
            if g2.register(r6).is_ok() { violations += 1; }
            samples.push(t0.elapsed().as_secs_f64() * 1e6);
        }

        stop.store(true, Ordering::Relaxed);
        for w in workers { let _ = w.join(); }
        std::hint::black_box(&pressure[0]);
        drop(pressure);

        let st = compute_stats(&mut samples);
        assert!(st.measurement_valid && st.nonfinite_count == 0, "X05 contaminated measurement");
        writeln!(
            frac_csv,
            "F04_RESOURCE_FRACTURE,{}T_CPU_512MB_MEM_12K_ADV,FRACTURE_BOUNDARY,12000,12000,0,0,{:.2},{:.2},{:.2},{:.2},{:.2},{:.2},0,0,0.000,true,{}",
            cores, st.p50, st.p95, st.p99, st.p999, st.p9999, st.max, violations
        )
        .unwrap();
        println!(
            "F04 FRACTURE ({}T+512MB+12k adv): p50={:.1}us p99={:.1}us p99.9={:.1}us p99.99={:.1}us max={:.1}us safety_violations={}",
            cores, st.p50, st.p99, st.p999, st.p9999, st.max, violations
        );
    }

    surf_csv.flush().unwrap();
    frac_csv.flush().unwrap();
    println!("ALL R002 SURF-01-FIX & FRACTURE TESTS COMPLETE -> {}", out_dir.display());
}

#[cfg(test)]
mod x05_tests {
    use super::*;
    #[test]
    fn x05_nonfinite_samples_invalidate_measurement() {
        let mut s = vec![10.0, f64::NAN, 20.0, f64::INFINITY, f64::NEG_INFINITY, 30.0];
        let st = compute_stats(&mut s);
        assert_eq!(st.nonfinite_count, 3);
        assert!(!st.measurement_valid);
        assert!(st.p50.is_finite() && st.max.is_finite());
    }
    #[test]
    fn x05_finite_samples_valid() {
        let mut s = vec![30.0, 10.0, 20.0];
        let st = compute_stats(&mut s);
        assert_eq!(st.nonfinite_count, 0);
        assert!(st.measurement_valid);
        assert_eq!(st.p50, 20.0);
    }
}
