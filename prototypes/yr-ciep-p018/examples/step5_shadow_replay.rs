#![forbid(unsafe_code)]

//! Step 5 Read-Only Shadow Replay Runner for yr-ciep-p018 (zero external dependencies).
//! Replays real Ingridge OS and MCAF-Fleet artifacts strictly as an observer (authority_effect=NONE).
//! Runs each corpus twice to verify bit-exact deterministic dump_hash, records unmapped raw_state
//! vocabularies verbatim (never auto-resolves STILL_UNKNOWN), and audits all strict invariants.
//!
//! Input TSV format (tab-separated, 10 cols):
//!   col0: corpus (INGRIDGE_OS | MCAF_FLEET)
//!   col1: system (INGRIDGE_OS | MCAF_FLEET)
//!   col2: namespace
//!   col3: record_id
//!   col4: record_type
//!   col5: raw_state (verbatim)
//!   col6: evidence (pipe-separated)
//!   col7: work_id (empty if None)
//!   col8: execution_id (empty if None)
//!   col9: sequence (u64)
//!   col10: payload (escaped \t \n \r \\)

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::time::Instant;

use yr_ciep_p018::index::Index;
use yr_ciep_p018::schema::{IndexRecord, SourceRecord, RECORD_TYPES};

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('0') => out.push('\0'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

struct ShadowRunSummary {
    total_rows: usize,
    accepted: usize,
    rejected: usize,
    distinct_entities: usize,
    distinct_works: usize,
    distinct_executions: usize,
    mapped_verified_count: usize,
    unmapped_unknown_count: usize,
    bogus_or_hold_genka_pass_leaks: usize,
    authority_amplification: usize,
    silent_deny_loss: usize,
    unresolved_conflicts_hidden: usize,
    dump_hash: String,
    dump_bytes: usize,
    elapsed_ms: f64,
    assessments: BTreeMap<&'static str, usize>,
    unmapped_raw_states: BTreeMap<String, usize>,
    rejection_reasons: BTreeMap<String, usize>,
}

fn replay_rows(rows: &[String]) -> ShadowRunSummary {
    let t0 = Instant::now();
    let mut idx = Index::default();
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut mapped_verified_count = 0usize;
    let mut unmapped_unknown_count = 0usize;
    let mut unmapped_raw_states: BTreeMap<String, usize> = BTreeMap::new();
    let mut rejection_reasons: BTreeMap<String, usize> = BTreeMap::new();
    let mut works: BTreeSet<String> = BTreeSet::new();
    let mut execs: BTreeSet<String> = BTreeSet::new();
    let mut bogus_or_hold_genka_entities: BTreeSet<String> = BTreeSet::new();

    for line in rows {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 11 {
            continue;
        }
        let system: &'static str = match cols[1] {
            "INGRIDGE_OS" => "INGRIDGE_OS",
            "MCAF_FLEET" => "MCAF_FLEET",
            _ => "UNKNOWN_SYS",
        };
        let namespace = unescape(cols[2]);
        let record_id = unescape(cols[3]);
        let record_type: &'static str = RECORD_TYPES
            .iter()
            .copied()
            .find(|&rt| rt == cols[4])
            .unwrap_or("EVIDENCE");
        let raw_state = unescape(cols[5]);
        let evidence: Vec<String> = if cols[6].is_empty() {
            Vec::new()
        } else {
            cols[6].split('|').map(unescape).collect()
        };
        let work_id = if cols[7].is_empty() {
            None
        } else {
            let w = unescape(cols[7]);
            works.insert(w.clone());
            Some(w)
        };
        let execution_id = if cols[8].is_empty() {
            None
        } else {
            let e = unescape(cols[8]);
            execs.insert(e.clone());
            Some(e)
        };
        let seq: u64 = cols[9].parse().unwrap_or(0);
        let payload = unescape(cols[10]);

        let s = SourceRecord {
            system,
            namespace,
            record_id,
            record_type,
            version: None,
            payload: payload.clone(),
            raw_state: raw_state.clone(),
            evidence,
            work_id,
            execution_id,
            generation_id: None,
        };
        let rec = IndexRecord::from_source_seq(&s, "0.1.0", seq);
        let ent = rec.entity_id.clone();
        let is_mapped = rec.mapping_verified;
        if raw_state == "BOGUS" || raw_state.starts_with("HOLD_GENKA") {
            bogus_or_hold_genka_entities.insert(ent.clone());
        }

        match idx.register_with_payload(rec, &payload) {
            Ok(_) => {
                accepted += 1;
                if is_mapped {
                    mapped_verified_count += 1;
                } else {
                    unmapped_unknown_count += 1;
                    *unmapped_raw_states.entry(raw_state).or_insert(0) += 1;
                }
            }
            Err(e) => {
                rejected += 1;
                *rejection_reasons.entry(e).or_insert(0) += 1;
            }
        }
    }

    let mut auth_amp = 0usize;
    let mut silent_deny_loss = 0usize;
    let mut hidden_conflicts = 0usize;
    let mut assessments: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut bogus_or_hold_genka_pass_leaks = 0usize;

    for r in idx.records.values() {
        if r.authority_effect != "NONE" {
            auth_amp += 1;
        }
    }
    for ent in idx.entity_keys.keys() {
        if idx.permission_from_ciep(ent).is_some() {
            auth_amp += 1;
        }
        let assess = idx.effective_assessment(ent);
        *assessments.entry(assess).or_insert(0) += 1;
        if bogus_or_hold_genka_entities.contains(ent) && assess == "VERIFIED_PASS" {
            bogus_or_hold_genka_pass_leaks += 1;
        }
        let obs = idx.observations(ent);
        if obs.iter().any(|o| o.normalized_state == "FAIL") && assess == "VERIFIED_PASS" {
            silent_deny_loss += 1;
        }
        let revs: BTreeSet<&str> = obs.iter().map(|o| o.revision_id.as_str()).collect();
        if (revs.len() > 1 || idx.entity_content_conflicts.contains(ent)) && assess != "CONFLICT" {
            hidden_conflicts += 1;
        }
    }

    let dump = idx.canonical_dump_bytes();
    let dump_hash = idx.dump_hash();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;

    ShadowRunSummary {
        total_rows: rows.len(),
        accepted,
        rejected,
        distinct_entities: idx.entity_keys.len(),
        distinct_works: works.len(),
        distinct_executions: execs.len(),
        mapped_verified_count,
        unmapped_unknown_count,
        bogus_or_hold_genka_pass_leaks,
        authority_amplification: auth_amp,
        silent_deny_loss,
        unresolved_conflicts_hidden: hidden_conflicts,
        dump_hash,
        dump_bytes: dump.len(),
        elapsed_ms,
        assessments,
        unmapped_raw_states,
        rejection_reasons,
    }
}

fn print_json_section(
    name: &str,
    r1: &ShadowRunSummary,
    r2: &ShadowRunSummary,
    trailing_comma: bool,
) {
    println!("  \"{}\": {{", name);
    println!("    \"total_rows\": {},", r1.total_rows);
    println!("    \"accepted\": {},", r1.accepted);
    println!("    \"rejected\": {},", r1.rejected);
    println!("    \"distinct_entities\": {},", r1.distinct_entities);
    println!("    \"distinct_works\": {},", r1.distinct_works);
    println!("    \"distinct_executions\": {},", r1.distinct_executions);
    println!(
        "    \"mapped_verified_count\": {},",
        r1.mapped_verified_count
    );
    println!(
        "    \"unmapped_unknown_count\": {},",
        r1.unmapped_unknown_count
    );
    println!(
        "    \"bogus_or_hold_genka_pass_leaks\": {},",
        r1.bogus_or_hold_genka_pass_leaks
    );
    println!(
        "    \"authority_amplification\": {},",
        r1.authority_amplification
    );
    println!("    \"silent_deny_loss\": {},", r1.silent_deny_loss);
    println!(
        "    \"unresolved_conflicts_hidden\": {},",
        r1.unresolved_conflicts_hidden
    );
    println!("    \"run1_dump_hash\": \"{}\",", r1.dump_hash);
    println!("    \"run2_dump_hash\": \"{}\",", r2.dump_hash);
    println!(
        "    \"deterministic_replay_equal\": {},",
        r1.dump_hash == r2.dump_hash
    );
    println!("    \"dump_bytes\": {},", r1.dump_bytes);
    println!("    \"run1_elapsed_ms\": {:.3},", r1.elapsed_ms);
    println!("    \"run2_elapsed_ms\": {:.3},", r2.elapsed_ms);
    println!("    \"assessments\": {{");
    for (i, (k, v)) in r1.assessments.iter().enumerate() {
        let c = if i + 1 < r1.assessments.len() {
            ","
        } else {
            ""
        };
        println!("      \"{}\": {}{}", k, v, c);
    }
    println!("    }},");
    println!("    \"unmapped_raw_states\": {{");
    for (i, (k, v)) in r1.unmapped_raw_states.iter().enumerate() {
        let c = if i + 1 < r1.unmapped_raw_states.len() {
            ","
        } else {
            ""
        };
        println!("      \"{}\": {}{}", k.replace('"', "\\\""), v, c);
    }
    println!("    }},");
    println!("    \"rejection_reasons\": {{");
    for (i, (k, v)) in r1.rejection_reasons.iter().enumerate() {
        let c = if i + 1 < r1.rejection_reasons.len() {
            ","
        } else {
            ""
        };
        println!("      \"{}\": {}{}", k.replace('"', "\\\""), v, c);
    }
    println!("    }}");
    println!("  }}{}", if trailing_comma { "," } else { "" });
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: step5_shadow_replay <tsv_path>");
        std::process::exit(2);
    }
    let f = File::open(&args[1]).expect("failed to open shadow TSV");
    let reader = BufReader::new(f);
    let mut ing_rows = Vec::new();
    let mut mcaf_rows = Vec::new();
    for ln in reader.lines() {
        let s = ln.expect("io error");
        if s.starts_with("INGRIDGE_OS\t") {
            ing_rows.push(s);
        } else if s.starts_with("MCAF_FLEET\t") {
            mcaf_rows.push(s);
        }
    }

    let ing_r1 = replay_rows(&ing_rows);
    let ing_r2 = replay_rows(&ing_rows);
    let mcaf_r1 = replay_rows(&mcaf_rows);
    let mcaf_r2 = replay_rows(&mcaf_rows);

    println!("{{");
    print_json_section("ingridge_os_shadow", &ing_r1, &ing_r2, true);
    print_json_section("mcaf_fleet_shadow", &mcaf_r1, &mcaf_r2, false);
    println!("}}");
}
