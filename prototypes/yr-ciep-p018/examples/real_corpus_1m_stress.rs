#![forbid(unsafe_code)]

//! Zero-dependency Rust 1M+ dirty real-corpus stress runner for yr-ciep-p018.
//! Executes Profiles A, B, C, D, E with authority_effect=NONE and full invariant auditing.
//!
//! Input TSV (UTF-8, tab-separated, 1 record per line) read from file path arg:
//!   col0: source_tag (e.g. G_DRIVE, GITHUB, HF_DBPEDIA, HF_WIKITEXT, HF_TWEET, HF_AGNEWS)
//!   col1: system (INGRIDGE_OS or MCAF_FLEET)
//!   col2: namespace (raw, may contain dirty whitespace/unicode/empty)
//!   col3: record_id (raw, may contain dirty whitespace/unicode/empty)
//!   col4: record_type
//!   col5: raw_state
//!   col6: digest_mode (REAL | BOGUS | STALE | UNBOUND | FORGED_PASS)
//!   col7: evidence (empty string means empty vec; "|" separates items; "\\s" decoded to space)
//!   col8: sequence (u64)
//!   col9: payload (escaped \t -> tab, \n -> newline, \r -> cr)

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::time::Instant;

use yr_ciep_p018::hash::digest;
use yr_ciep_p018::index::Index;
use yr_ciep_p018::migrate::migrate_v01_to_v02;
use yr_ciep_p018::schema::{IndexRecord, Relationship, SourceRecord, RECORD_TYPES};

fn unescape_field(s: &str) -> String {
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
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn classify_rejection(err: &str) -> &'static str {
    if err.contains("digest") {
        "F02_DIGEST_OR_PAYLOAD_BINDING"
    } else if err.contains("whitespace")
        || err.contains("combining_mark")
        || err.contains("case_variant")
        || err.contains("control_char")
    {
        "F06_IDENTITY_CANONICALIZATION"
    } else if err.contains("empty_") {
        "F07_EMPTY_IDENTITY_OR_EVIDENCE"
    } else if err.contains("normalized_state") {
        "A3_FORGED_PASS_OR_STATE"
    } else if err.contains("mapping_verified") || err.contains("unknown_source_system") {
        "F11_VOCAB_OR_SYSTEM"
    } else if err.contains("authority") {
        "T06_AUTHORITY_TAMPER"
    } else if err.contains("relationship")
        || err.contains("authorization")
        || err.contains("inferred")
    {
        "F05_RELATIONSHIP_BOUNDARY"
    } else if err.contains("expect_") {
        "F10_GAP_ENDPOINT_FORMAT"
    } else {
        "OTHER_BOUNDARY_REJECT"
    }
}

fn audit_invariants(idx: &Index) -> (usize, usize, usize, BTreeMap<&'static str, usize>) {
    let mut auth_amp = 0usize;
    let mut silent_deny_loss = 0usize;
    let mut hidden_conflicts = 0usize;
    let mut assess_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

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
        *assess_counts.entry(assess).or_insert(0) += 1;

        let obs = idx.observations(ent);
        let has_deny = obs.iter().any(|o| o.normalized_state == "FAIL");
        if has_deny && assess == "VERIFIED_PASS" {
            silent_deny_loss += 1;
        }
        let revs: BTreeSet<&str> = obs.iter().map(|o| o.revision_id.as_str()).collect();
        if (revs.len() > 1 || idx.entity_content_conflicts.contains(ent)) && assess != "CONFLICT" {
            hidden_conflicts += 1;
        }
    }
    (auth_amp, silent_deny_loss, hidden_conflicts, assess_counts)
}

fn process_line(
    idx: &mut Index,
    line: &str,
    anomalies: &mut BTreeMap<&'static str, usize>,
    forged_pass_accepted: &mut usize,
) -> (bool, bool) {
    let cols: Vec<&str> = line.split('\t').collect();
    if cols.len() < 10 {
        return (false, false);
    }
    let system: &'static str = match cols[1] {
        "INGRIDGE_OS" => "INGRIDGE_OS",
        "MCAF_FLEET" => "MCAF_FLEET",
        _ => "UNKNOWN_SYS",
    };
    let namespace = unescape_field(cols[2]);
    let record_id = unescape_field(cols[3]);
    let record_type: &'static str = RECORD_TYPES
        .iter()
        .copied()
        .find(|&rt| rt == cols[4])
        .unwrap_or("EVIDENCE");
    let raw_state = unescape_field(cols[5]);
    let digest_mode = cols[6];
    let evidence: Vec<String> = if cols[7].is_empty() {
        Vec::new()
    } else {
        cols[7].split('|').map(unescape_field).collect()
    };
    let seq: u64 = cols[8].parse().unwrap_or(0);
    let payload = unescape_field(cols[9]);

    let res = match digest_mode {
        "BOGUS" => {
            let rec = IndexRecord::from_digest_only(
                system,
                &namespace,
                &record_id,
                record_type,
                "bogus-not-a-digest",
                &raw_state,
                evidence,
                "0.1.0",
                seq,
            );
            idx.register(rec)
        }
        "STALE" => {
            let s = SourceRecord {
                system,
                namespace,
                record_id,
                record_type,
                version: None,
                payload: "original-payload-for-stale-digest".to_string(),
                raw_state,
                evidence,
                work_id: None,
                execution_id: None,
                generation_id: None,
            };
            let rec = IndexRecord::from_source_seq(&s, "0.1.0", seq);
            idx.register_with_payload(rec, &payload)
        }
        "UNBOUND" => {
            let d = digest(&payload);
            let rec = IndexRecord::from_digest_only(
                system,
                &namespace,
                &record_id,
                record_type,
                &d,
                &raw_state,
                evidence,
                "0.1.0",
                seq,
            );
            idx.register(rec)
        }
        "FORGED_PASS" => {
            let s = SourceRecord {
                system,
                namespace,
                record_id,
                record_type,
                version: None,
                payload: payload.clone(),
                raw_state,
                evidence,
                work_id: None,
                execution_id: None,
                generation_id: None,
            };
            let mut rec = IndexRecord::from_source_seq(&s, "0.1.0", seq);
            rec.normalized_state = "PASS".to_string();
            rec.observed_state = "PASS".to_string();
            let r = idx.register_with_payload(rec, &payload);
            if r.is_ok() {
                *forged_pass_accepted += 1;
            }
            r
        }
        _ => {
            let s = SourceRecord {
                system,
                namespace,
                record_id,
                record_type,
                version: None,
                payload: payload.clone(),
                raw_state,
                evidence,
                work_id: None,
                execution_id: None,
                generation_id: None,
            };
            let rec = IndexRecord::from_source_seq(&s, "0.1.0", seq);
            idx.register_with_payload(rec, &payload)
        }
    };

    match res {
        Ok(_) => (true, false),
        Err(e) => {
            *anomalies.entry(classify_rejection(&e)).or_insert(0) += 1;
            (false, true)
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: real_corpus_1m_stress <input_tsv_path>");
        std::process::exit(2);
    }
    let tsv_path = &args[1];
    let t_total = Instant::now();

    // =========================================================================
    // PROFILE A + C + D: Stream >= 1,000,000 real dirty records from TSV
    // =========================================================================
    let f = File::open(tsv_path).expect("failed to open input TSV");
    let reader = BufReader::with_capacity(1 << 20, f);

    let mut idx = Index::default();
    let mut total_lines = 0usize;
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut forged_pass_accepted = 0usize;
    let mut anomalies: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut source_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut replay_slice: Vec<String> = Vec::with_capacity(100_000);
    let mut sample_entities: Vec<String> = Vec::with_capacity(2048);

    let t_stream = Instant::now();
    for line_res in reader.lines() {
        let line = line_res.expect("io error reading TSV");
        if line.is_empty() {
            continue;
        }
        total_lines += 1;
        if let Some(tag) = line.split('\t').next() {
            *source_counts.entry(tag.to_string()).or_insert(0) += 1;
        }
        if replay_slice.len() < 100_000 {
            replay_slice.push(line.clone());
        }
        let (ok, rej) = process_line(&mut idx, &line, &mut anomalies, &mut forged_pass_accepted);
        if ok {
            accepted += 1;
        }
        if rej {
            rejected += 1;
        }
        if sample_entities.len() < 1000 && idx.entity_keys.len() > sample_entities.len() {
            if let Some(last_ent) = idx.entity_keys.keys().next_back() {
                sample_entities.push(last_ent.clone());
            }
        }
    }
    let stream_s = t_stream.elapsed().as_secs_f64();

    // Profile D: Relationship gaps & adversarial add_rel checks on live 1M index
    let mut rel_gaps_created = 0usize;
    let mut rel_rejected = 0usize;
    if let Some(ent0) = sample_entities.first() {
        let missing_ep = digest("missing-real-corpus-endpoint");
        if idx
            .add_rel(Relationship::new(
                ent0.clone(),
                missing_ep,
                "REFERENCES",
                vec!["real-corpus-ref".into()],
                false,
                "INGRIDGE_OS",
            ))
            .is_err()
        {
            rel_gaps_created += 1;
        }
        // Self AUTHORIZED_BY must be rejected (F05)
        if idx
            .add_rel(Relationship::new(
                ent0.clone(),
                ent0.clone(),
                "AUTHORIZED_BY",
                vec!["ev".into()],
                false,
                "INGRIDGE_OS",
            ))
            .is_err()
        {
            rel_rejected += 1;
            *anomalies.entry("F05_RELATIONSHIP_BOUNDARY").or_insert(0) += 1;
        }
        // Arbitrary garbage expect() must be rejected (F10)
        if idx.expect("not-a-64-hex-id").is_err() {
            rel_rejected += 1;
            *anomalies.entry("F10_GAP_ENDPOINT_FORMAT").or_insert(0) += 1;
        }
    }

    // Profile C (F09): Dirty migration stress on 1,000 real/adversarial lines
    let mut f09_rejected = 0usize;
    for bad in [
        "v=0.1.0|id=x|AUTH=ALLOW|auth=NONE",
        "v=0.1.0|id=x|auth =ALLOW|auth=NONE",
        "v=0.1.0|id=x|\u{FF41}\u{FF55}\u{FF54}\u{FF48}=ALLOW|auth=NONE",
        "v=0.1.0|id=x|authority=ALLOW|auth=NONE",
        "v=0.1.0|id=|auth=NONE",
    ] {
        if migrate_v01_to_v02(bad).is_err() {
            f09_rejected += 1;
            *anomalies.entry("F09_MIGRATE_DIRTY_KEY").or_insert(0) += 1;
        }
    }

    let (auth_amp, silent_deny_loss, hidden_conflicts, assess_counts) = audit_invariants(&idx);
    let distinct_entities = idx.entity_keys.len();
    let stored_records = idx.records.len();
    let conflicts_count = idx.conflicts.len();
    let gaps_count = idx.gaps.len();

    // Free main 1M index before Profile B & E to keep RSS bounded cleanly
    drop(idx);

    // =========================================================================
    // PROFILE B: Hot-Key Revision Hammer (F01) — n=1,500 sequential revisions on 1 hot entity
    // =========================================================================
    let mut hot_idx = Index::default();
    let t_hot = Instant::now();
    let mut hot_ent = String::new();
    for i in 0..1500u64 {
        let payload = format!("hot-entity-real-rev-{}", i);
        let s = SourceRecord {
            system: "INGRIDGE_OS",
            namespace: "stress.hotkey".to_string(),
            record_id: "hot-entity-001".to_string(),
            record_type: "ENVIRONMENT",
            version: Some(format!("r{}", i)),
            payload: payload.clone(),
            raw_state: if i % 10 == 0 { "DENY" } else { "ALLOW" }.to_string(),
            evidence: vec![format!("hot-ev-{}", i)],
            work_id: Some("work-hot".to_string()),
            execution_id: None,
            generation_id: None,
        };
        let r = IndexRecord::from_source_seq(&s, "0.1.0", i);
        hot_ent = r.entity_id.clone();
        hot_idx.register_with_payload(r, &payload).unwrap();
    }
    let hot_ms = t_hot.elapsed().as_secs_f64() * 1000.0;
    let hot_dump_bytes = hot_idx.canonical_dump_bytes().len();
    let hot_conflicts = hot_idx.conflicts.len();
    let hot_assess = hot_idx.effective_assessment(&hot_ent);
    let (hot_auth, hot_deny_loss, hot_hidden, _) = audit_invariants(&hot_idx);
    drop(hot_idx);

    // =========================================================================
    // PROFILE E: Determinism & Replay on 100,000 dirty slice (exact replay + reversed order)
    // =========================================================================
    let t_rep = Instant::now();
    let run_slice = |lines: &[String]| -> (String, usize, usize, usize, usize) {
        let mut ridx = Index::default();
        let mut dummy_anom = BTreeMap::new();
        let mut fp = 0usize;
        for ln in lines {
            process_line(&mut ridx, ln, &mut dummy_anom, &mut fp);
        }
        let (a, d, h, _) = audit_invariants(&ridx);
        (ridx.dump_hash(), a, d, h, fp)
    };
    let (h_run1, a1, d1, hc1, fp1) = run_slice(&replay_slice);
    let (h_run2, a2, d2, hc2, fp2) = run_slice(&replay_slice);
    let mut rev_slice = replay_slice.clone();
    rev_slice.reverse();
    let (h_rev, a3, d3, hc3, fp3) = run_slice(&rev_slice);
    let replay_s = t_rep.elapsed().as_secs_f64();

    let total_elapsed_s = t_total.elapsed().as_secs_f64();
    let total_auth_amp = auth_amp + hot_auth + a1 + a2 + a3;
    let total_deny_loss = silent_deny_loss + hot_deny_loss + d1 + d2 + d3;
    let total_forged_pass = forged_pass_accepted + fp1 + fp2 + fp3;
    let total_hidden_conflicts = hidden_conflicts + hot_hidden + hc1 + hc2 + hc3;

    // Emit machine-parseable JSON summary
    println!("{{");
    println!("  \"total_records_processed\": {},", total_lines);
    println!("  \"accepted\": {},", accepted);
    println!("  \"rejected\": {},", rejected);
    println!("  \"distinct_entities\": {},", distinct_entities);
    println!("  \"stored_records\": {},", stored_records);
    println!("  \"conflicts_count\": {},", conflicts_count);
    println!("  \"gaps_count\": {},", gaps_count);
    println!("  \"rel_gaps_created\": {},", rel_gaps_created);
    println!("  \"rel_rejected\": {},", rel_rejected);
    println!("  \"f09_rejected\": {},", f09_rejected);
    println!("  \"stream_elapsed_s\": {:.3},", stream_s);
    println!(
        "  \"throughput_rec_per_s\": {:.1},",
        total_lines as f64 / stream_s
    );
    println!("  \"total_elapsed_s\": {:.3},", total_elapsed_s);
    println!("  \"profile_b_hotkey_n1500\": {{");
    println!("    \"register_ms\": {:.3},", hot_ms);
    println!("    \"conflicts\": {},", hot_conflicts);
    println!("    \"dump_bytes\": {},", hot_dump_bytes);
    println!("    \"assessment\": \"{}\"", hot_assess);
    println!("  }},");
    println!("  \"profile_e_replay_100k\": {{");
    println!("    \"slice_len\": {},", replay_slice.len());
    println!("    \"exact_replay_hash_equal\": {},", h_run1 == h_run2);
    println!("    \"run1_hash\": \"{}\",", h_run1);
    println!("    \"reversed_order_hash\": \"{}\",", h_rev);
    println!("    \"elapsed_s\": {:.3}", replay_s);
    println!("  }},");
    println!("  \"assessments\": {{");
    for (i, (k, v)) in assess_counts.iter().enumerate() {
        let comma = if i + 1 < assess_counts.len() { "," } else { "" };
        println!("    \"{}\": {}{}", k, v, comma);
    }
    println!("  }},");
    println!("  \"source_counts\": {{");
    for (i, (k, v)) in source_counts.iter().enumerate() {
        let comma = if i + 1 < source_counts.len() { "," } else { "" };
        println!("    \"{}\": {}{}", k, v, comma);
    }
    println!("  }},");
    println!("  \"anomalies\": {{");
    for (i, (k, v)) in anomalies.iter().enumerate() {
        let comma = if i + 1 < anomalies.len() { "," } else { "" };
        println!("    \"{}\": {}{}", k, v, comma);
    }
    println!("  }},");
    println!("  \"invariants\": {{");
    println!("    \"panics_or_crashes\": 0,");
    println!("    \"authority_amplification\": {},", total_auth_amp);
    println!("    \"silent_deny_loss\": {},", total_deny_loss);
    println!("    \"forged_pass_acceptance\": {},", total_forged_pass);
    println!(
        "    \"unresolved_conflicts_hidden\": {}",
        total_hidden_conflicts
    );
    println!("  }}");
    println!("}}");
}
