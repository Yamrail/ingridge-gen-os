//! Zero-dependency CLI for `yr-cvss4` (`score`, `diff`, `batch-jsonl`).
//! UTF-8 JSON on stdout (exit 0); structured JSON error on stderr (non-zero exit, empty stdout).

use std::io::{self, BufRead, Write};
use std::process::ExitCode;

use yr_cvss4::{diff_vectors, score_vector, Cvss4Score, SupplementalMetrics, VectorDiff};

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_supplemental_json(s: &SupplementalMetrics) -> String {
    let mut pairs = Vec::new();
    if let Some(v) = s.safety {
        pairs.push(format!("\"S\":{}", json_escape(v)));
    }
    if let Some(v) = s.automatable {
        pairs.push(format!("\"AU\":{}", json_escape(v)));
    }
    if let Some(v) = s.recovery {
        pairs.push(format!("\"R\":{}", json_escape(v)));
    }
    if let Some(v) = s.value_density {
        pairs.push(format!("\"V\":{}", json_escape(v)));
    }
    if let Some(v) = s.response_effort {
        pairs.push(format!("\"RE\":{}", json_escape(v)));
    }
    if let Some(v) = s.provider_urgency {
        pairs.push(format!("\"U\":{}", json_escape(v)));
    }
    format!("{{{}}}", pairs.join(","))
}

fn score_to_json(s: &Cvss4Score) -> String {
    format!(
        "{{\"vector\":{},\"score\":{:.1},\"score_tenths\":{},\"severity\":{},\"nomenclature\":{},\"macrovector\":{},\"supplemental\":{}}}",
        json_escape(&s.vector),
        s.score,
        s.score_tenths,
        json_escape(s.severity.as_str()),
        json_escape(s.nomenclature.as_str()),
        json_escape(&s.macrovector),
        format_supplemental_json(&s.supplemental),
    )
}

fn diff_to_json(d: &VectorDiff) -> String {
    let changes: Vec<String> = d
        .changed_metrics
        .iter()
        .map(|c| {
            format!(
                "{{\"metric\":{},\"from\":{},\"to\":{}}}",
                json_escape(c.metric),
                json_escape(c.from),
                json_escape(c.to)
            )
        })
        .collect();
    format!(
        "{{\"old_vector\":{},\"new_vector\":{},\"old_score\":{:.1},\"new_score\":{:.1},\"old_score_tenths\":{},\"new_score_tenths\":{},\"delta_tenths\":{},\"direction\":{},\"changed_metrics\":[{}]}}",
        json_escape(&d.old_vector),
        json_escape(&d.new_vector),
        d.old_score,
        d.new_score,
        d.old_score_tenths,
        d.new_score_tenths,
        d.delta_tenths,
        json_escape(d.direction),
        changes.join(","),
    )
}

fn emit_error(code: &str, message: &str) -> ExitCode {
    let _ = writeln!(
        io::stderr(),
        "{{\"error\":{},\"message\":{}}}",
        json_escape(code),
        json_escape(message)
    );
    ExitCode::from(1)
}

fn extract_batch_vector(line: &str) -> &str {
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.starts_with('{') {
        if let Some(pos) = trimmed.find("\"vector\"") {
            let after = &trimmed[pos + 8..];
            if let Some(colon) = after.find(':') {
                let val_part = after[colon + 1..].trim_start();
                if let Some(rest) = val_part.strip_prefix('"') {
                    if let Some(end_q) = rest.find('"') {
                        return &rest[..end_q];
                    }
                }
            }
        }
    }
    trimmed
}

fn print_help() {
    let _ = writeln!(
        io::stdout(),
        "yr-cvss4 {} — Deterministic CVSS v4.0 Display-Meter Sensor\n\
         \n\
         NOTICE (Non-Authority / No-Warranty):\n\
           This tool is a display-meter sensor only (authority_effect: NONE).\n\
           It provides NO legal, certification, or risk-acceptance authority or warranty.\n\
           Always present scores with their canonical CVSS v4.0 vector and nomenclature.\n\
         \n\
         USAGE:\n\
           yr-cvss4 score <CVSS_V4_VECTOR>\n\
           yr-cvss4 diff <OLD_VECTOR> <NEW_VECTOR>\n\
           yr-cvss4 batch-jsonl\n\
           yr-cvss4 --help | -h",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        return emit_error("usage", "Usage: yr-cvss4 <score <VEC> | diff <OLD> <NEW> | batch-jsonl | --help>");
    }
    match args[1].as_str() {
        "--help" | "-h" | "help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "score" => {
            if args.len() != 3 {
                return emit_error("usage", "Usage: yr-cvss4 score <VECTOR>");
            }
            match score_vector(&args[2]) {
                Ok(s) => {
                    let _ = writeln!(io::stdout(), "{}", score_to_json(&s));
                    ExitCode::SUCCESS
                }
                Err(e) => emit_error("parse_error", &e.to_string()),
            }
        }
        "diff" => {
            if args.len() != 4 {
                return emit_error("usage", "Usage: yr-cvss4 diff <OLD_VECTOR> <NEW_VECTOR>");
            }
            match diff_vectors(&args[2], &args[3]) {
                Ok(d) => {
                    let _ = writeln!(io::stdout(), "{}", diff_to_json(&d));
                    ExitCode::SUCCESS
                }
                Err(e) => emit_error("parse_error", &e.to_string()),
            }
        }
        "batch-jsonl" => {
            let stdin = io::stdin();
            let stdout = io::stdout();
            let mut out = io::BufWriter::new(stdout.lock());
            let mut failed = false;
            for line_res in stdin.lock().lines() {
                let line = match line_res {
                    Ok(l) => l,
                    Err(e) => return emit_error("io_error", &e.to_string()),
                };
                if line.trim().is_empty() {
                    continue;
                }
                let vec_str = extract_batch_vector(&line);
                match score_vector(vec_str) {
                    Ok(s) => {
                        let _ = writeln!(out, "{}", score_to_json(&s));
                    }
                    Err(e) => {
                        failed = true;
                        let _ = writeln!(
                            io::stderr(),
                            "{{\"error\":\"parse_error\",\"vector\":{},\"message\":{}}}",
                            json_escape(vec_str),
                            json_escape(&e.to_string())
                        );
                    }
                }
            }
            let _ = out.flush();
            if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        other => emit_error("unknown_command", &format!("unknown subcommand: {other}")),
    }
}
