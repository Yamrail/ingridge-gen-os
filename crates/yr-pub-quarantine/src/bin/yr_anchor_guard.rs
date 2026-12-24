use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use yr_pub_quarantine::anchor_guard::evaluate_anchor_manifest;
use yr_pub_quarantine::json_mini::parse_json;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut manifest_path: Option<PathBuf> = None;
    let mut remote_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" => { i += 1; if i < args.len() { manifest_path = Some(PathBuf::from(&args[i])); } }
            "--remote-heads-json" => { i += 1; if i < args.len() { remote_path = Some(PathBuf::from(&args[i])); } }
            _ => {}
        }
        i += 1;
    }
    let Some(mp) = manifest_path else {
        eprintln!("Usage: yr_anchor_guard --manifest <path> [--remote-heads-json <path>]");
        return ExitCode::from(21);
    };
    let mp_abs = fs::canonicalize(&mp).unwrap_or(mp);
    let base_dir = mp_abs.parent().map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let Ok(m_raw) = fs::read_to_string(&mp_abs) else { return ExitCode::from(21); };
    let Ok(m_val) = parse_json(&m_raw) else { return ExitCode::from(21); };
    let rem_val = match remote_path {
        Some(rp) => match fs::read_to_string(&rp).ok().and_then(|s| parse_json(&s).ok()) {
            Some(v) => Some(v),
            None => return ExitCode::from(22),
        },
        None => None,
    };
    let verdict = evaluate_anchor_manifest(&m_val, &base_dir, rem_val.as_ref());
    println!("{}", verdict.to_json_pretty());
    ExitCode::from(verdict.exit_code as u8)
}
