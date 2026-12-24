use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;
use yr_pub_quarantine::{load_allowlist, render_json, scan_tree, EXIT_INCONCLUSIVE, EXIT_REJECT};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args[1] != "scan" {
        eprintln!(
            "usage: yr-pub-quarantine scan <ROOT> [--allowlist <TSV>] [--json-out <PATH>]"
        );
        process::exit(EXIT_INCONCLUSIVE);
    }
    let root = PathBuf::from(&args[2]);
    let mut allowlist_path: Option<PathBuf> = None;
    let check_license = true; // Mandatory PQ11 enforcement (bypass permanently disabled)
    let mut json_out: Option<PathBuf> = None;

    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--allowlist" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --allowlist");
                    process::exit(EXIT_INCONCLUSIVE);
                }
                allowlist_path = Some(PathBuf::from(&args[i]));
            }
            "--no-license-check" => {
                eprintln!("REJECTED: --no-license-check bypass is permanently prohibited by PQ11_LICENSE_POLICY");
                process::exit(EXIT_REJECT);
            }
            "--json-out" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing value for --json-out");
                    process::exit(EXIT_INCONCLUSIVE);
                }
                json_out = Some(PathBuf::from(&args[i]));
            }
            other => {
                eprintln!("unknown argument: {other}");
                process::exit(EXIT_INCONCLUSIVE);
            }
        }
        i += 1;
    }

    let allowlist = match allowlist_path {
        Some(ref p) => match load_allowlist(p) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("INCONCLUSIVE: {e}");
                process::exit(EXIT_INCONCLUSIVE);
            }
        },
        None => Vec::new(),
    };

    let report = match scan_tree(&root, &allowlist, check_license) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("INCONCLUSIVE: {e}");
            process::exit(EXIT_INCONCLUSIVE);
        }
    };

    let json = render_json(&report);
    if let Some(ref out_path) = json_out {
        if let Err(e) = fs::write(out_path, json.as_bytes()) {
            eprintln!("INCONCLUSIVE: write json-out failed: {e}");
            process::exit(EXIT_INCONCLUSIVE);
        }
    }
    print!("{json}");
    process::exit(report.exit_code);
}
