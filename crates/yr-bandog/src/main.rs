use std::env;
use std::fs;
use std::process;
use yr_bandog::{quarantine_bytes, EXIT_INCONCLUSIVE};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 || args[1] != "scan" {
        eprintln!("usage: yr-bandog scan <FILE>");
        process::exit(EXIT_INCONCLUSIVE);
    }
    let raw = match fs::read(&args[2]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("INCONCLUSIVE: {e}");
            process::exit(EXIT_INCONCLUSIVE);
        }
    };
    let res = quarantine_bytes(&args[2], &raw);
    println!(
        "{{\"tool\":\"yr-bandog\",\"verdict\":\"{}\",\"exit_code\":{},\"stage\":{},\"reason\":\"{}\"}}",
        res.verdict, res.exit_code, res.stage, res.reason
    );
    process::exit(res.exit_code);
}
