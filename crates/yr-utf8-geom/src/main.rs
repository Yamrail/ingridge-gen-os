use std::env;
use std::fs;
use std::process;
use yr_utf8_geom::{precheck_geometry_text, EXIT_ACCEPT, EXIT_INCONCLUSIVE, EXIT_REJECT};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 || args[1] != "check" {
        eprintln!("usage: yr-utf8-geom check <FILE>");
        process::exit(EXIT_INCONCLUSIVE);
    }
    let raw = match fs::read(&args[2]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("INCONCLUSIVE: {e}");
            process::exit(EXIT_INCONCLUSIVE);
        }
    };
    match precheck_geometry_text(&raw) {
        Ok(()) => {
            println!("{{\"tool\":\"yr-utf8-geom\",\"verdict\":\"ACCEPT\",\"exit_code\":0,\"bytes\":{}}}", raw.len());
            process::exit(EXIT_ACCEPT);
        }
        Err(err) => {
            println!("{{\"tool\":\"yr-utf8-geom\",\"verdict\":\"REJECT\",\"exit_code\":10,\"error\":\"{err:?}\"}}");
            process::exit(EXIT_REJECT);
        }
    }
}
