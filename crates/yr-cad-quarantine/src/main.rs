use std::env;
use std::fs;
use std::process;
use yr_cad_quarantine::{quarantine_cad, CadFormat, EXIT_INCONCLUSIVE};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 || args[1] != "check" {
        eprintln!("usage: yr-cad-quarantine check <dxf|p21|sfc|jww> <FILE>");
        process::exit(EXIT_INCONCLUSIVE);
    }
    let fmt = match args[2].as_str() {
        "dxf" => CadFormat::Dxf,
        "p21" => CadFormat::P21,
        "sfc" => CadFormat::Sfc,
        "jww" => CadFormat::Jww,
        _ => {
            eprintln!("INCONCLUSIVE: unknown format");
            process::exit(EXIT_INCONCLUSIVE);
        }
    };
    let raw = match fs::read(&args[3]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("INCONCLUSIVE: {e}");
            process::exit(EXIT_INCONCLUSIVE);
        }
    };
    let v = quarantine_cad(fmt, &raw);
    println!(
        "{{\"tool\":\"yr-cad-quarantine\",\"format\":\"{}\",\"verdict\":\"{}\",\"exit_code\":{},\"reason\":\"{}\"}}",
        v.format, v.verdict, v.exit_code, v.reason
    );
    process::exit(v.exit_code);
}
