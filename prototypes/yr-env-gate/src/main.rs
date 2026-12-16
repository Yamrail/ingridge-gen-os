//! yr-env-gate CLI.
//!
//! Usage:
//!   yr-env-gate check --manifest <path> --snapshot <path>
//!                     [--expected-manifest-sha256 <hex>] [--base-dir <dir>]
//!   yr-env-gate check --manifest <path> --manifest-only   (static, not for boot)
//!
//! Prints the verdict JSON (one line) to stdout and exits with the
//! verdict exit code: 0 ALLOW / 10 schema / 11 artifact digest /
//! 12 decode profile / 13 device-or-env / 14 internal-or-IO.
//! Relative artifact paths resolve against the manifest directory
//! unless --base-dir is given.

use std::path::PathBuf;
use std::process::ExitCode;

use yr_env_gate::evaluate_files;

const USAGE: &str = "usage: yr-env-gate check --manifest <path> (--snapshot <path> | --manifest-only) \
[--expected-manifest-sha256 <hex>] [--base-dir <dir>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(message) => {
            eprintln!("yr-env-gate: {message}");
            eprintln!("{USAGE}");
            ExitCode::from(14)
        }
    }
}

fn run(args: &[String]) -> Result<u8, String> {
    let mut iter = args.iter();
    match iter.next().map(String::as_str) {
        Some("check") => {}
        Some("--help") | Some("-h") | None => {
            println!("{USAGE}");
            return Ok(0);
        }
        Some(other) => return Err(format!("unknown subcommand: {other}")),
    }
    let mut manifest: Option<PathBuf> = None;
    let mut snapshot: Option<PathBuf> = None;
    let mut base_dir: Option<PathBuf> = None;
    let mut expected: Option<String> = None;
    let mut manifest_only = false;
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| -> Result<String, String> {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{name} requires a value"))
        };
        match arg.as_str() {
            "--manifest" => manifest = Some(PathBuf::from(value("--manifest")?)),
            "--snapshot" => snapshot = Some(PathBuf::from(value("--snapshot")?)),
            "--base-dir" => base_dir = Some(PathBuf::from(value("--base-dir")?)),
            "--expected-manifest-sha256" | "--expected-manifest-digest" => {
                expected = Some(value("--expected-manifest-sha256")?)
            }
            "--manifest-only" => manifest_only = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let manifest = manifest.ok_or("--manifest is required")?;
    let report = evaluate_files(
        &manifest,
        snapshot.as_deref(),
        base_dir.as_deref(),
        expected.as_deref(),
        manifest_only,
    );
    println!("{}", report.to_json());
    Ok(report.exit_code)
}
