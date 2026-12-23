//! CLI entrypoint for `yr-gen-supervisor` (deterministic JSON output, fail-closed exit codes).

use std::path::PathBuf;
use std::process::ExitCode;
use yr_gen_supervisor::isolation::current_isolation_profile;
use yr_gen_supervisor::ledger::{append_ledger, verify_ledger_file, EventType, LedgerEventInput};
use yr_gen_supervisor::probe::HostProbeConfig;
use yr_gen_supervisor::sha256::sha256_file_hex;
use yr_gen_supervisor::store::{atomic_activate, atomic_rollback, generation_dir, seal_generation};
use yr_gen_supervisor::supervisor::{supervised_boot, SupervisorConfig};

fn usage() -> ExitCode {
    eprintln!(
        "usage:\n  \
         yr-gen-supervisor seal --root <dir> --gen <id>\n  \
         yr-gen-supervisor activate --root <dir> --gen <id> --ledger <path>\n  \
         yr-gen-supervisor boot --root <dir> --env-gate <bin> --ledger <path> --sandbox-base <dir> --worker <bin> [--device-kind <k>] [--device-id <id>] [--seed <n>]\n  \
         yr-gen-supervisor rollback --root <dir> --ledger <path>\n  \
         yr-gen-supervisor verify-ledger --ledger <path>"
    );
    ExitCode::from(14)
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    let mut i = 0;
    while i + 1 < args.len() {
        if args[i] == name {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(sub) = args.first().map(String::as_str) else {
        return usage();
    };
    let rest = &args[1..];
    match sub {
        "seal" => {
            let (Some(root), Some(gen)) = (flag_val(rest, "--root"), flag_val(rest, "--gen")) else {
                return usage();
            };
            match seal_generation(&PathBuf::from(root), &gen) {
                Ok(sha) => {
                    println!("{{\"verdict\":\"SEALED\",\"generation_id\":\"{gen}\",\"sums_sha256\":\"{sha}\"}}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("seal error: {e}");
                    ExitCode::from(10)
                }
            }
        }
        "activate" => {
            let (Some(root), Some(gen), Some(ledger)) = (
                flag_val(rest, "--root"),
                flag_val(rest, "--gen"),
                flag_val(rest, "--ledger"),
            ) else {
                return usage();
            };
            let root_p = PathBuf::from(root);
            match atomic_activate(&root_p, &gen) {
                Ok(prev) => {
                    let m_sha = generation_dir(&root_p, &gen)
                        .and_then(|d| sha256_file_hex(&d.join("env_manifest.yaml")))
                        .unwrap_or_else(|_| "0".repeat(64));
                    if let Err(e) = append_ledger(
                        &PathBuf::from(ledger),
                        &LedgerEventInput {
                            generation_id: &gen,
                            previous_generation_id: prev.as_deref(),
                            environment_manifest_sha256: &m_sha,
                            boot_eligible: false,
                            isolation_profile: current_isolation_profile(),
                            event_type: EventType::GenActivate,
                            detail: "atomic current pointer switched",
                        },
                    ) {
                        eprintln!("ledger error: {e}");
                        return ExitCode::from(12);
                    }
                    println!("{{\"verdict\":\"ACTIVATED\",\"generation_id\":\"{gen}\"}}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("activate error: {e}");
                    ExitCode::from(10)
                }
            }
        }
        "boot" => {
            let (Some(root), Some(env_gate), Some(ledger), Some(sandbox), Some(worker)) = (
                flag_val(rest, "--root"),
                flag_val(rest, "--env-gate"),
                flag_val(rest, "--ledger"),
                flag_val(rest, "--sandbox-base"),
                flag_val(rest, "--worker"),
            ) else {
                return usage();
            };
            let dk = flag_val(rest, "--device-kind").unwrap_or_else(|| "CPU_ONLY".to_string());
            let di = flag_val(rest, "--device-id").unwrap_or_else(|| "host-cpu".to_string());
            let seed = flag_val(rest, "--seed")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(42);
            let cfg = SupervisorConfig {
                root_dir: PathBuf::from(root),
                env_gate_bin: PathBuf::from(env_gate),
                kern_gate_bin: None,
                kern_envelope_path: None,
                ledger_path: PathBuf::from(ledger),
                sandbox_base_dir: PathBuf::from(sandbox),
                worker_program: PathBuf::from(worker),
                worker_args: Vec::new(),
                probe_config: HostProbeConfig::probe_host(&dk, &di, seed),
                memory_limit_bytes: 512 * 1024 * 1024,
            };
            match supervised_boot(&cfg) {
                Ok(out) => {
                    println!(
                        "{{\"verdict\":\"{}\",\"active_generation\":\"{}\",\"boot_eligible\":{},\"environment_manifest_sha256\":\"{}\"}}",
                        out.verdict, out.active_generation, out.boot_eligible, out.environment_manifest_sha256
                    );
                    if out.verdict == "ALLOW" {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(10)
                    }
                }
                Err(e) => {
                    eprintln!("boot error: {e}");
                    ExitCode::from(12)
                }
            }
        }
        "rollback" => {
            let (Some(root), Some(ledger)) = (flag_val(rest, "--root"), flag_val(rest, "--ledger"))
            else {
                return usage();
            };
            let root_p = PathBuf::from(root);
            match atomic_rollback(&root_p) {
                Ok((failed, restored)) => {
                    let m_sha = generation_dir(&root_p, &restored)
                        .and_then(|d| sha256_file_hex(&d.join("env_manifest.yaml")))
                        .unwrap_or_else(|_| "0".repeat(64));
                    let _ = append_ledger(
                        &PathBuf::from(ledger),
                        &LedgerEventInput {
                            generation_id: &restored,
                            previous_generation_id: Some(&failed),
                            environment_manifest_sha256: &m_sha,
                            boot_eligible: true,
                            isolation_profile: current_isolation_profile(),
                            event_type: EventType::GenRollback,
                            detail: "explicit human rollback",
                        },
                    );
                    println!(
                        "{{\"verdict\":\"ROLLED_BACK\",\"from\":\"{failed}\",\"to\":\"{restored}\"}}"
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("rollback error: {e}");
                    ExitCode::from(10)
                }
            }
        }
        "verify-ledger" => {
            let Some(ledger) = flag_val(rest, "--ledger") else {
                return usage();
            };
            match verify_ledger_file(&PathBuf::from(ledger)) {
                Ok((count, head)) => {
                    println!("{{\"verdict\":\"VALID\",\"entries\":{count},\"head_sha256\":\"{head}\"}}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ledger tamper/error: {e}");
                    ExitCode::from(11)
                }
            }
        }
        _ => usage(),
    }
}
