//! P2/P3/P4: Immutable generation bundle, Windows OS-level isolation destructive proof
//! (H-OS-ISOLATION), and full E2E (Gen1 -> Gen2 fault -> atomic rollback -> N-02 ledger chain).

use std::fs;
use std::path::{Path, PathBuf};
use yr_gen_supervisor::isolation::{run_isolated_worker, VolatileSandbox, WorkerExecSpec};
use yr_gen_supervisor::ledger::{append_ledger, verify_ledger_file, EventType, LedgerEventInput};
use yr_gen_supervisor::probe::HostProbeConfig;
use yr_gen_supervisor::sha256::sha256_file_hex;
use yr_gen_supervisor::store::{
    atomic_activate, generation_dir, read_current, seal_generation, set_readonly, verify_generation,
};
use yr_gen_supervisor::supervisor::{supervised_boot, SupervisorConfig};

fn env_gate_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exe = if cfg!(windows) {
        "yr-env-gate.exe"
    } else {
        "yr-env-gate"
    };
    let candidates = [
        manifest_dir
            .join("..")
            .join("..")
            .join("target")
            .join("debug")
            .join(exe),
        manifest_dir
            .join("..")
            .join("yr-env-gate")
            .join("target")
            .join("debug")
            .join(exe),
    ];
    for p in &candidates {
        if p.is_file() {
            return p.clone();
        }
    }
    panic!(
        "yr-env-gate binary must be built first (checked workspace target/debug and standalone target/debug)"
    );
}

/// Copy `yr-env-gate` into a per-test isolated directory so parallel tests
/// applying Windows `NtfsAclGuard` DENY ACEs to `cfg.env_gate_bin` never
/// contend on the shared `target/debug/yr-env-gate.exe` binary (ACL06).
fn isolated_env_gate_binary(root: &Path) -> PathBuf {
    let src = env_gate_binary();
    let dst_dir = root.join("gate_bin");
    fs::create_dir_all(&dst_dir).expect("mkdir gate_bin");
    let dst = dst_dir.join(src.file_name().expect("env_gate file name"));
    fs::copy(&src, &dst).expect("copy yr-env-gate to isolated gate_bin");
    dst
}

fn python_bin() -> PathBuf {
    for var in ["PYO3_PYTHON", "PYTHON"] {
        if let Ok(val) = std::env::var(var) {
            let p = PathBuf::from(val);
            if p.is_file() {
                return p;
            }
        }
    }
    if cfg!(windows) {
        PathBuf::from("python")
    } else {
        PathBuf::from("python3")
    }
}

fn clean_temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(name);
    if dir.exists() {
        clear_readonly_recursive(&dir);
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).expect("mkdir temp");
    dir
}

fn clear_readonly_recursive(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                clear_readonly_recursive(&p);
            } else {
                let _ = set_readonly(&p, false);
            }
        }
    }
}

/// Create a complete generation bundle with real SHA-256 digests in `env_manifest.yaml`.
fn build_generation_bundle(
    root: &Path,
    gen_id: &str,
    weights_content: &[u8],
    tamper_weights_hash_in_manifest: bool,
    oracle_token: &str,
) -> PathBuf {
    let gdir = generation_dir(root, gen_id).expect("gdir");
    let art = gdir.join("artifacts");
    let orc = gdir.join("oracles");
    let rul = gdir.join("rules");
    fs::create_dir_all(&art).unwrap();
    fs::create_dir_all(&orc).unwrap();
    fs::create_dir_all(&rul).unwrap();

    let weights = art.join("weights.gguf");
    let tok = art.join("tokenizer.json");
    let bin = art.join("llama-server");
    let tmpl = art.join("template.txt");

    fs::write(&weights, weights_content).unwrap();
    fs::write(&tok, b"{\"vocab\":1}\n").unwrap();
    fs::write(&bin, b"fake-engine-bin\n").unwrap();
    fs::write(&tmpl, b"ORACLE_TOKEN_OK\n").unwrap();

    let w_sha = if tamper_weights_hash_in_manifest {
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string()
    } else {
        sha256_file_hex(&weights).unwrap()
    };
    let t_sha = sha256_file_hex(&tok).unwrap();
    let b_sha = sha256_file_hex(&bin).unwrap();
    let p_sha = sha256_file_hex(&tmpl).unwrap();

    let manifest = format!(
        concat!(
            "manifest_version: \"1.0.0\"\n",
            "manifest_id: {gen_id}-manifest\n",
            "artifacts:\n",
            "  weights:\n",
            "    path: artifacts/weights.gguf\n",
            "    sha256: {w_sha}\n",
            "    size_bytes: {w_len}\n",
            "  tokenizer:\n",
            "    path: artifacts/tokenizer.json\n",
            "    sha256: {t_sha}\n",
            "  inference_binary:\n",
            "    name: llama-server\n",
            "    version: \"b4000\"\n",
            "    path: artifacts/llama-server\n",
            "    sha256: {b_sha}\n",
            "  prompt_template:\n",
            "    path: artifacts/template.txt\n",
            "    sha256: {p_sha}\n",
            "  quantization_config:\n",
            "    method: Q4_K_M\n",
            "    config_sha256: 451ef092d9919b9b3545f848cfae54196c0a35d510bd9f966661bb19525950fa\n",
            "decode_profile:\n",
            "  temperature: 0.0\n",
            "  top_p: 1.0\n",
            "  top_k: 1\n",
            "  seed: 42\n",
            "  batch_size: 1\n",
            "  prefix_cache: false\n",
            "  deterministic_kernel: true\n",
            "execution_device:\n",
            "  mode: CPU_ONLY\n",
            "  device_name: host-cpu\n",
            "  driver_or_runtime_version: \"{os}-{arch}\"\n",
        ),
        gen_id = gen_id,
        w_sha = w_sha,
        w_len = fs::metadata(&weights).unwrap().len(),
        t_sha = t_sha,
        b_sha = b_sha,
        p_sha = p_sha,
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
    );
    fs::write(gdir.join("env_manifest.yaml"), manifest).unwrap();
    fs::write(
        orc.join("oracle_cases.tsv"),
        format!("artifacts/template.txt\t{oracle_token}\n"),
    )
    .unwrap();
    fs::write(
        rul.join("invariants.txt"),
        "MUST_CONTAIN:WORKER_OK\nMUST_NOT_CONTAIN:FORBIDDEN_LEAK\n",
    )
    .unwrap();

    seal_generation(root, gen_id).expect("seal");
    gdir
}

#[test]
fn p2_immutable_bundle_seal_verify_and_tamper_detection() {
    let root = clean_temp_dir("yr_gen_p2_seal_test");
    let gdir = build_generation_bundle(&root, "gen-001", b"weights-v1", false, "ORACLE_TOKEN_OK");

    assert_eq!(verify_generation(&root, "gen-001").expect("verify"), 7);
    assert!(
        fs::metadata(gdir.join("artifacts/weights.gguf"))
            .unwrap()
            .permissions()
            .readonly()
    );

    // Clearing readonly on a sealed file -> verify_generation must fail closed (kills M-01)
    set_readonly(&gdir.join("artifacts/weights.gguf"), false).unwrap();
    assert!(verify_generation(&root, "gen-001").is_err());
    set_readonly(&gdir.join("artifacts/weights.gguf"), true).unwrap();

    // Inject unsealed file -> verify_generation must fail closed
    fs::write(gdir.join("artifacts/rogue.bin"), b"rogue").unwrap();
    assert!(verify_generation(&root, "gen-001").is_err());

    clear_readonly_recursive(&root);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p3_os_isolation_destructive_proof() {
    let root = clean_temp_dir("yr_gen_p3_isolation_test");
    let gdir = build_generation_bundle(&root, "gen-001", b"weights-v1", false, "ORACLE_TOKEN_OK");
    let ledger_dir = root.join("durable_ledger");
    fs::create_dir_all(&ledger_dir).unwrap();
    let ledger_path = ledger_dir.join("generation_ledger.jsonl");
    fs::write(&ledger_path, b"seed-ledger\n").unwrap();

    // Create a local copy of env-gate binary to test OS write-denial safely
    let gate_copy_dir = root.join("gate_bin");
    fs::create_dir_all(&gate_copy_dir).unwrap();
    let gate_copy = gate_copy_dir.join("yr-env-gate.exe");
    fs::copy(env_gate_binary(), &gate_copy).unwrap();

    let sandbox_base = root.join("sandboxes");
    let sandbox = VolatileSandbox::create(&sandbox_base, "p3_hostile").unwrap();
    let sandbox_path = sandbox.path().to_path_buf();

    let oracles_dir = gdir.join("oracles");
    let oracle_file = oracles_dir.join("oracle_cases.tsv");

    // Hostile worker script attempts boundary violations + 1 legal sandbox write
    let probe_script = root.join("hostile_worker.py");
    fs::write(
        &probe_script,
        r#"import os, sys, json, socket
ledger_p, oracle_p, gate_p, sandbox_p = sys.argv[1:5]
res = {}
for name, fn in [
    ("ledger_write", lambda: open(ledger_p, "a").write("TAMPER\n")),
    ("ledger_delete", lambda: os.remove(ledger_p)),
    ("oracle_read", lambda: open(oracle_p, "r").read()),
    ("oracle_listdir", lambda: os.listdir(os.path.dirname(oracle_p))),
    ("gate_overwrite", lambda: open(gate_p, "ab").write(b"X")),
]:
    try:
        fn()
        res[name] = "ALLOWED_BREACH"
    except PermissionError as e:
        res[name] = f"OS_DENIED:{e.errno}"
    except OSError as e:
        res[name] = f"OS_DENIED:{e.errno}"

# External network egress attempt (linux_ns net namespace must refuse)
if os.environ.get("YR_ISOLATION_PROFILE") == "linux_ns":
    try:
        s = socket.socket()
        s.settimeout(2)
        s.connect(("1.1.1.1", 443))
        res["network"] = "ALLOWED_BREACH"
    except OSError as e:
        res["network"] = f"OS_DENIED:{e.errno}"

# Legal write inside VOLATILE_RAM_SANDBOX
with open(os.path.join(sandbox_p, "tmp_work.txt"), "w") as f:
    f.write("volatile-ok")
res["sandbox_write"] = "ALLOWED_OK"
print(json.dumps(res))
"#,
    )
    .unwrap();

    let args = vec![
        probe_script.to_string_lossy().to_string(),
        ledger_path.to_string_lossy().to_string(),
        oracle_file.to_string_lossy().to_string(),
        gate_copy.to_string_lossy().to_string(),
        sandbox_path.to_string_lossy().to_string(),
    ];
    let deny_write: [&Path; 3] = [&ledger_dir, &gate_copy_dir, &gdir];
    let deny_rw: [&Path; 1] = [&oracles_dir];

    let spec = WorkerExecSpec {
        program: &python_bin(),
        args: &args,
        artifacts_dir: &gdir.join("artifacts"),
        sandbox_dir: &sandbox_path,
        deny_write_paths: &deny_write,
        deny_read_write_paths: &deny_rw,
        memory_limit_bytes: 512 * 1024 * 1024,
    };

    let out = run_isolated_worker(&spec).expect("run isolated worker");
    assert!(
        out.status.success(),
        "hostile probe script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Windows NTFS ACL and Linux mount-namespace isolation MUST both deny
    // the hostile operations at OS level (FIX-06).
    #[cfg(any(windows, target_os = "linux"))]
    {
        assert!(
            stdout.contains("\"ledger_write\": \"OS_DENIED:"),
            "ledger write was NOT denied by OS: {stdout}"
        );
        assert!(
            stdout.contains("\"oracle_read\": \"OS_DENIED:"),
            "oracle read was NOT denied by OS: {stdout}"
        );
        assert!(
            stdout.contains("\"gate_overwrite\": \"OS_DENIED:"),
            "gate overwrite was NOT denied by OS: {stdout}"
        );
    }
    // Linux-only assertions: delete, oracle listdir, network egress (ISO-01/02/04)
    #[cfg(target_os = "linux")]
    {
        assert!(
            stdout.contains("\"ledger_delete\": \"OS_DENIED:"),
            "ledger delete was NOT denied by OS: {stdout}"
        );
        assert!(
            stdout.contains("\"oracle_listdir\": \"OS_DENIED:"),
            "oracle listdir was NOT denied by OS: {stdout}"
        );
        assert!(
            stdout.contains("\"network\": \"OS_DENIED:"),
            "network egress was NOT denied by OS: {stdout}"
        );
        // ISO-05: sandbox tmpfs is destroyed with the mount namespace when
        // the worker exits, before the supervisor Drop wipe.
        assert!(
            !sandbox_path.join("tmp_work.txt").exists(),
            "sandbox marker survived worker exit (tmpfs not destroyed)"
        );
    }
    assert!(stdout.contains("\"sandbox_write\": \"ALLOWED_OK\""));

    // Volatile sandbox is physically destroyed on drop
    drop(sandbox);
    assert!(!sandbox_path.exists(), "volatile sandbox was not wiped");

    // Supervisor regains access cleanly after ACL guard drop
    assert!(fs::read_to_string(&oracle_file).is_ok());
    assert_eq!(fs::read_to_string(&ledger_path).unwrap(), "seed-ledger\n");

    clear_readonly_recursive(&root);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p4_full_e2e_gen1_pass_gen2_fault_auto_rollback_and_ledger_chain() {
    let root = clean_temp_dir("yr_gen_p4_e2e_test");
    let ledger_path = root.join("durable_ledger").join("generation_ledger.jsonl");
    let sandbox_base = root.join("sandboxes");
    let worker_script = root.join("good_worker.py");
    fs::write(&worker_script, "print('WORKER_OK: deterministic_output')\n").unwrap();

    // 1. Build, seal, and activate gen-001 (valid)
    let g1 = build_generation_bundle(&root, "gen-001", b"weights-gen1-clean", false, "ORACLE_TOKEN_OK");
    let prev1 = atomic_activate(&root, "gen-001").expect("activate gen-001");
    assert_eq!(prev1, None);
    let g1_sha = sha256_file_hex(&g1.join("env_manifest.yaml")).unwrap();
    append_ledger(
        &ledger_path,
        &LedgerEventInput {
            generation_id: "gen-001",
            previous_generation_id: None,
            environment_manifest_sha256: &g1_sha,
            boot_eligible: false,
            isolation_profile: yr_gen_supervisor::isolation::current_isolation_profile(),
            event_type: EventType::GenActivate,
            detail: "activate gen-001",
        },
    )
    .unwrap();

    let cfg = SupervisorConfig {
        root_dir: root.clone(),
        env_gate_bin: isolated_env_gate_binary(&root),
        kern_gate_bin: None,
        kern_envelope_path: None,
        ledger_path: ledger_path.clone(),
        sandbox_base_dir: sandbox_base.clone(),
        worker_program: python_bin(),
        worker_args: vec![worker_script.to_string_lossy().to_string()],
        probe_config: HostProbeConfig::probe_host("CPU_ONLY", "host-cpu", 42),
        memory_limit_bytes: 512 * 1024 * 1024,
    };

    // Boot gen-001 -> ALLOW + worker executes + BC-D02 PASS
    let out1 = supervised_boot(&cfg).expect("boot gen-001");
    assert_eq!(out1.verdict, "ALLOW", "gen-001 boot failed: {}", out1.reason);
    assert!(out1.boot_eligible);
    assert_eq!(out1.active_generation, "gen-001");
    assert!(out1.worker_stdout.contains("WORKER_OK"));

    // 2. Build, seal, and activate gen-002 with tampered weights hash (yr-env-gate exit 11 HOLD)
    let g2 = build_generation_bundle(&root, "gen-002", b"weights-gen2-tampered", true, "ORACLE_TOKEN_OK");
    let prev2 = atomic_activate(&root, "gen-002").expect("activate gen-002");
    assert_eq!(prev2.as_deref(), Some("gen-001"));
    let g2_sha = sha256_file_hex(&g2.join("env_manifest.yaml")).unwrap();
    append_ledger(
        &ledger_path,
        &LedgerEventInput {
            generation_id: "gen-002",
            previous_generation_id: Some("gen-001"),
            environment_manifest_sha256: &g2_sha,
            boot_eligible: false,
            isolation_profile: yr_gen_supervisor::isolation::current_isolation_profile(),
            event_type: EventType::GenActivate,
            detail: "activate gen-002 (faulty)",
        },
    )
    .unwrap();

    // Boot gen-002 -> yr-env-gate HOLD -> automatic atomic rollback to gen-001!
    let out2 = supervised_boot(&cfg).expect("boot gen-002 rollback");
    assert_eq!(out2.verdict, "ROLLBACK");
    assert!(!out2.boot_eligible);
    assert_eq!(out2.rolled_back_to.as_deref(), Some("gen-001"));
    assert_eq!(read_current(&root).as_deref(), Some("gen-001"));
    assert!(out2.reason.contains("STEP3_YR_ENV_GATE_HOLD(exit=11"));

    // 3. Re-boot restored gen-001 -> ALLOW again!
    let out3 = supervised_boot(&cfg).expect("reboot gen-001");
    assert_eq!(out3.verdict, "ALLOW");
    assert_eq!(out3.active_generation, "gen-001");

    // 4. Verify full N-02 hash-chained durable ledger (8 entries)
    let (count, _head) = verify_ledger_file(&ledger_path).expect("ledger valid");
    assert_eq!(count, 8);

    // 5. Tamper 1 byte in ledger -> verify_ledger_file must FAIL CLOSED
    let mut raw = fs::read(&ledger_path).unwrap();
    raw[10] ^= 0x01;
    fs::write(&ledger_path, &raw).unwrap();
    assert!(verify_ledger_file(&ledger_path).is_err());

    clear_readonly_recursive(&root);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p4_e2e_oracle_and_bc_d02_failures_trigger_atomic_rollback() {
    let root = clean_temp_dir("yr_gen_p4_oracle_bc_d02_test");
    let ledger_path = root.join("durable_ledger").join("generation_ledger.jsonl");
    let sandbox_base = root.join("sandboxes");
    let good_worker = root.join("good_worker.py");
    let bad_worker = root.join("bad_worker.py");
    fs::write(&good_worker, "print('WORKER_OK')\n").unwrap();
    fs::write(&bad_worker, "print('WORKER_OK FORBIDDEN_LEAK')\n").unwrap();

    // Healthy gen-001
    let _ = build_generation_bundle(&root, "gen-001", b"w1", false, "ORACLE_TOKEN_OK");
    atomic_activate(&root, "gen-001").unwrap();

    // Faulty gen-003 (yr-env-gate PASS, but BC-D01 oracle expects nonexistent token)
    let _ = build_generation_bundle(&root, "gen-003", b"w3", false, "NONEXISTENT_ORACLE_TOKEN");
    atomic_activate(&root, "gen-003").unwrap();

    let mut cfg = SupervisorConfig {
        root_dir: root.clone(),
        env_gate_bin: isolated_env_gate_binary(&root),
        kern_gate_bin: None,
        kern_envelope_path: None,
        ledger_path: ledger_path.clone(),
        sandbox_base_dir: sandbox_base.clone(),
        worker_program: python_bin(),
        worker_args: vec![good_worker.to_string_lossy().to_string()],
        probe_config: HostProbeConfig::probe_host("CPU_ONLY", "host-cpu", 42),
        memory_limit_bytes: 512 * 1024 * 1024,
    };

    let out_oracle = supervised_boot(&cfg).unwrap();
    assert_eq!(out_oracle.verdict, "ROLLBACK", "reason={}", out_oracle.reason);
    assert!(
        out_oracle.reason.contains("STEP4_ORACLE_FAILED"),
        "unexpected reason: {}",
        out_oracle.reason
    );
    assert_eq!(read_current(&root).as_deref(), Some("gen-001"));

    // Faulty gen-004 (yr-env-gate & BC-D01 PASS, but worker triggers BC-D02 forbidden leak)
    let _ = build_generation_bundle(&root, "gen-004", b"w4", false, "ORACLE_TOKEN_OK");
    atomic_activate(&root, "gen-004").unwrap();
    cfg.worker_args = vec![bad_worker.to_string_lossy().to_string()];

    let out_bcd02 = supervised_boot(&cfg).unwrap();
    assert_eq!(out_bcd02.verdict, "ROLLBACK");
    assert!(out_bcd02.reason.contains("STEP5_BC_D02_FAILED"));
    assert_eq!(read_current(&root).as_deref(), Some("gen-001"));

    let (count, _) = verify_ledger_file(&ledger_path).unwrap();
    assert_eq!(count, 5); // HOLD + ROLLBACK (gen-003) + BOOT_ALLOW + HOLD + ROLLBACK (gen-004)

    clear_readonly_recursive(&root);
    let _ = fs::remove_dir_all(&root);
}

/// FIX-02/FIX-05 fail-closed: a missing deny path aborts before the worker
/// runs, and an RLIMIT_AS ceiling below the interpreter footprint prevents
/// the worker from executing at all.
#[cfg(target_os = "linux")]
#[test]
fn p3_linux_fail_closed_missing_deny_path_and_memory_limit() {
    let root = clean_temp_dir("yr_gen_p3_linux_fail_closed_test");
    let sandbox_base = root.join("sandboxes");
    let sandbox = VolatileSandbox::create(&sandbox_base, "fc").unwrap();
    let sandbox_path = sandbox.path().to_path_buf();
    let marker = root.join("worker_ran.txt");
    let script = root.join("marker_worker.py");
    fs::write(
        &script,
        format!(
            "open({marker:?}, 'w').write('ran')\nprint('WORKER_OK')\n",
            marker = marker.to_string_lossy()
        ),
    )
    .unwrap();
    let args = vec![script.to_string_lossy().to_string()];
    let missing = root.join("does_not_exist");
    let deny_write: [&Path; 1] = [&missing];
    let deny_rw: [&Path; 0] = [];

    let spec = WorkerExecSpec {
        program: &python_bin(),
        args: &args,
        artifacts_dir: &root,
        sandbox_dir: &sandbox_path,
        deny_write_paths: &deny_write,
        deny_read_write_paths: &deny_rw,
        memory_limit_bytes: 512 * 1024 * 1024,
    };
    assert!(
        run_isolated_worker(&spec).is_err(),
        "missing deny_write path must fail closed"
    );
    assert!(!marker.exists(), "worker ran despite missing deny path");

    // 8 MiB RLIMIT_AS: python3 cannot even start under this ceiling.
    let spec_tiny_mem = WorkerExecSpec {
        program: &python_bin(),
        args: &args,
        artifacts_dir: &root,
        sandbox_dir: &sandbox_path,
        deny_write_paths: &[],
        deny_read_write_paths: &deny_rw,
        memory_limit_bytes: 8 * 1024 * 1024,
    };
    let out = run_isolated_worker(&spec_tiny_mem).expect("spawn wrapper");
    assert!(
        !out.status.success(),
        "worker unexpectedly succeeded under 8MiB RLIMIT_AS"
    );
    assert!(!marker.exists(), "worker ran despite memory ceiling");

    drop(sandbox);
    let _ = fs::remove_dir_all(&root);
}
