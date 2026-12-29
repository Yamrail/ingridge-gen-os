use std::path::PathBuf;
use yr_gen_supervisor::supervisor::enforce_step2_kern_gate;

#[test]
fn ce06_supervisor_rejects_shadow_only_and_hold_via_live_yr_kern_gate() {
    let ws_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let exe = if cfg!(windows) {
        "yr_kern_gate.exe"
    } else {
        "yr_kern_gate"
    };
    let candidates = [
        ws_root.join("target").join("release").join(exe),
        ws_root.join("target").join("debug").join(exe),
    ];
    let gate_bin = candidates
        .into_iter()
        .find(|p| p.is_file())
        .unwrap_or_else(|| {
            panic!(
                "{exe} must be built first (run `cargo build --bin yr_kern_gate` or `cargo build --release --bin yr_kern_gate`)"
            )
        });
    let hold_env = r#"{"os_healthy":true,"ledger_intact":true,"os_state":"HOLD","telemetry_state":"CONNECTED","kern_status":"ATTACHED","verifier_ok":true,"kern_mode":"ENFORCED_PINNED"}"#;
    let res = enforce_step2_kern_gate(&gate_bin, hold_env);
    assert!(res.is_err(), "HOLD must be rejected fail-closed");
    let shadow_env = r#"{"os_healthy":true,"ledger_intact":true,"os_state":"OPERATIONAL","telemetry_state":"CONNECTED","kern_status":"ATTACHED","verifier_ok":true,"kern_mode":"SHADOW_ONLY"}"#;
    let res2 = enforce_step2_kern_gate(&gate_bin, shadow_env);
    assert!(res2.is_err(), "SHADOW_ONLY must be rejected fail-closed");
}
