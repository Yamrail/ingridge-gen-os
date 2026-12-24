use std::path::PathBuf;
use yr_gen_supervisor::supervisor::enforce_step2_kern_gate;

#[test]
fn ce06_supervisor_rejects_shadow_only_and_hold_via_live_yr_kern_gate() {
    let gate_bin = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent().unwrap().parent().unwrap()
        .join("target/release/yr_kern_gate.exe");
    assert!(gate_bin.is_file(), "yr_kern_gate.exe must be built first");
    let hold_env = r#"{"os_healthy":true,"ledger_intact":true,"os_state":"HOLD","telemetry_state":"CONNECTED","kern_status":"ATTACHED","verifier_ok":true,"kern_mode":"ENFORCED_PINNED"}"#;
    let res = enforce_step2_kern_gate(&gate_bin, hold_env);
    assert!(res.is_err(), "HOLD must be rejected fail-closed");
    let shadow_env = r#"{"os_healthy":true,"ledger_intact":true,"os_state":"OPERATIONAL","telemetry_state":"CONNECTED","kern_status":"ATTACHED","verifier_ok":true,"kern_mode":"SHADOW_ONLY"}"#;
    let res2 = enforce_step2_kern_gate(&gate_bin, shadow_env);
    assert!(res2.is_err(), "SHADOW_ONLY must be rejected fail-closed");
}
