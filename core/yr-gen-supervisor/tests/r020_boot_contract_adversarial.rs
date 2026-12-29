//! R020 Adversarial Verification Suite for BOOT_ELIGIBILITY_TYPED_CONTRACT (D01 / P01-P16).
//! Tests JSON_STRUCTURE, VERDICT_CONSISTENCY, and fail-closed invariants against `supervisor.rs`.

use yr_gen_supervisor::supervisor::{
    evaluate_env_gate_boot_contract, extract_json_bool, extract_nested_json_bool,
};

#[test]
fn r020_valid_boot_contract_passes_only_when_consistent() {
    let valid = r#"{"verdict":"ALLOW","mode":"boot","exit_code":0,"boot_eligible":true,"environment_manifest_sha256":"aaaa","failed_checks":[],"checked_at_utc":"2026-12-29T00:00:00Z","ledger_ready_digest_record":{"manifest_id":"m1","environment_manifest_sha256":"aaaa","verdict":"ALLOW","boot_eligible":true}}"#;
    let (verdict, be) = evaluate_env_gate_boot_contract(0, valid);
    assert_eq!(verdict, "ALLOW");
    assert!(be);
    assert_eq!(extract_json_bool(valid, "boot_eligible"), Some(true));
    assert_eq!(
        extract_nested_json_bool(valid, "ledger_ready_digest_record", "boot_eligible"),
        Some(true)
    );
}

#[test]
fn r020_json_structure_and_verdict_consistency_attacks_fail_closed() {
    // 1. Pre-fix D01 shape: nested boot_eligible=true but missing top-level boot_eligible
    let nested_only = r#"{"verdict":"ALLOW","exit_code":0,"ledger_ready_digest_record":{"verdict":"ALLOW","boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, nested_only).1);

    // 2. Top-level boot_eligible=true but missing nested boot_eligible
    let top_only = r#"{"verdict":"ALLOW","exit_code":0,"boot_eligible":true,"ledger_ready_digest_record":{"verdict":"ALLOW"}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, top_only).1);

    // 3. Contradictory top-level=true vs nested=false (P10)
    let mismatch = r#"{"verdict":"ALLOW","exit_code":0,"boot_eligible":true,"ledger_ready_digest_record":{"boot_eligible":false}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, mismatch).1);

    // 4. Duplicate key attack (P04)
    let dup = r#"{"verdict":"ALLOW","boot_eligible":false,"boot_eligible":true,"ledger_ready_digest_record":{"boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, dup).1);

    // 5. Wrong boolean type ("true" string or 1 integer) (P05)
    let wrong_str = r#"{"verdict":"ALLOW","boot_eligible":"true","ledger_ready_digest_record":{"boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, wrong_str).1);
    let wrong_num = r#"{"verdict":"ALLOW","boot_eligible":1,"ledger_ready_digest_record":{"boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, wrong_num).1);

    // 6. Malformed / truncated JSON (P14)
    assert!(!evaluate_env_gate_boot_contract(0, r#"{"verdict":"ALLOW","boot_eligible":true"#).1);
    assert!(!evaluate_env_gate_boot_contract(0, "").1);

    // 7. Verdict/exit_code contradictions (P01, P09, P11)
    let valid_json = r#"{"verdict":"ALLOW","boot_eligible":true,"ledger_ready_digest_record":{"boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(11, valid_json).1);
    let deny_json = r#"{"verdict":"DENY","boot_eligible":true,"ledger_ready_digest_record":{"boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, deny_json).1);
    let unk_json = r#"{"verdict":"UNKNOWN","boot_eligible":true,"ledger_ready_digest_record":{"boot_eligible":true}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, unk_json).1);
    let false_be = r#"{"verdict":"ALLOW","boot_eligible":false,"ledger_ready_digest_record":{"boot_eligible":false}}"#;
    assert!(!evaluate_env_gate_boot_contract(0, false_be).1);
}
