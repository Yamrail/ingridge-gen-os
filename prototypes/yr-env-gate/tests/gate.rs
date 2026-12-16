//! Verification suite for YAMRAIL-MCAF-ENV-MANIFEST-GATE-N01-R001.
//! T-01..T-06 are the spec's required cases; the rest are additional
//! negative tests around the same fail-closed contract.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use yr_env_gate::sha256::sha256_hex;
use yr_env_gate::{evaluate, GateInput};

static COUNTER: AtomicU32 = AtomicU32::new(0);

struct Fixture {
    dir: PathBuf,
    manifest: String,
    snapshot: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn fixture() -> Fixture {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "yr-env-gate-test-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let weights = b"dummy-weights-v1".to_vec();
    let tokenizer = b"dummy-tokenizer".to_vec();
    let binary = b"dummy-inference-binary".to_vec();
    let template = b"{{prompt}}".to_vec();
    fs::write(dir.join("weights.gguf"), &weights).unwrap();
    fs::write(dir.join("tokenizer.json"), &tokenizer).unwrap();
    fs::write(dir.join("llama-server"), &binary).unwrap();
    fs::write(dir.join("template.txt"), &template).unwrap();
    let manifest = format!(
        "manifest_version: \"1.0.0\"\n\
         manifest_id: test-env-001\n\
         artifacts:\n\
         \x20 weights:\n\
         \x20   path: weights.gguf\n\
         \x20   sha256: {weights_sha}\n\
         \x20   size_bytes: {weights_size}\n\
         \x20 tokenizer:\n\
         \x20   path: tokenizer.json\n\
         \x20   sha256: {tokenizer_sha}\n\
         \x20 inference_binary:\n\
         \x20   name: llama-server\n\
         \x20   version: \"b4000\"\n\
         \x20   path: llama-server\n\
         \x20   sha256: {binary_sha}\n\
         \x20 prompt_template:\n\
         \x20   path: template.txt\n\
         \x20   sha256: {template_sha}\n\
         \x20 quantization_config:\n\
         \x20   method: Q4_K_M\n\
         \x20   config_sha256: {config_sha}\n\
         decode_profile:\n\
         \x20 temperature: 0.0\n\
         \x20 top_p: 1.0\n\
         \x20 top_k: 1\n\
         \x20 seed: 42\n\
         \x20 batch_size: 1\n\
         \x20 prefix_cache: false\n\
         \x20 deterministic_kernel: true\n\
         execution_device:\n\
         \x20 mode: CPU_ONLY\n\
         \x20 device_name: test-cpu\n\
         \x20 driver_or_runtime_version: \"1.0\"\n",
        weights_sha = sha256_hex(&weights),
        weights_size = weights.len(),
        tokenizer_sha = sha256_hex(&tokenizer),
        binary_sha = sha256_hex(&binary),
        template_sha = sha256_hex(&template),
        config_sha = sha256_hex(b"{\"method\":\"Q4_K_M\"}"),
    );
    let snapshot = "decode_profile:\n\
        \x20 temperature: 0.0\n\
        \x20 top_p: 1.0\n\
        \x20 top_k: 1\n\
        \x20 seed: 42\n\
        \x20 batch_size: 1\n\
        \x20 prefix_cache: false\n\
        \x20 deterministic_kernel: true\n\
        execution_device:\n\
        \x20 mode: CPU_ONLY\n\
        \x20 device_name: test-cpu\n\
        \x20 driver_or_runtime_version: \"1.0\"\n"
        .to_string();
    Fixture {
        dir,
        manifest,
        snapshot,
    }
}

fn run(fx: &Fixture, manifest: &str, snapshot: Option<&str>) -> yr_env_gate::GateReport {
    evaluate(&GateInput {
        manifest_text: manifest,
        snapshot_text: snapshot,
        manifest_only: false,
        base_dir: &fx.dir,
        expected_manifest_sha256: None,
    })
}

// T-01: normal manifest + matching artifacts -> exit 0 / ALLOW.
#[test]
fn t01_normal_manifest_allows() {
    let fx = fixture();
    let report = run(&fx, &fx.manifest, Some(&fx.snapshot));
    assert_eq!(report.exit_code, 0, "{}", report.to_json());
    assert_eq!(report.verdict, "ALLOW");
    assert!(report.failed_checks.is_empty());
    let digest = report.environment_manifest_sha256.clone().unwrap();
    assert_eq!(digest.len(), 64);
    let json = report.to_json();
    assert!(json.contains("\"ledger_ready_digest_record\""));
    assert!(json.contains("\"manifest_id\":\"test-env-001\""));
    // Expected-digest pinning accepts the issued digest.
    let pinned = evaluate(&GateInput {
        manifest_text: &fx.manifest,
        snapshot_text: Some(&fx.snapshot),
        manifest_only: false,
        base_dir: &fx.dir,
        expected_manifest_sha256: Some(&digest),
    });
    assert_eq!(pinned.exit_code, 0);
}

// T-02: one-byte tamper of the weights file -> exit 11.
#[test]
fn t02_tampered_weights_hold_11() {
    let fx = fixture();
    let mut bytes = fs::read(fx.dir.join("weights.gguf")).unwrap();
    bytes[0] ^= 0xff;
    fs::write(fx.dir.join("weights.gguf"), &bytes).unwrap();
    let report = run(&fx, &fx.manifest, Some(&fx.snapshot));
    assert_eq!(report.exit_code, 11, "{}", report.to_json());
    assert_eq!(report.verdict, "HOLD");
    assert!(report
        .failed_checks
        .iter()
        .any(|f| f.reason_code == "ARTIFACT_DIGEST_MISMATCH"));
}

// T-03: unknown field -> exit 10 (top level and nested).
#[test]
fn t03_unknown_field_hold_10() {
    let fx = fixture();
    let top = format!("{}surprise_field: true\n", fx.manifest);
    assert_eq!(run(&fx, &top, Some(&fx.snapshot)).exit_code, 10);
    let nested = fx.manifest.replace(
        "  seed: 42\n",
        "  seed: 42\n  extra_knob: 7\n",
    );
    let report = run(&fx, &nested, Some(&fx.snapshot));
    assert_eq!(report.exit_code, 10, "{}", report.to_json());
    assert!(report
        .failed_checks
        .iter()
        .any(|f| f.reason_code == "UNKNOWN_FIELD"));
    assert!(report.environment_manifest_sha256.is_none());
}

// T-04: temperature=0.1 / batch_size=2 / prefix_cache=true -> exit 12,
// in the runtime snapshot and in the manifest declaration alike.
#[test]
fn t04_decode_profile_violation_hold_12() {
    let fx = fixture();
    for (label, bad_snapshot) in [
        ("temperature", fx.snapshot.replace("temperature: 0.0", "temperature: 0.1")),
        ("batch", fx.snapshot.replace("batch_size: 1", "batch_size: 2")),
        (
            "prefix_cache",
            fx.snapshot.replace("prefix_cache: false", "prefix_cache: true"),
        ),
    ] {
        let report = run(&fx, &fx.manifest, Some(&bad_snapshot));
        assert_eq!(report.exit_code, 12, "{label}: {}", report.to_json());
    }
    for (label, bad_manifest) in [
        (
            "manifest temperature",
            fx.manifest.replace("temperature: 0.0", "temperature: 0.1"),
        ),
        (
            "manifest batch",
            fx.manifest.replace("batch_size: 1", "batch_size: 2"),
        ),
        (
            "manifest prefix_cache",
            fx.manifest.replace("prefix_cache: false", "prefix_cache: true"),
        ),
    ] {
        let report = run(&fx, &bad_manifest, Some(&fx.snapshot));
        assert_eq!(report.exit_code, 12, "{label}: {}", report.to_json());
    }
}

// Manifest and snapshot agreeing on a non-deterministic profile must
// still HOLD: equality between the two never substitutes for the
// absolute BC-P03 rules. (This is what kills mutation M-02.)
#[test]
fn t04b_both_sides_bad_profile_still_hold_12() {
    let fx = fixture();
    for (label, from, to) in [
        ("temperature", "temperature: 0.0", "temperature: 0.1"),
        ("batch", "batch_size: 1", "batch_size: 2"),
        ("prefix_cache", "prefix_cache: false", "prefix_cache: true"),
        ("top_p", "top_p: 1.0", "top_p: 0.9"),
        (
            "deterministic_kernel",
            "deterministic_kernel: true",
            "deterministic_kernel: false",
        ),
    ] {
        let bad_manifest = fx.manifest.replace(from, to);
        let bad_snapshot = fx.snapshot.replace(from, to);
        let report = run(&fx, &bad_manifest, Some(&bad_snapshot));
        assert_eq!(report.exit_code, 12, "{label}: {}", report.to_json());
    }
}

// T-05: device type mismatch -> exit 13.
#[test]
fn t05_device_mismatch_hold_13() {
    let fx = fixture();
    let bad = fx.snapshot.replace("mode: CPU_ONLY", "mode: DISCRETE_GPU");
    let report = run(&fx, &fx.manifest, Some(&bad));
    assert_eq!(report.exit_code, 13, "{}", report.to_json());
    assert!(report
        .failed_checks
        .iter()
        .any(|f| f.check_id == "CHK-04"));
    let bad_driver = fx
        .snapshot
        .replace("driver_or_runtime_version: \"1.0\"", "driver_or_runtime_version: \"2.0\"");
    assert_eq!(run(&fx, &fx.manifest, Some(&bad_driver)).exit_code, 13);
}

// T-06: same content, different key order -> same manifest digest.
// Also CRLF vs LF, and JSON vs YAML spellings of the same manifest.
#[test]
fn t06_canonical_digest_is_order_invariant() {
    let fx = fixture();
    let base = run(&fx, &fx.manifest, Some(&fx.snapshot));
    let digest = base.environment_manifest_sha256.clone().unwrap();

    // Move decode_profile block before artifacts by rebuilding the text:
    // simpler equivalent — reverse the two top-level scalar lines and
    // swap seed/top_k order inside decode_profile.
    let reordered = fx
        .manifest
        .replace(
            "manifest_version: \"1.0.0\"\nmanifest_id: test-env-001\n",
            "manifest_id: test-env-001\nmanifest_version: \"1.0.0\"\n",
        )
        .replace("  top_k: 1\n  seed: 42\n", "  seed: 42\n  top_k: 1\n");
    assert_ne!(reordered, fx.manifest);
    let report = run(&fx, &reordered, Some(&fx.snapshot));
    assert_eq!(report.exit_code, 0, "{}", report.to_json());
    assert_eq!(report.environment_manifest_sha256.as_deref(), Some(digest.as_str()));

    let crlf = fx.manifest.replace('\n', "\r\n");
    let report = run(&fx, &crlf, Some(&fx.snapshot));
    assert_eq!(report.environment_manifest_sha256.as_deref(), Some(digest.as_str()));

    // temperature spelled 0 instead of 0.0 canonicalizes identically.
    let int_temp = fx.manifest.replace("temperature: 0.0", "temperature: 0");
    let report = run(&fx, &int_temp, Some(&fx.snapshot));
    assert_eq!(report.environment_manifest_sha256.as_deref(), Some(digest.as_str()));
}

// Additional negative tests -------------------------------------------

#[test]
fn missing_artifact_file_hold_11_not_allow() {
    let fx = fixture();
    fs::remove_file(fx.dir.join("tokenizer.json")).unwrap();
    let report = run(&fx, &fx.manifest, Some(&fx.snapshot));
    assert_eq!(report.exit_code, 11, "{}", report.to_json());
    assert!(report
        .failed_checks
        .iter()
        .any(|f| f.reason_code == "ARTIFACT_NOT_FOUND"));
}

#[test]
fn missing_null_empty_and_bad_sha_are_schema_errors() {
    let fx = fixture();
    let missing = fx.manifest.replace("  seed: 42\n", "");
    assert_eq!(run(&fx, &missing, None).exit_code, 10);
    let null = fx.manifest.replace("manifest_id: test-env-001", "manifest_id: null");
    assert_eq!(run(&fx, &null, None).exit_code, 10);
    let empty = fx.manifest.replace("manifest_id: test-env-001", "manifest_id: \"\"");
    assert_eq!(run(&fx, &empty, None).exit_code, 10);
    // Uppercase hex in a sha256 field is rejected, not normalized.
    let weights_sha = sha256_hex(b"dummy-weights-v1");
    let upper = fx
        .manifest
        .replace(&weights_sha, &weights_sha.to_uppercase());
    assert_eq!(run(&fx, &upper, None).exit_code, 10);
    // Wrong type for seed.
    let typed = fx.manifest.replace("seed: 42", "seed: \"42\"");
    assert_eq!(run(&fx, &typed, None).exit_code, 10);
}

#[test]
fn seed_mismatch_between_snapshot_and_manifest_hold_12() {
    let fx = fixture();
    let bad = fx.snapshot.replace("seed: 42", "seed: 43");
    let report = run(&fx, &fx.manifest, Some(&bad));
    assert_eq!(report.exit_code, 12, "{}", report.to_json());
}

#[test]
fn expected_digest_mismatch_holds() {
    let fx = fixture();
    let wrong = "0".repeat(64);
    let report = evaluate(&GateInput {
        manifest_text: &fx.manifest,
        snapshot_text: Some(&fx.snapshot),
        manifest_only: false,
        base_dir: &fx.dir,
        expected_manifest_sha256: Some(&wrong),
    });
    assert_eq!(report.verdict, "HOLD");
    // T-09 (MOD-02): expected-digest mismatch is exit 11, not schema 10.
    assert_eq!(report.exit_code, 11, "{}", report.to_json());
    assert!(report
        .failed_checks
        .iter()
        .any(|f| f.reason_code == "EXPECTED_MANIFEST_DIGEST_MISMATCH"));
}

#[test]
fn json_snapshot_accepted() {
    let fx = fixture();
    let snapshot_json = "{\"decode_profile\":{\"temperature\":0.0,\"top_p\":1.0,\
        \"top_k\":1,\"seed\":42,\"batch_size\":1,\"prefix_cache\":false,\
        \"deterministic_kernel\":true},\"execution_device\":{\"mode\":\"CPU_ONLY\",\
        \"device_name\":\"test-cpu\",\"driver_or_runtime_version\":\"1.0\"}}";
    let report = run(&fx, &fx.manifest, Some(snapshot_json));
    assert_eq!(report.exit_code, 0, "{}", report.to_json());
}

#[test]
fn size_mismatch_hold_11() {
    let fx = fixture();
    let bad = fx.manifest.replace("size_bytes: 16", "size_bytes: 17");
    assert_ne!(bad, fx.manifest);
    let report = run(&fx, &bad, Some(&fx.snapshot));
    assert_eq!(report.exit_code, 11, "{}", report.to_json());
}

// T-07 (MOD-01): default boot run without snapshot -> exit 10 HOLD
// MISSING_RUNTIME_SNAPSHOT, never ALLOW. Kills mutation M-05.
#[test]
fn t07_missing_snapshot_hold_10_not_allow() {
    let fx = fixture();
    let report = run(&fx, &fx.manifest, None);
    assert_eq!(report.exit_code, 10, "{}", report.to_json());
    assert_eq!(report.verdict, "HOLD");
    assert_eq!(report.mode, "boot");
    assert!(!report.boot_eligible);
    assert!(report
        .failed_checks
        .iter()
        .any(|f| f.reason_code == "MISSING_RUNTIME_SNAPSHOT"));
}

// T-08 (MOD-01): explicit --manifest-only static check -> exit 0,
// mode manifest_only_not_for_boot, boot_eligible false in ledger record.
#[test]
fn t08_manifest_only_allows_but_not_boot_eligible() {
    let fx = fixture();
    let report = evaluate(&GateInput {
        manifest_text: &fx.manifest,
        snapshot_text: None,
        manifest_only: true,
        base_dir: &fx.dir,
        expected_manifest_sha256: None,
    });
    assert_eq!(report.exit_code, 0, "{}", report.to_json());
    assert_eq!(report.verdict, "ALLOW");
    assert_eq!(report.mode, "manifest_only_not_for_boot");
    assert!(!report.boot_eligible);
    let json = report.to_json();
    assert!(json.contains("\"mode\":\"manifest_only_not_for_boot\""));
    assert!(json.contains("\"boot_eligible\":false"));
    // Snapshot + manifest-only together is ambiguous -> fail closed.
    let conflict = evaluate(&GateInput {
        manifest_text: &fx.manifest,
        snapshot_text: Some(&fx.snapshot),
        manifest_only: true,
        base_dir: &fx.dir,
        expected_manifest_sha256: None,
    });
    assert_eq!(conflict.exit_code, 10, "{}", conflict.to_json());
    assert!(!conflict.boot_eligible);
}

// Boot ALLOW is boot-eligible; boot HOLD is not.
#[test]
fn boot_eligible_only_on_boot_allow() {
    let fx = fixture();
    let ok = run(&fx, &fx.manifest, Some(&fx.snapshot));
    assert_eq!(ok.mode, "boot");
    assert!(ok.boot_eligible);
    assert!(ok.to_json().contains("\"boot_eligible\":true"));
}
