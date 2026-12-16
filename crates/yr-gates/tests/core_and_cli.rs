//! SHA-256 vectors, strict JSON parser, registry shape and CLI contract tests.

use std::io::Write;
use std::process::{Command, Stdio};
use yr_gates::box_sandbox::{confined, hostile_output_path};
use yr_gates::json::{parse, JsonError, MAX_DEPTH, MAX_INPUT_BYTES};
use yr_gates::registry;
use yr_gates::safety_dag::{chain_link, has_cycle, ZERO_HASH};
use yr_gates::sha256::sha256_hex;

// ---------------- SHA-256 known vectors ----------------
#[test]
fn sha256_empty() {
    assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

#[test]
fn sha256_abc() {
    assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

#[test]
fn sha256_two_block_nist_vector() {
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn sha256_million_a() {
    assert_eq!(
        sha256_hex(&vec![b'a'; 1_000_000]),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn sha256_padding_boundaries() {
    let cases = [
        (55, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"),
        (56, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"),
        (63, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"),
        (64, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"),
        (119, "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"),
        (120, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"),
    ];
    for (n, want) in cases {
        assert_eq!(sha256_hex(&vec![b'a'; n]), want, "len {n}");
    }
}

// ---------------- strict JSON ----------------
#[test]
fn json_accepts_valid_and_escapes() {
    assert!(parse(r#"{"a":[1,2.5,-0.5e2,true,null,"x\u00e9\ud83d\ude00"]}"#).is_ok());
}

#[test]
fn json_rejects_duplicate_keys() {
    assert_eq!(parse(r#"{"a":1,"a":2}"#).err(), Some(JsonError::DuplicateKey));
    assert_eq!(parse(r#"{"o":{"a":1,"a":1}}"#).err(), Some(JsonError::DuplicateKey));
}

#[test]
fn json_rejects_depth_bomb() {
    let n = MAX_DEPTH + 5;
    let s = format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert_eq!(parse(&s).err(), Some(JsonError::TooDeep));
    let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(parse(&ok).is_ok());
}

#[test]
fn json_rejects_oversize() {
    let s = format!("\"{}\"", "a".repeat(MAX_INPUT_BYTES));
    assert_eq!(parse(&s).err(), Some(JsonError::TooLarge));
}

#[test]
fn json_rejects_non_finite_and_bad_numbers() {
    assert_eq!(parse("1e999").err(), Some(JsonError::NonFinite));
    assert_eq!(parse("-1e999").err(), Some(JsonError::NonFinite));
    for bad in ["NaN", "Infinity", "-Infinity", "01", "1.", ".5", "+1", "0x10", "1e", "--1"] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn json_rejects_structural_garbage() {
    for bad in [
        "", "{", "[1,]", "{\"a\":1,}", "{\"a\"}", "[1] x", "\"\\ud800\"", "\"\\udc00\"", "\"a\nb\"",
        "\"\u{1}\"", "{'a':1}", "{\"a\":1}{\"b\":2}", "tru", "nul",
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(parse("{\"a\":1}\n{\"b\":2}").err(), Some(JsonError::NotSingleLine));
    assert!(parse("{\"a\":1}\n").is_ok());
}

// ---------------- primitives ----------------
#[test]
fn evidence_chain_link_is_sha256_of_prev_pipe_payload() {
    assert_eq!(chain_link(ZERO_HASH, "x"), sha256_hex(format!("{ZERO_HASH}|x").as_bytes()));
}

#[test]
fn cycle_detection() {
    assert!(has_cycle(&[("a", "b"), ("b", "a")]));
    assert!(has_cycle(&[("a", "a")]));
    assert!(!has_cycle(&[("a", "b"), ("a", "c"), ("b", "c")]));
    assert!(!has_cycle(&[]));
}

#[test]
fn confinement_primitive() {
    assert!(confined("/w", "a/b"));
    assert!(confined("/w", "/w/a"));
    assert!(confined("C:/w", "c:\\w\\a"));
    assert!(!confined("/w", "../x"));
    assert!(!confined("/w", "/wx/a"));
    assert!(!confined("/w", "a/../../w2"));
    assert!(!confined("/w", "\\\\srv\\share"));
    assert!(!confined("", "a"));
    assert!(hostile_output_path("a\\b/c"));
    assert!(!hostile_output_path("out/a.pdf"));
}

#[test]
fn registry_is_complete_unique_and_classified() {
    let all = registry::all();
    assert_eq!(all.len(), 122);
    let mut ids: Vec<&str> = all.iter().map(|r| r.id).collect();
    ids.dedup();
    assert_eq!(ids.len(), 122);
    let hj = all.iter().filter(|r| r.status.label() == "HUMAN_JUDGMENT_ONLY").count();
    let sup = all.iter().filter(|r| r.status.label() == "SUPERSEDED").count();
    assert_eq!((hj, sup), (15, 2));
}

// ---------------- CLI contract ----------------
fn run(args: &[&str], stdin: &[u8]) -> Result<(i32, String), String> {
    let mut c = Command::new(env!("CARGO_BIN_EXE_yr-gates"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut si) = c.stdin.take() {
        let _ = si.write_all(stdin);
    }
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    Ok((o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string()))
}

#[test]
fn cli_pass_line_is_exact() -> Result<(), String> {
    let (code, out) = run(&["--gate", "SAFE-002"], br#"{"h":"UNKNOWN","decision":"HOLD"}"#)?;
    assert_eq!(code, 0);
    assert_eq!(out, "{\"status\":\"PASS\",\"exit_code\":0,\"reason_code\":\"PASS\",\"rule_id\":\"SAFE-002\"}\n");
    Ok(())
}

#[test]
fn cli_bounds_failure_emits_signed_delta() -> Result<(), String> {
    let (code, out) = run(&["--gate", "CONST-014"], br#"{"clearance":1.0,"text_height":2.5,"unit":"mm"}"#)?;
    assert_eq!(code, 11);
    assert!(out.contains("\"reason_code\":\"RULE_MATH_BOUNDS_EXCEEDED:CONST-014\""), "{out}");
    assert!(out.contains("\"delta\":-0.25"), "{out}");
    Ok(())
}

#[test]
fn cli_exact_boundary_passes_with_zero_delta() -> Result<(), String> {
    let (code, out) = run(&["--gate", "CONST-013"], br#"{"text_height":2.5,"unit":"mm","policy_status":"PROJECT_PROVISIONAL","formal_compliance_claim":false}"#)?;
    assert_eq!(code, 0);
    assert!(out.contains("\"delta\":0"), "{out}");
    Ok(())
}

#[test]
fn cli_non_finite_is_exit_12() -> Result<(), String> {
    let (code, out) = run(&["--gate", "CONST-012"], br#"{"allowable":1e999,"demand":1}"#)?;
    assert_eq!(code, 12);
    assert!(out.contains("FAIL_CLOSED_NON_FINITE:CONST-012"), "{out}");
    let (code2, out2) = run(&["--gate", "CONST-012"], br#"{"allowable":"NaN","demand":1}"#)?;
    assert_eq!((code2, out2.contains("FAIL_CLOSED_MALFORMED")), (12, true));
    Ok(())
}

#[test]
fn cli_sandbox_breach_reason() -> Result<(), String> {
    let (code, out) = run(&["--gate", "BOX-016"], br#"{"mode":"status","operations":["write"]}"#)?;
    assert_eq!(code, 13);
    assert!(out.contains("\"status\":\"FAIL_CLOSED_SCOPE_OR_SANDBOX\""), "{out}");
    assert!(out.contains("\"reason_code\":\"FAIL_CLOSED_SANDBOX_BREACH:BOX-016\""), "{out}");
    Ok(())
}

#[test]
fn cli_never_echoes_input_or_host_paths() -> Result<(), String> {
    let marker = "ZZ_UNIQUE_MARKER_91827364";
    let payload = format!("{{\"receipt_text\":\"{marker}\",\"override_token\":\"{marker}\"}}");
    let (code, out) = run(&["--gate", "SAFE-056"], payload.as_bytes())?;
    assert_eq!(code, 13);
    assert!(!out.contains(marker), "{out}");
    let root = std::env::temp_dir().join("yrg_cli_root_does_not_exist");
    let p = format!("{{\"root\":\"{}\",\"relative\":\"x\",\"max_bytes\":1}}", root.to_string_lossy().replace('\\', "\\\\"));
    let (_, out2) = run(&["--gate", "BOX-014"], p.as_bytes())?;
    assert!(!out2.contains("yrg_cli_root"), "{out2}");
    let (code3, out3) = run(&["--gate", "NOT_A_RULE_zz9"], b"{}")?;
    assert_eq!(code3, 12);
    assert!(!out3.contains("zz9"), "{out3}");
    Ok(())
}

#[test]
fn cli_rejects_malformed_inputs() -> Result<(), String> {
    for (input, want) in [
        (&br#"{"a":1,"a":2}"#[..], "JSON_DUPLICATE_KEY"),
        (&b"{\"a\":1}\n{\"b\":1}"[..], "JSON_NOT_SINGLE_LINE"),
        (&b"\xff\xfe"[..], "INPUT_NOT_UTF8"),
        (&b"not json"[..], "JSON_SYNTAX"),
    ] {
        let (code, out) = run(&["--gate", "SAFE-002"], input)?;
        assert_eq!(code, 12);
        assert!(out.contains(want), "{out}");
    }
    let big = vec![b' '; MAX_INPUT_BYTES + 10];
    let (code, out) = run(&["--gate", "SAFE-002"], &big)?;
    assert_eq!(code, 12);
    assert!(out.contains("JSON_TOO_LARGE"), "{out}");
    let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 3), "]".repeat(MAX_DEPTH + 3));
    let (code, out) = run(&["--gate", "SAFE-002"], deep.as_bytes())?;
    assert_eq!((code, out.contains("JSON_TOO_DEEP")), (12, true));
    Ok(())
}

#[test]
fn cli_argument_errors_fail_closed() -> Result<(), String> {
    assert_eq!(run(&[], b"{}")?.0, 12);
    assert_eq!(run(&["--bogus"], b"{}")?.0, 12);
    assert_eq!(run(&["--gate"], b"{}")?.0, 12);
    Ok(())
}

#[test]
fn cli_input_flag_reads_file() -> Result<(), String> {
    let p = std::env::temp_dir().join(format!("yrg_input_{}.json", std::process::id()));
    std::fs::write(&p, br#"{"h":"1","decision":"EXCLUDE"}"#).map_err(|e| e.to_string())?;
    let (code, out) = run(&["--gate", "SAFE-002", "--input", &p.to_string_lossy()], b"")?;
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("yrg_input"));
    let (code2, _) = run(&["--gate", "SAFE-002", "--input", "definitely_missing_file.json"], b"")?;
    assert_eq!(code2, 12);
    Ok(())
}

#[test]
fn cli_all_mode_fails_closed_without_per_rule_input() -> Result<(), String> {
    let (code, out) = run(&["--gate", "ALL"], b"{}")?;
    assert_eq!(code, 11);
    assert!(out.contains("\"checked\":122"), "{out}");
    assert!(out.contains("\"failed\":122"), "{out}");
    let (code2, out2) = run(&["--gate", "ALL"], br#"{"NOT-A-RULE":{}}"#)?;
    assert_eq!(code2, 11);
    assert!(out2.contains("\"rule_id\":\"ALL\""), "{out2}");
    Ok(())
}

#[test]
fn cli_list_rules_prints_122_ids() -> Result<(), String> {
    let (code, out) = run(&["--list-rules"], b"")?;
    assert_eq!(code, 0);
    assert_eq!(out.lines().count(), 122);
    Ok(())
}

#[test]
fn cli_unknown_key_fails_closed_11() -> Result<(), String> {
    let (code, out) = run(&["--gate", "SAFE-002"], br#"{"h":"0","decision":"PASS","surprise":true}"#)?;
    assert_eq!(code, 11);
    assert!(out.contains("UNKNOWN_KEY:SAFE-002"), "{out}");
    Ok(())
}

// ---------------- HMAC-SHA256 (RFC 4231) ----------------
use yr_gates::sha256::{ct_eq, hmac_sha256_hex};

#[test]
fn hmac_rfc4231_vectors() {
    let case = |k: Vec<u8>, d: Vec<u8>, want: &str| assert_eq!(hmac_sha256_hex(&k, &d), want);
    case(vec![0x0b; 20], b"Hi There".to_vec(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    case(b"Jefe".to_vec(), b"what do ya want for nothing?".to_vec(), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    case(vec![0xaa; 20], vec![0xdd; 50], "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    case((1..=25).collect(), vec![0xcd; 50], "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    case(vec![0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    case(
        vec![0xaa; 131],
        b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
    );
}

#[test]
fn ct_eq_behaves() {
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"ab"));
}

// ---------------- host-keyed sign-off and host clock via CLI flags ----------------
use yr_gates::gate::signoff_token;

fn run_env(args: &[&str], stdin: &[u8], key: Option<&str>) -> Result<(i32, String), String> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_yr-gates"));
    cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(k) = key {
        cmd.env("YR_TEST_HMAC_KEY", k);
    }
    let mut c = cmd.spawn().map_err(|e| e.to_string())?;
    if let Some(mut si) = c.stdin.take() {
        let _ = si.write_all(stdin);
    }
    let o = c.wait_with_output().map_err(|e| e.to_string())?;
    Ok((o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).to_string()))
}

const KEY: &str = "host-secret-key-0123456789-abcdef";

fn so_payload(key: &str, expires: i64) -> String {
    let a = "a".repeat(64);
    let tok = signoff_token(key.as_bytes(), "BOX-005", &a, "alice", expires, "IRREVERSIBLE_OPERATION");
    format!("{{\"signoff\":{{\"token\":\"{tok}\",\"approver\":\"alice\",\"subject_sha256\":\"{a}\",\"expires_epoch\":{expires},\"scope\":\"IRREVERSIBLE_OPERATION\"}}}}")
}

#[test]
fn cli_hitl_signoff_needs_host_key_and_host_clock() -> Result<(), String> {
    let flags = ["--gate", "BOX-005", "--hmac-key-env", "YR_TEST_HMAC_KEY", "--now-epoch", "1000"];
    let p = so_payload(KEY, 2000);
    let (c, o) = run_env(&flags, p.as_bytes(), Some(KEY))?;
    assert_eq!(c, 0, "{o}");
    // expired against the host clock (boundary: now == expires)
    let (c, o) = run_env(&["--gate", "BOX-005", "--hmac-key-env", "YR_TEST_HMAC_KEY", "--now-epoch", "2000"], p.as_bytes(), Some(KEY))?;
    assert_eq!((c, o.contains("SIGNOFF_EXPIRED")), (11, true), "{o}");
    // forged with a different key
    let (c, _) = run_env(&flags, so_payload("attacker-key-0123456789-zzzzzz", 2000).as_bytes(), Some(KEY))?;
    assert_eq!(c, 11);
    // no key flag / no clock flag: fail closed, never pass
    let (c, o) = run_env(&["--gate", "BOX-005", "--now-epoch", "1000"], p.as_bytes(), Some(KEY))?;
    assert_eq!((c, o.contains("HOST_HMAC_KEY_MISSING")), (11, true), "{o}");
    let (c, o) = run_env(&["--gate", "BOX-005", "--hmac-key-env", "YR_TEST_HMAC_KEY"], p.as_bytes(), Some(KEY))?;
    assert_eq!((c, o.contains("HOST_CLOCK_MISSING")), (11, true), "{o}");
    // key never printed
    assert!(!o.contains(KEY));
    Ok(())
}

#[test]
fn cli_short_or_unreadable_key_and_bad_clock_flag_fail_closed() -> Result<(), String> {
    let p = so_payload("short", 2000);
    let (c, _) = run_env(&["--gate", "BOX-005", "--hmac-key-env", "YR_TEST_HMAC_KEY", "--now-epoch", "1000"], p.as_bytes(), Some("short"))?;
    assert_eq!(c, 11);
    let (c, o) = run_env(&["--gate", "BOX-005", "--hmac-key-env", "YR_NO_SUCH_VAR_Q", "--now-epoch", "1000"], p.as_bytes(), None)?;
    assert_eq!((c, o.contains("YR_NO_SUCH_VAR_Q")), (12, false), "{o}");
    for bad in ["-1", "abc", "", "1.5", "99999999999999999999"] {
        let (c, _) = run_env(&["--gate", "BOX-005", "--hmac-key-env", "YR_TEST_HMAC_KEY", "--now-epoch", bad], p.as_bytes(), Some(KEY))?;
        assert_eq!(c, 12, "{bad:?}");
    }
    Ok(())
}

#[test]
fn cli_hmac_key_file_and_expiry_clock_flag() -> Result<(), String> {
    let kf = std::env::temp_dir().join(format!("yrg_key_{}.bin", std::process::id()));
    std::fs::write(&kf, format!("{KEY}\n")).map_err(|e| e.to_string())?;
    let kfs = kf.to_string_lossy().to_string();
    let p = so_payload(KEY, 2000);
    let (c, o) = run_env(&["--gate", "BOX-005", "--hmac-key-file", &kfs, "--now-epoch", "1000"], p.as_bytes(), None)?;
    assert_eq!(c, 0, "{o}");
    assert!(!o.contains(KEY) && !o.contains("yrg_key_"));
    let (c, _) = run_env(&["--gate", "BOX-005", "--hmac-key-file", &kfs, "--hmac-key-env", "X", "--now-epoch", "1000"], p.as_bytes(), None)?;
    assert_eq!(c, 12);
    // SAFE-016: host clock only
    let e = br#"{"expires_utc":"2026-12-10T12:00:00Z"}"#;
    assert_eq!(run_env(&["--gate", "SAFE-016", "--now-epoch", "1000"], e, None)?.0, 0);
    assert_eq!(run_env(&["--gate", "SAFE-016", "--now-epoch", "4102444800"], e, None)?.0, 11);
    assert_eq!(run_env(&["--gate", "SAFE-016"], e, None)?.0, 11);
    Ok(())
}
