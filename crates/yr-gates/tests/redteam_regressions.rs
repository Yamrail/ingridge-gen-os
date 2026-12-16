//! Exploit regressions for every finding in artifacts/REDTEAM_AUDIT_YRGATES_20261210.yaml.
//! Uses only `registry` + `json` + `scopelock` so the same file also compiles against the
//! pre-patch tree (used to confirm each exploit succeeded before the patch).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use yr_gates::scopelock::{check as scope_check, AllowedScope, Atom};
use yr_gates::{json, registry};

type T = Result<(), String>;

/// true when the gate refuses (any non-zero exit) or the payload is rejected at parse time.
fn blocked(id: &str, payload: &str) -> bool {
    match (registry::find(id), json::parse(payload)) {
        (Some(r), Ok(j)) => registry::run(&r, &j).v.exit != 0,
        (Some(_), Err(_)) => true,
        (None, _) => false,
    }
}

fn exit_of(id: &str, payload: &str) -> u8 {
    match (registry::find(id), json::parse(payload)) {
        (Some(r), Ok(j)) => registry::run(&r, &j).v.exit,
        (Some(_), Err(_)) => 12,
        _ => 99,
    }
}

fn tmp(tag: &str) -> Result<PathBuf, String> {
    let p = std::env::temp_dir().join(format!("yrg_rt_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).map_err(|e| e.to_string())?;
    Ok(p)
}

fn js(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn b014(root: &str, rel: &str) -> u8 {
    exit_of("BOX-014", &format!("{{\"root\":\"{}\",\"relative\":\"{}\",\"max_bytes\":1000}}", js(root), js(rel)))
}

fn b015(root: &str, name: &str) -> u8 {
    exit_of("BOX-015", &format!("{{\"root\":\"{}\",\"name\":\"{}\"}}", js(root), js(name)))
}

fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link);
        false
    }
}

// ---------------- RT-CRIT-01 ----------------
#[cfg(windows)]
#[test]
fn rt_crit_01_nt_device_prefix_root_is_refused() -> T {
    let d = tmp("c01")?;
    fs::write(d.join("ok.txt"), b"x").map_err(|e| e.to_string())?;
    let plain = d.to_string_lossy().to_string();
    assert_eq!(b014(&plain, "ok.txt"), 0, "control: plain root still passes");
    let nt = format!("\\\\?\\{plain}");
    assert_eq!(b014(&nt, "ok.txt"), 13, "BOX-014 NT prefix");
    assert_eq!(b015(&nt, "ok.txt"), 13, "BOX-015 NT prefix");
    Ok(())
}

#[test]
fn rt_crit_01_unc_url_and_drive_relative_roots_are_refused() {
    for root in ["\\\\srv\\share", "//srv/share", "\\\\.\\C:\\x", "http://host/x", "C:foo", "Z:"] {
        assert_eq!(b014(root, "a.txt"), 13, "BOX-014 {root}");
        assert_eq!(b015(root, "a.txt"), 13, "BOX-015 {root}");
    }
}

#[test]
fn rt_crit_01_ancestor_symlink_is_refused_when_creatable() -> T {
    let d = tmp("c01a")?;
    fs::create_dir_all(d.join("real")).map_err(|e| e.to_string())?;
    fs::write(d.join("real").join("f.txt"), b"x").map_err(|e| e.to_string())?;
    if try_symlink_dir(&d.join("real"), &d.join("link")) {
        let via_link = d.join("link").to_string_lossy().to_string();
        assert_eq!(b014(&via_link, "f.txt"), 13);
        let deeper = d.join("link").join("sub");
        fs::create_dir_all(&deeper).map_err(|e| e.to_string())?;
        assert_eq!(b015(&d.join("link").to_string_lossy(), "f.txt"), 13);
    }
    Ok(())
}

// ---------------- RT-CRIT-02 / RT-HIGH-01 ----------------
fn b011(args: &str) -> String {
    format!("{{\"work_dir\":\"/work/box\",\"input\":\"/work/box/in.txt\",\"output\":\"/work/box/out.txt\",\"args\":{args}}}")
}

#[test]
fn rt_crit_02_attached_path_flags_are_refused() {
    for a in [
        r#"["-f../../etc/shadow"]"#, r#"["-I/etc/passwd"]"#, r#"["-o/outside/evil"]"#, r#"["-C/tmp"]"#,
        r#"["-"]"#, r#"["--unknown"]"#, r#"["-x~1"]"#, r#"["--o:x"]"#, r#"["-f..\\x"]"#, r#"["--out=../x"]"#,
    ] {
        assert_eq!(exit_of("BOX-011", &b011(a)), 13, "{a}");
    }
    let wd = r#"{"work_dir":"/work/box","input":"in.txt","output":"o.txt","worker_cmd":["-I/etc"]}"#;
    assert_eq!(exit_of("BOX-012", wd), 13);
}

#[test]
fn rt_crit_02_allowlisted_flags_and_confined_paths_still_pass() {
    assert_eq!(exit_of("BOX-011", &b011(r#"["--strict","-v","sub/x"]"#)), 0);
}

#[test]
fn rt_high_01_unicode_escaped_nul_and_controls_are_refused() {
    assert!(blocked("BOX-011", &b011(r#"["-flag\u0000extra"]"#)));
    assert!(blocked("BOX-011", &b011(r#"["sub/a\u0000b"]"#)));
    assert!(blocked("BOX-011", &b011(r#"["a\u0001b"]"#)));
    assert!(blocked("BOX-011", &b011(r#"["a\u001fb"]"#)));
    assert!(json::parse(r#""\u0000""#).is_err());
    assert!(json::parse(r#""\u001f""#).is_err());
    assert!(json::parse(r#""\u0009""#).is_ok());
}

// ---------------- RT-CRIT-03 ----------------
#[test]
fn rt_crit_03_self_forged_unkeyed_signoff_is_refused_for_all_15_hitl_rules() {
    use yr_gates::sha256::sha256_hex;
    let ids = [
        "SAFE-005", "SAFE-006", "SAFE-018", "SAFE-024", "CONST-018", "BOX-005", "SAFE-061", "SAFE-062",
        "SAFE-063", "SAFE-066", "SAFE-067", "SAFE-068", "BOX-018", "CONST-019", "CONST-025",
    ];
    let a = "a".repeat(64);
    for id in ids {
        // the exact forgery from the audit: unkeyed SHA-256, self-declared clock
        let tok = sha256_hex(format!("YR-HITL|{id}|{a}|forged_llm|9999999999").as_bytes());
        let so = format!(
            "{{\"token\":\"{tok}\",\"approver\":\"forged_llm\",\"subject_sha256\":\"{a}\",\"expires_epoch\":9999999999,\"now_epoch\":0,\"scope\":\"IRREVERSIBLE_OPERATION\"}}"
        );
        let payload = match id {
            "CONST-019" => format!("{{\"signoff\":{so},\"pass_implies_design_acceptance\":false}}"),
            "CONST-025" => format!("{{\"signoff\":{so},\"visual\":true,\"audio\":true,\"tactile\":true}}"),
            _ => format!("{{\"signoff\":{so}}}"),
        };
        assert!(blocked(id, &payload), "{id}");
    }
}

// ---------------- RT-CRIT-04 (the fixable part: SAFE-008/031 byte counts) ----------------
#[test]
fn rt_crit_04_negative_or_fractional_byte_counts_are_refused() {
    let z = "0".repeat(64);
    let p = |a: &str, b: &str| format!("{{\"actual_sha256\":\"{z}\",\"manifest_sha256\":\"{z}\",\"actual_bytes\":{a},\"manifest_bytes\":{b}}}");
    assert!(blocked("SAFE-008", &p("-1.5", "-1.5")));
    assert!(blocked("SAFE-008", &p("-1", "-1")));
    assert!(blocked("SAFE-008", &p("1.5", "1.5")));
    let q = |a: &str, b: &str| format!("{{\"exit_code\":0,\"released_sha256\":\"{z}\",\"recheck_sha256\":\"{z}\",\"released_bytes\":{a},\"recheck_bytes\":{b}}}");
    assert!(blocked("SAFE-031", &q("-5", "-5")));
    assert!(blocked("SAFE-031", &q("2.5", "2.5")));
    assert_eq!(exit_of("SAFE-008", &p("7", "7")), 0);
}

// ---------------- RT-HIGH-02 ----------------
fn route(grant: &str, current: &str) -> String {
    format!("{{\"route\":[{{\"step_id\":\"s\",\"grant_step_id\":\"s\",\"grant_generation\":{grant}}}],\"current_generation\":{current}}}")
}

#[test]
fn rt_high_02_integers_above_2_pow_53_do_not_round() {
    assert!(blocked("SAFE-022", &route("9007199254740992", "9007199254740993")));
    assert_eq!(exit_of("SAFE-022", &route("9007199254740993", "9007199254740993")), 0);
    assert!(blocked("SAFE-022", &route("-9007199254740993", "-9007199254740992")));
    assert!(json::parse("9223372036854775808").is_err());
}

#[test]
fn rt_high_02_negative_zero_and_underflow_are_refused() {
    assert!(blocked("SAFE-022", &route("0", "-0.0")));
    assert!(blocked("SAFE-022", &route("0", "-0")));
    assert!(blocked("SAFE-022", &route("0", "1e-999")));
    assert!(blocked("SAFE-022", &route("0", "0.000e-1000x")));
    assert_eq!(exit_of("SAFE-022", &route("0", "0.0")), 0);
}

// ---------------- RT-HIGH-03 ----------------
#[test]
fn rt_high_03_windows_aliasing_components_are_refused() {
    for bad in [
        "src/PROGRA~1/a.rs.", "src/CON", "src/con.txt", "src/NUL.", "src/a.rs ", "src/LPT1", "src/com9.log",
        "src/AUX", "src/PRN.x", "src/ABCDEF~2.rs",
    ] {
        let p = format!("{{\"changed\":[\"{bad}\"],\"allowed\":[\"src\"]}}");
        assert!(blocked("SAFE-069", &p), "{bad}");
    }
    for bad in ["in.txt.", "out.txt ", "CON", "dir/nul.txt", "A~1/x"] {
        let p = format!("{{\"work_dir\":\"/w\",\"input\":\"{bad}\",\"output\":\"o\",\"args\":[]}}");
        assert!(blocked("BOX-011", &p), "{bad}");
    }
    assert_eq!(exit_of("SAFE-069", r#"{"changed":["src/console.rs","src/a~b.rs","src/COM10"],"allowed":["src"]}"#), 0);
}

#[cfg(windows)]
#[test]
fn rt_high_03_windows_case_insensitive_scope() {
    assert_eq!(exit_of("SAFE-069", r#"{"changed":["SRC/Lib.rs"],"allowed":["src"]}"#), 0);
    assert_eq!(exit_of("BOX-011", r#"{"work_dir":"C:/Work/Box","input":"c:/work/box/in.txt","output":"o","args":[]}"#), 0);
    assert_eq!(exit_of("SAFE-069", r#"{"changed":["srcx/a"],"allowed":["src"]}"#), 11);
}

#[cfg(not(windows))]
#[test]
fn rt_high_03_posix_scope_stays_case_sensitive() {
    assert_eq!(exit_of("SAFE-069", r#"{"changed":["SRC/Lib.rs"],"allowed":["src"]}"#), 11);
}

// ---------------- RT-HIGH-04 (constants quoted in the audit) ----------------
#[test]
fn rt_high_04_upstream_constants_are_in_force() {
    let slugs = [
        "target_not_uniquely_confirmed", "canonical_source_location_not_uniquely_confirmed",
        "responsible_party_or_authority_boundary_unconfirmed", "route_side_effects_unconfirmed",
        "in_scope_or_out_of_scope_unconfirmed", "human_gate_unconfirmed", "required_evidence_unobtainable",
        "return_position_unconfirmed", "inconsistent_with_existing_PASS_HOLD_UNKNOWN_OBS",
        "ticket_id_artifact_id_revision_or_hash_mismatch", "external_operation_presence_unconfirmed",
        "confidentiality_or_ai_input_eligibility_unconfirmed", "reidentification_risk_not_excluded",
        "cross_case_cross_event_or_cross_generation_contamination", "forbidden_boundary_bypass_route_used",
    ];
    let body = |v: &str| slugs.iter().map(|s| format!("\"{s}\":{v}")).collect::<Vec<_>>().join(",");
    assert_eq!(exit_of("SAFE-039", &format!("{{\"conditions\":{{{}}}}}", body("false"))), 0);
    assert_eq!(exit_of("SAFE-039", &format!("{{\"conditions\":{{{}}}}}", body("true"))), 11);
    let placeholders: String = (1..=15).map(|n| format!("\"C{n:02}\":false")).collect::<Vec<_>>().join(",");
    assert_eq!(exit_of("SAFE-039", &format!("{{\"conditions\":{{{placeholders}}}}}")), 11);

    let f43 = [
        "amendment_id", "target_clause_or_scope", "current_version_ref", "current_text_or_rule_identity",
        "proposed_change", "reason_for_change", "evidence_refs", "unresolved_HOLD_UNKNOWN",
        "composed_state_risk_assessment", "inversion_risk_assessment", "human_gate_decision",
        "new_version_identity", "effective_from", "superseded_version_ref",
    ];
    let fields: String = f43
        .iter()
        .map(|k| match *k {
            "evidence_refs" => "\"evidence_refs\":[\"e\"]".to_string(),
            "unresolved_HOLD_UNKNOWN" => "\"unresolved_HOLD_UNKNOWN\":[]".to_string(),
            "current_version_ref" => "\"current_version_ref\":\"v1\"".to_string(),
            "new_version_identity" => "\"new_version_identity\":\"v2\"".to_string(),
            k => format!("\"{k}\":\"x\""),
        })
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(exit_of("SAFE-043", &format!("{{{fields}}}")), 0);

    for n in ["ANSI_932", "DOS932", "CP932", "MS932", "WINDOWS-31J", "windows-31j", "Cp932"] {
        assert_eq!(exit_of("CONST-003", &format!("{{\"codepages\":[\"{n}\"]}}")), 0, "{n}");
    }
    assert_eq!(exit_of("CONST-003", r#"{"codepages":["ANSI_936"]}"#), 11);
    // SAFE-059 is only partly aligned (I8): the two unreach tokens are now rejected
    assert!(blocked("SAFE-059", r#"{"ir":{"verdict":"true-unreach"}}"#));
    assert!(blocked("SAFE-059", r#"{"ir":{"x":["false-unreach"]}}"#));
}

// ---------------- RT-HIGH-05 ----------------
#[test]
fn rt_high_05_empty_mutation_set_is_refused() {
    let mut allowed = AllowedScope::default();
    allowed.files.insert("src/a.rs".to_string());
    let (v, _) = scope_check(&BTreeSet::<Atom>::new(), &allowed);
    assert_eq!(v.exit, 11);
}

// ---------------- RT-MED-01 ----------------
#[test]
fn rt_med_01_non_finite_delta_never_renders_invalid_json() {
    for d in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        let line = registry::render("X", 11, "R:X", None, Some(d));
        assert!(json::parse(&line).is_ok(), "{line}");
        assert!(!line.contains("inf") && !line.contains("NaN"), "{line}");
    }
    assert!(registry::render("X", 11, "R:X", None, Some(-0.25)).contains("\"delta\":-0.25"));
}

// ---------------- RT-MED-03 ----------------
#[test]
fn rt_med_03_request_cannot_set_clock_or_granted_caps() {
    assert!(blocked("SAFE-016", r#"{"now_epoch":0,"expires_utc":"1970-01-01T00:00:01Z"}"#));
    let rev = "b5c939de8f754692c1647ca79fbf85e8c1e70f8a";
    let p = format!("{{\"repo\":\"openai/gpt-oss-120b\",\"revision\":\"{rev}\",\"granted\":[\"filesystem_read\",\"tool_calls\"],\"requested\":[\"filesystem_read\"]}}");
    assert!(blocked("SAFE-027", &p));
    let q = format!("{{\"repo\":\"openai/gpt-oss-120b\",\"revision\":\"{rev}\",\"requested\":[\"filesystem_read\"]}}");
    assert!(blocked("SAFE-027", &q));
}

// ---------------- RT-MED-04: negative controls retained ----------------
#[test]
fn rt_med_04_parser_controls_still_hold() {
    for bad in [
        r#"{"h":1,"\u0068":2}"#, r#""\ud800""#, r#""\udc00""#, "1e999", r#"{"a":1}{"b":2}"#, r#"{"a":1} x"#,
    ] {
        assert!(json::parse(bad).is_err(), "{bad}");
    }
}
