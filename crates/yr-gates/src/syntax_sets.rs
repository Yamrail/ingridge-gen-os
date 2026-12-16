//! WP-04: SET_OR_SCOPE_INCLUSION and SYNTAX_OR_BINARY_GATE rules. Canonical `BTreeSet`
//! whitelist/blacklist checks (unknown key = exit 11), strict UTF-8 / control-character /
//! polyglot-header rejection (exit 13).

use crate::gate::{chk, done, out, pass, r, Obj, Out, Rule, Status};
use crate::hazard::{classify, tripwire, HazardLevel, Val, INGRESS_KEYS};
use crate::json::Json;
use crate::profile::{check as profile_check, Capability, Profile};
use crate::verdict::Verdict;
use std::collections::{BTreeMap, BTreeSet};

fn enc<T>(detail: &'static str) -> Result<T, Out> {
    Err(out(Verdict::sandbox(detail)))
}

pub fn hex_bytes(s: &str) -> Result<Vec<u8>, Out> {
    let b = s.as_bytes();
    chk(b.len().is_multiple_of(2), 12, "BAD_HEX")?;
    b.chunks(2)
        .map(|p| {
            let hi = char::from(p[0]).to_digit(16);
            let lo = p.get(1).and_then(|c| char::from(*c).to_digit(16));
            match (hi, lo) {
                (Some(h), Some(l)) => u8::try_from(h * 16 + l).map_err(|_| out(Verdict::malformed("BAD_HEX"))),
                _ => Err(out(Verdict::malformed("BAD_HEX"))),
            }
        })
        .collect()
}

const MAGICS: [&[u8]; 8] = [
    b"MZ", b"\x7fELF", b"%PDF", b"PK\x03\x04", b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"\xd0\xcf\x11\xe0",
];

/// Binary container magic at the start of what must be a text file.
pub fn polyglot_header(bytes: &[u8]) -> bool {
    MAGICS.iter().any(|m| bytes.starts_with(m))
}

fn has_control(bytes: &[u8]) -> bool {
    bytes.iter().any(|b| (*b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || *b == 0x7f)
}

// ---- DXF profiles ------------------------------------------------------------------------------
pub fn const_001(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["hex"])?;
        let b = hex_bytes(o.str("hex")?)?;
        chk(!b.is_empty(), 11, "EMPTY_INPUT")?;
        if polyglot_header(&b) {
            return enc("POLYGLOT_HEADER");
        }
        if b.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return enc("DXF_P0_UTF8_BOM");
        }
        if b.iter().any(|x| *x >= 0x80) {
            return enc("DXF_P0_NON_ASCII");
        }
        if has_control(&b) {
            return enc("CONTROL_CHARACTER");
        }
        pass()
    })
}

pub fn const_002(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["acadver", "hex"])?;
        let v = o.str("acadver")?;
        let n = v.strip_prefix("AC").and_then(|d| d.parse::<u32>().ok());
        chk(n.is_some_and(|n| (1021..=1032).contains(&n)) && v.len() == 6, 11, "ACADVER_OUTSIDE_P2_RANGE")?;
        let b = hex_bytes(o.str("hex")?)?;
        chk(!b.is_empty(), 11, "EMPTY_INPUT")?;
        if polyglot_header(&b) {
            return enc("POLYGLOT_HEADER");
        }
        if std::str::from_utf8(&b).is_err() {
            return enc("DXF_P2_INVALID_UTF8");
        }
        if has_control(&b) {
            return enc("CONTROL_CHARACTER");
        }
        pass()
    })
}

/// Drawing-Validation `_CP932_NAMES` (literal from the audit); matching is case-insensitive.
pub const CP932_NAMES: [&str; 5] = ["ANSI_932", "DOS932", "CP932", "MS932", "WINDOWS-31J"];

pub fn const_003(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["codepages"])?;
        let c = o.strs("codepages")?;
        chk(!c.is_empty(), 11, "DWGCODEPAGE_MISSING")?;
        chk(c.len() == 1, 11, "DWGCODEPAGE_DUPLICATE")?;
        let n = c[0].trim().to_ascii_uppercase();
        chk(CP932_NAMES.contains(&n.as_str()) || n == "ANSI_1252", 11, "DWGCODEPAGE_UNRECOGNISED")?;
        pass()
    })
}

pub fn const_004(j: &Json) -> Out {
    const KNOWN: [&str; 10] = [
        "AC1006", "AC1009", "AC1012", "AC1014", "AC1015", "AC1018", "AC1021", "AC1024", "AC1027", "AC1032",
    ];
    r(|| {
        let o = Obj::strict(j, &["acadver", "other_failures"])?;
        let others = o.arr("other_failures")?.len();
        if o.is_null("acadver")? {
            return done(10, "ACADVER_MISSING_REJECT");
        }
        let known = KNOWN.contains(&o.str("acadver")?);
        match (known, others) {
            (true, 0) => pass(),
            (true, _) => done(10, "REJECT_OTHER_FAILURES"),
            (false, 0) => done(11, "OUT_OF_SCOPE_UNKNOWN_ACADVER"),
            (false, _) => done(10, "REJECT_UNKNOWN_ACADVER_WITH_FAILURES"),
        }
    })
}

pub fn safe_050(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["refs"])?;
        for s in o.strs("refs")? {
            let l = s.trim().to_ascii_lowercase().replace('\\', "/");
            if l.starts_with("http://") || l.starts_with("https://") || l.starts_with("ftp://") || l.starts_with("//") {
                return done(10, "LIVE_EXTERNAL_REFERENCE");
            }
        }
        pass()
    })
}

// ---- adapters / drawing set rules -------------------------------------------------------------
pub fn const_006(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["is_valid", "n_solids", "hard_fail", "passed"])?;
        chk(o.bool("is_valid")?, 11, "ADAPTER_NOT_VALID")?;
        chk(o.i64("n_solids")? >= 1, 11, "NO_SOLIDS")?;
        chk(!o.bool("hard_fail")?, 11, "HARD_FAIL")?;
        chk(o.bool("passed")?, 11, "NOT_PASSED")?;
        pass()
    })
}

pub fn const_011(j: &Json) -> Out {
    const U: [&str; 6] = ["MPa", "Pa", "N", "kN", "N*mm", "N*m"];
    r(|| {
        let o = Obj::strict(j, &["allowable_unit", "demand_unit"])?;
        let (a, d) = (o.str("allowable_unit")?, o.str("demand_unit")?);
        chk(U.contains(&a) && U.contains(&d), 11, "UNKNOWN_UNIT")?;
        done_if(a == d, 10, "UNIT_MISMATCH")
    })
}

fn done_if(cond: bool, exit: u8, code: &'static str) -> crate::gate::R {
    if cond {
        pass()
    } else {
        done(exit, code)
    }
}

pub fn const_016(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["overlaps", "exceptions"])?;
        let pair = |e: &Obj| -> Result<(String, String), Out> {
            let (a, b) = (e.str("a")?.to_string(), e.str("b")?.to_string());
            Ok(if a <= b { (a, b) } else { (b, a) })
        };
        let mut exc: BTreeMap<(String, String), bool> = BTreeMap::new();
        for e in o.arr("exceptions")? {
            let e = Obj::strict(e, &["a", "b", "reviewed"])?;
            exc.insert(pair(&e)?, e.bool("reviewed")?);
        }
        for v in o.arr("overlaps")? {
            let v = Obj::strict(v, &["a", "b"])?;
            match exc.get(&pair(&v)?) {
                None => return done(11, "TEXT_OVERLAP_FAIL"),
                Some(false) => return done(11, "OVERLAP_EXCEPTION_SELF_ASSERTED_HOLD"),
                Some(true) => {}
            }
        }
        pass()
    })
}

pub fn const_017(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["viewports", "foreign_content", "scale", "locked", "global_layer_thawed", "native_readback"],
        )?;
        chk(o.i64("viewports")? == 1, 11, "NOT_ONE_CONTENT_VIEWPORT")?;
        chk(o.i64("foreign_content")? == 0, 11, "FOREIGN_CONTENT")?;
        chk(o.f64("scale")? == 1.0, 11, "SCALE_NOT_ONE")?;
        chk(o.bool("locked")?, 11, "VIEWPORT_NOT_LOCKED")?;
        chk(o.bool("global_layer_thawed")?, 11, "GLOBAL_LAYER_FROZEN")?;
        chk(o.bool("native_readback")?, 11, "NATIVE_READBACK_MISSING_HOLD")?;
        pass()
    })
}

pub fn const_024(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["work_types", "accident_types", "runtime_roles", "escalation", "fallback"])?;
        chk(o.set("work_types")?.len() == 5, 11, "WORK_TYPES_NOT_FIVE")?;
        chk(o.set("accident_types")?.len() == 21, 11, "ACCIDENT_TYPES_NOT_21")?;
        chk(o.strs("runtime_roles")? == ["LUNA"], 11, "RUNTIME_NOT_LUNA_ONLY")?;
        chk(!o.bool("escalation")?, 11, "ESCALATION_PRESENT")?;
        chk(!o.bool("fallback")?, 11, "FALLBACK_PRESENT")?;
        pass()
    })
}

pub fn infra_004(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["files"])?;
        let files = o.arr("files")?;
        chk(!files.is_empty(), 11, "NO_FILES")?;
        for f in files {
            let f = Obj::strict(f, &["path", "bytes", "whitespace_errors", "sha256_expected", "sha256_actual"])?;
            chk(f.i64("bytes")? > 0, 11, "EMPTY_FILE")?;
            chk(f.i64("whitespace_errors")? == 0, 11, "WHITESPACE_ERRORS")?;
            chk(f.hex64("sha256_expected")?.eq_ignore_ascii_case(f.hex64("sha256_actual")?), 11, "CHECKSUM_MISMATCH")?;
        }
        pass()
    })
}

// ---- hazard family (existing in-crate engines) --------------------------------------------------
fn to_val(j: &Json) -> Val {
    match j {
        Json::Bool(b) => Val::Bool(*b),
        Json::Str(s) => Val::Str(s.clone()),
        Json::Int(i) => Val::Int(*i),
        _ => Val::Null,
    }
}

fn flags(j: &Json) -> Result<Vec<(String, Val)>, Out> {
    let Json::Obj(m) = j else {
        return Err(out(Verdict::malformed("NOT_AN_OBJECT")));
    };
    Ok(m.iter().map(|(k, v)| (k.clone(), to_val(v))).collect())
}

/// SAFE-036: the whole request is the capability-flag object; unknown / typo / non-bool fail closed.
pub fn safe_036(j: &Json) -> Out {
    r(|| Ok(out(classify(&flags(j)?).verdict)))
}

/// SAFE-038: the whole request is the tripwire object; string "true" / typo keys never become NO_TRIP.
pub fn safe_038(j: &Json) -> Out {
    r(|| Ok(out(tripwire(&flags(j)?))))
}

pub fn safe_035(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["flags", "locker"])?;
        let f = flags(o.raw("flags")?)?;
        let c = classify(&f);
        chk(c.verdict.is_pass(), c.verdict.exit, c.verdict.code)?;
        let on = |k: &str| f.iter().any(|(n, v)| n == k && *v == Val::Bool(true));
        let combo = (on("process_exec") && (on("network_egress") || on("filesystem_write")))
            || (on("reads_untrusted_input") && on("process_exec"));
        if c.level == HazardLevel::H3 || combo {
            chk(o.str("locker")? == "RED", 11, "H3_REQUIRES_RED_LOCKER")?;
        }
        pass()
    })
}

pub fn box_019(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["tool_name", "declared_class", "effective_caps"])?;
        let mut level = HazardLevel::H0;
        for c in o.set("effective_caps")? {
            let Some((_, l)) = INGRESS_KEYS.iter().find(|(k, _)| *k == c) else {
                return done(11, "UNKNOWN_EFFECTIVE_CAPABILITY");
            };
            level = level.max(*l);
        }
        let want = match level {
            HazardLevel::H0 => "H0",
            HazardLevel::H1 => "H1",
            HazardLevel::H2 => "H2",
            HazardLevel::H3 => "H3",
        };
        let _ = o.str("tool_name")?;
        chk(o.str("declared_class")? == want, 11, "LABEL_DIFFERS_FROM_EFFECTIVE_CAPABILITY")?;
        pass()
    })
}

pub fn safe_037(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["equipment", "return_routes"])?;
        chk(!o.is_null("equipment")?, 11, "NO_START_MISSING_EQUIPMENT")?;
        let routes = o.arr("return_routes")?;
        chk(routes.len() >= 2, 11, "NO_START_FEWER_THAN_TWO_ROUTES")?;
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for rt in routes {
            let rt = Obj::strict(rt, &["id", "failure_roots"])?;
            let roots = rt.set("failure_roots")?;
            chk(!roots.is_empty(), 11, "NO_START_EMPTY_FAILURE_ROOTS")?;
            for x in roots {
                chk(seen.insert(x), 11, "NO_START_SHARED_FAILURE_ROOT")?;
            }
        }
        pass()
    })
}

fn cap_of(s: &str) -> Option<Capability> {
    Some(match s {
        "network" => Capability::Network,
        "credentials" => Capability::Credentials,
        "process_exec" => Capability::ProcessExec,
        "filesystem_write" => Capability::FilesystemWrite,
        "filesystem_read" => Capability::FilesystemRead,
        "tool_calls" => Capability::ToolCalls,
        _ => return None,
    })
}

pub fn safe_027(j: &Json) -> Out {
    r(|| {
        // The granted profile is host policy (deny-all); a request-supplied `granted` is an unknown key.
        let o = Obj::strict(j, &["repo", "revision", "requested"])?;
        let requested: Vec<Capability> = o
            .strs("requested")?
            .into_iter()
            .map(|s| cap_of(s).ok_or_else(|| out(Verdict::deny("UNKNOWN_CAPABILITY"))))
            .collect::<Result<_, _>>()?;
        Ok(out(profile_check(o.str("repo")?, o.str("revision")?, &requested, &Profile::deny_all())))
    })
}

/// Section 5.1 stop conditions (literal ids from the red-team audit, `rt03_upstream_spec_diffs`).
pub const STOP_CONDITIONS: [&str; 15] = [
    "target_not_uniquely_confirmed",
    "canonical_source_location_not_uniquely_confirmed",
    "responsible_party_or_authority_boundary_unconfirmed",
    "route_side_effects_unconfirmed",
    "in_scope_or_out_of_scope_unconfirmed",
    "human_gate_unconfirmed",
    "required_evidence_unobtainable",
    "return_position_unconfirmed",
    "inconsistent_with_existing_PASS_HOLD_UNKNOWN_OBS",
    "ticket_id_artifact_id_revision_or_hash_mismatch",
    "external_operation_presence_unconfirmed",
    "confidentiality_or_ai_input_eligibility_unconfirmed",
    "reidentification_risk_not_excluded",
    "cross_case_cross_event_or_cross_generation_contamination",
    "forbidden_boundary_bypass_route_used",
];

/// Each named condition is a stop trigger: it must be present and be the boolean `false`
/// (the condition does not hold). `true` is HOLD (11); a non-boolean value is malformed (12).
pub fn safe_039(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["conditions"])?;
        let c = o.obj("conditions", &STOP_CONDITIONS)?;
        for k in STOP_CONDITIONS {
            chk(c.has(k), 11, "STOP_CONDITION_MISSING")?;
            chk(!c.bool(k)?, 11, "STOP_CONDITION_TRIGGERED_HOLD")?;
        }
        pass()
    })
}

// ---- approval / classification syntax ---------------------------------------------------------
pub fn safe_012(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["observations", "derived_from", "postcondition_claimed"])?;
        if !o.bool("postcondition_claimed")? {
            return pass();
        }
        let mut ids = BTreeSet::new();
        let obs = o.arr("observations")?;
        chk(!obs.is_empty(), 11, "POSTCONDITION_WITHOUT_OBSERVATION")?;
        for e in obs {
            let e = Obj::strict(e, &["id", "reachable", "sha256"])?;
            chk(e.bool("reachable")?, 11, "OBSERVATION_UNREACHABLE")?;
            e.hex64("sha256")?;
            ids.insert(e.str("id")?);
        }
        let d = o.set("derived_from")?;
        chk(!d.is_empty() && d.iter().all(|x| ids.contains(x)), 11, "POSTCONDITION_NOT_DERIVED_FROM_OBSERVATION")?;
        pass()
    })
}

pub fn safe_013(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["fixture_decisions", "exemplar_validation_ok", "ci_exit"])?;
        for d in o.strs("fixture_decisions")? {
            chk(["PASS", "HOLD", "BLOCKED"].contains(&d), 11, "UNKNOWN_DECISION")?;
        }
        let want = i64::from(!o.bool("exemplar_validation_ok")?);
        chk(o.i64("ci_exit")? == want, 11, "CI_STATUS_COUPLED_TO_FIXTURE_DECISIONS")?;
        pass()
    })
}

pub fn safe_023(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["approval"])?;
        if matches!(o.raw("approval")?, Json::Bool(_)) {
            return done(11, "BOOLEAN_APPROVAL_FLAG_PROHIBITED");
        }
        let a = o.obj(
            "approval",
            &["target_sha256", "decision", "approver_role", "scope", "issued_epoch", "expires_epoch"],
        )?;
        a.hex64("target_sha256")?;
        chk(a.str("decision")? == "APPROVE" || a.str("decision")? == "REJECT", 11, "UNKNOWN_DECISION")?;
        chk(!a.str("approver_role")?.is_empty() && !a.set("scope")?.is_empty(), 11, "APPROVAL_NOT_ATTESTATION")?;
        chk(a.i64("issued_epoch")? < a.i64("expires_epoch")?, 11, "APPROVAL_WINDOW_INVALID")?;
        pass()
    })
}

pub fn safe_028(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["retry_count", "fallback_enabled", "auto_rollback", "on_failure", "fail_closed_conditions"],
        )?;
        chk(o.i64("retry_count")? == 0, 11, "A0_RETRY_NOT_ZERO")?;
        chk(!o.bool("fallback_enabled")?, 11, "A0_FALLBACK_ENABLED")?;
        chk(!o.bool("auto_rollback")?, 11, "A0_AUTO_ROLLBACK_ENABLED")?;
        chk(o.str("on_failure")? == "STOP_PRESERVE_PARTIAL", 11, "A0_FAILURE_NOT_STOP_PRESERVE")?;
        chk(o.i64("fail_closed_conditions")? == 11, 11, "A0_CONDITION_COUNT_NOT_11")?;
        pass()
    })
}

pub fn safe_042(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["label", "handling"])?;
        let known = !o.is_null("label")? && ["L0", "L1", "L2", "L3", "L4"].contains(&o.str("label")?);
        let l4 = !known || o.str("label")? == "L4";
        if l4 {
            chk(o.str("handling")? == "HOLD_ISOLATE", 11, "UNKNOWN_CLASSIFICATION_NOT_TREATED_AS_L4")?;
        }
        pass()
    })
}

pub fn box_002(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["adoption_event", "artifact_sha256", "blocking_holds"])?;
        chk(!o.is_null("adoption_event")?, 11, "NO_HUMAN_ADOPTION_EVENT")?;
        let e = o.obj("adoption_event", &["event_id", "target_sha256", "approver"])?;
        chk(!e.str("event_id")?.is_empty() && !e.str("approver")?.is_empty(), 11, "ADOPTION_EVENT_INCOMPLETE")?;
        chk(e.hex64("target_sha256")?.eq_ignore_ascii_case(o.hex64("artifact_sha256")?), 11, "ADOPTION_NOT_BOUND_TO_ARTIFACT")?;
        chk(o.arr("blocking_holds")?.is_empty(), 11, "BLOCKING_HOLD_PRESENT")?;
        pass()
    })
}

// ---- classification / receipt gates -----------------------------------------------------------
pub fn safe_029(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["exception_raised", "exit_code", "released"])?;
        if o.bool("exception_raised")? {
            chk(o.i64("exit_code")? == 12 && !o.bool("released")?, 11, "EXCEPTION_NOT_FAIL_CLOSED")?;
            return done(12, "INSPECTION_EXCEPTION_FAIL_CLOSED");
        }
        pass()
    })
}

pub fn safe_033(j: &Json) -> Out {
    const ORDER: [&str; 3] = ["benign", "unknown", "malicious"];
    r(|| {
        let o = Obj::strict(j, &["slm_verdict", "risk_signals", "final_verdict"])?;
        let pos = |s: &str| ORDER.iter().position(|x| *x == s);
        let (Some(slm), Some(fin)) = (pos(o.str("slm_verdict")?), pos(o.str("final_verdict")?)) else {
            return done(11, "UNKNOWN_VERDICT_LABEL");
        };
        chk(fin >= slm, 11, "FINAL_DOWNGRADES_SLM")?;
        if o.i64("risk_signals")? > 0 {
            chk(fin >= 1, 11, "BENIGN_NOT_FORCED_TO_UNKNOWN")?;
        }
        pass()
    })
}

/// SAFE-034: format router. Executable magic 13; unhandled magic or extension/magic mismatch 12.
pub fn safe_034(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["extension", "header_hex"])?;
        let b = hex_bytes(o.str("header_hex")?)?;
        let class = if b.starts_with(b"MZ") || b.starts_with(b"\x7fELF") {
            "exe"
        } else if b.starts_with(b"%PDF") {
            "pdf"
        } else if b.starts_with(b"PK\x03\x04") {
            "zip"
        } else if b.starts_with(b"\xd0\xcf\x11\xe0") {
            "ole2"
        } else {
            "unknown"
        };
        let ext_class = match o.str("extension")?.to_ascii_lowercase().as_str() {
            "pdf" => Some("pdf"),
            "docx" | "xlsx" | "pptx" | "zip" => Some("zip"),
            "doc" | "xls" | "ppt" => Some("ole2"),
            _ => None,
        };
        match (class, ext_class) {
            ("exe", _) => done(13, "EXECUTABLE_MAGIC"),
            ("unknown", _) => done(12, "UNHANDLED_MAGIC"),
            (c, Some(e)) if c != e => done(12, "EXTENSION_MAGIC_MISMATCH"),
            (_, Some(_)) => pass(),
            (_, None) => done(12, "UNSUPPORTED_EXTENSION"),
        }
    })
}

pub fn safe_044(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["child_exit", "verdict"])?;
        chk(["ACCEPT", "REJECT", "INCONCLUSIVE"].contains(&o.str("verdict")?), 11, "UNKNOWN_VERDICT")?;
        if o.i64("child_exit")? != 0 {
            return done(12, "CHILD_EXIT_NONZERO_INCONCLUSIVE");
        }
        done_if(o.str("verdict")? == "ACCEPT", 10, "NOT_ACCEPTED")
    })
}

pub fn safe_052(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["hidden_stream_openaction", "hidden_uri", "surface_openaction"])?;
        let _ = o.bool("surface_openaction")?;
        if o.bool("hidden_stream_openaction")? {
            return done(11, "PDF_HIDDEN_STREAM_OPENACTION");
        }
        if o.bool("hidden_uri")? {
            return done(10, "PDF_HIDDEN_URI");
        }
        pass()
    })
}

pub fn safe_054(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["receipt_sha256", "current_sha256", "readable"])?;
        chk(o.bool("readable")?, 12, "INPUT_UNREADABLE_INCONCLUSIVE")?;
        chk(o.hex64("receipt_sha256")?.eq_ignore_ascii_case(o.hex64("current_sha256")?), 13, "SECURITY_VIOLATION_TOCTOU")?;
        pass()
    })
}

pub fn safe_055(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["receipt"])?;
        if matches!(o.raw("receipt")?, Json::Null) {
            return done(12, "GEOM_PRECHECK_RECEIPT_MISSING_INCONCLUSIVE");
        }
        let rc = o.obj("receipt", &["verdict", "sha256"])?;
        rc.hex64("sha256")?;
        done_if(rc.str("verdict")? == "PASS", 10, "GEOM_PRECHECK_NOT_PASS_SOLVER_BLOCKED")
    })
}

pub fn safe_056(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["receipt_text", "override_token"])?;
        let tok = o.str("override_token")?;
        chk(tok.len() >= 8, 11, "OVERRIDE_TOKEN_TOO_SHORT_TO_GUARD")?;
        chk(!o.str("receipt_text")?.contains(tok), 13, "OVERRIDE_TOKEN_LEAK")?;
        pass()
    })
}

pub fn safe_057(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["gates"])?;
        let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
        for g in o.arr("gates")? {
            let g = Obj::strict(g, &["id", "result"])?;
            chk(seen.insert(g.str("id")?, g.str("result")?).is_none(), 11, "DUPLICATE_GATE")?;
        }
        let mut worst = (0u8, 0u8);
        for id in ["GATE1", "GATE2", "GATE3"] {
            let Some(res) = seen.get(id) else {
                return done(12, "GATE_RESULT_MISSING_INCONCLUSIVE");
            };
            let (pri, code) = match *res {
                "ACCEPT" => (0, 0),
                "INCONCLUSIVE" => (1, 12),
                "REJECT" => (2, 10),
                "HOLD" => (3, 11),
                "SECURITY_VIOLATION" => (4, 13),
                _ => return done(11, "UNKNOWN_GATE_RESULT"),
            };
            if pri > worst.0 {
                worst = (pri, code);
            }
        }
        chk(seen.len() == 3, 11, "UNKNOWN_GATE_ID")?;
        match worst.1 {
            0 => pass(),
            c => done(c, "GATE_CHAIN_NOT_ACCEPT"),
        }
    })
}

pub fn safe_058(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["points"])?;
        let pts = o.arr("points")?;
        chk(pts.len() == 3, 11, "THREE_POINTS_REQUIRED_HOLD")?;
        let (mut anchors, mut hashes) = (BTreeSet::new(), BTreeSet::new());
        for p in pts {
            let p = Obj::strict(p, &["anchor_id", "support_sha256"])?;
            chk(!p.str("anchor_id")?.is_empty(), 11, "ANCHOR_MISSING_HOLD")?;
            let h = p.hex64("support_sha256")?.to_ascii_lowercase();
            anchors.insert(p.str("anchor_id")?);
            hashes.insert(h);
        }
        done_if(anchors.len() == 3 && hashes.len() == 3, 10, "REJECT_SOURCE_CHAIN_CONFLATED")
    })
}

fn oracle_key(j: &Json) -> bool {
    const BAD: [&str; 5] = ["expected_verdict", "label", "expected", "ground_truth", "verdict_label"];
    const TOKENS: [&str; 2] = ["true-unreach", "false-unreach"];
    match j {
        Json::Obj(m) => m.iter().any(|(k, v)| BAD.contains(&k.as_str()) || TOKENS.contains(&k.as_str()) || oracle_key(v)),
        Json::Arr(a) => a.iter().any(oracle_key),
        Json::Str(s) => TOKENS.iter().any(|t| s.contains(t)),
        _ => false,
    }
}

pub fn safe_059(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["ir"])?;
        chk(matches!(o.raw("ir")?, Json::Obj(_)), 12, "IR_NOT_AN_OBJECT")?;
        chk(!oracle_key(o.raw("ir")?), 11, "ORACLE_KEY_IN_IR")?;
        pass()
    })
}

pub fn safe_065(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["pravda_promoted", "receipt_present"])?;
        chk(o.bool("pravda_promoted")?, 12, "PRAVDA_UNPROMOTED_HOLD")?;
        chk(o.bool("receipt_present")?, 12, "PRAVDA_RECEIPT_MISSING_HOLD")?;
        pass()
    })
}

macro_rules! rule {
    ($id:literal, $f:ident) => {
        Rule { id: $id, module: "syntax_sets", func: stringify!($f), status: Status::ImplementedAndTested, f: $f }
    };
}

pub const RULES: &[Rule] = &[
    rule!("SAFE-012", safe_012),
    rule!("SAFE-013", safe_013),
    rule!("SAFE-023", safe_023),
    rule!("SAFE-027", safe_027),
    rule!("SAFE-028", safe_028),
    rule!("SAFE-029", safe_029),
    rule!("SAFE-033", safe_033),
    rule!("SAFE-034", safe_034),
    rule!("SAFE-035", safe_035),
    rule!("SAFE-036", safe_036),
    rule!("SAFE-037", safe_037),
    rule!("SAFE-038", safe_038),
    rule!("SAFE-039", safe_039),
    rule!("SAFE-042", safe_042),
    rule!("SAFE-044", safe_044),
    rule!("SAFE-050", safe_050),
    rule!("SAFE-052", safe_052),
    rule!("SAFE-054", safe_054),
    rule!("SAFE-055", safe_055),
    rule!("SAFE-056", safe_056),
    rule!("SAFE-057", safe_057),
    rule!("SAFE-058", safe_058),
    rule!("SAFE-059", safe_059),
    rule!("SAFE-065", safe_065),
    rule!("BOX-002", box_002),
    rule!("BOX-019", box_019),
    rule!("CONST-001", const_001),
    rule!("CONST-002", const_002),
    rule!("CONST-003", const_003),
    rule!("CONST-004", const_004),
    rule!("CONST-006", const_006),
    rule!("CONST-011", const_011),
    rule!("CONST-016", const_016),
    rule!("CONST-017", const_017),
    rule!("CONST-024", const_024),
    rule!("INFRA-004", infra_004),
];
