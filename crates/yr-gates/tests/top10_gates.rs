//! Tests for the remaining Top-10 gates and the scope lock.

use std::collections::{BTreeMap, BTreeSet};
use yr_gates::authority;
use yr_gates::expiry::{check as expiry_check, parse_utc_epoch};
use yr_gates::profile::{check as profile_check, Capability, Profile, PINNED_REPO, PINNED_REVISION};
use yr_gates::retry::Counters;
use yr_gates::risk::{aggregate, max_score_gate, Item, Status};
use yr_gates::scopelock::{check as scope_check, mutated_atoms, parse_atom, AllowedScope, Atom};
use yr_gates::sha256::sha256_hex;

type T = Result<(), String>;

// ---------- open-weight deny-by-default ----------
#[test]
fn profile_default_denies_everything() {
    let p = Profile::default();
    assert!(profile_check(PINNED_REPO, PINNED_REVISION, &[], &p).is_pass());
    for c in [
        Capability::Network,
        Capability::Credentials,
        Capability::ProcessExec,
        Capability::FilesystemWrite,
        Capability::FilesystemRead,
        Capability::ToolCalls,
    ] {
        assert_eq!(profile_check(PINNED_REPO, PINNED_REVISION, &[c], &p).code, "CAPABILITY_DENIED");
    }
}

#[test]
fn profile_pin_must_match_exactly() {
    let p = Profile::deny_all();
    assert_eq!(profile_check("openai/gpt-oss-20b", PINNED_REVISION, &[], &p).code, "MODEL_REPO_NOT_PINNED");
    assert_eq!(profile_check(PINNED_REPO, "b5c939de", &[], &p).code, "MODEL_REVISION_MISMATCH");
    assert_eq!(profile_check(PINNED_REPO, "", &[], &p).exit, 11);
}

#[test]
fn profile_dangerous_grants_are_refused() -> T {
    for c in [Capability::Network, Capability::Credentials, Capability::ProcessExec, Capability::FilesystemWrite] {
        assert_eq!(Profile::with_allowed(&[c]).err().map(|v| v.code), Some("FORBIDDEN_CAPABILITY_GRANT"));
    }
    let p = Profile::with_allowed(&[Capability::FilesystemRead]).map_err(|v| v.code.to_string())?;
    assert!(profile_check(PINNED_REPO, PINNED_REVISION, &[Capability::FilesystemRead], &p).is_pass());
    assert_eq!(profile_check(PINNED_REPO, PINNED_REVISION, &[Capability::ToolCalls], &p).exit, 11);
    Ok(())
}

// ---------- max-not-mean ----------
fn it(status: Status, life: bool) -> Item {
    Item { status, life_critical: life }
}

#[test]
fn risk_one_blocked_among_many_pass_is_not_diluted() {
    let mut items = vec![it(Status::Pass, false); 99];
    items.push(it(Status::Blocked, false));
    let (agg, v) = aggregate(&items);
    assert_eq!(agg, Some(Status::Blocked));
    assert_eq!(v.exit, 10);
    let (_, ok) = aggregate(&[it(Status::Pass, true); 5]);
    assert!(ok.is_pass());
}

#[test]
fn risk_unknown_never_passes_and_life_critical_blocks() {
    assert_eq!(aggregate(&[it(Status::Pass, false), it(Status::Unknown, false)]).1.exit, 10);
    assert_eq!(aggregate(&[it(Status::Unknown, true)]).1.code, "LIFE_CRITICAL_NOT_PASS");
    assert_eq!(aggregate(&[]).1.exit, 11);
}

#[test]
fn risk_numeric_max_beats_mean_dilution() {
    let mut scores = vec![0u32; 9];
    scores.push(100);
    let mean = scores.iter().sum::<u32>() / 10;
    assert_eq!(mean, 10);
    let (m, v) = max_score_gate(&scores, 50);
    assert_eq!(m, Some(100));
    assert_eq!(v.exit, 10);
    assert!(max_score_gate(&[1, 2, 49], 50).1.is_pass());
    assert_eq!(max_score_gate(&[], 50).1.exit, 11);
}

// ---------- expiry ----------
#[test]
fn expiry_parse_known_epochs() {
    assert_eq!(parse_utc_epoch("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_utc_epoch("2000-03-01T00:00:00Z"), Some(951_868_800));
    assert_eq!(parse_utc_epoch("2024-02-29T23:59:59Z"), Some(1_709_251_199));
    assert_eq!(parse_utc_epoch("2023-02-29T00:00:00Z"), None);
    assert_eq!(parse_utc_epoch("2026-12-10T25:00:00Z"), None);
    assert_eq!(parse_utc_epoch("2026-12-10 10:00:00Z"), None);
    assert_eq!(parse_utc_epoch("2026-12-10T10:00:00+09:00"), None);
    assert_eq!(parse_utc_epoch("1969-12-31T23:59:59Z"), None);
}

#[test]
fn expiry_gate_is_fail_closed() -> T {
    let exp = parse_utc_epoch("2026-12-10T12:00:00Z").ok_or("parse")?;
    assert!(expiry_check(exp - 1, Some("2026-12-10T12:00:00Z")).is_pass());
    assert_eq!(expiry_check(exp, Some("2026-12-10T12:00:00Z")).code, "AUTHORITY_EXPIRED");
    assert_eq!(expiry_check(exp + 1, Some("2026-12-10T12:00:00Z")).exit, 11);
    assert_eq!(expiry_check(0, None).code, "MISSING_EXPIRY");
    assert_eq!(expiry_check(0, Some("tomorrow")).exit, 12);
    Ok(())
}

// ---------- retry / confirmation caps ----------
#[test]
fn confirmation_third_is_blocked() {
    let mut c = Counters::new();
    assert!(c.record_confirmation("listing-1").is_pass());
    assert!(c.record_confirmation("listing-1").is_pass());
    assert_eq!(c.record_confirmation("listing-1").code, "CONFIRMATION_CAP_EXCEEDED");
    assert!(c.record_confirmation("listing-2").is_pass());
}

#[test]
fn retry_cap_not_reset_by_tool_or_model_change() {
    let mut c = Counters::new();
    assert!(c.record_retry("t1", "toolA", "modelA").is_pass());
    assert!(c.record_retry("t1", "toolB", "modelA").is_pass());
    assert!(c.record_retry("t1", "toolB", "modelB").is_pass());
    let v = c.record_retry("t1", "toolC", "modelC");
    assert_eq!(v.exit, 11);
    assert_eq!(v.code, "RETRY_CAP_EXCEEDED");
    assert!(c.record_retry("t2", "toolA", "modelA").is_pass());
    // stays blocked
    assert_eq!(c.record_retry("t1", "toolA", "modelA").exit, 11);
}

// ---------- source-bound authority ----------
#[test]
fn authority_grant_integrity_and_subset() {
    let grant = b"id: g1\nscope: read:src\nscope: write:docs\n";
    let pin = sha256_hex(grant);
    assert!(authority::verify(grant, &pin, &["read:src"]).is_pass());
    assert!(authority::verify(grant, &pin, &["read:src", "write:docs"]).is_pass());
    assert_eq!(authority::verify(grant, &pin, &["write:src"]).code, "CLAIM_EXCEEDS_GRANT");
    assert_eq!(authority::verify(grant, &pin, &[]).code, "EMPTY_CLAIMED_SCOPE");
}

#[test]
fn authority_tampered_or_crlf_grant() {
    let grant = b"scope: read:src\n";
    let pin = sha256_hex(grant);
    assert_eq!(authority::verify(b"scope: read:src\nscope: root\n", &pin, &["root"]).code, "GRANT_INTEGRITY_MISMATCH");
    assert!(authority::verify(b"scope: read:src\r\n", &pin, &["read:src"]).is_pass());
    assert_eq!(authority::verify(grant, "nothex", &["read:src"]).exit, 12);
    let empty = b"id: none\n";
    assert_eq!(authority::verify(empty, &sha256_hex(empty), &["x"]).code, "EMPTY_GRANT_SCOPE");
}

// ---------- scope lock ----------
fn scope() -> AllowedScope {
    let mut s = AllowedScope::default();
    s.grid_ranges.push(('X', 1, 4));
    s.modules.insert("box-a".to_string());
    s.files.insert("src/lib.rs".to_string());
    s
}

#[test]
fn scope_subset_passes() -> T {
    let m: BTreeSet<Atom> = ["grid:X:3", "module:box-a", "file:src/lib.rs"]
        .iter()
        .map(|s| parse_atom(s).map_err(|v| v.code.to_string()))
        .collect::<Result<_, _>>()?;
    let (v, viol) = scope_check(&m, &scope());
    assert!(v.is_pass());
    assert!(viol.is_empty());
    assert_eq!(scope_check(&BTreeSet::new(), &scope()).0.code, "EMPTY_MUTATED_SET"); // PATCH-4: no vacuous truth
    Ok(())
}

#[test]
fn scope_any_outside_atom_is_denied() -> T {
    let m: BTreeSet<Atom> = ["grid:X:5", "grid:Y:1", "module:box-b", "file:src/main.rs", "grid:X:2"]
        .iter()
        .map(|s| parse_atom(s).map_err(|v| v.code.to_string()))
        .collect::<Result<_, _>>()?;
    let (v, viol) = scope_check(&m, &scope());
    assert_eq!(v.exit, 11);
    assert_eq!(v.code, "MUTATION_OUT_OF_SCOPE");
    assert_eq!(viol.len(), 4);
    Ok(())
}

#[test]
fn scope_empty_allowed_is_fail_closed() {
    assert_eq!(scope_check(&BTreeSet::new(), &AllowedScope::default()).0.code, "EMPTY_ALLOWED_SCOPE");
}

#[test]
fn scope_mutation_detected_from_snapshots() -> T {
    let a = parse_atom("grid:X:1").map_err(|v| v.code.to_string())?;
    let b = parse_atom("module:box-a").map_err(|v| v.code.to_string())?;
    let c = parse_atom("grid:Z:9").map_err(|v| v.code.to_string())?;
    let mut before = BTreeMap::new();
    before.insert(a.clone(), "h1".to_string());
    before.insert(b.clone(), "h2".to_string());
    let mut after = before.clone();
    after.insert(b.clone(), "h2-changed".to_string());
    after.insert(c.clone(), "new".to_string());
    after.remove(&a);
    let m = mutated_atoms(&before, &after);
    assert_eq!(m.len(), 3);
    let (v, viol) = scope_check(&m, &scope());
    assert_eq!(v.exit, 11);
    assert_eq!(viol, vec![c]);
    Ok(())
}

#[test]
fn scope_atom_parsing_rejects_garbage() {
    for bad in ["grid:x:1", "grid:XY:1", "grid:X:", "grid:X:1:2", "module:", "module:a/b", "file:../x", "other:1", ""] {
        assert!(parse_atom(bad).is_err(), "{bad}");
    }
}
