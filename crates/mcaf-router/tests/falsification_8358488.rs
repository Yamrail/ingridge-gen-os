//! Independent Adversarial Falsification Tests for mcaf-router (commit 8358488).
//! Task: ANTIGRAVITY-FALSIFICATION-AND-JXIV-RECALIBRATION-8358488-20261211-R002
//!
//! Confirmed invariants pass; live Rust defects exposed in 8358488 fail their strict
//! invariant assertions until remediated.

use mcaf_router::fingerprint;
use mcaf_router::genka::{self, Genka};
use mcaf_router::router::{self, Approver};
use mcaf_router::value::Value;

fn sample_genka() -> Genka {
    let m = vec![
        ("in_micro_usd_per_mtok".to_string(), Value::Int(90_000)),
        ("out_micro_usd_per_mtok".to_string(), Value::Int(360_000)),
        ("ctx_tokens".to_string(), Value::Int(131_072)),
        ("max_tokens_cap".to_string(), Value::Int(24_000)),
    ];
    let per_val = Value::Map(vec![("m".to_string(), Value::Map(m))]);
    let pin = genka::table_sha256(&per_val);
    Genka::new(per_val, &pin, Value::Int(1_000))
}

fn sample_usage() -> Value {
    Value::Map(vec![
        ("prompt_tokens".to_string(), Value::Int(10)),
        ("completion_tokens".to_string(), Value::Int(10)),
    ])
}

#[test]
fn fv01_bound_irreversible_rejects_bare_true() {
    let mut c = router::new_ctx(
        "T4",
        true,
        None,
        Some("T-1".to_string()),
        Some(1),
        Some("a".repeat(64)),
    )
    .expect("valid T4 ctx");
    c.state = "GATED".to_string();
    let held = router::step(&c, Some("PASS"), None, true, None, false);
    assert_eq!(held.state, "HOLD");
    assert_eq!(held.hold.as_deref(), Some("AWAIT_HITL_IRREVERSIBLE"));
    let after = router::resume(&held, &Approver::Bool(true));
    assert_eq!(after.state, "HOLD");
}

#[test]
fn fv02_topup_cap_persists_across_promotions() {
    let mut c = router::new_ctx("T2", false, None, None, None, None).expect("valid T2 ctx");
    for _ in 0..3 {
        c.state = "GATED".to_string();
        c = router::step(&c, Some("HOLD_GENKA_BUDGET_EXCEEDED"), None, true, None, false);
        c = router::topup_clear(&c, true);
    }
    c.state = "GATED".to_string();
    c = router::step(&c, Some("REPAIR_BUDGET_EXHAUSTED"), None, true, None, false); // T3
    c.state = "GATED".to_string();
    c = router::step(&c, Some("REPAIR_BUDGET_EXHAUSTED"), None, true, None, false); // T4
    c.state = "GATED".to_string();
    let held = router::step(&c, Some("HOLD_GENKA_BUDGET_EXCEEDED"), None, true, None, false);
    let after = router::topup_clear(&held, true);
    assert_eq!(after.state, "HOLD");
    assert_eq!(after.tier, "T4");
    assert_eq!(after.topups, 3);
}

#[test]
fn fv02_fals01_topup_clear_must_not_clear_non_budget_genka_holds() {
    let non_budget = [
        "HOLD_GENKA_RATE_UNPINNED",
        "HOLD_GENKA_ARITHMETIC_ERROR",
        "HOLD_GENKA_CONTEXT_LIMIT",
        "HOLD_GENKA_SETTLEMENT_OVERRUN",
    ];
    for code in non_budget {
        let mut c = router::new_ctx("T3", false, None, None, None, None).expect("valid T3 ctx");
        c.state = "GATED".to_string();
        let held = router::step(&c, Some(code), None, true, None, false);
        let after = router::topup_clear(&held, true);
        assert_eq!(
            after.state, "HOLD",
            "FALS-01: budget topup_clear improperly cleared non-budget hold {code}"
        );
    }
}

#[test]
fn fv02_fals02_negative_corrupt_topups_must_fail_closed() {
    let mut c = router::new_ctx("T3", false, None, None, None, None).expect("valid T3 ctx");
    c.state = "GATED".to_string();
    let mut held = router::step(&c, Some("HOLD_GENKA_BUDGET_EXCEEDED"), None, true, None, false);
    held.topups = -10;
    let after = router::topup_clear(&held, true);
    assert_eq!(
        after.state, "HOLD",
        "FALS-02: corrupt negative topups (-10) bypassed TOPUP_MAX=3"
    );
}

#[test]
fn fv03_fals03_genka_settle_hostile_reserved_must_not_silently_clear() {
    let g = sample_genka();
    let u = sample_usage();
    for (label, r) in [
        ("str", Value::Str("5000".to_string())),
        ("null", Value::Null),
        ("nan", Value::Float(f64::NAN)),
    ] {
        let (_actual, flags) = g.settle(&r, &u, "m");
        assert!(
            !flags.is_empty(),
            "FALS-03: genka::settle silently returned empty flags for hostile reserved={label}"
        );
    }
}

#[test]
fn fv03_utf8_replacement_counts_match_python() {
    assert_eq!(fingerprint::normalize(b"err \xe2\x82").matches('\u{fffd}').count(), 1);
    assert_eq!(fingerprint::normalize(b"err \xed\xa0\x80").matches('\u{fffd}').count(), 3);
    assert_eq!(fingerprint::normalize(b"err \xc0\xaf").matches('\u{fffd}').count(), 2);
    assert_eq!(fingerprint::normalize(b"err \xf0\x90\x80").matches('\u{fffd}').count(), 1);
}

#[test]
fn fv03_fals03c_ascii_separator_trim_parity() {
    // Python str.strip() strips \x1c..\x1f; Rust str::trim() preserves them.
    // This asserts exact documentation of the divergence: Rust preserves \x1c.
    assert_eq!(fingerprint::normalize(b"\x1cerror\x1c"), "\x1cerror\x1c");
}
