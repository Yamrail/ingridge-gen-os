//! WP-01: NUMERIC_INEQUALITY rules. Strict finite checks, exact boundary comparison and an
//! explicit signed delta (`value - bound`) on every bounds decision. Non-finite input is exit 12.

use crate::expiry;
use crate::gate::{chk, done, finite, host_now, int_of, out, pass, r, Obj, Out, Rule, Status, R};
use crate::json::Json;
use crate::retry::Counters;
use crate::risk::{aggregate, Item, Status as RiskStatus};
use crate::verdict::Verdict;

pub const BOUNDS_CODE: &str = "RULE_MATH_BOUNDS_EXCEEDED";

fn with_delta(exit_ok: bool, delta: f64) -> R {
    let d = finite(delta)?;
    let v = if exit_ok {
        Verdict::pass()
    } else {
        Verdict::deny(BOUNDS_CODE)
    };
    Ok(Out { v, delta: Some(d) })
}

/// Exact `value >= bound`; delta = value - bound.
pub fn at_least(value: f64, bound: f64) -> R {
    let (v, b) = (finite(value)?, finite(bound)?);
    with_delta(v >= b, v - b)
}

/// Exact `value <= bound`; delta = bound - value (negative means exceeded).
pub fn at_most(value: f64, bound: f64) -> R {
    let (v, b) = (finite(value)?, finite(bound)?);
    with_delta(v <= b, b - v)
}

/// Exact `value > bound` (strict).
pub fn above(value: f64, bound: f64) -> R {
    let (v, b) = (finite(value)?, finite(bound)?);
    with_delta(v > b, v - b)
}

/// Exact `value < bound` (strict).
pub fn below(value: f64, bound: f64) -> R {
    let (v, b) = (finite(value)?, finite(bound)?);
    with_delta(v < b, b - v)
}

fn hash_and_size(o: &Obj, h: &str, hb: &str, n: &str, nb: &str) -> Result<f64, Out> {
    let (a, b) = (o.i64(n)?, o.i64(nb)?);
    chk(a >= 0 && b >= 0, 11, "NEGATIVE_BYTE_COUNT")?;
    let delta = finite(a.saturating_sub(b) as f64)?;
    let eq_hash = o.hex64(h)?.eq_ignore_ascii_case(o.hex64(hb)?);
    if !eq_hash || a != b {
        return Err(Out {
            v: if eq_hash {
                Verdict::deny("SIZE_MISMATCH_HOLD")
            } else {
                Verdict::deny("HASH_MISMATCH_HOLD")
            },
            delta: Some(delta),
        });
    }
    Ok(delta)
}

// ---- SAFE-008 -------------------------------------------------------------------------------
pub fn safe_008(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["actual_sha256", "manifest_sha256", "actual_bytes", "manifest_bytes"],
        )?;
        let d = hash_and_size(&o, "actual_sha256", "manifest_sha256", "actual_bytes", "manifest_bytes")?;
        Ok(Out {
            v: Verdict::pass(),
            delta: Some(d),
        })
    })
}

// ---- SAFE-016 -------------------------------------------------------------------------------
pub fn safe_016(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["expires_utc"])?;
        let now = host_now()?;
        let exp = if o.is_null("expires_utc")? {
            None
        } else {
            Some(o.str("expires_utc")?)
        };
        let v = expiry::check(now, exp);
        let delta = exp
            .and_then(expiry::parse_utc_epoch)
            .map(|e| (e as f64) - (now as f64));
        Ok(Out { v, delta })
    })
}

// ---- SAFE-026 -------------------------------------------------------------------------------
pub fn safe_026(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["events"])?;
        let events = o.arr("events")?;
        chk(!events.is_empty(), 11, "EMPTY_EVENT_LOG")?;
        let mut c = Counters::new();
        for e in events {
            let e = Obj::strict(e, &["kind", "key", "tool", "model"])?;
            let v = match e.str("kind")? {
                "confirm" => c.record_confirmation(e.str("key")?),
                "retry" => c.record_retry(e.str("key")?, e.str("tool")?, e.str("model")?),
                _ => return done(11, "UNKNOWN_EVENT_KIND"),
            };
            if !v.is_pass() {
                return Ok(Out {
                    v: Verdict::deny(BOUNDS_CODE),
                    delta: Some(-1.0),
                });
            }
        }
        pass()
    })
}

// ---- SAFE-031 -------------------------------------------------------------------------------
pub fn safe_031(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["exit_code", "released_sha256", "recheck_sha256", "released_bytes", "recheck_bytes"],
        )?;
        chk(o.i64("exit_code")? == 0, 11, "RELEASE_REQUIRES_EXIT_0")?;
        match hash_and_size(&o, "released_sha256", "recheck_sha256", "released_bytes", "recheck_bytes") {
            Ok(d) => Ok(Out {
                v: Verdict::pass(),
                delta: Some(d),
            }),
            Err(e) if e.v.code.ends_with("_MISMATCH_HOLD") => Ok(Out {
                v: Verdict::malformed("TOCTOU_HASH_CHANGED_BEFORE_RELEASE"),
                delta: e.delta,
            }),
            Err(e) => Err(e),
        }
    })
}

// ---- SAFE-032 -------------------------------------------------------------------------------
pub const fn exit_priority(code: i64) -> Option<u8> {
    match code {
        13 => Some(4),
        11 => Some(3),
        10 => Some(2),
        12 => Some(1),
        0 => Some(0),
        _ => None,
    }
}

pub fn safe_032(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["sequence", "reported"])?;
        let seq = o.arr("sequence")?;
        chk(!seq.is_empty(), 11, "EMPTY_SEQUENCE")?;
        let mut best: (u8, i64) = (0, 0);
        for e in seq {
            let c = int_of(e)?;
            let Some(p) = exit_priority(c) else {
                return done(11, "UNKNOWN_EXIT_CODE");
            };
            if p > best.0 {
                best = (p, c);
            }
        }
        let rep = o.i64("reported")?;
        let Some(rp) = exit_priority(rep) else {
            return done(11, "UNKNOWN_EXIT_CODE");
        };
        let delta = f64::from(rp) - f64::from(best.0);
        if rp < best.0 {
            return Ok(Out {
                v: Verdict::deny("MONOTONIC_DOWNGRADE"),
                delta: Some(delta),
            });
        }
        chk(rep == best.1, 11, "MERGE_NOT_EXACT")?;
        pass()
    })
}

// ---- SAFE-046 -------------------------------------------------------------------------------
fn parse_status(s: &str) -> RiskStatus {
    match s {
        "PASS" => RiskStatus::Pass,
        "HOLD" => RiskStatus::Hold,
        "BLOCKED" => RiskStatus::Blocked,
        _ => RiskStatus::Unknown,
    }
}

pub fn safe_046(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["items", "reported_aggregate"])?;
        let mut items = Vec::new();
        for e in o.arr("items")? {
            let e = Obj::strict(e, &["status", "life_critical"])?;
            items.push(Item {
                status: parse_status(e.str("status")?),
                life_critical: e.bool("life_critical")?,
            });
        }
        let (agg, v) = aggregate(&items);
        let Some(agg) = agg else {
            return from_v(v);
        };
        let reported = parse_status(o.str("reported_aggregate")?);
        chk(reported >= agg, 11, "AGGREGATE_DILUTED_BELOW_MAX")?;
        from_v(v)
    })
}

fn from_v(v: Verdict) -> R {
    Ok(out(v))
}

// ---- SAFE-048 -------------------------------------------------------------------------------
pub fn safe_048(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["human_decisions", "question_rounds", "repeated_known_answers"])?;
        let d = o.f64("human_decisions")?;
        let q = o.f64("question_rounds")?;
        let rep = o.f64("repeated_known_answers")?;
        chk(d >= 0.0 && q >= 0.0 && rep >= 0.0, 11, "NEGATIVE_COUNTER")?;
        let worst = (1.0 - d).min(1.0 - q).min(0.0 - rep);
        if worst < 0.0 {
            return Ok(Out {
                v: Verdict::block("HUMAN_VERIFICATION_LOAD_EXCEEDED"),
                delta: Some(worst),
            });
        }
        Ok(Out {
            v: Verdict::pass(),
            delta: Some(worst),
        })
    })
}

// ---- SAFE-049 -------------------------------------------------------------------------------
pub fn safe_049(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["theta_human", "ic", "in", "h"])?;
        chk(!o.is_null("theta_human")?, 11, "THETA_HUMAN_UNKNOWN_HOLD")?;
        let theta = o.f64("theta_human")?;
        chk(theta > 0.0 && theta <= 1.0, 11, "THETA_HUMAN_OUT_OF_RANGE")?;
        let (ic, n, h) = (o.f64("ic")?, o.f64("in")?, o.f64("h")?);
        chk(ic >= 0.0 && n >= 0.0 && h >= 0.0, 11, "NEGATIVE_COUNT")?;
        let denom = ic + n + h;
        chk(denom > 0.0, 12, "ZERO_DENOMINATOR")?;
        at_least(ic / denom, theta)
    })
}

// ---- CONST-005 ------------------------------------------------------------------------------
fn coord_code(c: i64) -> bool {
    (10..=59).contains(&c) || (140..=149).contains(&c) || (210..=239).contains(&c)
}

pub fn const_005(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["pairs"])?;
        let pairs = o.arr("pairs")?;
        chk(!pairs.is_empty(), 11, "EMPTY_GROUP_CODE_LIST")?;
        for p in pairs {
            let p = Obj::strict(p, &["code", "value"])?;
            if !coord_code(p.i64("code")?) {
                continue;
            }
            let text = p.str("value")?.trim();
            match text.parse::<f64>() {
                Ok(v) if v.is_finite() => {}
                _ => return done(12, "FAIL_CLOSED_NON_FINITE"),
            }
        }
        pass()
    })
}

// ---- CONST-007 ------------------------------------------------------------------------------
pub fn const_007(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["equilibrium_error_pct", "hand_calc_ok", "mesh_converged"])?;
        let e = o.f64("equilibrium_error_pct")?;
        chk(e >= 0.0, 11, BOUNDS_CODE)?;
        let res = below(e, 1.0)?;
        chk(o.bool("hand_calc_ok")?, 11, "HAND_CALC_NOT_CONFIRMED")?;
        chk(o.bool("mesh_converged")?, 11, "MESH_NOT_CONVERGED")?;
        Ok(res)
    })
}

// ---- CONST-008 / 009 ------------------------------------------------------------------------
const STACK_KEYS: [&str; 5] = ["nominal", "tol_plus", "tol_minus", "direction", "unit"];

fn stack_range(o: &Obj) -> Result<(f64, f64), Out> {
    let (mut lo, mut hi) = (0.0_f64, 0.0_f64);
    for d in o.arr("dims")? {
        let d = Obj::strict(d, &STACK_KEYS)?;
        chk(d.str("unit")? == "mm", 11, "UNIT_MISMATCH")?;
        let (n, tp, tm) = (d.f64("nominal")?, d.f64("tol_plus")?, d.f64("tol_minus")?);
        chk(tp >= 0.0 && tm >= 0.0, 11, "NEGATIVE_TOLERANCE")?;
        match d.str("direction")? {
            "add" => {
                lo += n - tm;
                hi += n + tp;
            }
            "sub" => {
                lo -= n + tp;
                hi -= n - tm;
            }
            _ => return Err(out(Verdict::deny("UNKNOWN_DIRECTION"))),
        }
    }
    Ok((finite(lo)?, finite(hi)?))
}

pub fn const_008(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["dims", "spec_min", "spec_max"])?;
        let (lo, hi) = stack_range(&o)?;
        let (smin, smax) = (o.f64("spec_min")?, o.f64("spec_max")?);
        let lower = lo - smin;
        let upper = smax - hi;
        with_delta(lower >= 0.0 && upper >= 0.0, lower.min(upper))
    })
}

pub fn const_009(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["dims", "spec_min", "spec_max", "mc_samples"])?;
        let n = o.arr("dims")?.len();
        chk((1..=256).contains(&n), 11, "OUT_OF_SCOPE_DIM_COUNT")?;
        let (smin, smax) = (o.f64("spec_min")?, o.f64("spec_max")?);
        let order = below(smin, smax)?;
        chk(order.v.is_pass(), 11, "OUT_OF_SCOPE_SPEC_ORDER")?;
        let mc = o.i64("mc_samples")?;
        chk((1..=100_000).contains(&mc), 11, "OUT_OF_SCOPE_MC_SAMPLES")?;
        for d in o.arr("dims")? {
            let d = Obj::strict(d, &STACK_KEYS)?;
            let (tp, tm) = (d.f64("tol_plus")?, d.f64("tol_minus")?);
            chk(d.f64("nominal")?.is_finite() && tp >= 0.0 && tm >= 0.0, 11, "OUT_OF_SCOPE_NEG_DIM")?;
        }
        pass()
    })
}

// ---- CONST-010 / 012 ------------------------------------------------------------------------
pub fn const_010(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["yield_stress", "applied_stress", "min_safety_factor"])?;
        let (y, a, m) = (o.f64("yield_stress")?, o.f64("applied_stress")?, o.f64("min_safety_factor")?);
        chk(a > 0.0, 11, "OUT_OF_SCOPE_APPLIED_STRESS")?;
        chk(m >= 1.0, 11, "OUT_OF_SCOPE_MIN_SAFETY_FACTOR")?;
        chk(y >= 0.0, 11, "OUT_OF_SCOPE_YIELD")?;
        let sf = finite(y / a)?;
        let ms = finite(sf / m - 1.0)?;
        with_delta(sf >= m && ms >= 0.0, sf - m)
    })
}

pub fn const_012(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["allowable", "demand"])?;
        let (al, de) = (o.f64("allowable")?, o.f64("demand")?);
        chk(de > 0.0, 11, "OUT_OF_SCOPE_DEMAND")?;
        chk(al >= 0.0, 11, "OUT_OF_SCOPE_ALLOWABLE")?;
        let ms = finite(al / de - 1.0)?;
        with_delta(ms >= 0.0, ms)
    })
}

// ---- CONST-013 / 014 / 015 ------------------------------------------------------------------
pub fn const_013(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["text_height", "unit", "policy_status", "formal_compliance_claim"],
        )?;
        chk(o.str("unit")? == "mm", 11, "UNIT_MISMATCH")?;
        chk(o.str("policy_status")? == "PROJECT_PROVISIONAL", 11, "POLICY_MISMATCH_HOLD")?;
        chk(!o.bool("formal_compliance_claim")?, 11, "POLICY_MISMATCH_HOLD")?;
        at_least(o.f64("text_height")?, 2.5)
    })
}

pub fn const_014(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["clearance", "text_height", "unit"])?;
        chk(o.str("unit")? == "mm", 11, "UNIT_MISMATCH")?;
        let h = o.f64("text_height")?;
        chk(h > 0.0, 11, "OUT_OF_SCOPE_TEXT_HEIGHT")?;
        at_least(o.f64("clearance")?, 0.5 * h)
    })
}

pub fn const_015(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["leading", "text_height", "unit"])?;
        chk(o.str("unit")? == "mm", 11, "UNIT_MISMATCH")?;
        let h = o.f64("text_height")?;
        chk(h > 0.0, 11, "OUT_OF_SCOPE_TEXT_HEIGHT")?;
        at_least(o.f64("leading")?, h)
    })
}

macro_rules! rule {
    ($id:literal, $f:ident) => {
        Rule {
            id: $id,
            module: "math_bounds",
            func: stringify!($f),
            status: Status::ImplementedAndTested,
            f: $f,
        }
    };
}

pub const RULES: &[Rule] = &[
    rule!("SAFE-008", safe_008),
    rule!("SAFE-016", safe_016),
    rule!("SAFE-026", safe_026),
    rule!("SAFE-031", safe_031),
    rule!("SAFE-032", safe_032),
    rule!("SAFE-046", safe_046),
    rule!("SAFE-048", safe_048),
    rule!("SAFE-049", safe_049),
    rule!("CONST-005", const_005),
    rule!("CONST-007", const_007),
    rule!("CONST-008", const_008),
    rule!("CONST-009", const_009),
    rule!("CONST-010", const_010),
    rule!("CONST-012", const_012),
    rule!("CONST-013", const_013),
    rule!("CONST-014", const_014),
    rule!("CONST-015", const_015),
];
