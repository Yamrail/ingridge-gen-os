//! Shared plumbing for the unified rule gates: output type, strict field accessors,
//! HITL sign-off verification and the rule registry record.

use crate::json::Json;
use crate::sha256::{ct_eq, hmac_sha256_hex, is_hex64};
use crate::verdict::Verdict;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Gate outcome: a verdict plus an optional signed numeric delta (value - bound).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Out {
    pub v: Verdict,
    pub delta: Option<f64>,
}

pub type R = Result<Out, Out>;
pub type GateFn = fn(&Json) -> Out;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    ImplementedAndTested,
    HumanJudgmentOnly,
    Superseded,
}

impl Status {
    pub const fn label(self) -> &'static str {
        match self {
            Status::ImplementedAndTested => "IMPLEMENTED_AND_TESTED",
            Status::HumanJudgmentOnly => "HUMAN_JUDGMENT_ONLY",
            Status::Superseded => "SUPERSEDED",
        }
    }
}

/// One row of the registry: rule id, module, function name, status, entry point.
#[derive(Clone, Copy)]
pub struct Rule {
    pub id: &'static str,
    pub module: &'static str,
    pub func: &'static str,
    pub status: Status,
    pub f: GateFn,
}

pub fn out(v: Verdict) -> Out {
    Out { v, delta: None }
}

/// Flatten early-exit and terminal results.
pub fn r(f: impl FnOnce() -> R) -> Out {
    match f() {
        Ok(o) | Err(o) => o,
    }
}

pub fn pass() -> R {
    Ok(out(Verdict::pass()))
}

/// Terminal verdict with an explicit exit class (10/11/12/13).
pub fn done(exit: u8, code: &'static str) -> R {
    Ok(out(Verdict { exit, code }))
}

/// `Err` (early exit) unless `cond` holds.
pub fn chk(cond: bool, exit: u8, code: &'static str) -> Result<(), Out> {
    if cond {
        Ok(())
    } else {
        Err(out(Verdict { exit, code }))
    }
}

pub fn from_verdict(v: Verdict) -> R {
    Ok(out(v))
}

fn bad(code: &'static str) -> Out {
    out(Verdict::malformed(code))
}

/// A strictly-typed view of a JSON object with a closed key set.
pub struct Obj<'a>(pub &'a BTreeMap<String, Json>);

impl<'a> Obj<'a> {
    /// Root must be an object whose keys are all in `allowed` (unknown key = exit 11).
    pub fn strict(j: &'a Json, allowed: &[&str]) -> Result<Obj<'a>, Out> {
        let Json::Obj(m) = j else {
            return Err(bad("NOT_AN_OBJECT"));
        };
        if m.keys().any(|k| !allowed.contains(&k.as_str())) {
            return Err(out(Verdict::deny("UNKNOWN_KEY")));
        }
        Ok(Obj(m))
    }

    pub fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }

    pub fn raw(&self, k: &str) -> Result<&'a Json, Out> {
        self.0
            .get(k)
            .ok_or_else(|| out(Verdict::deny("MISSING_FIELD")))
    }

    pub fn is_null(&self, k: &str) -> Result<bool, Out> {
        Ok(matches!(self.raw(k)?, Json::Null))
    }

    pub fn f64(&self, k: &str) -> Result<f64, Out> {
        match self.raw(k)? {
            Json::Float(n) if n.is_finite() => Ok(*n),
            Json::Float(_) => Err(bad("FAIL_CLOSED_NON_FINITE")),
            Json::Int(i) if i.unsigned_abs() <= MAX_EXACT => Ok(*i as f64),
            Json::Int(_) => Err(bad("NUMBER_PRECISION_LOSS")),
            _ => Err(bad("WRONG_TYPE")),
        }
    }

    /// Exact integer: `Int` as parsed; an integral `Float` only within +/- 2^53 and never `-0.0`.
    pub fn i64(&self, k: &str) -> Result<i64, Out> {
        int_of(self.raw(k)?)
    }

    pub fn str(&self, k: &str) -> Result<&'a str, Out> {
        match self.raw(k)? {
            Json::Str(s) => Ok(s),
            _ => Err(bad("WRONG_TYPE")),
        }
    }

    pub fn bool(&self, k: &str) -> Result<bool, Out> {
        match self.raw(k)? {
            Json::Bool(b) => Ok(*b),
            _ => Err(bad("WRONG_TYPE")),
        }
    }

    pub fn arr(&self, k: &str) -> Result<&'a [Json], Out> {
        match self.raw(k)? {
            Json::Arr(a) => Ok(a),
            _ => Err(bad("WRONG_TYPE")),
        }
    }

    pub fn obj(&self, k: &str, allowed: &[&str]) -> Result<Obj<'a>, Out> {
        Obj::strict(self.raw(k)?, allowed)
    }

    pub fn strs(&self, k: &str) -> Result<Vec<&'a str>, Out> {
        strs_of(self.arr(k)?)
    }

    /// String array as a set; duplicates are rejected (canonical sets only).
    pub fn set(&self, k: &str) -> Result<BTreeSet<&'a str>, Out> {
        let v = self.strs(k)?;
        let s: BTreeSet<&str> = v.iter().copied().collect();
        if s.len() != v.len() {
            return Err(out(Verdict::deny("DUPLICATE_SET_MEMBER")));
        }
        Ok(s)
    }

    /// Free-form string-to-string map (values must be strings).
    pub fn map(&self, k: &str) -> Result<BTreeMap<&'a str, &'a str>, Out> {
        let Json::Obj(m) = self.raw(k)? else {
            return Err(bad("WRONG_TYPE"));
        };
        let mut res = BTreeMap::new();
        for (key, v) in m {
            let Json::Str(s) = v else {
                return Err(bad("WRONG_TYPE"));
            };
            res.insert(key.as_str(), s.as_str());
        }
        Ok(res)
    }

    pub fn hex64(&self, k: &str) -> Result<&'a str, Out> {
        let s = self.str(k)?;
        chk(is_hex64(s), 12, "BAD_SHA256_FORMAT")?;
        Ok(s)
    }
}

const MAX_EXACT: u64 = 9_007_199_254_740_992;

/// Exact integer view of a JSON number (see [`Obj::i64`]).
pub fn int_of(j: &Json) -> Result<i64, Out> {
    match j {
        Json::Int(i) => Ok(*i),
        Json::Float(f) if f.is_finite() => {
            if *f == 0.0 && f.is_sign_negative() {
                return Err(bad("NEGATIVE_ZERO"));
            }
            if f.fract() != 0.0 || f.abs() > MAX_EXACT as f64 {
                return Err(bad("NOT_AN_INTEGER"));
            }
            Ok(*f as i64)
        }
        Json::Float(_) => Err(bad("FAIL_CLOSED_NON_FINITE")),
        _ => Err(bad("WRONG_TYPE")),
    }
}

pub fn strs_of(a: &[Json]) -> Result<Vec<&str>, Out> {
    a.iter()
        .map(|e| match e {
            Json::Str(s) => Ok(s.as_str()),
            _ => Err(bad("WRONG_TYPE")),
        })
        .collect()
}

/// `[lo, hi)` style helpers for rule code.
pub fn finite(v: f64) -> Result<f64, Out> {
    if v.is_finite() {
        Ok(v)
    } else {
        Err(bad("FAIL_CLOSED_NON_FINITE"))
    }
}

/// Host-owned trust context, installed once by the trusted CLI/harness (never from JSON).
#[derive(Clone)]
pub struct HostCtx {
    pub hmac_key: Option<Vec<u8>>,
    pub now_epoch: Option<i64>,
}

static HOST: OnceLock<HostCtx> = OnceLock::new();

/// Install the host context; returns false if one was already installed.
pub fn install_host(ctx: HostCtx) -> bool {
    HOST.set(ctx).is_ok()
}

pub fn host() -> Option<&'static HostCtx> {
    HOST.get()
}

/// Host clock, or exit 11 when the host did not inject one.
pub fn host_now() -> Result<i64, Out> {
    host()
        .and_then(|h| h.now_epoch)
        .ok_or_else(|| out(Verdict::deny("HOST_CLOCK_MISSING")))
}

pub const MIN_HMAC_KEY_BYTES: usize = 16;

/// HITL sign-off token: HMAC-SHA256 under the host key over rule, subject, approver, expiry, scope.
pub fn signoff_token(key: &[u8], rule: &str, subject_sha256: &str, approver: &str, expires: i64, scope: &str) -> String {
    hmac_sha256_hex(key, format!("YR-HITL-v2|{rule}|{subject_sha256}|{approver}|{expires}|{scope}").as_bytes())
}

pub const SIGNOFF_KEYS: [&str; 5] = ["token", "approver", "subject_sha256", "expires_epoch", "scope"];

/// Verify a sign-off object for `rule`: keyed by the host, clocked by the host, bound to subject.
/// A self-declared `now_epoch` (or any extra key) is an unknown key (exit 11).
pub fn verify_signoff(rule: &str, o: &Obj) -> Result<(), Out> {
    let s = o.obj("signoff", &SIGNOFF_KEYS)?;
    let key = host()
        .and_then(|h| h.hmac_key.as_deref())
        .ok_or_else(|| out(Verdict::deny("HOST_HMAC_KEY_MISSING")))?;
    chk(key.len() >= MIN_HMAC_KEY_BYTES, 11, "HOST_HMAC_KEY_TOO_SHORT")?;
    let now = host_now()?;
    let token = s.str("token")?;
    let approver = s.str("approver")?;
    let subject = s.hex64("subject_sha256")?;
    let expires = s.i64("expires_epoch")?;
    let scope = s.str("scope")?;
    chk(!approver.trim().is_empty(), 11, "SIGNOFF_APPROVER_MISSING")?;
    chk(scope == "IRREVERSIBLE_OPERATION" || scope == "CASE_DECISION", 11, "SIGNOFF_SCOPE_INVALID")?;
    chk(is_hex64(token), 11, "SIGNOFF_TOKEN_INVALID")?;
    let want = signoff_token(key, rule, subject, approver, expires, scope);
    chk(ct_eq(token.to_ascii_lowercase().as_bytes(), want.as_bytes()), 11, "SIGNOFF_TOKEN_MISMATCH")?;
    chk(now < expires, 11, "SIGNOFF_EXPIRED")?;
    Ok(())
}

pub fn lower_trim(s: &str) -> String {
    s.trim().to_lowercase()
}
