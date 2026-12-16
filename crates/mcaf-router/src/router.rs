//! MCAF v0.2 s3.8 total transition table + s3.4 budgets/streaks + s3.6 provider errors. Pure and deterministic.
//! Any (state, code) input yields a closed-vocabulary result; HOLD is sticky.

use crate::hitl::Approval;
use crate::value::Value;
use std::collections::BTreeMap;

pub const STREAK_CODES: [&str; 4] = ["BUILD_FAILED", "STATIC_AUDIT_FAILED", "BLINDING_HOLD_WITH_REASON", "TASK_ASSERTION_FAILED"];
pub const TERMINAL_HOLD: [&str; 4] = ["BLOCKED_NO_RETRY", "RETRY_CAP_EXCEEDED", "CONFIRMATION_CAP_EXCEEDED", "UNKNOWN_CODE"];
pub const GENKA_CODES: [&str; 6] = [
    "HOLD_GENKA_BUDGET_EXCEEDED",
    "HOLD_GENKA_PROMOTION_DENIED",
    "HOLD_GENKA_RATE_UNPINNED",
    "HOLD_GENKA_ARITHMETIC_ERROR",
    "HOLD_GENKA_CONTEXT_LIMIT",
    "HOLD_GENKA_SETTLEMENT_OVERRUN",
];
pub const MODE_CODES: [&str; 19] = [
    "MODE_T1_HAZARD_H3",
    "MODE_T2_IRREV_EXTERNAL",
    "MODE_T3_IRREV_SCOPE",
    "MODE_T4_EGRESS",
    "MODE_FETCH_DENIED",
    "MODE_T5_AUTHORITY",
    "MODE_T7_AMBIGUITY_UNRESOLVED",
    "MODE_T8_UNMAPPED_FIELD",
    "MODE_T11_DELETE_INTENT",
    "MODE_SELECTION_NOT_HUMAN",
    "MODE_UNMAPPED_TRANSITION",
    "TRIPWIRE_TRIPPED",
    "EMPTY_RISK_SET",
    "CLASSIFIER_ERROR",
    "DUPLICATE_KEY",
    "UNKNOWN_KEY",
    "MISSING_KEY",
    "NON_BOOL_VALUE",
    "BAD_VALUE",
];
pub const SOLO_CODES: [&str; 2] = ["SOLO_KEY_REUSE", "HOLD_SOLO_TOO_EARLY"];
pub const BUDGET_CODE: &str = "REPAIR_BUDGET_EXHAUSTED";
pub const STATES: [&str; 6] = ["DISPATCHED", "GATED", "REPAIR", "PROMOTE", "ACCEPTED", "HOLD"];
pub const TIERS: [&str; 3] = ["T2", "T3", "T4"];
const EXTRA_HOLD_REASONS: [&str; 10] = [
    "HOLD_BB_EXHAUSTED",
    "HOLD_PROMOTE_EXHAUSTED",
    "PROMOTE_BLOCKED",
    "AWAIT_HITL_IRREVERSIBLE",
    "ROUTER_UNKNOWN_STATE",
    "PROVIDER_HARD_ERROR",
    "PROVIDER_RETRY_EXHAUSTED",
    "PROVIDER_CAP_EXCEEDED",
    "PROVIDER_UNKNOWN_KIND",
    "MISSING_TRANSITION_HASH",
];
const GLOBAL_CAP: i64 = 8;
const PROMOS_MAX: i64 = 2;
const N_PROMOTE: i64 = 2;
/// SIEVE P4: host top-ups that re-enter DISPATCHED per task; a further GENKA hold stays a hold.
pub const TOPUP_MAX: i64 = 3;
/// FALS-01: only budget shortfalls are cured by money; rate, arithmetic, context and settlement faults are not.
pub const TOPUP_CLEARABLE: [&str; 2] = ["HOLD_GENKA_BUDGET_EXCEEDED", "HOLD_GENKA_PROMOTION_DENIED"];

/// Every reason a HOLD may carry.
pub fn all_hold_reasons() -> Vec<&'static str> {
    let mut v = all_codes();
    v.extend(EXTRA_HOLD_REASONS);
    v
}

/// Every registered verdict code (the closed vocabulary).
pub fn all_codes() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = Vec::new();
    v.extend(STREAK_CODES);
    v.extend(TERMINAL_HOLD);
    v.extend(["HARNESS_FAULT", "PROVIDER_ERROR"]);
    v.extend(GENKA_CODES);
    v.extend(MODE_CODES);
    v.extend(SOLO_CODES);
    v.push(BUDGET_CODE);
    v.push("PASS");
    v
}

pub fn is_code(s: &str) -> bool {
    all_codes().contains(&s)
}

pub fn is_hold_reason(s: &str) -> bool {
    is_code(s) || EXTRA_HOLD_REASONS.contains(&s)
}

fn in_hold_through(code: &str) -> bool {
    TERMINAL_HOLD.contains(&code) || code == "HARNESS_FAULT" || GENKA_CODES.contains(&code) || MODE_CODES.contains(&code) || SOLO_CODES.contains(&code)
}

fn budget(tier: &str) -> Option<i64> {
    match tier {
        "T2" | "T3" => Some(2),
        "T4" => Some(4),
        _ => None,
    }
}

fn next_tier(t: &str) -> Option<&'static str> {
    match t {
        "T2" => Some("T3"),
        "T3" => Some("T4"),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ctx {
    pub task: Option<String>,
    pub seq: Option<i64>,
    pub to_sha256: Option<String>,
    pub state: String,
    pub tier: String,
    pub tier_left: i64,
    pub global_left: i64,
    pub promos: i64,
    pub streak: i64,
    pub last_key: Option<(String, Option<String>)>,
    pub irreversible: bool,
    pub breakers: BTreeMap<String, String>,
    pub pr_retry: i64,
    pub provider_count: i64,
    pub hold: Option<String>,
    pub topups: i64,
}

/// FV-01 production context builder: an irreversible transition must carry a 64-hex lowercase `to_sha256`, otherwise the context is born
/// `HOLD(MISSING_TRANSITION_HASH)`. `None` for a tier outside T2/T3/T4.
pub fn new_production_ctx(tier: &str, irreversible: bool, breakers: Option<BTreeMap<String, String>>, task: Option<String>, seq: Option<i64>, to_sha256: Option<String>) -> Option<Ctx> {
    let valid = to_sha256.as_deref().map(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).unwrap_or(false);
    let mut c = new_ctx(tier, irreversible, breakers, task, seq, to_sha256)?;
    if irreversible && !valid {
        c.state = "HOLD".to_string();
        c.hold = Some("MISSING_TRANSITION_HASH".to_string());
    }
    Some(c)
}

/// `None` for a tier outside T2/T3/T4 (the caller decides; nothing is guessed).
pub fn new_ctx(tier: &str, irreversible: bool, breakers: Option<BTreeMap<String, String>>, task: Option<String>, seq: Option<i64>, to_sha256: Option<String>) -> Option<Ctx> {
    let tier_left = budget(tier)?;
    let breakers = breakers.unwrap_or_else(|| TIERS.iter().map(|t| (t.to_string(), "closed".to_string())).collect());
    Some(Ctx {
        task,
        seq,
        to_sha256,
        state: "DISPATCHED".to_string(),
        tier: tier.to_string(),
        tier_left,
        global_left: GLOBAL_CAP,
        promos: 0,
        streak: 0,
        last_key: None,
        irreversible,
        breakers,
        pr_retry: 0,
        provider_count: 0,
        hold: None,
        topups: 0,
    })
}

fn hold(mut c: Ctx, reason: &str) -> Ctx {
    let r = if is_hold_reason(reason) { reason } else { "ROUTER_UNKNOWN_STATE" };
    c.state = "HOLD".to_string();
    c.hold = Some(r.to_string());
    c
}

fn bump(x: i64) -> Option<i64> {
    x.checked_add(1)
}

fn promote(mut c: Ctx, genka_ok: bool) -> Ctx {
    let nxt = match next_tier(&c.tier) {
        Some(n) => n,
        None => return hold(c, "PROMOTE_BLOCKED"),
    };
    if !genka_ok {
        return hold(c, "HOLD_GENKA_PROMOTION_DENIED");
    }
    let (promos, left) = match (bump(c.promos), budget(nxt)) {
        (Some(p), Some(l)) => (p, l),
        _ => return hold(c, "ROUTER_UNKNOWN_STATE"),
    };
    c.state = "PROMOTE".to_string();
    c.tier = nxt.to_string();
    c.tier_left = left;
    c.promos = promos;
    c.streak = 0;
    c.last_key = None;
    c.pr_retry = 0;
    c
}

/// Exposed for direct testing (EC-07 parity): move to the successor tier.
pub fn promote_ctx(c: &Ctx, genka_ok: bool) -> Ctx {
    promote(c.clone(), genka_ok)
}

fn breaker_closed(c: &Ctx, tier: &str) -> bool {
    c.breakers.get(tier).map(|s| s == "closed").unwrap_or(false)
}

/// One transition. Returns a NEW ctx; the input is untouched.
pub fn step(ctx: &Ctx, code: Option<&str>, fingerprint: Option<&str>, promotion_genka_ok: bool, provider_kind: Option<&str>, next_ctx_larger: bool) -> Ctx {
    let mut c = ctx.clone();
    if !STATES.contains(&c.state.as_str()) {
        c.state = "HOLD".to_string();
        c.hold = Some("ROUTER_UNKNOWN_STATE".to_string());
        return c;
    }
    if c.topups < 0 && c.state != "HOLD" {
        return hold(c, "ROUTER_UNKNOWN_STATE"); // FALS-02: a negative counter is corrupt state
    }
    if c.state == "HOLD" {
        if !c.hold.as_deref().map(is_hold_reason).unwrap_or(false) {
            c.hold = Some("ROUTER_UNKNOWN_STATE".to_string()); // SIEVE P1: a HOLD always carries a registered reason
        }
        return c;
    }
    if matches!(c.state.as_str(), "REPAIR" | "PROMOTE" | "ACCEPTED") {
        return hold(c, "ROUTER_UNKNOWN_STATE");
    }
    let code = match code {
        Some(x) if is_code(x) => x,
        _ => return hold(c, "UNKNOWN_CODE"),
    };
    if c.state == "DISPATCHED" {
        c.state = "GATED".to_string();
        return c;
    }
    // GATED
    if code == "PASS" {
        if c.irreversible {
            return hold(c, "AWAIT_HITL_IRREVERSIBLE");
        }
        c.state = "ACCEPTED".to_string();
        return c;
    }
    if in_hold_through(code) {
        return hold(c, code);
    }
    if code == "PROVIDER_ERROR" {
        return provider(c, provider_kind, promotion_genka_ok, next_ctx_larger);
    }
    if !STREAK_CODES.contains(&code) && code != BUDGET_CODE {
        return hold(c, "UNKNOWN_CODE");
    }
    if c.tier_left <= 0 || c.global_left <= 0 {
        return hold(c, "RETRY_CAP_EXCEEDED");
    }
    c.tier_left -= 1;
    c.global_left -= 1;
    let t4 = c.tier == "T4";
    let nxt = next_tier(&c.tier);
    if code == BUDGET_CODE {
        let n = match (t4, nxt) {
            (false, Some(n)) => n,
            _ => return hold(c, "HOLD_PROMOTE_EXHAUSTED"),
        };
        if c.promos >= PROMOS_MAX || !breaker_closed(&c, n) {
            return hold(c, "PROMOTE_BLOCKED");
        }
        return promote(c, promotion_genka_ok);
    }
    let key = (code.to_string(), fingerprint.map(|s| s.to_string()));
    c.streak = if c.last_key.as_ref() == Some(&key) {
        match bump(c.streak) {
            Some(s) => s,
            None => return hold(c, "ROUTER_UNKNOWN_STATE"),
        }
    } else {
        1
    };
    c.last_key = Some(key);
    let exhausted = c.streak >= N_PROMOTE || c.tier_left == 0 || c.global_left == 0;
    if t4 {
        if exhausted {
            return hold(c, "HOLD_BB_EXHAUSTED");
        }
        c.state = "REPAIR".to_string();
        return c;
    }
    if exhausted {
        let blocked = match nxt {
            None => true,
            Some(n) => c.promos >= PROMOS_MAX || !breaker_closed(&c, n),
        };
        if blocked {
            return hold(c, "PROMOTE_BLOCKED");
        }
        return promote(c, promotion_genka_ok);
    }
    c.state = "REPAIR".to_string();
    c
}

fn provider(mut c: Ctx, kind: Option<&str>, genka_ok: bool, next_larger: bool) -> Ctx {
    c.provider_count = match bump(c.provider_count) {
        Some(n) => n,
        None => return hold(c, "ROUTER_UNKNOWN_STATE"),
    };
    if c.provider_count > 6 {
        return hold(c, "PROVIDER_CAP_EXCEEDED");
    }
    match kind {
        Some("402") | Some("401") | Some("403") => {
            c.breakers.insert(c.tier.clone(), "open".to_string());
            hold(c, "PROVIDER_HARD_ERROR")
        }
        Some("429") | Some("5xx") | Some("timeout") => {
            c.pr_retry = match bump(c.pr_retry) {
                Some(n) => n,
                None => return hold(c, "ROUTER_UNKNOWN_STATE"),
            };
            if c.pr_retry > 3 {
                return hold(c, "PROVIDER_RETRY_EXHAUSTED");
            }
            c.state = "DISPATCHED".to_string();
            c
        }
        Some("413") => match next_tier(&c.tier) {
            Some(n) if next_larger && c.promos < PROMOS_MAX && breaker_closed(&c, n) => promote(c, genka_ok),
            _ => hold(c, "PROVIDER_HARD_ERROR"),
        },
        Some("400") | Some("malformed") => hold(c, "HARNESS_FAULT"),
        _ => hold(c, "PROVIDER_UNKNOWN_KIND"),
    }
}

/// What a caller offers as proof of a human sign-off.
pub enum Approver<'a> {
    /// The literal host-attested boolean (accepted only for contexts that carry no transition binding).
    Bool(bool),
    Approval(&'a Approval),
    /// Anything else (strings, numbers, lists...): never accepted.
    Other,
}

/// Human sign-off path. A GENKA hold is NEVER cleared by a sign-off.
pub fn resume(ctx: &Ctx, approval: &Approver) -> Ctx {
    let mut c = ctx.clone();
    let holding = c.state == "HOLD";
    let reason = c.hold.clone().unwrap_or_default();
    if !holding || GENKA_CODES.contains(&reason.as_str()) || reason != "AWAIT_HITL_IRREVERSIBLE" {
        return c;
    }
    let ok = match &c.to_sha256 {
        None => matches!(approval, Approver::Bool(true)),
        Some(to) => match approval {
            Approver::Approval(a) => {
                let task = c.task.as_ref().map(|t| Value::Str(t.clone())).unwrap_or(Value::Null);
                let seq = c.seq.map(|s| Value::Int(i128::from(s))).unwrap_or(Value::Null);
                a.scope() == "IRREVERSIBLE_OPERATION" && a.binds(&task, &seq, &Value::Str(to.clone()))
            }
            _ => false,
        },
    };
    if ok {
        c.state = "ACCEPTED".to_string();
        c.hold = None;
    }
    c
}

/// FV-01 production entry point: only a `hitl::Approval` bound to (task, seq, to_sha256) releases `AWAIT_HITL_IRREVERSIBLE`;
/// a context without `to_sha256` becomes `HOLD(MISSING_TRANSITION_HASH)`. The literal-`true` legacy path of `resume` is not reachable from here.
pub fn resume_verified(ctx: &Ctx, approval: &Approval) -> Ctx {
    let mut c = ctx.clone();
    if c.state == "HOLD" && c.hold.as_deref() == Some("AWAIT_HITL_IRREVERSIBLE") && c.to_sha256.is_none() {
        c.hold = Some("MISSING_TRANSITION_HASH".to_string());
        return c;
    }
    resume(&c, &Approver::Approval(approval))
}

/// Only a host-side top-up that makes the pre-dispatch check pass clears a GENKA hold; the task re-enters at DISPATCHED.
pub fn topup_clear(ctx: &Ctx, precheck_ok: bool) -> Ctx {
    let mut c = ctx.clone();
    let reason = c.hold.clone().unwrap_or_default();
    if c.topups < 0 {
        if c.state == "HOLD" && TOPUP_CLEARABLE.contains(&reason.as_str()) {
            c.hold = Some("ROUTER_UNKNOWN_STATE".to_string()); // FALS-02: corrupt counter fails closed and is never cleared
        }
        return c;
    }
    if c.state == "HOLD" && TOPUP_CLEARABLE.contains(&reason.as_str()) && precheck_ok && c.topups < TOPUP_MAX {
        c.state = "DISPATCHED".to_string();
        c.hold = None;
        c.topups = c.topups.saturating_add(1);
    }
    c
}
