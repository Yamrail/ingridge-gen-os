//! Parity (Rust vs the Python reference, via golden vectors from harness/mcaf_sim/gen_golden.py), exhaustive transition matrices,
//! and DEF-01..DEF-08 regression tests. Every test returns Result so there is no unwrap/expect/panic anywhere in this crate.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]

use mcaf_router::hitl::{self, Approval, Verifier};
use mcaf_router::mode::{self, Authorized, Mode};
use mcaf_router::router::{self, Approver, Ctx};
use mcaf_router::value::{parse_json, Value};
use mcaf_router::{a2, fingerprint, genka, sha256};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

type T = Result<(), String>;

fn check(cond: bool, msg: impl Into<String>) -> T {
    if cond {
        Ok(())
    } else {
        Err(msg.into())
    }
}
fn eq<A: PartialEq + std::fmt::Debug>(a: A, b: A, what: &str) -> T {
    if a == b {
        Ok(())
    } else {
        Err(format!("{what}: {a:?} != {b:?}"))
    }
}

fn golden(name: &str) -> Result<Vec<Value>, String> {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    text.lines().filter(|l| !l.trim().is_empty()).map(parse_json).collect()
}
fn golden_one(name: &str) -> Result<Value, String> {
    let path = format!("{}/tests/golden/{name}", env!("CARGO_MANIFEST_DIR"));
    parse_json(&std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?)
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    v.get(k).ok_or_else(|| format!("missing field {k}"))
}
fn sfield<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    field(v, k)?.as_str().ok_or_else(|| format!("field {k} not a string"))
}
fn opt_str(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.to_string())
}
fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())).collect()
}
fn s(x: &str) -> Value {
    Value::str(x)
}
fn i(x: i128) -> Value {
    Value::Int(x)
}
fn lst(v: Vec<Value>) -> Value {
    Value::List(v)
}
fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, x)| (k.to_string(), x)).collect())
}

// ---------- ctx <-> Value ----------
fn ctx_from(v: &Value) -> Result<Ctx, String> {
    let int = |k: &str| field(v, k)?.as_int().and_then(|x| i64::try_from(x).ok()).ok_or_else(|| format!("{k} not int"));
    let breakers: BTreeMap<String, String> = match field(v, "breakers")? {
        Value::Map(m) => m.iter().filter_map(|(k, x)| x.as_str().map(|t| (k.clone(), t.to_string()))).collect(),
        _ => return Err("breakers".into()),
    };
    let last_key = match field(v, "last_key")? {
        Value::List(l) if l.len() == 2 => Some((l[0].as_str().unwrap_or("").to_string(), opt_str(&l[1]))),
        _ => None,
    };
    Ok(Ctx {
        task: opt_str(field(v, "task")?),
        seq: field(v, "seq")?.as_int().and_then(|x| i64::try_from(x).ok()),
        to_sha256: opt_str(field(v, "to_sha256")?),
        state: sfield(v, "state")?.to_string(),
        tier: sfield(v, "tier")?.to_string(),
        tier_left: int("tier_left")?,
        global_left: int("global_left")?,
        promos: int("promos")?,
        streak: int("streak")?,
        last_key,
        irreversible: field(v, "irreversible")?.is_true(),
        breakers,
        pr_retry: int("pr_retry")?,
        provider_count: int("provider_count")?,
        hold: opt_str(field(v, "hold")?),
        topups: field(v, "topups").ok().and_then(|x| x.as_int()).and_then(|x| i64::try_from(x).ok()).unwrap_or(0),
    })
}
fn ctx_to(c: &Ctx) -> Value {
    map(vec![
        ("task", c.task.as_ref().map(|t| s(t)).unwrap_or(Value::Null)),
        ("seq", c.seq.map(|q| i(i128::from(q))).unwrap_or(Value::Null)),
        ("to_sha256", c.to_sha256.as_ref().map(|t| s(t)).unwrap_or(Value::Null)),
        ("state", s(&c.state)),
        ("tier", s(&c.tier)),
        ("tier_left", i(i128::from(c.tier_left))),
        ("global_left", i(i128::from(c.global_left))),
        ("promos", i(i128::from(c.promos))),
        ("streak", i(i128::from(c.streak))),
        ("last_key", c.last_key.as_ref().map(|(a, b)| lst(vec![s(a), b.as_ref().map(|x| s(x)).unwrap_or(Value::Null)])).unwrap_or(Value::Null)),
        ("irreversible", Value::Bool(c.irreversible)),
        ("breakers", Value::Map(c.breakers.iter().map(|(k, x)| (k.clone(), s(x))).collect())),
        ("pr_retry", i(i128::from(c.pr_retry))),
        ("provider_count", i(i128::from(c.provider_count))),
        ("hold", c.hold.as_ref().map(|t| s(t)).unwrap_or(Value::Null)),
        ("topups", i(i128::from(c.topups))),
    ])
}

// =====================================================================  PARITY
#[test]
fn sha256_and_hmac_match_python() -> T {
    let rows = golden("sha_hmac.jsonl")?;
    for r in &rows {
        let m = hex_bytes(sfield(r, "msg")?)?;
        let k = hex_bytes(sfield(r, "key")?)?;
        eq(sha256::sha256_hex(&m), sfield(r, "sha")?.to_string(), "sha256")?;
        eq(sha256::hmac_hex(&k, &m), sfield(r, "hmac")?.to_string(), "hmac")?;
    }
    eq(sha256::sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string(), "FIPS abc")?;
    eq(sha256::sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(), "empty")
}

#[test]
fn fingerprint_matches_python() -> T {
    let rows = golden("fingerprint.jsonl")?;
    check(rows.len() > 1500, "corpus size")?;
    let mut bad = Vec::new();
    for r in &rows {
        let input = sfield(r, "in")?;
        let n = fingerprint::normalize(input.as_bytes());
        if n != sfield(r, "norm")? {
            bad.push(format!("{input:?}\n  rust:   {n:?}\n  python: {:?}", sfield(r, "norm")?));
            continue;
        }
        let rule = if input.chars().count() % 2 == 1 { Some("R1") } else { None };
        if fingerprint::fingerprint("BUILD_FAILED", rule, input.as_bytes()) != sfield(r, "fp")? {
            bad.push(format!("fp mismatch {input:?}"));
        }
    }
    check(bad.is_empty(), format!("{} divergences, first: {}", bad.len(), bad.first().cloned().unwrap_or_default()))
}

#[test]
fn router_step_matches_python_on_every_golden_row() -> T {
    let rows = golden("router_step.jsonl")?;
    check(rows.len() > 4000, "corpus size")?;
    for r in &rows {
        let c = ctx_from(field(r, "ctx")?)?;
        let before = c.clone();
        let out = router::step(&c, field(r, "code")?.as_str(), field(r, "fp")?.as_str(), field(r, "genka_ok")?.is_true(), field(r, "kind")?.as_str(), field(r, "larger")?.is_true());
        eq(c, before, "input ctx must be untouched")?;
        eq(ctx_to(&out).canonical(), field(r, "out")?.canonical(), &format!("step {}", r.canonical()))?;
    }
    Ok(())
}

#[test]
fn router_sequences_match_python() -> T {
    for r in &golden("router_seq.jsonl")? {
        let irrev = field(r, "irrev")?.is_true();
        let mut c = router::new_ctx(sfield(r, "tier")?, irrev, None, None, None, None).ok_or("tier")?;
        let (steps, states) = match (field(r, "steps")?, field(r, "states")?) {
            (Value::List(a), Value::List(b)) => (a, b),
            _ => return Err("seq shape".into()),
        };
        for (st, want) in steps.iter().zip(states) {
            c = router::step(&c, field(st, "code")?.as_str(), field(st, "fp")?.as_str(), field(st, "genka_ok")?.is_true(), field(st, "kind")?.as_str(), field(st, "larger")?.is_true());
            eq(ctx_to(&c).canonical(), want.canonical(), "sequence state")?;
        }
    }
    Ok(())
}

fn wc_value(w: &genka::WorstCase) -> Value {
    lst(vec![Value::Bool(w.ok), w.code.map(s).unwrap_or(Value::Null), w.wc.map(|x| i(i128::from(x))).unwrap_or(Value::Null)])
}

#[test]
fn genka_matches_python() -> T {
    let cfg = golden_one("genka_cfg.json")?;
    let models = field(&cfg, "models")?.clone();
    let pin = sfield(&cfg, "pin")?.to_string();
    eq(genka::table_sha256(&models), pin.clone(), "pinned table hash is byte-identical to Python's canonical JSON")?;
    let ok = genka::Genka::new(models.clone(), &pin, i(5));
    let bad = genka::Genka::new(models.clone(), &"0".repeat(64), i(5));
    let floor = genka::Genka::new(models, &pin, i(-1));
    let mut raised = 0;
    for r in &golden("genka.jsonl")? {
        let g = match sfield(r, "g")? {
            "ok" => &ok,
            "bad" => &bad,
            _ => &floor,
        };
        let (model, pb, mt, host) = (sfield(r, "model")?, field(r, "pb")?, field(r, "mt")?, field(r, "host")?);
        eq(wc_value(&g.worst_case(model, pb, mt)).canonical(), field(r, "wc")?.canonical(), &format!("worst_case {}", r.canonical()))?;
        eq(wc_value(&g.precheck(host, model, pb, mt)).canonical(), field(r, "pc")?.canonical(), &format!("precheck {}", r.canonical()))?;
        let want = field(r, "settle")?;
        if want.get("raised").is_some() {
            raised += 1; // Python raised on hostile input; Rust is total and fails closed instead
            continue;
        }
        let (actual, flags) = g.settle(field(r, "reserved")?, field(r, "usage")?, model);
        let got = lst(vec![actual, lst(flags.into_iter().map(s).collect())]);
        eq(got.canonical(), want.canonical(), &format!("settle {}", r.canonical()))?;
    }
    check(raised < 100, format!("too many reference exceptions: {raised}"))
}

#[test]
fn a2_matches_python() -> T {
    for r in &golden("a2.jsonl")? {
        let p = field(r, "p")?;
        let want = field(r, "v")?;
        if want.get("raised").is_none() {
            let (v, why) = a2::validate(p);
            eq(lst(vec![s(v), s(why)]).canonical(), want.canonical(), &format!("validate {}", p.canonical()))?;
        }
        let fl = match field(r, "flags")? {
            Value::List(f) if f.len() == 4 => f.clone(),
            _ => return Err("flags".into()),
        };
        let wantp = field(r, "pv")?;
        if wantp.get("raised").is_none() {
            let (v, why) = a2::pass_verdict(p, &fl[0], &fl[1], &fl[2], &fl[3]);
            eq(lst(vec![s(v), s(why)]).canonical(), wantp.canonical(), &format!("pass_verdict {}", p.canonical()))?;
        }
    }
    Ok(())
}

fn pairs_of(v: &Value) -> Result<Vec<(String, Value)>, String> {
    match v {
        Value::List(l) => l
            .iter()
            .map(|kv| match kv {
                Value::List(x) if x.len() == 2 => Ok((x[0].as_str().unwrap_or("").to_string(), x[1].clone())),
                _ => Err("pair".to_string()),
            })
            .collect(),
        _ => Err("pairs".into()),
    }
}

#[test]
fn mode_matches_python() -> T {
    for r in &golden("mode.jsonl")? {
        let mut m = Mode::new();
        let (calls, outs) = match (field(r, "calls")?, field(r, "outs")?) {
            (Value::List(a), Value::List(b)) => (a, b),
            _ => return Err("shape".into()),
        };
        for (c, want) in calls.iter().zip(outs) {
            let got = m.evaluate(&pairs_of(field(c, "pairs")?)?, field(c, "task")?, field(c, "seq")?);
            eq(got, want.as_str().unwrap_or("").to_string(), &format!("mode {}", c.canonical()))?;
        }
    }
    Ok(())
}

fn replay_hitl(r: &Value, keys: &BTreeMap<String, Vec<u8>>, secret: &[u8]) -> T {
    let clock = Rc::new(Cell::new(1000i64));
    let c2 = Rc::clone(&clock);
    let mut v = Verifier::new(keys.clone(), Box::new(move || c2.get()), 30, secret).map_err(|e| e.to_string())?;
    let (ops, outs) = match (field(r, "ops")?, field(r, "outs")?) {
        (Value::List(a), Value::List(b)) => (a, b),
        _ => return Err("shape".into()),
    };
    for (op, want) in ops.iter().zip(outs) {
        let got = match sfield(op, "k")? {
            "now" => {
                clock.set(field(op, "t")?.as_int().and_then(|x| i64::try_from(x).ok()).ok_or("t")?);
                continue;
            }
            "case" => {
                let (a, b) = v.case_decision(field(op, "tok")?, field(op, "task")?, field(op, "seq")?, field(op, "to")?);
                lst(vec![s(a), s(b)])
            }
            "two" => {
                let (a, b) = v.two_person(field(op, "ta")?, field(op, "aa")?, field(op, "tb")?, field(op, "ab")?, field(op, "task")?, field(op, "seq")?, field(op, "diff")?);
                lst(vec![s(a), s(b)])
            }
            "s1" => {
                let (a, b, n) = v.solo_step1(field(op, "tok")?, field(op, "task")?, field(op, "seq")?, field(op, "diff")?, field(op, "cs")?);
                lst(vec![s(a), s(b), n.map(Value::Str).unwrap_or(Value::Null)])
            }
            _ => {
                let (a, b) = v.solo_step2(field(op, "tok")?, field(op, "task")?, field(op, "seq")?, field(op, "diff")?, field(op, "nonce")?);
                lst(vec![s(a), s(b)])
            }
        };
        eq(got.canonical(), want.canonical(), &format!("hitl op {}", op.canonical()))?;
    }
    Ok(())
}

#[test]
fn hitl_matches_python() -> T {
    let cfg = golden_one("hitl_cfg.json")?;
    let mut keys = BTreeMap::new();
    if let Value::Map(m) = field(&cfg, "keys")? {
        for (k, h) in m {
            keys.insert(k.clone(), hex_bytes(h.as_str().ok_or("key")?)?);
        }
    }
    let secret = hex_bytes(sfield(&cfg, "host_secret")?)?;
    let rows = golden("hitl.jsonl")?;
    let mut approved = 0;
    for r in &rows {
        replay_hitl(r, &keys, &secret)?;
        approved += r.canonical().matches("\"APPROVED\"").count() + r.canonical().matches("\"STEP1_OK\"").count();
    }
    check(approved > 20, format!("corpus must exercise success paths, saw {approved}"))
}

// =====================================================================  ROUTER matrix
fn all_ctxs() -> Vec<Ctx> {
    let mut out = Vec::new();
    for st in router::STATES {
        for tier in router::TIERS {
            for irr in [false, true] {
                for (tl, gl, promos, streak) in [(2, 8, 0, 0), (1, 8, 0, 1), (0, 8, 0, 0), (2, 0, 0, 0), (1, 1, 2, 1), (4, 8, 1, 0)] {
                    for open_next in [false, true] {
                        let Some(mut c) = router::new_ctx(tier, irr, None, Some("T-1".into()), Some(1), None) else { continue };
                        c.state = st.to_string();
                        c.tier_left = tl;
                        c.global_left = gl;
                        c.promos = promos;
                        c.streak = streak;
                        if streak > 0 {
                            c.last_key = Some(("BUILD_FAILED".into(), Some("a".into())));
                        }
                        if open_next {
                            c.breakers.insert("T3".into(), "open".into());
                            c.breakers.insert("T4".into(), "open".into());
                        }
                        if st == "HOLD" {
                            c.hold = Some("PROVIDER_HARD_ERROR".into());
                        }
                        out.push(c);
                    }
                }
            }
        }
    }
    out
}

#[test]
fn exhaustive_transition_matrix_is_total_closed_and_sticky() -> T {
    let mut codes: Vec<Option<&str>> = router::all_codes().into_iter().map(Some).collect();
    codes.extend([None, Some("BOGUS"), Some("")]);
    let mut n = 0u64;
    for c in all_ctxs() {
        for code in &codes {
            for fp in [None, Some("a"), Some("b")] {
                for kind in [None, Some("402"), Some("429"), Some("413"), Some("400"), Some("zzz")] {
                    for (gk, larger) in [(true, false), (false, true)] {
                        let o = router::step(&c, *code, fp, gk, kind, larger);
                        n += 1;
                        check(router::STATES.contains(&o.state.as_str()), format!("closed state set: {}", o.state))?;
                        if o.state == "HOLD" {
                            check(o.hold.as_deref().map(router::is_hold_reason).unwrap_or(false), format!("HOLD must carry a registered reason: {:?}", o.hold))?;
                        } else {
                            check(o.hold.is_none(), "non-HOLD must not carry a reason")?;
                        }
                        if c.state == "HOLD" {
                            eq(o.clone(), c.clone(), "HOLD is sticky")?;
                        }
                        check(o.tier_left <= c.tier_left.max(4) && o.global_left <= 8, "budgets never grow (except promotion reset)")?;
                        eq(router::step(&c, *code, fp, gk, kind, larger), o.clone(), "deterministic")?;
                        if c.state == "GATED" {
                            if let Some(cd) = code {
                                if router::TERMINAL_HOLD.contains(cd) || router::GENKA_CODES.contains(cd) || router::MODE_CODES.contains(cd) || router::SOLO_CODES.contains(cd) || *cd == "HARNESS_FAULT" {
                                    eq(o.hold.as_deref(), Some(*cd), "HOLD_THROUGH codes go straight to HOLD(code)")?;
                                }
                            }
                        }
                        if c.state == "GATED" && *code == Some("PASS") && !c.irreversible {
                            eq(o.state.as_str(), "ACCEPTED", "PASS accepts reversible work")?;
                        }
                    }
                }
            }
        }
    }
    check(n > 100_000, format!("matrix too small: {n}"))
}

#[test]
fn router_budgets_streaks_and_promotion() -> T {
    let mut c = router::new_ctx("T2", false, None, None, None, None).ok_or("ctx")?;
    c = router::step(&c, Some("PASS"), None, true, None, false); // DISPATCHED -> GATED
    eq(c.state.as_str(), "GATED", "dispatch")?;
    c = router::step(&c, Some("BUILD_FAILED"), Some("a"), true, None, false);
    eq((c.state.as_str(), c.tier_left, c.global_left, c.streak), ("REPAIR", 1, 7, 1), "first failure repairs")?;
    c.state = "GATED".into();
    c = router::step(&c, Some("BUILD_FAILED"), Some("a"), true, None, false);
    eq((c.state.as_str(), c.tier.as_str(), c.promos, c.tier_left), ("PROMOTE", "T3", 1, 2), "N=2 identical failures promote")?;
    c.state = "GATED".into();
    c = router::step(&c, Some("BUILD_FAILED"), Some("a"), true, None, false);
    eq(c.streak, 1, "streak resets on promotion")?;
    // T4 exhaustion
    let mut t4 = router::new_ctx("T4", false, None, None, None, None).ok_or("ctx")?;
    t4.state = "GATED".into();
    for _ in 0..2 {
        t4 = router::step(&t4, Some("STATIC_AUDIT_FAILED"), Some("a"), true, None, false);
        t4.state = if t4.state == "REPAIR" { "GATED".into() } else { t4.state };
    }
    eq(t4.hold.as_deref(), Some("HOLD_BB_EXHAUSTED"), "T4 exhaustion holds")?;
    // BUDGET code at T4 has nowhere to go
    let mut b = router::new_ctx("T4", false, None, None, None, None).ok_or("ctx")?;
    b.state = "GATED".into();
    eq(router::step(&b, Some("REPAIR_BUDGET_EXHAUSTED"), None, true, None, false).hold.as_deref(), Some("HOLD_PROMOTE_EXHAUSTED"), "no tier above")
}

#[test]
fn router_resume_and_topup_rules() -> T {
    let mut c = router::new_ctx("T3", true, None, Some("T-1".into()), Some(1), None).ok_or("ctx")?;
    c.state = "GATED".into();
    let h = router::step(&c, Some("PASS"), None, true, None, false);
    eq(h.hold.as_deref(), Some("AWAIT_HITL_IRREVERSIBLE"), "irreversible PASS waits for a human")?;
    eq(router::resume(&h, &Approver::Other).state.as_str(), "HOLD", "non-boolean never approves")?;
    eq(router::resume(&h, &Approver::Bool(false)).state.as_str(), "HOLD", "false never approves")?;
    eq(router::resume(&h, &Approver::Bool(true)).state.as_str(), "ACCEPTED", "literal true on an unbound ctx")?;
    // GENKA holds are never cleared by sign-off
    let mut g = h.clone();
    g.hold = Some("HOLD_GENKA_BUDGET_EXCEEDED".into());
    eq(router::resume(&g, &Approver::Bool(true)).state.as_str(), "HOLD", "genka hold survives sign-off")?;
    eq(router::topup_clear(&g, false).state.as_str(), "HOLD", "failed precheck keeps hold")?;
    eq(router::topup_clear(&g, true).state.as_str(), "DISPATCHED", "top-up re-enters at DISPATCHED")?;
    eq(router::topup_clear(&h, true).state.as_str(), "HOLD", "top-up never clears a non-GENKA hold")
}

// =====================================================================  GENKA arithmetic
#[test]
fn genka_overflow_and_settlement() -> T {
    let u = |x: u128| i(x as i128);
    eq(genka::cost_micro_usd(&i(0), &i(5)), Ok(0), "zero tokens")?;
    eq(genka::cost_micro_usd(&i(1), &i(1)), Ok(1), "ceil rounds up a single micro-token")?;
    eq(genka::cost_micro_usd(&i(1_000_000), &i(3)), Ok(3), "exact")?;
    eq(genka::cost_micro_usd(&u(u128::from(u64::MAX)), &u(u128::from(u64::MAX))), Err(genka::GenkaArith), "result above u64")?;
    eq(genka::cost_micro_usd(&Value::Bool(true), &i(1)), Err(genka::GenkaArith), "bool is not an integer")?;
    eq(genka::cost_micro_usd(&Value::Float(1.0), &i(1)), Err(genka::GenkaArith), "float is not an integer")?;
    eq(genka::cost_micro_usd(&i(-1), &i(1)), Err(genka::GenkaArith), "negative")?;
    eq(genka::cost_micro_usd(&i(1i128 << 70), &i(1)), Err(genka::GenkaArith), "beyond u64")?;
    let models = map(vec![("m", map(vec![("in_micro_usd_per_mtok", i(1_000_000)), ("out_micro_usd_per_mtok", i(2_000_000)), ("ctx_tokens", i(100)), ("max_tokens_cap", i(50))]))]);
    let g = genka::Genka::new(models.clone(), &genka::table_sha256(&models), i(10));
    let w = g.worst_case("m", &i(10), &i(20));
    eq((w.ok, w.wc), (true, Some(10 + 40)), "worst case = prompt cost + completion cost")?;
    eq(g.worst_case("m", &i(10), &i(51)).code, Some(genka::CONTEXT), "max_tokens above cap")?;
    eq(g.worst_case("m", &i(90), &i(20)).code, Some(genka::CONTEXT), "prompt+max above ctx")?;
    eq(g.worst_case("m", &i(0), &i(5)).code, Some(genka::ARITH), "zero-length prompt has no bound")?;
    eq(g.worst_case("nope", &i(1), &i(1)).code, Some(genka::UNPINNED), "unknown model")?;
    let host = |t: i128, f: i128| map(vec![("task_remaining", i(t)), ("fleet_remaining", i(f))]);
    eq(g.precheck(&host(50, 60), "m", &i(10), &i(20)).ok, true, "exactly enough (fleet needs wc+floor)")?;
    eq(g.precheck(&host(50, 59), "m", &i(10), &i(20)).code, Some(genka::BUDGET), "fleet short by one")?;
    eq(g.precheck(&host(49, 99), "m", &i(10), &i(20)).code, Some(genka::BUDGET), "task short by one")?;
    let (a, f) = g.settle(&i(60), &map(vec![("prompt_tokens", i(10)), ("completion_tokens", i(20))]), "m");
    eq((a, f), (i(50), vec![]), "settle at actual")?;
    let (a, f) = g.settle(&i(40), &map(vec![("prompt_tokens", i(10)), ("completion_tokens", i(20))]), "m");
    eq((a, f), (i(50), vec![genka::OVERRUN]), "actual above reserve flags an overrun")?;
    let (a, f) = g.settle(&i(60), &Value::Null, "m");
    eq((a, f), (i(60), vec!["usage_missing"]), "missing usage settles at the reserve")
}

// =====================================================================  HITL (length-prefixed MAC, SOLO)
fn keys() -> BTreeMap<String, Vec<u8>> {
    [("alice", "alice-key-0123456789"), ("bob", "bob-key-0123456789abc")].iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect()
}
fn verifier(clock: &Rc<Cell<i64>>) -> Result<Verifier, String> {
    let c = Rc::clone(clock);
    Verifier::new(keys(), Box::new(move || c.get()), 30, hitl::DEFAULT_TEST_HOST_SECRET).map_err(|e| e.to_string())
}
fn tok(k: &str, scope: &str, t0: i64, bound: &[&str]) -> Result<Value, String> {
    let b: Vec<String> = bound.iter().map(|x| x.to_string()).collect();
    hitl::mint(&keys(), k, scope, t0, t0 + 600, &b).map(Value::Str).ok_or_else(|| "mint".to_string())
}
const D: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const D2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[test]
fn length_prefix_preimage_is_pinned() -> T {
    // preimage "8:YRTOK-V2" etc.: the encoding itself is part of the contract
    let k = b"0123456789abcdef";
    let parts: Vec<String> = ["ab", "c"].iter().map(|x| x.to_string()).collect();
    let alt: Vec<String> = ["a", "bc"].iter().map(|x| x.to_string()).collect();
    check(hitl::mac_hex(k, &parts) != hitl::mac_hex(k, &alt), "('ab','c') and ('a','bc') must not collide")?;
    eq(hitl::mac_hex(k, &parts), sha256::hmac_hex(k, b"2:ab1:c"), "preimage is len:part concatenation")
}

#[test]
fn def05_delimiter_smuggling_is_impossible() -> T {
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    // a token minted for task "T-1\n1" / seq 2 must not authorise task "T-1" / seq "1\n2"-style shifts
    let t = tok("alice", "CASE_DECISION", 1000, &["T-1\n1", "2", D])?;
    eq(v.case_decision(&t, &s("T-1"), &i(1), &s(D)), ("HOLD", "MAC_MISMATCH"), "no cross-task forgery (DEF-05b)")?;
    eq(v.case_decision(&t, &s("T-1\n1"), &i(2), &s(D)), ("HOLD", "BINDING_INVALID"), "control characters are refused up front")?;
    // TWO_PERSON token must not satisfy SOLO step 1 (DEF-05a): different bound arity
    let two = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    let (verdict, _, nonce) = v.solo_step1(&two, &s("T-1"), &i(1), &s(D), &s("cost 5"));
    eq((verdict, nonce), ("HOLD", None), "two-person token cannot start a solo flow")?;
    let pipe = tok("alice", "CASE_DECISION", 1000, &["a|b", "1", D])?;
    eq(v.case_decision(&pipe, &s("a|b"), &i(1), &s(D)), ("HOLD", "BINDING_INVALID"), "wire separator is refused inside bindings")
}

#[test]
fn def07_approver_identity_cannot_be_spoofed() -> T {
    let clock = Rc::new(Cell::new(1000));
    for (a, b) in [("alice", "alice "), ("alice", "ALICE"), ("alice", "  alice  ")] {
        let mut v = verifier(&clock)?;
        let ta = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
        let tb = tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
        eq(v.two_person(&ta, &s(a), &tb, &s(b), &s("T-1"), &i(1), &s(D)), ("HOLD", "TWO_PERSON_NOT_DISTINCT"), &format!("{a:?} vs {b:?}"))?;
    }
    for bad in ["\u{ff41}lice", "alice\u{a0}", "\talice\t", "", "a|b"] {
        let mut v = verifier(&clock)?;
        let ta = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
        let tb = tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
        eq(v.two_person(&ta, &s("alice"), &tb, &s(bad), &s("T-1"), &i(1), &s(D)).1, "APPROVER_INVALID", &format!("{bad:?}"))?;
    }
    let mut v = verifier(&clock)?;
    let ta = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    let tb = tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    eq(v.two_person(&ta, &s("alice"), &tb, &s("bob"), &s("T-1"), &i(1), &s(D)), ("APPROVED", "OK"), "two real people")?;
    eq(v.two_person(&ta, &s("alice"), &tb, &s("bob"), &s("T-1"), &i(1), &s(D)).1, "TOKEN_REPLAY", "tokens are single use")
}

#[test]
fn hash_fields_reject_trailing_newline() -> T {
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let bad = format!("{D}\n");
    let t = tok("alice", "CASE_DECISION", 1000, &["T-1", "1", &bad])?;
    eq(v.case_decision(&t, &s("T-1"), &i(1), &s(&bad)), ("HOLD", "BINDING_INVALID"), "regex-$ pitfall closed")
}

#[test]
fn token_time_and_scope_checks_run_in_order() -> T {
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let b = ["T-1", "1", D];
    let wrong_scope = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &b)?;
    eq(v.case_decision(&wrong_scope, &s("T-1"), &i(1), &s(D)).1, "SCOPE_MISMATCH", "scope")?;
    let future = tok("alice", "CASE_DECISION", 2000, &b)?;
    eq(v.case_decision(&future, &s("T-1"), &i(1), &s(D)).1, "TOKEN_FROM_FUTURE", "future")?;
    let old = hitl::mint(&keys(), "alice", "CASE_DECISION", 100, 900, &b.iter().map(|x| x.to_string()).collect::<Vec<_>>()).map(Value::Str).ok_or("mint")?;
    eq(v.case_decision(&old, &s("T-1"), &i(1), &s(D)).1, "TOKEN_EXPIRED", "expired")?;
    eq(v.case_decision(&s("garbage"), &s("T-1"), &i(1), &s(D)).1, "TOKEN_MALFORMED", "malformed")?;
    eq(v.case_decision(&i(5), &s("T-1"), &i(1), &s(D)).1, "TOKEN_MALFORMED", "non-string token")?;
    let unknown = format!("eve|CASE_DECISION|1000|1600|{}", "0".repeat(64));
    eq(v.case_decision(&s(&unknown), &s("T-1"), &i(1), &s(D)).1, "UNKNOWN_KEY_ID", "unknown key")?;
    let good = tok("alice", "CASE_DECISION", 1000, &b)?;
    eq(v.case_decision(&good, &s("T-1"), &i(1), &s(D2)).1, "MAC_MISMATCH", "binding to a different transition")?;
    eq(v.case_decision(&good, &s("T-1"), &i(1), &s(D)), ("APPROVED", "OK"), "valid")?;
    eq(v.case_decision(&good, &s("T-1"), &i(1), &s(D)).1, "TOKEN_REPLAY", "replay")
}

#[test]
fn solo_two_step_flow() -> T {
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let t1 = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-9", "7", D, "cost 5"])?;
    let (r, _, nonce) = v.solo_step1(&t1, &s("T-9"), &i(7), &s(D), &s("cost 5"));
    eq(r, "STEP1_OK", "step 1")?;
    let n = nonce.ok_or("nonce")?;
    let dig = sha256::sha256_hex(t1.as_str().ok_or("tok")?.as_bytes());
    let t2 = tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-9", "7", D, &dig, &n])?;
    eq(v.solo_step2(&t2, &s("T-9"), &i(7), &s(D), &s(&n)), ("HOLD", "HOLD_SOLO_TOO_EARLY"), "inside the cooling-off delay")?;
    clock.set(1031);
    eq(v.solo_step2(&t2, &s("T-9"), &i(7), &s(D), &s(&n)), ("APPROVED", "OK"), "the early token was not consumed")?;
    // same key twice
    let mut v2 = verifier(&clock)?;
    let a1 = tok("alice", "IRREVERSIBLE_OPERATION", 1031, &["T-9", "7", D, "cost 5"])?;
    let (_, _, n2) = v2.solo_step1(&a1, &s("T-9"), &i(7), &s(D), &s("cost 5"));
    let n2 = n2.ok_or("nonce")?;
    let dig2 = sha256::sha256_hex(a1.as_str().ok_or("tok")?.as_bytes());
    let a2t = tok("alice", "IRREVERSIBLE_OPERATION", 1031, &["T-9", "7", D, &dig2, &n2])?;
    clock.set(1100);
    eq(v2.solo_step2(&a2t, &s("T-9"), &i(7), &s(D), &s(&n2)), ("HOLD", "SOLO_KEY_REUSE"), "one person cannot be both steps")?;
    eq(v2.solo_step2(&a2t, &s("T-9"), &i(7), &s(D), &s("zz")).1, "BINDING_INVALID", "malformed nonce")?;
    eq(v2.solo_step2(&a2t, &s("T-0"), &i(7), &s(D), &s(&n2)).1, "SOLO_TWO_STEP_DENIED", "no step 1 for that binding")
}

#[test]
fn approval_objects_bind_exactly_one_transition() -> T {
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let t = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    let tb = tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    let a: Approval = v.approve_two_person(&t, &s("alice"), &tb, &s("bob"), &s("T-1"), &i(1), &s(D)).ok_or("approval")?;
    eq((a.scope(), a.mode(), a.seq()), ("IRREVERSIBLE_OPERATION", "TWO_PERSON", 1), "approval metadata")?;
    check(a.binds(&s("T-1"), &i(1), &s(D)), "binds its own transition")?;
    check(!a.binds(&s("T-1"), &i(2), &s(D)) && !a.binds(&s("T-2"), &i(1), &s(D)) && !a.binds(&s("T-1"), &i(1), &s(D2)), "binds nothing else")?;
    let mut c = router::new_ctx("T3", true, None, Some("T-1".into()), Some(1), Some(D.into())).ok_or("ctx")?;
    c.state = "GATED".into();
    let h = router::step(&c, Some("PASS"), None, true, None, false);
    eq(router::resume(&h, &Approver::Bool(true)).state.as_str(), "HOLD", "bound ctx rejects a bare boolean")?;
    eq(router::resume(&h, &Approver::Approval(&a)).state.as_str(), "ACCEPTED", "bound ctx accepts its own approval")?;
    let mut other = h.clone();
    other.seq = Some(2);
    eq(router::resume(&other, &Approver::Approval(&a)).state.as_str(), "HOLD", "an approval for another seq is useless")
}

// =====================================================================  MODE
fn base() -> Vec<(String, Value)> {
    let f = |k: &str, v: Value| (k.to_string(), v);
    vec![
        f("classifier_error", Value::Bool(false)),
        f("incident_flag", Value::Bool(false)),
        f("hazard", s("H0")),
        f("irreversible", Value::Bool(false)),
        f("external_side_effect", Value::Bool(false)),
        f("scope_items", i(1)),
        f("egress", Value::Bool(false)),
        f("external_mutation", Value::Bool(false)),
        f("intent", s("READ")),
        f("target_authority", s("SCRATCH")),
        f("hyp_count", i(1)),
        f("clarify_rounds", i(0)),
        f("genka_hold", Value::Bool(false)),
        f("unmapped_field", Value::Bool(false)),
        f("fetch", Value::Null),
        f("delete", Value::Null),
    ]
}
fn with(mut p: Vec<(String, Value)>, k: &str, v: Value) -> Vec<(String, Value)> {
    for e in p.iter_mut() {
        if e.0 == k {
            e.1 = v;
            return p;
        }
    }
    p.push((k.to_string(), v));
    p
}
fn t1() -> (Value, Value) {
    (s("T-1"), i(1))
}

#[test]
fn def01_classifier_error_fails_closed() -> T {
    let (t, q) = t1();
    let mut m = Mode::new();
    let out = m.evaluate(&with(base(), "classifier_error", Value::Bool(true)), &t, &q);
    eq(out, "REFUSE CLASSIFIER_ERROR status=Blocked trigger=T9 next=NEW_TASK".to_string(), "DEF-01")?;
    eq(Mode::new().evaluate(&base(), &t, &q), "ACCOMPANY".to_string(), "benign packet accompanies")
}

#[test]
fn def06_nested_keys_are_closed() -> T {
    let (t, q) = t1();
    let d = map(vec![("scope001_available", Value::Bool(true)), ("race", s("x"))]);
    let out = Mode::new().evaluate(&with(with(base(), "intent", s("DELETE")), "delete", d), &t, &q);
    check(out.contains("trigger=T9") && out.contains("UNKNOWN_KEY"), format!("DEF-06a: {out}"))?;
    let f = map(vec![("method", s("GET")), ("ethnicity", s("x"))]);
    let out = Mode::new().evaluate(&with(base(), "fetch", f), &t, &q);
    check(out.contains("trigger=T9") && out.contains("UNKNOWN_KEY"), format!("DEF-06b: {out}"))
}

#[test]
fn def02_def08_no_exit_triggers_cannot_be_escaped() -> T {
    let (t, q) = t1();
    // each NO_EXIT trigger is put into REFUSE by a real packet (DEF-08: never test on a fresh ACCOMPANY Mode)
    let packets: [(&str, Vec<(String, Value)>); 4] = [
        ("T1", with(base(), "hazard", s("H3"))),
        ("T8", with(base(), "unmapped_field", Value::Bool(true))),
        ("T9", with(base(), "classifier_error", Value::Bool(true))),
        ("T10", with(base(), "incident_flag", Value::Bool(true))),
    ];
    for (trig, pk) in &packets {
        for other in ["T1", "T2", "T3", "T4", "T4F", "T5", "T6", "T7", "T8", "T9", "T10", "T11", "T12", "bogus"] {
            for (kind, auth) in [("NEW_TASK", true), ("SIGNOFF_IRREV", true), ("SIGNOFF_CASE", true), ("HOST_TOPUP", true), ("COLLAPSE_SELECT", true)] {
                let mut m = Mode::new();
                let line = m.evaluate(pk, &t, &q);
                check(m.is_refuse() && line.contains(&format!("trigger={trig}")), format!("{trig} must REFUSE: {line}"))?;
                let granted = m.grant_exit(&s(other), &s(kind), &Authorized::Bool(auth), &t, &q, pk, None);
                eq(granted, false, &format!("{trig} escaped via {other}/{kind}"))?;
                eq(m.evaluate(&base(), &t, &q), line.clone(), "REFUSE stays sticky")?;
            }
            let mut m = Mode::new();
            m.evaluate(pk, &t, &q);
            eq(m.grant_exit(&s(trig), &s("NEW_TASK"), &Authorized::Bool(true), &t, &q, pk, None), false, "NO_EXIT has no exit even for itself")?;
        }
    }
    Ok(())
}

#[test]
fn def03_def04_grants_are_bound_and_total() -> T {
    let (t, q) = t1();
    let pk = with(with(base(), "egress", Value::Bool(true)), "intent", s("WRITE"));
    let pk = with(pk, "target_authority", s("LOCAL_WORKTREE"));
    let mut m = Mode::new_legacy_unbound();
    let l = m.evaluate(&pk, &t, &q);
    check(l.contains("trigger=T4"), l.clone())?;
    eq(m.grant_exit(&s("T9999"), &s("SIGNOFF_IRREV"), &Authorized::Bool(true), &t, &q, &pk, None), false, "DEF-04 unknown trigger")?;
    eq(m.grant_exit(&i(4), &s("SIGNOFF_IRREV"), &Authorized::Bool(true), &t, &q, &pk, None), false, "non-string trigger")?;
    eq(m.grant_exit(&s("T4"), &s("SIGNOFF_CASE"), &Authorized::Bool(true), &t, &q, &pk, None), false, "wrong exit kind")?;
    eq(m.grant_exit(&s("T4"), &s("SIGNOFF_IRREV"), &Authorized::Other, &t, &q, &pk, None), false, "truthy-but-not-literal")?;
    // mismatched binding: the grant is spent and REFUSE remains (DEF-03)
    check(m.grant_exit(&s("T4"), &s("SIGNOFF_IRREV"), &Authorized::Bool(true), &t, &q, &pk, None), "valid grant")?;
    eq(m.evaluate(&base(), &t, &i(2)), l.clone(), "different seq does not unlock")?;
    check(!m.has_grant(), "grant spent by the mismatch")?;
    eq(m.evaluate(&pk, &t, &q), l.clone(), "REFUSE persists after a spent grant")?;
    // exact repeat unlocks exactly once
    let mut m = Mode::new_legacy_unbound();
    m.evaluate(&pk, &t, &q);
    check(m.grant_exit(&s("T4"), &s("SIGNOFF_IRREV"), &Authorized::Bool(true), &t, &q, &pk, None), "grant")?;
    eq(m.evaluate(&pk, &t, &q), "ACCOMPANY".to_string(), "the granted action only")?;
    check(!m.is_refuse(), "mode leaves REFUSE")
}

#[test]
fn mode_trigger_priority_and_exit_kinds() -> T {
    let (t, q) = t1();
    for trig in mode::ORDER {
        let row = mode::trigger_row(trig).ok_or("row")?;
        check(router::MODE_CODES.contains(&row.0) || row.0 == "HOLD_GENKA_BUDGET_EXCEEDED", format!("{trig} code registered: {}", row.0))?;
    }
    // T9 outranks everything; T10 outranks T1
    let all = with(with(base(), "incident_flag", Value::Bool(true)), "hazard", s("H3"));
    check(Mode::new().evaluate(&all, &t, &q).contains("trigger=T10"), "incident beats hazard")?;
    let dup = {
        let mut p = base();
        p.push(("hazard".into(), s("H0")));
        p
    };
    check(Mode::new().evaluate(&dup, &t, &q).contains("DUPLICATE_KEY"), "duplicates are T9")?;
    let mut miss = base();
    miss.pop();
    check(Mode::new().evaluate(&miss, &t, &q).contains("MISSING_KEY"), "missing key is T9")?;
    check(Mode::new().evaluate(&with(base(), "scope_items", Value::Bool(true)), &t, &q).contains("BAD_VALUE"), "bool is not an integer")?;
    // a bound sign-off needs a real Approval of the right scope
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let pk = with(with(base(), "target_authority", s("SHARED_REPO")), "intent", s("WRITE"));
    let mut m = Mode::new();
    check(m.evaluate(&pk, &t, &q).contains("trigger=T5"), "T5 authority")?;
    let wrong = v.approve_case(&tok("alice", "CASE_DECISION", 1000, &["T-1", "1", D])?, &t, &q, &s(D)).ok_or("approval")?;
    check(m.grant_exit(&s("T5"), &s("SIGNOFF_CASE"), &Authorized::Approval(&wrong), &t, &q, &pk, Some(&s(D))), "CASE_DECISION approval opens a CASE exit")?;
    let mut m = Mode::new();
    m.evaluate(&pk, &t, &q);
    check(!m.grant_exit(&s("T5"), &s("SIGNOFF_CASE"), &Authorized::Approval(&wrong), &t, &q, &pk, Some(&s(D2))), "approval for another transition")?;
    check(!m.grant_exit(&s("T5"), &s("SIGNOFF_CASE"), &Authorized::Bool(true), &t, &q, &pk, Some(&s(D))), "a bare true is not an approval when a binding is supplied")
}

// =====================================================================  A2
fn packet() -> Value {
    let h = |c: &str| s(&c.repeat(64));
    lst(vec![
        lst(vec![s("v"), i(1)]),
        lst(vec![s("kind"), s("dispatch")]),
        lst(vec![s("task"), s("T-1")]),
        lst(vec![s("seq"), i(3)]),
        lst(vec![
            s("transition"),
            map(vec![
                ("intent", s("WRITE")),
                ("effect", s("edit")),
                ("from_sha256", h("a")),
                ("to_sha256", h("b")),
                ("reversible", Value::Bool(true)),
                ("external_side_effect", Value::Bool(false)),
                ("data_egress", Value::Bool(false)),
                ("target_authority", s("LOCAL_WORKTREE")),
                ("scope_items", i(2)),
            ]),
        ]),
        lst(vec![s("authority"), map(vec![("scope", s("IRREVERSIBLE_OPERATION")), ("token_sha256", h("c")), ("binds", map(vec![("task", s("T-1")), ("seq", i(3)), ("to_sha256", h("b"))]))])]),
        lst(vec![s("evidence"), lst(vec![map(vec![("kind", s("diff")), ("sha256", h("d"))])])]),
    ])
}
fn drop_key(p: &Value, k: &str) -> Value {
    match p {
        Value::List(l) => lst(l.iter().filter(|kv| !matches!(kv, Value::List(x) if x.first().and_then(|a| a.as_str()) == Some(k))).cloned().collect()),
        o => o.clone(),
    }
}
fn swap(p: &Value, a: usize, b: usize) -> Value {
    match p {
        Value::List(l) => {
            let mut n = l.clone();
            n.swap(a, b);
            lst(n)
        }
        o => o.clone(),
    }
}

#[test]
fn a2_packet_ordering_and_precedence() -> T {
    let p = packet();
    eq(a2::validate(&p), ("VALID", "OK"), "baseline")?;
    eq(a2::validate(&swap(&p, 4, 5)).1, "A2_ORDER_VIOLATION", "authority before transition")?;
    eq(a2::validate(&swap(&p, 5, 6)).1, "A2_ORDER_VIOLATION", "evidence before authority")?;
    eq(a2::validate(&swap(&p, 4, 6)).1, "A2_ORDER_VIOLATION", "evidence before transition")?;
    eq(a2::validate(&drop_key(&p, "transition")).1, "A2_EVIDENCE_WITHOUT_TRANSITION", "evidence cannot stand alone")?;
    eq(a2::validate(&drop_key(&drop_key(&p, "transition"), "evidence")).1, "A2_TRANSITION_MISSING", "no transition")?;
    eq(a2::validate(&lst(vec![])).1, "A2_TRANSITION_MISSING", "empty packet")?;
    eq(a2::validate(&s("x")).1, "A2_PACKET_MALFORMED", "not a list")?;
    // authority bound to another transition never counts
    let unbound = match &p {
        Value::List(l) => {
            let mut n = l.clone();
            n[5] = lst(vec![s("authority"), map(vec![("scope", s("CASE_DECISION")), ("token_sha256", s(&"c".repeat(64))), ("binds", map(vec![("task", s("T-1")), ("seq", i(3)), ("to_sha256", s(&"e".repeat(64)))]))])]);
            lst(n)
        }
        o => o.clone(),
    };
    eq(a2::validate(&unbound).1, "A2_AUTHORITY_UNBOUND", "authority for a different to_sha256")?;
    // PASS needs every leg; none substitutes for another
    let t = Value::Bool(true);
    let f = Value::Bool(false);
    eq(a2::pass_verdict(&p, &t, &t, &t, &t), ("PASS", "OK"), "all legs")?;
    eq(a2::pass_verdict(&p, &f, &t, &f, &f).1, "A2_NO_AUTHORITY", "authority missing")?;
    eq(a2::pass_verdict(&p, &t, &f, &f, &f).1, "A2_HAZARD_NOT_OK", "hazard missing")?;
    eq(a2::pass_verdict(&p, &t, &t, &t, &f).1, "A2_EVIDENCE_REQUIRED", "evidence missing")?;
    eq(a2::pass_verdict(&p, &i(1), &t, &f, &f).1, "A2_NO_AUTHORITY", "truthy 1 is not literal true")?;
    eq(a2::pass_verdict(&drop_key(&p, "authority"), &t, &t, &f, &f).1, "A2_NO_AUTHORITY", "evidence/hazard never replace missing authority")
}

#[test]
fn value_json_roundtrip_and_canonical_form() -> T {
    let v = parse_json("{\"b\":[1,2,{\"z\":null,\"a\":\"\\u00e9\\ud83d\\ude00\"}],\"a\":true}")?;
    let want = "{\"a\":true,\"b\":[1,2,{\"a\":\"\\u00e9\\ud83d\\ude00\",\"z\":null}]}";
    eq(v.canonical(), want.to_string(), "sorted keys, ascii, surrogate pairs")?;
    check(parse_json("{").is_err() && parse_json("[1,]").is_err() && parse_json("01x").is_err(), "strict parser")
}

// =====================================================================  SIEVE regressions
#[test]
fn sieve_p1_hold_always_carries_a_registered_reason() -> T {
    for bad in [None, Some("NOT_A_REASON".to_string())] {
        let mut c = router::new_ctx("T3", false, None, None, None, None).ok_or("ctx")?;
        c.state = "HOLD".into();
        c.hold = bad;
        let o = router::step(&c, Some("PASS"), None, true, None, false);
        eq(o.hold.as_deref(), Some("ROUTER_UNKNOWN_STATE"), "reason normalised")?;
        eq(o.state.as_str(), "HOLD", "still a hold")?;
    }
    Ok(())
}

#[test]
fn sieve_p4_topups_are_bounded() -> T {
    let mut c = router::new_ctx("T3", false, None, None, None, None).ok_or("ctx")?;
    for n in 0..router::TOPUP_MAX {
        c.state = "GATED".into();
        c = router::step(&c, Some("HOLD_GENKA_BUDGET_EXCEEDED"), None, true, None, false);
        eq(c.hold.as_deref(), Some("HOLD_GENKA_BUDGET_EXCEEDED"), "genka hold")?;
        c = router::topup_clear(&c, true);
        eq((c.state.as_str(), c.topups), ("DISPATCHED", n + 1), "top-up re-enters and is counted")?;
    }
    c.state = "GATED".into();
    c = router::step(&c, Some("HOLD_GENKA_BUDGET_EXCEEDED"), None, true, None, false);
    eq(router::topup_clear(&c, true).state.as_str(), "HOLD", "a further top-up cannot loop the task forever")
}

// =====================================================================  FALSIFICATION 8358488 follow-ups
#[test]
fn fals01_topup_only_cures_budget_shortfalls() -> T {
    for code in router::GENKA_CODES {
        let mut c = router::new_ctx("T3", false, None, None, None, None).ok_or("ctx")?;
        c.state = "GATED".into();
        let h = router::step(&c, Some(code), None, true, None, false);
        let cleared = router::topup_clear(&h, true).state == "DISPATCHED";
        eq(cleared, router::TOPUP_CLEARABLE.contains(&code), code)?;
    }
    Ok(())
}

#[test]
fn fals02_corrupt_topups_fail_closed() -> T {
    let mut c = router::new_ctx("T3", false, None, None, None, None).ok_or("ctx")?;
    c.state = "HOLD".into();
    c.hold = Some("HOLD_GENKA_BUDGET_EXCEEDED".into());
    c.topups = -10;
    let o = router::topup_clear(&c, true);
    eq((o.state.as_str(), o.hold.as_deref()), ("HOLD", Some("ROUTER_UNKNOWN_STATE")), "negative counter never clears")?;
    let mut live = router::new_ctx("T3", false, None, None, None, None).ok_or("ctx")?;
    live.state = "GATED".into();
    live.topups = -1;
    eq(router::step(&live, Some("PASS"), None, true, None, false).hold.as_deref(), Some("ROUTER_UNKNOWN_STATE"), "corrupt counter on a live ctx holds")
}

#[test]
fn fals03_settle_rejects_every_non_u64_reserve() -> T {
    let models = map(vec![("m", map(vec![("in_micro_usd_per_mtok", i(90_000)), ("out_micro_usd_per_mtok", i(360_000)), ("ctx_tokens", i(131_072)), ("max_tokens_cap", i(24_000))]))]);
    let g = genka::Genka::new(models.clone(), &genka::table_sha256(&models), i(1000));
    let usage = map(vec![("prompt_tokens", i(10)), ("completion_tokens", i(10))]);
    for r in [s("5000"), Value::Null, lst(vec![i(1)]), Value::Float(f64::NAN), Value::Float(1.5), Value::Bool(true), Value::Bool(false), i(-1), i(1i128 << 70)] {
        let (_, flags) = g.settle(&r, &usage, "m");
        check(flags.contains(&genka::ARITH), format!("reserve {r:?} must raise {}", genka::ARITH))?;
    }
    let (a, f) = g.settle(&Value::Null, &Value::Null, "m");
    eq((a, f), (Value::Null, vec![genka::ARITH, "usage_missing"]), "nothing usable: reserve kept, both flags")
}

#[test]
fn fv01_production_entry_points_require_the_transition_hash() -> T {
    let pc = router::new_production_ctx("T3", true, None, Some("T-1".into()), Some(1), None).ok_or("ctx")?;
    eq((pc.state.as_str(), pc.hold.as_deref()), ("HOLD", Some("MISSING_TRANSITION_HASH")), "born held")?;
    eq(router::step(&pc, Some("PASS"), None, true, None, false).hold.as_deref(), Some("MISSING_TRANSITION_HASH"), "sticky")?;
    eq(router::resume(&pc, &Approver::Bool(true)).state.as_str(), "HOLD", "True does not clear it")?;
    let bad = router::new_production_ctx("T3", true, None, None, None, Some("NONE".into())).ok_or("ctx")?;
    eq(bad.hold.as_deref(), Some("MISSING_TRANSITION_HASH"), "'NONE' is not a hash")?;
    let ok = router::new_production_ctx("T3", true, None, Some("T-1".into()), Some(1), Some(D.into())).ok_or("ctx")?;
    eq(ok.state.as_str(), "DISPATCHED", "bound irreversible ctx is a normal ctx")?;
    check(router::new_production_ctx("T3", false, None, None, None, None).map(|c| c.state == "DISPATCHED").unwrap_or(false), "reversible ctx needs no hash")?;
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let t = tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    let tb = tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?;
    let a = v.approve_two_person(&t, &s("alice"), &tb, &s("bob"), &s("T-1"), &i(1), &s(D)).ok_or("approval")?;
    let mut g = ok.clone();
    g.state = "GATED".into();
    let held = router::step(&g, Some("PASS"), None, true, None, false);
    eq(router::resume_verified(&held, &a).state.as_str(), "ACCEPTED", "matching approval")?;
    let mut unbound = router::new_ctx("T3", true, None, None, None, None).ok_or("ctx")?;
    unbound.state = "GATED".into();
    let uh = router::step(&unbound, Some("PASS"), None, true, None, false);
    eq(router::resume_verified(&uh, &a).hold.as_deref(), Some("MISSING_TRANSITION_HASH"), "legacy unbound ctx cannot use the verified entry point")
}

#[test]
fn fv01_mode_default_refuses_unbound_irreversible_exit() -> T {
    let (t, q) = t1();
    let pk = with(base(), "egress", Value::Bool(true));
    let mut m = Mode::new();
    m.evaluate(&pk, &t, &q);
    eq(m.grant_exit(&s("T4"), &s("SIGNOFF_IRREV"), &Authorized::Bool(true), &t, &q, &pk, None), false, "default Mode refuses an unbound IRREV exit")?;
    let clock = Rc::new(Cell::new(1000));
    let mut v = verifier(&clock)?;
    let a = v.approve_two_person(&tok("alice", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?, &s("alice"), &tok("bob", "IRREVERSIBLE_OPERATION", 1000, &["T-1", "1", D])?, &s("bob"), &t, &q, &s(D)).ok_or("approval")?;
    eq(m.grant_exit_verified(&s("T4"), &s("SIGNOFF_IRREV"), &a, &t, &q, &pk, &Value::Null), false, "no hash, no exit")?;
    check(m.grant_exit_verified(&s("T4"), &s("SIGNOFF_IRREV"), &a, &t, &q, &pk, &s(D)), "bound approval opens exactly this exit")?;
    let mut legacy = Mode::new_legacy_unbound();
    legacy.evaluate(&pk, &t, &q);
    check(legacy.grant_exit(&s("T4"), &s("SIGNOFF_IRREV"), &Authorized::Bool(true), &t, &q, &pk, None), "legacy unit-level path still exists, isolated")
}
