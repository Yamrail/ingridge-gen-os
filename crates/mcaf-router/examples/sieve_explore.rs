//! Exhaustive concrete state-space exploration of the router for the SIEVE audit (properties P1, P3, P4, P5, P6 and the router half of P2).
//! Breadth-first over every reachable `Ctx` from every start, applying every event class; prints one JSON document.
//! `cargo run --release --example sieve_explore --manifest-path mcaf-router/Cargo.toml`
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]
use mcaf_router::hitl::{self, Approval, Verifier};
use mcaf_router::router::{self, Approver, Ctx};
use mcaf_router::value::Value;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

const D: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn keys() -> BTreeMap<String, Vec<u8>> {
    [("alice", "alice-key-0123456789"), ("bob", "bob-key-0123456789abc")].iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect()
}

fn approvals(task: &str, seq: i128, to: &str, scope_irrev: bool) -> Option<Approval> {
    let clock = Rc::new(Cell::new(1000i64));
    let c = Rc::clone(&clock);
    let mut v = Verifier::new(keys(), Box::new(move || c.get()), 30, hitl::DEFAULT_TEST_HOST_SECRET).ok()?;
    let b = vec![task.to_string(), seq.to_string(), to.to_string()];
    let tok = |k: &str, sc: &str| hitl::mint(&keys(), k, sc, 1000, 1600, &b).map(Value::Str);
    let (t, q, h) = (Value::str(task), Value::Int(seq), Value::str(to));
    if scope_irrev {
        v.approve_two_person(&tok("alice", "IRREVERSIBLE_OPERATION")?, &Value::str("alice"), &tok("bob", "IRREVERSIBLE_OPERATION")?, &Value::str("bob"), &t, &q, &h)
    } else {
        v.approve_case(&tok("alice", "CASE_DECISION")?, &t, &q, &h)
    }
}

#[derive(Clone)]
enum Ev {
    Verdict { code: Option<&'static str>, fp: Option<&'static str>, genka_ok: bool, kind: Option<&'static str>, larger: bool },
    Redispatch,
    Resume(&'static str),
    ResumeV(&'static str),
    Topup(bool),
}

fn label(e: &Ev) -> String {
    match e {
        Ev::Verdict { code, fp, genka_ok, kind, larger } => format!("verdict({},{},genka_ok={genka_ok},{},larger={larger})", code.unwrap_or("None"), fp.unwrap_or("-"), kind.unwrap_or("-")),
        Ev::Redispatch => "redispatch".into(),
        Ev::Resume(k) => format!("resume({k})"),
        Ev::ResumeV(k) => format!("resume_verified({k})"),
        Ev::Topup(p) => format!("topup_clear({p})"),
    }
}

fn events() -> Vec<Ev> {
    let mut out = vec![Ev::Redispatch, Ev::Topup(true), Ev::Topup(false)];
    for k in ["bool_true", "bool_false", "other", "approval_ok", "approval_wrong_seq", "approval_wrong_to", "approval_case_scope"] {
        out.push(Ev::Resume(k));
    }
    for k in ["approval_ok", "approval_wrong_seq", "approval_wrong_to", "approval_case_scope"] {
        out.push(Ev::ResumeV(k));
    }
    let mut codes: Vec<&'static str> = router::all_codes();
    codes.push("BOGUS");
    for code in codes {
        let streak = router::STREAK_CODES.contains(&code) || code == "REPAIR_BUDGET_EXHAUSTED";
        let prov = code == "PROVIDER_ERROR";
        let fps: Vec<Option<&'static str>> = if streak { vec![Some("a"), Some("b")] } else { vec![None] };
        let kinds: Vec<Option<&'static str>> = if prov { vec![Some("402"), Some("429"), Some("413"), Some("400"), Some("zzz")] } else { vec![None] };
        for fp in &fps {
            for kind in &kinds {
                for genka_ok in if streak || prov { vec![true, false] } else { vec![true] } {
                    for larger in if prov { vec![true, false] } else { vec![false] } {
                        out.push(Ev::Verdict { code: Some(code), fp: *fp, genka_ok, kind: *kind, larger });
                    }
                }
            }
        }
    }
    out.push(Ev::Verdict { code: None, fp: None, genka_ok: true, kind: None, larger: false });
    out
}

fn tier_idx(t: &str) -> i64 {
    router::TIERS.iter().position(|x| *x == t).map(|p| p as i64).unwrap_or(-1)
}

fn apply(c: &Ctx, e: &Ev, ap: &HashMap<&'static str, Approval>) -> Ctx {
    match e {
        Ev::Verdict { code, fp, genka_ok, kind, larger } => router::step(c, *code, *fp, *genka_ok, *kind, *larger),
        Ev::Redispatch => {
            let mut n = c.clone();
            if n.state == "REPAIR" || n.state == "PROMOTE" {
                n.state = "DISPATCHED".into();
            }
            n
        }
        Ev::Topup(p) => router::topup_clear(c, *p),
        Ev::ResumeV(k) => match ap.get(k) {
            Some(a) => router::resume_verified(c, a),
            None => c.clone(),
        },
        Ev::Resume(k) => match *k {
            "bool_true" => router::resume(c, &Approver::Bool(true)),
            "bool_false" => router::resume(c, &Approver::Bool(false)),
            "other" => router::resume(c, &Approver::Other),
            name => match ap.get(name) {
                Some(a) => router::resume(c, &Approver::Approval(a)),
                None => c.clone(),
            },
        },
    }
}

fn key(c: &Ctx) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{:?}|{}|{}|{}|{:?}|{}",
        c.state, c.tier, c.tier_left, c.global_left, c.promos, c.streak, c.irreversible, c.last_key, c.pr_retry, c.breakers.values().map(|v| &v[..1]).collect::<String>(), c.provider_count, c.topups, c.to_sha256.is_some(), c.hold, c.seq.is_some()
    )
}

fn j(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

#[derive(Default)]
struct Viol {
    count: u64,
    examples: Vec<String>,
}
impl Viol {
    fn add(&mut self, ex: impl FnOnce() -> String) {
        self.count += 1;
        if self.examples.len() < 5 {
            self.examples.push(ex());
        }
    }
    fn json(&self) -> String {
        format!("{{\"violations\":{},\"examples\":[{}]}}", self.count, self.examples.iter().map(|e| j(e)).collect::<Vec<_>>().join(","))
    }
}

fn main() {
    let mut ap: HashMap<&'static str, Approval> = HashMap::new();
    for (name, task, seq, to, irrev) in [
        ("approval_ok", "T-1", 1, D, true),
        ("approval_wrong_seq", "T-1", 2, D, true),
        ("approval_wrong_to", "T-1", 1, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true),
        ("approval_case_scope", "T-1", 1, D, false),
    ] {
        if let Some(a) = approvals(task, seq, to, irrev) {
            ap.insert(name, a);
        }
    }
    let evs = events();
    let (mut p1, mut p2, mut p3, mut p4_edges, mut p4_cycle, mut p4_selfloop, mut p5_short, mut p6_sink) =
        (Viol::default(), Viol::default(), Viol::default(), Viol::default(), Viol::default(), Viol::default(), Viol::default(), Viol::default());
    let mut accepted_by: BTreeMap<String, u64> = BTreeMap::new();
    let mut unbound_bool_accepts = 0u64;
    let mut verified_unbound_accepts = 0u64;
    let mut starts: Vec<Ctx> = Vec::new();
    // start set (SIEVE round 2): T2 plain / irreversible / bound; DIRECT T3 (promos 0, global_left 8); DIRECT triage T4 (reversible, irreversible, bound) with global_left 8 and 7
    let mut mk = |tier: &str, irrev: bool, bound: bool, global_left: i64| {
        let (task, seq, to) = if bound { (Some("T-1".to_string()), Some(1), Some(D.to_string())) } else { (None, None, None) };
        if let Some(mut c) = router::new_ctx(tier, irrev, None, task, seq, to) {
            c.global_left = global_left;
            starts.push(c);
        }
    };
    for (irrev, bound) in [(false, false), (true, false), (true, true)] {
        mk("T2", irrev, bound, 8);
    }
    for (irrev, bound) in [(false, false), (true, true)] {
        mk("T3", irrev, bound, 8);
    }
    for (irrev, bound) in [(false, false), (true, false), (true, true)] {
        for g in [8, 7] {
            mk("T4", irrev, bound, g);
        }
    }
    // production builder: an irreversible context without a transition hash is born HOLD(MISSING_TRANSITION_HASH)
    if let Some(c) = router::new_production_ctx("T3", true, None, None, None, None) {
        starts.push(c);
    }
    // host-supplied breaker state: the successor tier's breaker may already be open when the task starts (the only way PROMOTE_BLOCKED by breaker is reachable)
    let mut br: BTreeMap<String, String> = router::TIERS.iter().map(|t| (t.to_string(), "closed".to_string())).collect();
    br.insert("T3".into(), "open".into());
    if let Some(c) = router::new_ctx("T2", false, Some(br), None, None, None) {
        starts.push(c);
    }
    let mut ids: HashMap<String, usize> = HashMap::new();
    let mut nodes: Vec<Ctx> = Vec::new();
    let mut parent: Vec<Option<(usize, String)>> = Vec::new();
    let mut adj: Vec<Vec<usize>> = Vec::new();
    let mut queue: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
    for s in starts {
        let k = key(&s);
        if let std::collections::hash_map::Entry::Vacant(slot) = ids.entry(k) {
            slot.insert(nodes.len());
            nodes.push(s);
            parent.push(None);
            adj.push(Vec::new());
            queue.push_back(nodes.len() - 1);
        }
    }
    let path_of = |parent: &Vec<Option<(usize, String)>>, mut i: usize| -> String {
        let mut p = Vec::new();
        while let Some((pi, l)) = &parent[i] {
            p.push(l.clone());
            i = *pi;
        }
        p.reverse();
        p.join(" > ")
    };
    let mut edges = 0u64;
    let mut hold_reasons_seen: BTreeSet<String> = BTreeSet::new();
    let mut abstract_seen: BTreeSet<String> = BTreeSet::new();
    while let Some(u) = queue.pop_front() {
        let c = nodes[u].clone();
        if u % 500_000 == 0 {
            eprintln!("explored {u} of {} discovered", nodes.len());
        }
        abstract_seen.insert(format!("{}{}", c.state, c.hold.as_ref().map(|h| format!(":{h}")).unwrap_or_default()));
        // P1: structural validity of every reachable state
        if !router::STATES.contains(&c.state.as_str()) || (c.state == "HOLD") != c.hold.is_some() || c.hold.as_deref().map(|h| !router::is_hold_reason(h)).unwrap_or(false) {
            p1.add(|| format!("invalid reachable ctx {c:?} via {}", path_of(&parent, u)));
        }
        if let Some(h) = &c.hold {
            hold_reasons_seen.insert(h.clone());
        }
        let mut moved = false;
        for e in &evs {
            let n = apply(&c, e, &ap);
            edges += 1;
            let lab = label(e);
            // P1 totality: a successor always exists and is valid
            if !router::STATES.contains(&n.state.as_str()) || (n.state == "HOLD") != n.hold.is_some() || n.hold.as_deref().map(|h| !router::is_hold_reason(h)).unwrap_or(false) {
                p1.add(|| format!("{lab} from {c:?} -> invalid {n:?}"));
            }
            // P4 monotonicity
            if tier_idx(&n.tier) < tier_idx(&c.tier) || n.promos < c.promos || n.global_left > c.global_left || n.topups < c.topups || n.promos > 2 || (8 - n.global_left) > 8 || n.global_left < 0 {
                p4_edges.add(|| format!("{lab}: {} -> {}", key(&c), key(&n)));
            }
            // P3 hold stickiness / exit authority
            if c.state == "HOLD" && n.state != "HOLD" {
                let reason = c.hold.clone().unwrap_or_default();
                let genka = router::GENKA_CODES.contains(&reason.as_str());
                let ok_resume = reason == "AWAIT_HITL_IRREVERSIBLE" && n.state == "ACCEPTED" && (matches!(e, Ev::Resume(k) if *k == "approval_ok" || (*k == "bool_true" && c.to_sha256.is_none())) || (matches!(e, Ev::ResumeV(k) if *k == "approval_ok") && c.to_sha256.is_some()));
                let ok_topup = router::TOPUP_CLEARABLE.contains(&reason.as_str()) && genka && n.state == "DISPATCHED" && matches!(e, Ev::Topup(true)) && c.topups < router::TOPUP_MAX;
                if !(ok_resume || ok_topup) {
                    p3.add(|| format!("{lab}: {} -> {}", key(&c), key(&n)));
                }
                if router::MODE_CODES.contains(&reason.as_str()) {
                    p2.add(|| format!("mode hold {reason} escaped via {lab}"));
                }
                if ok_resume && c.to_sha256.is_none() {
                    unbound_bool_accepts += 1;
                }
                if matches!(e, Ev::ResumeV(_)) && c.to_sha256.is_none() {
                    verified_unbound_accepts += 1;
                }
            }
            // FV-01: the verified entry point may refine AWAIT_HITL_IRREVERSIBLE into MISSING_TRANSITION_HASH on an unbound context (HOLD stays HOLD, stricter reason)
            let refined = matches!(e, Ev::ResumeV(_)) && c.hold.as_deref() == Some("AWAIT_HITL_IRREVERSIBLE") && n.hold.as_deref() == Some("MISSING_TRANSITION_HASH") && c.to_sha256.is_none();
            if c.state == "HOLD" && n.state == "HOLD" && n.hold != c.hold && !refined {
                p3.add(|| format!("hold reason rewritten {lab}: {:?} -> {:?}", c.hold, n.hold));
            }
            // P5: irreversible work reaches ACCEPTED only through AWAIT_HITL via resume
            if n.state == "ACCEPTED" && c.state != "ACCEPTED" {
                *accepted_by.entry(format!("{}:{}", if c.irreversible { "irreversible" } else { "reversible" }, lab)).or_insert(0) += 1;
                if c.irreversible {
                    let via_await = c.state == "HOLD" && c.hold.as_deref() == Some("AWAIT_HITL_IRREVERSIBLE") && matches!(e, Ev::Resume(_) | Ev::ResumeV(_));
                    if !via_await {
                        p5_short.add(|| format!("irreversible ACCEPTED via {lab} from {}", key(&c)));
                    }
                }
            }
            if n.state == "ACCEPTED" && c.state != "ACCEPTED" && c.irreversible && c.to_sha256.is_some() && !matches!(e, Ev::Resume("approval_ok") | Ev::ResumeV("approval_ok")) {
                p5_short.add(|| format!("bound irreversible ACCEPTED without a matching approval: {lab}"));
            }
            let k = key(&n);
            let v = match ids.get(&k) {
                Some(v) => *v,
                None => {
                    ids.insert(k, nodes.len());
                    nodes.push(n.clone());
                    parent.push(Some((u, lab.clone())));
                    adj.push(Vec::new());
                    queue.push_back(nodes.len() - 1);
                    nodes.len() - 1
                }
            };
            if v == u {
                if !(c.state == "HOLD" || (c.state == "ACCEPTED" && false)) && !matches!(e, Ev::Topup(_) | Ev::Resume(_) | Ev::ResumeV(_) | Ev::Redispatch) {
                    p4_selfloop.add(|| format!("non-HOLD self loop {lab} at {}", key(&c)));
                }
            } else {
                moved = true;
                adj[u].push(v);
            }
        }
        if !moved && c.state != "HOLD" {
            p6_sink.add(|| format!("sink {}", key(&c)));
        }
    }
    // P4: acyclicity of the reachable graph (iterative colouring) and longest path
    let n = nodes.len();
    let mut colour = vec![0u8; n];
    let mut depth = vec![0u64; n];
    let mut longest = 0u64;
    for s in 0..n {
        if colour[s] != 0 {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(s, 0)];
        colour[s] = 1;
        while let Some((u, i)) = stack.pop() {
            if i < adj[u].len() {
                stack.push((u, i + 1));
                let v = adj[u][i];
                if colour[v] == 1 {
                    p4_cycle.add(|| format!("cycle through {} and {}", key(&nodes[u]), key(&nodes[v])));
                } else if colour[v] == 0 {
                    colour[v] = 1;
                    stack.push((v, 0));
                }
            } else {
                colour[u] = 2;
                let d = adj[u].iter().map(|v| depth[*v] + 1).max().unwrap_or(0);
                depth[u] = d;
                longest = longest.max(d);
            }
        }
    }
    let mut unreachable: Vec<&str> = router::all_hold_reasons().into_iter().filter(|r| !hold_reasons_seen.contains(*r)).collect();
    unreachable.sort();
    let reach_abs: Vec<String> = abstract_seen.iter().map(|s| j(s)).collect();
    let acc: Vec<String> = accepted_by.iter().map(|(k, v)| format!("{}:{v}", j(k))).collect();
    println!("{{");
    println!("  \"reachable_states\": {n},");
    println!("  \"edges_explored\": {edges},");
    println!("  \"events_per_state\": {},", evs.len());
    println!("  \"longest_path_edges\": {longest},");
    println!("  \"abstract_states_reached\": [{}],", reach_abs.join(","));
    println!("  \"hold_reasons_reached\": {},", hold_reasons_seen.len());
    println!("  \"hold_reasons_unreached\": [{}],", unreachable.iter().map(|s| j(s)).collect::<Vec<_>>().join(","));
    println!("  \"accepted_edges\": {{{}}},", acc.join(","));
    println!("  \"unbound_bool_accepts\": {unbound_bool_accepts},");
    println!("  \"verified_entry_unbound_accepts\": {verified_unbound_accepts},");
    println!("  \"P1_totality_closed_vocab\": {},", p1.json());
    println!("  \"P2_router_mode_holds_absorbing\": {},", p2.json());
    println!("  \"P3_hold_stickiness_and_exit_authority\": {},", p3.json());
    println!("  \"P4_monotone_edges\": {},", p4_edges.json());
    println!("  \"P4_cycles\": {},", p4_cycle.json());
    println!("  \"P4_nonhold_self_loops\": {},", p4_selfloop.json());
    println!("  \"P5_irreversible_short_circuit\": {},", p5_short.json());
    println!("  \"P6_nonterminal_sinks\": {}", p6_sink.json());
    println!("}}");
}
