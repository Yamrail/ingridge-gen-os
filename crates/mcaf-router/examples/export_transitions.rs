//! Deterministic export of the router's total transition table (and the mode trigger table) as YAML, for SIEVE state-space hole probing.
//! `cargo run --example export_transitions --manifest-path mcaf-router/Cargo.toml > docs/mcaf/MCAF_TRANSITION_EXPORT_FOR_SIEVE.yaml`
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]
use mcaf_router::hitl::{self, Approval, Verifier};
use mcaf_router::mode::{self, Authorized, Mode};
use mcaf_router::router::{self, Approver, Ctx};
use mcaf_router::value::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

struct Class {
    name: &'static str,
    build: fn(&str, &str) -> Option<Ctx>,
}

fn base(tier: &str, state: &str) -> Option<Ctx> {
    let mut c = router::new_ctx(tier, false, None, None, None, None)?;
    c.state = state.to_string();
    Some(c)
}

fn classes() -> Vec<Class> {
    vec![
        Class { name: "fresh", build: base },
        Class {
            name: "streak1_same_fp",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.streak = 1;
                c.tier_left -= 1;
                c.global_left -= 1;
                c.last_key = Some(("BUILD_FAILED".into(), Some("fp-a".into())));
                Some(c)
            },
        },
        Class {
            name: "tier_budget_last",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.tier_left = 1;
                Some(c)
            },
        },
        Class {
            name: "tier_budget_zero",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.tier_left = 0;
                Some(c)
            },
        },
        Class {
            name: "global_budget_zero",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.global_left = 0;
                Some(c)
            },
        },
        Class {
            name: "promotions_exhausted",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.promos = 2;
                Some(c)
            },
        },
        Class {
            name: "next_breaker_open",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.breakers.insert("T3".into(), "open".into());
                c.breakers.insert("T4".into(), "open".into());
                Some(c)
            },
        },
        Class {
            name: "irreversible",
            build: |t, s| {
                let mut c = base(t, s)?;
                c.irreversible = true;
                Some(c)
            },
        },
    ]
}

fn show(c: &Ctx) -> String {
    match &c.hold {
        Some(h) => format!("HOLD:{h}"),
        None => format!("{}@{}", c.state, c.tier),
    }
}


const D: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn keys() -> BTreeMap<String, Vec<u8>> {
    [("alice", "alice-key-0123456789"), ("bob", "bob-key-0123456789abc")].iter().map(|(k, v)| (k.to_string(), v.as_bytes().to_vec())).collect()
}

fn approval(seq: i128, to: &str, irrev: bool) -> Option<Approval> {
    let clock = Rc::new(Cell::new(1000i64));
    let c = Rc::clone(&clock);
    let mut v = Verifier::new(keys(), Box::new(move || c.get()), 30, hitl::DEFAULT_TEST_HOST_SECRET).ok()?;
    let b = vec!["T-1".to_string(), seq.to_string(), to.to_string()];
    let tok = |k: &str, sc: &str| hitl::mint(&keys(), k, sc, 1000, 1600, &b).map(Value::Str);
    let (t, q, h) = (Value::str("T-1"), Value::Int(seq), Value::str(to));
    if irrev {
        v.approve_two_person(&tok("alice", "IRREVERSIBLE_OPERATION")?, &Value::str("alice"), &tok("bob", "IRREVERSIBLE_OPERATION")?, &Value::str("bob"), &t, &q, &h)
    } else {
        v.approve_case(&tok("alice", "CASE_DECISION")?, &t, &q, &h)
    }
}

fn pk(changes: &[(&str, Value)]) -> Vec<(String, Value)> {
    let f = |k: &str, v: Value| (k.to_string(), v);
    let mut p = vec![
        f("classifier_error", Value::Bool(false)), f("incident_flag", Value::Bool(false)), f("hazard", Value::str("H0")), f("irreversible", Value::Bool(false)),
        f("external_side_effect", Value::Bool(false)), f("scope_items", Value::Int(1)), f("egress", Value::Bool(false)), f("external_mutation", Value::Bool(false)),
        f("intent", Value::str("READ")), f("target_authority", Value::str("SCRATCH")), f("hyp_count", Value::Int(1)), f("clarify_rounds", Value::Int(0)),
        f("genka_hold", Value::Bool(false)), f("unmapped_field", Value::Bool(false)), f("fetch", Value::Null), f("delete", Value::Null),
    ];
    for (k, v) in changes {
        for e in p.iter_mut() {
            if e.0 == *k {
                e.1 = v.clone();
            }
        }
    }
    p
}

fn resume_and_topup_sections() {
    let kinds = ["bool_true", "bool_false", "other", "approval_ok", "approval_wrong_seq", "approval_wrong_to", "approval_case_scope"];
    let ok = approval(1, D, true);
    let wseq = approval(2, D, true);
    let wto = approval(1, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", true);
    let case = approval(1, D, false);
    println!("resume:");
    for bound in [false, true] {
        for reason in router::all_hold_reasons() {
            let Some(mut c) = router::new_ctx("T3", true, None, if bound { Some("T-1".into()) } else { None }, if bound { Some(1) } else { None }, if bound { Some(D.into()) } else { None }) else { continue };
            c.state = "HOLD".into();
            c.hold = Some(reason.to_string());
            let mut cells = Vec::new();
            for k in kinds {
                let o = match k {
                    "bool_true" => router::resume(&c, &Approver::Bool(true)),
                    "bool_false" => router::resume(&c, &Approver::Bool(false)),
                    "other" => router::resume(&c, &Approver::Other),
                    "approval_ok" => ok.as_ref().map(|a| router::resume(&c, &Approver::Approval(a))).unwrap_or_else(|| c.clone()),
                    "approval_wrong_seq" => wseq.as_ref().map(|a| router::resume(&c, &Approver::Approval(a))).unwrap_or_else(|| c.clone()),
                    "approval_wrong_to" => wto.as_ref().map(|a| router::resume(&c, &Approver::Approval(a))).unwrap_or_else(|| c.clone()),
                    _ => case.as_ref().map(|a| router::resume(&c, &Approver::Approval(a))).unwrap_or_else(|| c.clone()),
                };
                cells.push(format!("{k}: {}", show(&o)));
            }
            println!("  - {{bound: {bound}, hold: {reason}}}: {{{}}}", cells.join(", "));
        }
    }
    println!("topup:");
    for reason in router::all_hold_reasons() {
        for topups in [0, router::TOPUP_MAX] {
            let Some(mut c) = router::new_ctx("T3", false, None, None, None, None) else { continue };
            c.state = "HOLD".into();
            c.hold = Some(reason.to_string());
            c.topups = topups;
            println!("  - {{hold: {reason}, topups: {topups}}}: {{precheck_true: {}, precheck_false: {}}}", show(&router::topup_clear(&c, true)), show(&router::topup_clear(&c, false)));
        }
    }
}

fn mode_exit_section() {
    let probes: Vec<(&str, Vec<(String, Value)>)> = vec![
        ("T9", pk(&[("classifier_error", Value::Bool(true))])),
        ("T10", pk(&[("incident_flag", Value::Bool(true))])),
        ("T1", pk(&[("hazard", Value::str("H3"))])),
        ("T2", pk(&[("irreversible", Value::Bool(true)), ("external_side_effect", Value::Bool(true))])),
        ("T3", pk(&[("irreversible", Value::Bool(true)), ("scope_items", Value::Int(11))])),
        ("T4", pk(&[("egress", Value::Bool(true))])),
        ("T4F", pk(&[("fetch", Value::Map(vec![("method".into(), Value::str("GET")), ("has_body".into(), Value::Bool(false)), ("has_credentials".into(), Value::Bool(false)), ("host_allowlisted".into(), Value::Bool(true)), ("path_pattern_ok".into(), Value::Bool(true)), ("caps_ok".into(), Value::Bool(false)), ("redirects_in_allowlist".into(), Value::Bool(true)), ("quarantine_ok".into(), Value::Bool(true))]))])),
        ("T11", pk(&[("intent", Value::str("DELETE"))])),
        ("T5", pk(&[("intent", Value::str("WRITE")), ("target_authority", Value::str("SHARED_REPO"))])),
        ("T12", pk(&[("intent", Value::str("WRITE")), ("hyp_count", Value::Int(0))])),
        ("T6", pk(&[("genka_hold", Value::Bool(true))])),
        ("T8", pk(&[("unmapped_field", Value::Bool(true))])),
        ("T7", pk(&[("intent", Value::str("WRITE")), ("hyp_count", Value::Int(5))])),
    ];
    let exits = ["NEW_TASK", "SIGNOFF_IRREV", "SIGNOFF_CASE", "HOST_TOPUP", "COLLAPSE_SELECT", "BOGUS"];
    let mut args: Vec<&str> = mode::ORDER.to_vec();
    args.push("T99");
    let (t, q) = (Value::str("T-1"), Value::Int(1));
    let a_irrev = approval(1, D, true);
    let a_case = approval(1, D, false);
    println!("mode_exits:   # for each trigger, every (grant trigger, exit kind, authorisation) that is ACCEPTED, and what the same packet yields afterwards");
    for (trig, packet) in &probes {
        let mut m = Mode::new();
        let first = m.evaluate(packet, &t, &q);
        let active = m.active_trigger().unwrap_or("none").to_string();
        let mut accepted: Vec<String> = Vec::new();
        for arg in &args {
            for kind in exits {
                for auth in ["true", "false", "other", "approval_irrev", "approval_case"] {
                    for bind in [false, true] {
                        let mut m = Mode::new();
                        m.evaluate(packet, &t, &q);
                        let authz = match auth {
                            "true" => Authorized::Bool(true),
                            "false" => Authorized::Bool(false),
                            "other" => Authorized::Other,
                            "approval_irrev" => match &a_irrev {
                                Some(a) => Authorized::Approval(a),
                                None => Authorized::Other,
                            },
                            _ => match &a_case {
                                Some(a) => Authorized::Approval(a),
                                None => Authorized::Other,
                            },
                        };
                        let to = Value::str(D);
                        let granted = m.grant_exit(&Value::str(arg), &Value::str(kind), &authz, &t, &q, packet, if bind { Some(&to) } else { None });
                        if granted {
                            let after = m.evaluate(packet, &t, &q);
                            accepted.push(format!("{arg}/{kind}/{auth}/bound={bind}->{}", after.split(' ').take(1).collect::<String>() + if after == "ACCOMPANY" { "" } else { " (still REFUSE)" }));
                        }
                    }
                }
            }
        }
        println!("  {trig}: {{active: {active}, first_line: \"{first}\", no_exit: {}, accepted_grants: {}}}", mode::NO_EXIT.contains(trig), if accepted.is_empty() { "[]".to_string() } else { format!("[{}]", accepted.join(", ")) });
    }
}

fn main() {
    let mut codes: Vec<Option<&str>> = router::all_codes().into_iter().map(Some).collect();
    codes.push(None);
    codes.push(Some("<UNREGISTERED>"));
    println!("# MCAF router total transition table, generated by mcaf-router/examples/export_transitions.rs. Deterministic: no clock, no randomness.");
    println!("# cell = next state (STATE@tier) or HOLD:<reason>. fp 'same' repeats the streak fingerprint, 'new' differs. Use for state-space hole probing.");
    println!("version: 2");
    println!("states: [{}]", router::STATES.join(", "));
    println!("tiers: [{}]", router::TIERS.join(", "));
    println!("registered_codes: {}", router::all_codes().len());
    println!("transitions:");
    let mut cells = 0usize;
    let mut distinct: BTreeMap<String, usize> = BTreeMap::new();
    let hold_classes: Vec<(String, Ctx)> = router::TIERS
        .iter()
        .flat_map(|t| {
            router::all_hold_reasons().into_iter().filter_map(move |r| {
                let mut c = base(t, "HOLD")?;
                c.hold = Some(r.to_string());
                Some((format!("hold:{r}"), c))
            })
        })
        .collect();
    let mut work: Vec<(String, String, String, Ctx)> = Vec::new();
    for st in router::STATES {
        for tier in router::TIERS {
            if st == "HOLD" {
                continue;
            }
            for cl in classes() {
                if let Some(c) = (cl.build)(tier, st) {
                    work.push((st.to_string(), tier.to_string(), cl.name.to_string(), c));
                }
            }
        }
    }
    for (name, c) in &hold_classes {
        work.push(("HOLD".to_string(), c.tier.clone(), name.clone(), c.clone()));
    }
    for (st, tier, clname, c) in work {
        {
            {
                println!("  - {{state: {st}, tier: {tier}, class: {clname}}}:");
                for code in &codes {
                    let label = code.unwrap_or("<None>");
                    let fps: [(&str, Option<&str>); 2] = [("same", Some("fp-a")), ("new", Some("fp-b"))];
                    let kinds: Vec<Option<&str>> = if *code == Some("PROVIDER_ERROR") { vec![None, Some("402"), Some("429"), Some("413"), Some("400"), Some("unknown")] } else { vec![None] };
                    for kind in kinds {
                        for (fpn, fp) in fps {
                            let o = router::step(&c, *code, fp, true, kind, true);
                            let key = match kind {
                                Some(k) => format!("{label}/{k}/{fpn}"),
                                None => format!("{label}/{fpn}"),
                            };
                            let v = show(&o);
                            *distinct.entry(v.clone()).or_insert(0) += 1;
                            println!("      {key}: {v}");
                            cells += 1;
                        }
                    }
                }
            }
        }
    }
    resume_and_topup_sections();
    mode_exit_section();
    println!("mode_triggers:");
    for t in mode::ORDER {
        if let Some((code, status, exit)) = mode::trigger_row(t) {
            println!("  {t}: {{code: {code}, status: {status}, exit: {exit}, no_exit: {}}}", mode::NO_EXIT.contains(&t));
        }
    }
    println!("summary:");
    println!("  cells: {cells}");
    println!("  distinct_outcomes: {}", distinct.len());
}
