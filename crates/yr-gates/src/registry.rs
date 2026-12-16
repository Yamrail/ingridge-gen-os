//! Rule registry: every rule id -> module, function, status, entry point; plus verdict rendering.

use crate::box_sandbox;
use crate::gate::{Out, Rule};
use crate::json::Json;
use crate::math_bounds;
use crate::safety_dag;
use crate::syntax_sets;
use crate::verdict::Verdict;
use std::collections::BTreeMap;

/// All registered rules, sorted by id (deterministic order).
pub fn all() -> Vec<Rule> {
    let mut v: Vec<Rule> = Vec::new();
    v.extend_from_slice(math_bounds::RULES);
    v.extend_from_slice(safety_dag::RULES);
    v.extend_from_slice(box_sandbox::RULES);
    v.extend_from_slice(syntax_sets::RULES);
    v.sort_by(|a, b| a.id.cmp(b.id));
    v
}

pub fn find(id: &str) -> Option<Rule> {
    all().into_iter().find(|r| r.id == id)
}

pub const fn status_name(exit: u8) -> &'static str {
    match exit {
        0 => "PASS",
        10 => "ADVISORY",
        11 => "FAIL_CLOSED_RULE",
        12 => "FAIL_CLOSED_MALFORMED",
        _ => "FAIL_CLOSED_SCOPE_OR_SANDBOX",
    }
}

/// Reason code as emitted: `<CODE>:<RULE_ID>`; sandbox-module exit 13 is `FAIL_CLOSED_SANDBOX_BREACH:<ID>`.
pub fn reason(rule: &Rule, v: &Verdict) -> String {
    if v.is_pass() {
        return "PASS".to_string();
    }
    if v.exit == 13 && rule.module == "box_sandbox" {
        return format!("{}:{}", box_sandbox::BREACH, rule.id);
    }
    format!("{}:{}", v.code, rule.id)
}

fn esc(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .map(|c| if c == '"' || c == '\\' { '_' } else { c })
        .collect()
}

/// Single-line deterministic JSON verdict. Only static strings and numbers are emitted.
pub fn render(rule_id: &str, exit: u8, reason: &str, detail: Option<&str>, delta: Option<f64>) -> String {
    let mut s = format!(
        "{{\"status\":\"{}\",\"exit_code\":{},\"reason_code\":\"{}\",\"rule_id\":\"{}\"",
        status_name(exit),
        exit,
        esc(reason),
        esc(rule_id)
    );
    if let Some(d) = detail {
        s.push_str(&format!(",\"detail\":\"{}\"", esc(d)));
    }
    if let Some(x) = delta.filter(|v| v.is_finite()) {
        s.push_str(&format!(",\"delta\":{x}"));
    }
    s.push('}');
    s
}

pub fn run(rule: &Rule, payload: &Json) -> Out {
    (rule.f)(payload)
}

/// Run one rule and render its line. Returns (exit, line).
pub fn run_rendered(rule: &Rule, payload: &Json) -> (u8, String) {
    let o = run(rule, payload);
    let line = render(rule.id, o.v.exit, &reason(rule, &o.v), (!o.v.is_pass()).then_some(o.v.code), o.delta);
    (o.v.exit, line)
}

fn priority(exit: u8) -> u8 {
    crate::math_bounds::exit_priority(i64::from(exit)).unwrap_or(4)
}

/// `--gate ALL`: payload is an object mapping every rule id to its payload. A missing payload or
/// an unknown rule id fails closed (11). The merged exit is the monotonic worst (13>11>10>12>0).
pub fn run_all(payload: &Json) -> (u8, String) {
    let Json::Obj(m) = payload else {
        return (12, render("ALL", 12, "NOT_AN_OBJECT:ALL", None, None));
    };
    let rules = all();
    let known: BTreeMap<&str, &Rule> = rules.iter().map(|r| (r.id, r)).collect();
    let mut worst: (u8, String) = (0, "PASS".to_string());
    let mut failed = 0usize;
    let mut consider = |exit: u8, reason: String| {
        if exit != 0 {
            failed += 1;
        }
        if priority(exit) > priority(worst.0) || (worst.0 == 0 && exit != 0) {
            worst = (exit, reason);
        }
    };
    if m.keys().any(|k| !known.contains_key(k.as_str())) {
        consider(11, "UNKNOWN_RULE_ID:ALL".to_string());
    }
    for r in &rules {
        match m.get(r.id) {
            None => consider(11, format!("MISSING_RULE_INPUT:{}", r.id)),
            Some(p) => {
                let o = run(r, p);
                consider(o.v.exit, reason(r, &o.v));
            }
        }
    }
    let line = render("ALL", worst.0, &worst.1, None, None);
    let line = format!("{},\"checked\":{},\"failed\":{}}}", line.trim_end_matches('}'), rules.len(), failed);
    (worst.0, line)
}
