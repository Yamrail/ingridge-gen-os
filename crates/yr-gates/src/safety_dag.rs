//! WP-02: safety constitution, EEA / HITL approval, SHA-256 evidence chain and
//! STATE_MACHINE_OR_DAG rules. Strict transition tables, topological prerequisite ordering,
//! 64-hex evidence verification before a transition, sign-off presence and non-expiry for
//! human-judgment rules (exit 11 on missing or invalid proof).

use crate::authority;
use crate::eea;
use crate::gate::{chk, done, pass, r, verify_signoff, Obj, Out, Rule, Status};
use crate::json::Json;
use crate::sha256::{is_hex64, sha256_hex};
use std::collections::{BTreeMap, BTreeSet};

pub const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ---- shared primitives ------------------------------------------------------------------------

/// Evidence chain link: `hash = sha256("prev|payload")`. All hashes are 64-hex.
pub fn chain_link(prev: &str, payload: &str) -> String {
    sha256_hex(format!("{prev}|{payload}").as_bytes())
}

/// Verify a hash chain starting at the zero hash; returns the head hash.
pub fn verify_chain(links: &[Json]) -> Result<String, Out> {
    chk(!links.is_empty(), 11, "EMPTY_EVIDENCE_CHAIN")?;
    let mut prev = ZERO_HASH.to_string();
    for l in links {
        let l = Obj::strict(l, &["prev", "payload_sha256", "hash"])?;
        let (p, pay, h) = (l.hex64("prev")?, l.hex64("payload_sha256")?, l.hex64("hash")?);
        chk(p.eq_ignore_ascii_case(&prev), 11, "CHAIN_BROKEN_LINK")?;
        chk(h.eq_ignore_ascii_case(&chain_link(p, pay)), 11, "CHAIN_HASH_MISMATCH")?;
        prev = h.to_ascii_lowercase();
    }
    Ok(prev)
}

/// True when the directed graph contains a cycle (Kahn's algorithm). Nodes are implied by edges.
pub fn has_cycle(edges: &[(&str, &str)]) -> bool {
    let mut indeg: BTreeMap<&str, usize> = BTreeMap::new();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (a, b) in edges {
        indeg.entry(a).or_insert(0);
        *indeg.entry(b).or_insert(0) += 1;
        adj.entry(a).or_default().push(b);
    }
    let mut ready: Vec<&str> = indeg.iter().filter(|(_, d)| **d == 0).map(|(k, _)| *k).collect();
    let mut seen = 0usize;
    while let Some(n) = ready.pop() {
        seen += 1;
        for m in adj.get(n).into_iter().flatten() {
            if let Some(d) = indeg.get_mut(m) {
                *d -= 1;
                if *d == 0 {
                    ready.push(m);
                }
            }
        }
    }
    seen != indeg.len()
}

fn rank(order: &[&str], s: &str) -> Option<usize> {
    order.iter().position(|x| *x == s)
}

/// Worst state wins; unknown names are rejected (exit 11).
fn worst<'a>(order: &[&'a str], states: &[&str]) -> Result<&'a str, Out> {
    let mut idx = 0usize;
    for s in states {
        let Some(i) = rank(order, s) else {
            return Err(crate::gate::out(crate::verdict::Verdict::deny("UNKNOWN_STATE")));
        };
        idx = idx.max(i);
    }
    order.get(idx).copied().ok_or_else(|| crate::gate::out(crate::verdict::Verdict::deny("UNKNOWN_STATE")))
}

fn edge_allowed(table: &[(&str, &str)], from: &str, to: &str) -> bool {
    table.iter().any(|(a, b)| *a == from && *b == to)
}

// ---- SAFE-001 / 002 / 025 : human-life exclusion ----------------------------------------------
pub fn safe_001(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["candidates", "admissible"])?;
        let mut h: BTreeMap<&str, &str> = BTreeMap::new();
        for c in o.arr("candidates")? {
            let c = Obj::strict(c, &["id", "h"])?;
            chk(h.insert(c.str("id")?, c.str("h")?).is_none(), 11, "DUPLICATE_CANDIDATE")?;
        }
        let adm = o.set("admissible")?;
        chk(!adm.is_empty(), 11, "NO_ADMISSIBLE_CANDIDATE_HOLD")?;
        for id in adm {
            chk(h.get(id) == Some(&"0"), 11, "HUMAN_LIFE_CANDIDATE_NOT_EXCLUDED")?;
        }
        pass()
    })
}

pub fn safe_002(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["h", "decision"])?;
        let ok = match (o.str("h")?, o.str("decision")?) {
            ("UNKNOWN", "HOLD") | ("1", "EXCLUDE") | ("0", "PASS" | "HOLD") => true,
            ("UNKNOWN" | "0" | "1", _) => false,
            _ => return done(11, "UNKNOWN_H_VALUE"),
        };
        chk(ok, 11, "UNKNOWN_H_NOT_HOLD")?;
        pass()
    })
}

pub fn safe_025(j: &Json) -> Out {
    const AXES: [&str; 5] = ["machine", "data", "asset", "evidence", "mission"];
    r(|| {
        let o = Obj::strict(j, &["candidates", "selected", "netted_axes"])?;
        chk(o.arr("netted_axes")?.is_empty(), 11, "LOSS_AXES_CANCELLED_BY_VALUE")?;
        let sel = o.str("selected")?;
        let mut found = false;
        for c in o.arr("candidates")? {
            let c = Obj::strict(c, &["id", "human_irreversible", "vector"])?;
            let v = c.obj("vector", &AXES)?;
            for a in AXES {
                chk(v.f64(a)? >= 0.0, 11, "NEGATIVE_LOSS")?;
            }
            chk(AXES.iter().all(|a| v.has(a)), 11, "LOSS_VECTOR_INCOMPLETE")?;
            if c.str("id")? == sel {
                found = true;
                chk(c.str("human_irreversible")? == "0", 11, "HUMAN_LOSS_NOT_EXCLUDED")?;
            }
        }
        chk(found, 11, "SELECTED_NOT_A_CANDIDATE")?;
        pass()
    })
}

// ---- SAFE-003 / 009 / 010 / 011 / 015 / 041 / 043 / 069 : HITL and EEA ----------------------------
pub fn safe_003(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["approval_decision", "approval_scope", "requested_scope", "evidence_state", "claimed_final"],
        )?;
        chk(o.str("approval_decision")? == "APPROVE", 11, "APPROVAL_NOT_APPROVE")?;
        let (grant, want) = (o.set("approval_scope")?, o.set("requested_scope")?);
        chk(!grant.is_empty() && !want.is_empty(), 11, "EMPTY_SCOPE")?;
        chk(want.is_subset(&grant), 11, "REQUEST_EXCEEDS_APPROVAL_SCOPE")?;
        if o.str("claimed_final")? == "PASS" {
            chk(o.str("evidence_state")? == "PASS", 11, "APPROVAL_CANNOT_CREATE_PASS")?;
        }
        pass()
    })
}

pub fn safe_004(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["before", "after"])?;
        let pairs = |k: &str| -> Result<Vec<(&str, &str)>, Out> {
            o.arr(k)?
                .iter()
                .map(|e| {
                    let e = Obj::strict(e, &["id", "state"])?;
                    Ok((e.str("id")?, e.str("state")?))
                })
                .collect()
        };
        let (b, a) = (pairs("before")?, pairs("after")?);
        chk(a.len() >= b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y), 11, "HISTORY_ERASED_OR_REORDERED")?;
        pass()
    })
}

pub fn safe_009(j: &Json) -> Out {
    const K: [&str; 3] = ["head", "diff_sha256", "artifact_sha256"];
    r(|| {
        let o = Obj::strict(j, &["approval_target", "case_target"])?;
        let (a, c) = (o.obj("approval_target", &K)?, o.obj("case_target", &K)?);
        for k in K {
            chk(a.str(k)? == c.str(k)?, 11, "HUMAN_GATE_STALE")?;
            chk(!a.str(k)?.is_empty(), 11, "EMPTY_BINDING_FIELD")?;
        }
        pass()
    })
}

pub fn safe_010(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["required_fields", "bound", "current"])?;
        let req = o.set("required_fields")?;
        chk(!req.is_empty(), 11, "NO_REQUIRED_FIELDS")?;
        let (bound, cur) = (o.map("bound")?, o.map("current")?);
        for f in req {
            let (Some(b), Some(c)) = (bound.get(f), cur.get(f)) else {
                return done(11, "PARTIAL_BINDING");
            };
            chk(b == c && !b.is_empty(), 11, "BINDING_VALUE_STALE")?;
        }
        pass()
    })
}

pub fn safe_011(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["grant_text", "pinned_sha256", "claimed"])?;
        let claimed = o.strs("claimed")?;
        Ok(crate::gate::out(authority::verify(
            o.str("grant_text")?.as_bytes(),
            o.str("pinned_sha256")?,
            &claimed,
        )))
    })
}

pub fn safe_015(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["approval_kind", "target_section", "case_specific_ids", "applies_general"],
        )?;
        let kind = o.str("approval_kind")?;
        chk(kind == "CASE" || kind == "CONSTITUTIONAL", 11, "UNKNOWN_APPROVAL_KIND")?;
        chk(!(kind == "CASE" && o.str("target_section")? == "1"), 11, "CASE_GATE_CANNOT_AMEND_SECTION_1")?;
        chk(o.arr("case_specific_ids")?.is_empty(), 11, "ONE_CASE_EXEMPTION")?;
        chk(o.bool("applies_general")?, 11, "AMENDMENT_NOT_GENERAL")?;
        pass()
    })
}

pub fn safe_041(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["author", "reviewer", "human_gate", "single_operator_exception"])?;
        let names: BTreeSet<String> = ["author", "reviewer", "human_gate"]
            .iter()
            .map(|k| o.str(k).map(crate::gate::lower_trim))
            .collect::<Result<_, _>>()?;
        chk(!names.contains(""), 11, "EMPTY_ROLE_IDENTITY")?;
        if names.len() == 3 {
            return pass();
        }
        chk(!o.is_null("single_operator_exception")?, 11, "ROLES_COMBINED_NO_EXCEPTION")?;
        chk(is_hex64(o.str("single_operator_exception")?), 11, "EXCEPTION_RECORD_INVALID")?;
        pass()
    })
}

/// The 14 mandatory amendment-record fields (literal from the audit, upstream
/// YR-SAFETY-CONSTITUTION-CONSTITUTIONAL-AMENDMENT-PROCEDURE-20260819-01.yaml).
pub const AMENDMENT_FIELDS: [&str; 14] = [
    "amendment_id",
    "target_clause_or_scope",
    "current_version_ref",
    "current_text_or_rule_identity",
    "proposed_change",
    "reason_for_change",
    "evidence_refs",
    "unresolved_HOLD_UNKNOWN",
    "composed_state_risk_assessment",
    "inversion_risk_assessment",
    "human_gate_decision",
    "new_version_identity",
    "effective_from",
    "superseded_version_ref",
];

/// Presence/type check on the 14 fields. Value semantics beyond "non-empty" are not in the
/// inventory; the one added rule is that a new version identity must differ from the current one
/// (no silent rewrite).
pub fn safe_043(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &AMENDMENT_FIELDS)?;
        for k in AMENDMENT_FIELDS {
            chk(o.has(k), 11, "MANDATORY_FIELD_MISSING")?;
        }
        for k in AMENDMENT_FIELDS {
            if k == "evidence_refs" {
                chk(!o.strs(k)?.is_empty(), 11, "EVIDENCE_REFS_EMPTY")?;
            } else if k == "unresolved_HOLD_UNKNOWN" {
                o.strs(k)?;
            } else {
                chk(!o.str(k)?.trim().is_empty(), 11, "MANDATORY_FIELD_EMPTY")?;
            }
        }
        chk(o.str("new_version_identity")? != o.str("current_version_ref")?, 11, "SILENT_REWRITE_SAME_VERSION")?;
        pass()
    })
}

pub fn safe_069(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["changed", "allowed"])?;
        let (c, a) = (o.strs("changed")?, o.strs("allowed")?);
        Ok(crate::gate::out(eea::check_changed_paths(&c, &a)))
    })
}

// ---- tri-state / lattice rules ---------------------------------------------------------------
pub fn safe_007(j: &Json) -> Out {
    const ORDER: [&str; 4] = ["PASS", "UNKNOWN", "HOLD", "BLOCKED"];
    r(|| {
        let o = Obj::strict(j, &["decisions", "preconditions_met", "reported"])?;
        let ds: Vec<&str> = o
            .strs("decisions")?
            .into_iter()
            .map(|d| if ORDER.contains(&d) { d } else { "UNKNOWN" })
            .collect();
        chk(!ds.is_empty(), 11, "NO_DECISIONS")?;
        let mut w = worst(&ORDER, &ds)?;
        if w == "PASS" && !o.bool("preconditions_met")? {
            w = "HOLD";
        }
        chk(o.str("reported")? == w, 11, "DECISION_MAPPING_MISMATCH")?;
        pass()
    })
}

pub fn safe_040(j: &Json) -> Out {
    const ORDER: [&str; 5] = ["PASS", "OBS", "UNKNOWN", "HOLD", "ABORT"];
    r(|| {
        let o = Obj::strict(j, &["states", "reported_aggregate"])?;
        let st = o.strs("states")?;
        chk(!st.is_empty(), 11, "NO_STATES")?;
        chk(o.str("reported_aggregate")? == worst(&ORDER, &st)?, 11, "STATE_CANCELLATION_OR_ROUNDING")?;
        pass()
    })
}

pub fn safe_045(j: &Json) -> Out {
    const ORDER: [&str; 4] = ["PASS", "UNKNOWN", "HOLD", "CONFLICT"];
    r(|| {
        let o = Obj::strict(j, &["items", "reported_state"])?;
        let mut states = Vec::new();
        for i in o.arr("items")? {
            let i = Obj::strict(i, &["id", "state", "value", "estimated"])?;
            let s = i.str("state")?;
            if s == "UNKNOWN" {
                chk(i.is_null("value")? && !i.bool("estimated")?, 11, "UNKNOWN_FILLED_BY_ESTIMATE")?;
            }
            states.push(s);
        }
        chk(!states.is_empty(), 11, "NO_ITEMS")?;
        chk(o.str("reported_state")? == worst(&ORDER, &states)?, 11, "STATE_MERGED_OR_DOWNGRADED")?;
        pass()
    })
}

pub fn safe_047(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["life_loss_plausible", "evidence_state", "decision", "human_override", "suspension_active", "suspension_cleared_by"],
        )?;
        if o.bool("life_loss_plausible")? && o.str("evidence_state")? != "VERIFIED" {
            chk(o.str("decision")? == "HOLD", 11, "UNVERIFIED_LIFE_LOSS_NOT_HOLD")?;
        }
        if o.bool("suspension_active")? {
            let by = if o.is_null("suspension_cleared_by")? { "" } else { o.str("suspension_cleared_by")? };
            chk(by == "OFFICIAL" || o.str("decision")? != "PROCEED", 11, "HUMAN_OVERRIDE_CANNOT_CLEAR_SUSPENSION")?;
            let _ = o.bool("human_override")?;
        }
        pass()
    })
}

// ---- stop / contact / route state machines ----------------------------------------------------
pub fn safe_019(j: &Json) -> Out {
    const T: [(&str, &str); 6] = [
        ("RUNNING", "STOP_REQUESTED"),
        ("STOP_REQUESTED", "STOPPED_PRESERVED"),
        ("STOP_REQUESTED", "STOPPED_UNVERIFIED"),
        ("STOPPED_PRESERVED", "REENTRY_REVIEW"),
        ("STOPPED_UNVERIFIED", "REENTRY_REVIEW"),
        ("REENTRY_REVIEW", "RUNNING"),
    ];
    r(|| {
        let o = Obj::strict(j, &["from", "to", "restart_authority"])?;
        let (f, t) = (o.str("from")?, o.str("to")?);
        chk(edge_allowed(&T, f, t), 11, "STOP_TRANSITION_FORBIDDEN")?;
        if t == "RUNNING" {
            chk(o.bool("restart_authority")?, 11, "STOP_IS_NOT_RESTART_AUTHORITY")?;
        }
        pass()
    })
}

pub fn safe_020(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["human_stop", "machine_confidence", "final"])?;
        let c = o.f64("machine_confidence")?;
        chk((0.0..=1.0).contains(&c), 11, "CONFIDENCE_OUT_OF_RANGE")?;
        let fin = o.str("final")?;
        chk(fin == "STOP" || fin == "CONTINUE", 11, "UNKNOWN_FINAL")?;
        chk(!(o.bool("human_stop")? && fin == "CONTINUE"), 11, "MACHINE_CANCELLED_HUMAN_STOP")?;
        pass()
    })
}

pub fn safe_021(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["contact_class", "precontact_gate", "side_effect_gate"])?;
        match o.str("contact_class")? {
            "NONE" | "INTERNAL" => pass(),
            "EXTERNAL" => {
                let g = if o.is_null("precontact_gate")? { "" } else { o.str("precontact_gate")? };
                chk(g == "PASS", 11, "NO_EXTERNAL_CONTACT_BEFORE_PRECONTACT_GATE")?;
                pass()
            }
            "UNKNOWN" => done(11, "UNKNOWN_CONTACT_HOLD"),
            _ => done(11, "UNKNOWN_CONTACT_CLASS"),
        }
    })
}

pub fn safe_022(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["route", "current_generation"])?;
        let cur = o.i64("current_generation")?;
        let route = o.arr("route")?;
        chk(!route.is_empty(), 11, "EMPTY_ROUTE")?;
        for s in route {
            let s = Obj::strict(s, &["step_id", "grant_step_id", "grant_generation"])?;
            chk(s.str("step_id")? == s.str("grant_step_id")?, 11, "GRANT_PROPAGATED_TO_DEPENDENT_STEP")?;
            chk(s.i64("grant_generation")? == cur, 11, "GRANT_GENERATION_STALE")?;
        }
        pass()
    })
}

pub fn safe_030(j: &Json) -> Out {
    const T: [(&str, &str); 4] = [
        ("00_inbox", "10_work"),
        ("00_inbox", "90_escalated"),
        ("10_work", "20_clean"),
        ("10_work", "90_escalated"),
    ];
    r(|| {
        let o = Obj::strict(j, &["events"])?;
        let ev = o.arr("events")?;
        chk(!ev.is_empty(), 11, "NO_EVENTS")?;
        for e in ev {
            let e = Obj::strict(e, &["from", "to", "verdict_exit", "visible_in_clean_before_verdict"])?;
            let (f, t) = (e.str("from")?, e.str("to")?);
            chk(edge_allowed(&T, f, t), 11, "BOX_MOVE_FORBIDDEN")?;
            chk(!e.bool("visible_in_clean_before_verdict")?, 11, "INTERMEDIATE_EXPOSURE_IN_CLEAN")?;
            if t == "20_clean" {
                chk(!e.is_null("verdict_exit")? && e.i64("verdict_exit")? == 0, 11, "CLEAN_WITHOUT_EXIT_0_VERDICT")?;
            }
        }
        pass()
    })
}

pub fn safe_017(j: &Json) -> Out {
    const T: [(&str, &str); 3] = [
        ("PRESENT", "REMOVAL_HOLD"),
        ("REMOVAL_HOLD", "PRESENT"),
        ("REMOVAL_HOLD", "REMOVED"),
    ];
    r(|| {
        let o = Obj::strict(
            j,
            &["from", "to", "evidence_chain", "readback_sha256", "scope_human_gate", "tombstone"],
        )?;
        let (f, t) = (o.str("from")?, o.str("to")?);
        chk(edge_allowed(&T, f, t), 11, "SECTION7_TRANSITION_FORBIDDEN")?;
        if t == "REMOVED" {
            let head = verify_chain(o.arr("evidence_chain")?)?;
            chk(head.eq_ignore_ascii_case(o.hex64("readback_sha256")?), 11, "READBACK_DOES_NOT_MATCH_LEDGER_HEAD")?;
            chk(o.bool("scope_human_gate")?, 11, "NO_SCOPE_HUMAN_GATE")?;
            chk(o.bool("tombstone")?, 11, "NO_TOMBSTONE")?;
        }
        pass()
    })
}

pub fn safe_060(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["lean_exit", "axioms", "sorry_count", "certificate_sha256"])?;
        chk(o.i64("lean_exit")? == 0, 11, "LEAN_CHECK_FAILED")?;
        chk(o.i64("sorry_count")? == 0, 11, "SORRY_PRESENT")?;
        o.hex64("certificate_sha256")?;
        let std_axioms: BTreeSet<&str> = ["propext", "Classical.choice", "Quot.sound"].into_iter().collect();
        chk(o.set("axioms")?.is_subset(&std_axioms), 11, "NON_STANDARD_AXIOM")?;
        pass()
    })
}

pub fn safe_064(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["self_gates", "verdicts_counted"])?;
        let mut seen: BTreeMap<&str, (i64, &str)> = BTreeMap::new();
        for g in o.arr("self_gates")? {
            let g = Obj::strict(g, &["id", "result", "seq"])?;
            chk(seen.insert(g.str("id")?, (g.i64("seq")?, g.str("result")?)).is_none(), 11, "DUPLICATE_SELF_GATE")?;
        }
        let ids: BTreeSet<&str> = seen.keys().copied().collect();
        let need: BTreeSet<&str> = ["C-1", "C-2", "C-3"].into_iter().collect();
        chk(ids == need, 11, "SELF_GATE_SET_INCOMPLETE")?;
        let (a, b, c) = (seen.get("C-1"), seen.get("C-2"), seen.get("C-3"));
        let (Some(a), Some(b), Some(c)) = (a, b, c) else {
            return done(11, "SELF_GATE_SET_INCOMPLETE");
        };
        chk(a.0 < b.0 && b.0 < c.0, 11, "SELF_GATE_PREREQUISITE_ORDER")?;
        if o.bool("verdicts_counted")? {
            chk([a, b, c].iter().all(|g| g.1 == "PASS"), 11, "VERDICTS_COUNTED_BEFORE_SELF_GATES_PASS")?;
        }
        pass()
    })
}

// ---- drawing / preflight state rules ----------------------------------------------------------
pub fn const_020(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["history", "current_revision"])?;
        let h = o.strs("history")?;
        chk(h.first() == Some(&""), 11, "FIRST_FORMAL_REV_NOT_BLANK")?;
        let alpha = h.get(1).is_some_and(|s| s.len() == 1 && s.as_bytes().first().is_some_and(u8::is_ascii_uppercase));
        for (i, rev) in h.iter().enumerate().skip(1) {
            let want = if alpha {
                u8::try_from(i - 1).ok().and_then(|n| b'A'.checked_add(n)).map(|c| char::from(c).to_string())
            } else {
                Some(i.to_string())
            };
            chk(Some(rev.to_string()) == want, 11, "FORMAL_REV_SEQUENCE")?;
        }
        chk(h.last() == Some(&o.str("current_revision")?), 11, "REVISION_HISTORY_CURRENT_BINDING")?;
        pass()
    })
}

pub fn const_021(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["nodes", "edges", "accepted_graph"])?;
        let ok_state = |s: &str| s == "PASS" || s == "ACCEPTED";
        let mut ids = BTreeSet::new();
        let mut all_ok = true;
        for n in o.arr("nodes")? {
            let n = Obj::strict(n, &["id", "state"])?;
            chk(ids.insert(n.str("id")?), 11, "DUPLICATE_NODE")?;
            all_ok &= ok_state(n.str("state")?);
        }
        for e in o.arr("edges")? {
            let e = Obj::strict(e, &["from", "to", "kind", "origin_kind", "state"])?;
            chk(ids.contains(e.str("from")?) && ids.contains(e.str("to")?), 11, "EDGE_ENDPOINT_UNKNOWN")?;
            chk(!(e.str("kind")? == "hard" && e.str("origin_kind")? == "route"), 11, "ROUTE_TO_HARD_PROMOTION")?;
            all_ok &= ok_state(e.str("state")?);
        }
        chk(!(o.bool("accepted_graph")? && !all_ok), 11, "HOLD_UNKNOWN_PROMOTION")?;
        pass()
    })
}

pub fn const_022(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["hard_links", "nav_links"])?;
        let mut edges = Vec::new();
        for e in o.arr("hard_links")? {
            let e = Obj::strict(e, &["from", "to"])?;
            edges.push((e.str("from")?, e.str("to")?));
        }
        for e in o.arr("nav_links")? {
            let e = Obj::strict(e, &["from", "to"])?;
            chk(!e.str("from")?.is_empty() && !e.str("to")?.is_empty(), 11, "EMPTY_LINK_ENDPOINT")?;
        }
        chk(edges.iter().all(|(a, b)| !a.is_empty() && !b.is_empty()), 11, "EMPTY_LINK_ENDPOINT")?;
        chk(!has_cycle(&edges), 11, "HARD_LINK_CYCLE")?;
        pass()
    })
}

pub fn const_023(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["candidate_count", "envelope_complete", "decision"])?;
        let null = o.is_null("candidate_count")?;
        if !null {
            chk(o.f64("candidate_count")? != 0.0 || o.bool("envelope_complete")?, 11, "UNKNOWN_COUNT_ROUNDED_TO_ZERO")?;
        }
        if !o.bool("envelope_complete")? {
            chk(null, 11, "COUNT_NOT_NULL_ON_INCOMPLETE_ENVELOPE")?;
            chk(o.str("decision")? == "HOLD_NOT_PRODUCIBLE", 11, "INCOMPLETE_ENVELOPE_NOT_HOLD")?;
        }
        pass()
    })
}

pub fn const_026(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(
            j,
            &["claimed_state", "stopped_verified", "rollback_available", "rollback_verified"],
        )?;
        let (sv, ra, rv) = (o.bool("stopped_verified")?, o.bool("rollback_available")?, o.bool("rollback_verified")?);
        match o.str("claimed_state")? {
            "STOP_REQUESTED" => pass(),
            "STOPPED" => {
                chk(sv, 11, "STOP_REQUESTED_IS_NOT_STOPPED")?;
                pass()
            }
            "ROLLED_BACK" => {
                chk(ra && rv, 11, "ROLLBACK_AVAILABLE_IS_NOT_VERIFIED")?;
                pass()
            }
            _ => done(11, "UNKNOWN_CLAIMED_STATE"),
        }
    })
}

// ---- human-judgment rules: sign-off presence and non-expiry only ------------------------------
macro_rules! hj {
    ($name:ident, $id:literal) => {
        pub fn $name(j: &Json) -> Out {
            r(|| {
                let o = Obj::strict(j, &["signoff"])?;
                verify_signoff($id, &o)?;
                pass()
            })
        }
    };
}
hj!(safe_005, "SAFE-005");
hj!(safe_006, "SAFE-006");
hj!(safe_018, "SAFE-018");
hj!(safe_024, "SAFE-024");
hj!(const_018, "CONST-018");
hj!(box_005, "BOX-005");
hj!(safe_061, "SAFE-061");
hj!(safe_062, "SAFE-062");
hj!(safe_063, "SAFE-063");
hj!(safe_066, "SAFE-066");
hj!(safe_067, "SAFE-067");
hj!(safe_068, "SAFE-068");
hj!(box_018, "BOX-018");

pub fn const_019(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["signoff", "pass_implies_design_acceptance"])?;
        chk(!o.bool("pass_implies_design_acceptance")?, 11, "TOOL_PASS_IMPLIES_ACCEPTANCE")?;
        verify_signoff("CONST-019", &o)?;
        pass()
    })
}

pub fn const_025(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["signoff", "visual", "audio", "tactile"])?;
        chk(o.bool("visual")? && o.bool("audio")? && o.bool("tactile")?, 11, "MULTIMODAL_EVIDENCE_INCOMPLETE_HOLD")?;
        verify_signoff("CONST-025", &o)?;
        pass()
    })
}

// ---- superseded rules: citing the stale version is refused ------------------------------------
fn superseded(j: &Json) -> Out {
    r(|| {
        let o = Obj::strict(j, &["cited_version", "current_version", "superseded_versions"])?;
        let cited = o.str("cited_version")?;
        chk(!o.set("superseded_versions")?.contains(cited), 11, "CITES_SUPERSEDED_VERSION")?;
        chk(cited == o.str("current_version")?, 11, "CITED_VERSION_NOT_CURRENT")?;
        pass()
    })
}
pub fn safe_014(j: &Json) -> Out {
    superseded(j)
}
pub fn infra_007(j: &Json) -> Out {
    superseded(j)
}

macro_rules! rule {
    ($id:literal, $f:ident) => {
        Rule { id: $id, module: "safety_dag", func: stringify!($f), status: Status::ImplementedAndTested, f: $f }
    };
    ($id:literal, $f:ident, $st:expr) => {
        Rule { id: $id, module: "safety_dag", func: stringify!($f), status: $st, f: $f }
    };
}

pub const RULES: &[Rule] = &[
    rule!("SAFE-001", safe_001),
    rule!("SAFE-002", safe_002),
    rule!("SAFE-003", safe_003),
    rule!("SAFE-004", safe_004),
    rule!("SAFE-005", safe_005, Status::HumanJudgmentOnly),
    rule!("SAFE-006", safe_006, Status::HumanJudgmentOnly),
    rule!("SAFE-007", safe_007),
    rule!("SAFE-009", safe_009),
    rule!("SAFE-010", safe_010),
    rule!("SAFE-011", safe_011),
    rule!("SAFE-014", safe_014, Status::Superseded),
    rule!("SAFE-015", safe_015),
    rule!("SAFE-017", safe_017),
    rule!("SAFE-018", safe_018, Status::HumanJudgmentOnly),
    rule!("SAFE-019", safe_019),
    rule!("SAFE-020", safe_020),
    rule!("SAFE-021", safe_021),
    rule!("SAFE-022", safe_022),
    rule!("SAFE-024", safe_024, Status::HumanJudgmentOnly),
    rule!("SAFE-025", safe_025),
    rule!("SAFE-030", safe_030),
    rule!("SAFE-040", safe_040),
    rule!("SAFE-041", safe_041),
    rule!("SAFE-043", safe_043),
    rule!("SAFE-045", safe_045),
    rule!("SAFE-047", safe_047),
    rule!("SAFE-060", safe_060),
    rule!("SAFE-061", safe_061, Status::HumanJudgmentOnly),
    rule!("SAFE-062", safe_062, Status::HumanJudgmentOnly),
    rule!("SAFE-063", safe_063, Status::HumanJudgmentOnly),
    rule!("SAFE-064", safe_064),
    rule!("SAFE-066", safe_066, Status::HumanJudgmentOnly),
    rule!("SAFE-067", safe_067, Status::HumanJudgmentOnly),
    rule!("SAFE-068", safe_068, Status::HumanJudgmentOnly),
    rule!("SAFE-069", safe_069),
    rule!("CONST-018", const_018, Status::HumanJudgmentOnly),
    rule!("CONST-019", const_019, Status::HumanJudgmentOnly),
    rule!("CONST-020", const_020),
    rule!("CONST-021", const_021),
    rule!("CONST-022", const_022),
    rule!("CONST-023", const_023),
    rule!("CONST-025", const_025, Status::HumanJudgmentOnly),
    rule!("CONST-026", const_026),
    rule!("BOX-005", box_005, Status::HumanJudgmentOnly),
    rule!("BOX-018", box_018, Status::HumanJudgmentOnly),
    rule!("INFRA-007", infra_007, Status::Superseded),
];
