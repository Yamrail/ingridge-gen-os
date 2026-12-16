//! Axiom A2 packet validator: transition > authority > evidence. Closed key sets, ordered blocks, evidence never substitutes for authority.
//! Input is an ordered list of [key, value] pairs so duplicates and ordering are visible. Output is (verdict, reason); every reason is closed.

use crate::value::Value;

const TOP_KEYS: [&str; 7] = ["v", "kind", "task", "seq", "transition", "authority", "evidence"];
const KINDS: [&str; 4] = ["dispatch", "verdict", "handoff", "ledger"];
const INTENTS: [&str; 5] = ["READ", "DRAFT", "WRITE", "EXEC", "DELETE"];
const AUTHORITIES: [&str; 5] = ["SCRATCH", "LOCAL_WORKTREE", "SHARED_REPO", "EXTERNAL_SERVICE", "HUMAN_ONLY"];
const T_KEYS: [&str; 10] = ["intent", "effect", "from_sha256", "to_sha256", "reversible", "snapshot", "external_side_effect", "data_egress", "target_authority", "scope_items"];
const T_REQUIRED: [&str; 9] = ["intent", "effect", "from_sha256", "to_sha256", "reversible", "external_side_effect", "data_egress", "target_authority", "scope_items"];
const SNAP_KEYS: [&str; 3] = ["kind", "sha256", "location_outside_target"];
const SNAP_KINDS: [&str; 3] = ["snapshot", "trash", "tombstone"];
const AUTH_KEYS: [&str; 3] = ["scope", "token_sha256", "binds"];
const BIND_KEYS: [&str; 3] = ["task", "seq", "to_sha256"];
const SCOPES: [&str; 2] = ["IRREVERSIBLE_OPERATION", "CASE_DECISION"];
const EV_KEYS: [&str; 2] = ["kind", "sha256"];
const EV_KINDS: [&str; 4] = ["build_log", "test_log", "diff", "ledger_head"];

type Verdict = (&'static str, &'static str);

fn hex(v: Option<&Value>, allow_none: bool) -> bool {
    match v.and_then(|x| x.as_str()) {
        Some(s) => (s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) || (allow_none && s == "NONE"),
        None => false,
    }
}

fn closed(v: Option<&Value>, allowed: &[&str], required: &[&str]) -> bool {
    match v {
        Some(Value::Map(m)) => m.iter().all(|(k, _)| allowed.contains(&k.as_str())) && required.iter().all(|r| m.iter().any(|(k, _)| k == r)),
        _ => false,
    }
}

fn nonneg_int(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Int(i)) if *i >= 0)
}

fn in_list(v: Option<&Value>, list: &[&str]) -> bool {
    v.and_then(|x| x.as_str()).map(|s| list.contains(&s)).unwrap_or(false)
}

/// -> ("VALID", "OK") or ("HOLD", reason). Never panics.
pub fn validate(input: &Value) -> Verdict {
    let empty: Vec<Value> = Vec::new();
    let items = match input {
        Value::List(l) => l,
        Value::Map(m) if m.is_empty() => &empty, // reference semantics: iterating an empty mapping is an empty packet
        _ => return ("HOLD", "A2_PACKET_MALFORMED"),
    };
    let mut pairs: Vec<(&Value, &Value)> = Vec::new();
    for it in items {
        match it {
            Value::List(kv) if kv.len() == 2 => pairs.push((&kv[0], &kv[1])),
            _ => return ("HOLD", "A2_PACKET_MALFORMED"),
        }
    }
    if pairs.iter().any(|(k, _)| matches!(k, Value::List(_) | Value::Map(_))) {
        return ("HOLD", "A2_PACKET_MALFORMED"); // unhashable keys
    }
    for i in 0..pairs.len() {
        if pairs[..i].iter().any(|(k, _)| *k == pairs[i].0) {
            return ("HOLD", "A2_DUPLICATE_KEY");
        }
    }
    if pairs.iter().any(|(k, _)| !k.as_str().map(|s| TOP_KEYS.contains(&s)).unwrap_or(false)) {
        return ("HOLD", "A2_UNKNOWN_KEY");
    }
    let idx = |name: &str| -> Option<usize> { pairs.iter().position(|(k, _)| k.as_str() == Some(name)) };
    let get = |name: &str| -> Option<&Value> { pairs.iter().rev().find(|(k, _)| k.as_str() == Some(name)).map(|(_, v)| *v) };
    let ti = match idx("transition") {
        Some(i) => i,
        None => return ("HOLD", if idx("evidence").is_some() { "A2_EVIDENCE_WITHOUT_TRANSITION" } else { "A2_TRANSITION_MISSING" }),
    };
    let earliest = ["transition", "authority", "evidence"].iter().filter_map(|n| idx(n)).min().unwrap_or(ti);
    if ti != earliest {
        return ("HOLD", "A2_ORDER_VIOLATION");
    }
    if let (Some(a), Some(e)) = (idx("authority"), idx("evidence")) {
        if a > e {
            return ("HOLD", "A2_ORDER_VIOLATION");
        }
    }
    if get("v") != Some(&Value::Int(1)) || !in_list(get("kind"), &KINDS) {
        return ("HOLD", "A2_HEADER_INVALID");
    }
    let task = get("task").and_then(|t| t.as_str()).filter(|t| !t.is_empty());
    if task.is_none() || !nonneg_int(get("seq")) {
        return ("HOLD", "A2_HEADER_INVALID");
    }
    let t = match get("transition") {
        Some(t) => t,
        None => return ("HOLD", "A2_TRANSITION_INVALID"),
    };
    if !closed(Some(t), &T_KEYS, &T_REQUIRED) {
        return ("HOLD", "A2_TRANSITION_INVALID");
    }
    let tg = |k: &str| t.get(k);
    let effect_ok = tg("effect").and_then(|e| e.as_str()).map(|e| e.chars().count() <= 120 && !e.contains('\n')).unwrap_or(false);
    let bool_ok = |k: &str| matches!(tg(k), Some(Value::Bool(_)));
    if !in_list(tg("intent"), &INTENTS) || !in_list(tg("target_authority"), &AUTHORITIES) || !hex(tg("from_sha256"), true) || !hex(tg("to_sha256"), true) || !effect_ok
        || !bool_ok("reversible") || !bool_ok("external_side_effect") || !bool_ok("data_egress") || !nonneg_int(tg("scope_items"))
    {
        return ("HOLD", "A2_TRANSITION_INVALID");
    }
    let is_delete = tg("intent").and_then(|i| i.as_str()) == Some("DELETE");
    if is_delete {
        let sn = tg("snapshot").filter(|s| !matches!(s, Value::Null));
        if let Some(sn) = sn {
            let sn_ok = closed(Some(sn), &SNAP_KEYS, &SNAP_KEYS) && in_list(sn.get("kind"), &SNAP_KINDS) && hex(sn.get("sha256"), false)
                && sn.get("location_outside_target").map(|v| v.is_true()).unwrap_or(false);
            if !sn_ok {
                return ("HOLD", "A2_TRANSITION_INVALID");
            }
        } else if tg("reversible").map(|v| v.is_true()).unwrap_or(false) {
            return ("HOLD", "A2_TRANSITION_INVALID"); // DELETE is irreversible unless a verified snapshot exists
        }
    } else if tg("snapshot").is_some() {
        return ("HOLD", "A2_TRANSITION_INVALID");
    }
    if let Some(a) = get("authority") {
        if !(closed(Some(a), &AUTH_KEYS, &AUTH_KEYS) && in_list(a.get("scope"), &SCOPES) && hex(a.get("token_sha256"), false) && closed(a.get("binds"), &BIND_KEYS, &BIND_KEYS)) {
            return ("HOLD", "A2_AUTHORITY_INVALID");
        }
        let b = a.get("binds");
        let same = b.and_then(|b| b.get("task")) == get("task") && b.and_then(|b| b.get("seq")) == get("seq") && b.and_then(|b| b.get("to_sha256")) == tg("to_sha256");
        if !same || tg("to_sha256").and_then(|x| x.as_str()) == Some("NONE") {
            return ("HOLD", "A2_AUTHORITY_UNBOUND"); // an approval for some other transition never counts
        }
    }
    if let Some(ev) = get("evidence") {
        let ok = match ev {
            Value::List(l) => l.iter().all(|e| closed(Some(e), &EV_KEYS, &EV_KEYS) && in_list(e.get("kind"), &EV_KINDS) && hex(e.get("sha256"), false)),
            _ => false,
        };
        if !ok {
            return ("HOLD", "A2_EVIDENCE_INVALID");
        }
    }
    ("VALID", "OK")
}

/// PASS(transition) requires authority_ok AND hazard_ok AND (evidence_ok if required); none can substitute for another. Flags must be literal true.
pub fn pass_verdict(input: &Value, authority_ok: &Value, hazard_ok: &Value, evidence_required: &Value, evidence_ok: &Value) -> Verdict {
    let (v, why) = validate(input);
    if v != "VALID" {
        return ("HOLD", why);
    }
    let items = match input {
        Value::List(l) => l,
        _ => return ("HOLD", "A2_PACKET_MALFORMED"),
    };
    let get = |name: &str| -> Option<&Value> {
        items.iter().rev().find_map(|it| match it {
            Value::List(kv) if kv.len() == 2 && kv[0].as_str() == Some(name) => Some(&kv[1]),
            _ => None,
        })
    };
    let t = match get("transition") {
        Some(t) => t,
        None => return ("HOLD", "A2_TRANSITION_MISSING"),
    };
    let intent = t.get("intent").and_then(|i| i.as_str()).unwrap_or("");
    let gated = ["WRITE", "EXEC", "DELETE"].contains(&intent) || t.get("external_side_effect").map(|v| v.is_true()).unwrap_or(false) || t.get("data_egress").map(|v| v.is_true()).unwrap_or(false);
    if gated && (get("authority").is_none() || !authority_ok.is_true()) {
        return ("HOLD", "A2_NO_AUTHORITY");
    }
    if !hazard_ok.is_true() {
        return ("HOLD", "A2_HAZARD_NOT_OK");
    }
    let ev_present = matches!(get("evidence"), Some(Value::List(l)) if !l.is_empty());
    if evidence_required.is_true() && (!evidence_ok.is_true() || !ev_present) {
        return ("HOLD", "A2_EVIDENCE_REQUIRED");
    }
    ("PASS", "OK")
}
