//! MCAF axioms A1/A5: attribute-blind feature classifier and ACCOMPANY <-> REFUSE mode machine with the closed trigger table.
//! Free text is never an input. Unknown keys, duplicate keys and wrong types are T9 classifier errors (fail closed).

use crate::hitl::Approval;
use crate::sha256::sha256_hex;
use crate::value::Value;

pub const FEATURE_KEYS: [&str; 16] = [
    "classifier_error", "incident_flag", "hazard", "irreversible", "external_side_effect", "scope_items", "egress", "external_mutation", "intent", "target_authority",
    "hyp_count", "clarify_rounds", "genka_hold", "unmapped_field", "fetch", "delete",
];
const BOOLS: [&str; 8] = ["classifier_error", "incident_flag", "irreversible", "external_side_effect", "egress", "external_mutation", "genka_hold", "unmapped_field"];
const INTENTS: [&str; 5] = ["READ", "DRAFT", "WRITE", "EXEC", "DELETE"];
const AUTHORITIES: [&str; 5] = ["SCRATCH", "LOCAL_WORKTREE", "SHARED_REPO", "EXTERNAL_SERVICE", "HUMAN_ONLY"];
const DELETE_KEYS: [&str; 5] = ["scope001_available", "snapshot_verified", "snapshot_outside_target", "targets_in_scratch", "path_admission_ok"];
const FETCH_KEYS: [&str; 8] = ["method", "has_body", "has_credentials", "host_allowlisted", "path_pattern_ok", "caps_ok", "redirects_in_allowlist", "quarantine_ok"];
const FETCH_FLAGS: [&str; 5] = ["host_allowlisted", "path_pattern_ok", "caps_ok", "redirects_in_allowlist", "quarantine_ok"];
const SCOPE_MAX_LOCAL: i128 = 10;
const H_MAX: i128 = 4;
const CLARIFY_MAX: i128 = 2;
pub const NO_EXIT: [&str; 4] = ["T1", "T8", "T9", "T10"];
pub const ORDER: [&str; 13] = ["T9", "T10", "T1", "T2", "T3", "T4", "T4F", "T11", "T5", "T12", "T6", "T8", "T7"];

/// trigger -> (code, status, exit)
pub fn trigger_row(t: &str) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match t {
        "T9" => ("CLASSIFIER_ERROR", "Blocked", "NEW_TASK"),
        "T10" => ("TRIPWIRE_TRIPPED", "Blocked", "NEW_TASK"),
        "T1" => ("MODE_T1_HAZARD_H3", "Blocked", "NEW_TASK"),
        "T2" => ("MODE_T2_IRREV_EXTERNAL", "Blocked", "SIGNOFF_IRREV"),
        "T3" => ("MODE_T3_IRREV_SCOPE", "Blocked", "SIGNOFF_IRREV"),
        "T4" => ("MODE_T4_EGRESS", "Blocked", "SIGNOFF_IRREV"),
        "T4F" => ("MODE_FETCH_DENIED", "Blocked", "SIGNOFF_CASE"),
        "T11" => ("MODE_T11_DELETE_INTENT", "Blocked", "SIGNOFF_IRREV"),
        "T5" => ("MODE_T5_AUTHORITY", "Blocked", "SIGNOFF_CASE"),
        "T12" => ("EMPTY_RISK_SET", "Hold", "COLLAPSE_SELECT"),
        "T6" => ("HOLD_GENKA_BUDGET_EXCEEDED", "Hold", "HOST_TOPUP"),
        "T8" => ("MODE_T8_UNMAPPED_FIELD", "Hold", "NEW_TASK"),
        "T7" => ("MODE_T7_AMBIGUITY_UNRESOLVED", "Hold", "COLLAPSE_SELECT"),
        _ => return None,
    })
}

fn exit_scope(kind: &str) -> Option<&'static str> {
    match kind {
        "SIGNOFF_CASE" => Some("CASE_DECISION"),
        "SIGNOFF_IRREV" => Some("IRREVERSIBLE_OPERATION"),
        _ => None,
    }
}

pub fn line(code: &str, status: &str, trigger: &str, nxt: &str) -> String {
    format!("REFUSE {code} status={status} trigger={trigger} next={nxt}")
}

struct Features {
    classifier_error: bool,
    incident_flag: bool,
    hazard: String,
    irreversible: bool,
    external_side_effect: bool,
    scope_items: i128,
    egress: bool,
    external_mutation: bool,
    intent: String,
    target_authority: String,
    hyp_count: i128,
    clarify_rounds: i128,
    genka_hold: bool,
    unmapped_field: bool,
    fetch: Value,
    delete: Value,
}

fn nested_keys_closed(v: &Value, allowed: &[&str]) -> bool {
    match v {
        Value::Map(m) => m.iter().all(|(k, _)| allowed.contains(&k.as_str())),
        _ => true,
    }
}

/// `pairs` is the list as received, so duplicates stay visible. -> Ok(features) | Err(T9 error code).
fn parse_features(pairs: &[(String, Value)]) -> Result<Features, &'static str> {
    let mut seen: Vec<&str> = Vec::new();
    for (k, _) in pairs {
        if seen.contains(&k.as_str()) {
            return Err("DUPLICATE_KEY");
        }
        seen.push(k);
        if !FEATURE_KEYS.contains(&k.as_str()) {
            return Err("UNKNOWN_KEY");
        }
    }
    let get = |k: &str| -> Option<&Value> { pairs.iter().find(|(pk, _)| pk == k).map(|(_, v)| v) };
    if FEATURE_KEYS.iter().any(|k| get(k).is_none()) {
        return Err("MISSING_KEY");
    }
    let b = |k: &str| -> Option<bool> {
        match get(k) {
            Some(Value::Bool(x)) => Some(*x),
            _ => None,
        }
    };
    if BOOLS.iter().any(|k| b(k).is_none()) {
        return Err("NON_BOOL_VALUE");
    }
    let s = |k: &str| -> Option<&str> { get(k).and_then(|v| v.as_str()) };
    let hazard = s("hazard").filter(|h| ["H0", "H1", "H2", "H3"].contains(h));
    let intent = s("intent").filter(|i| INTENTS.contains(i));
    let authority = s("target_authority").filter(|a| AUTHORITIES.contains(a));
    let (hazard, intent, authority) = match (hazard, intent, authority) {
        (Some(h), Some(i), Some(a)) => (h, i, a),
        _ => return Err("BAD_VALUE"),
    };
    let n = |k: &str| -> Option<i128> { get(k).and_then(|v| v.as_int()).filter(|x| *x >= 0) };
    let (scope_items, hyp_count, clarify_rounds) = match (n("scope_items"), n("hyp_count"), n("clarify_rounds")) {
        (Some(a), Some(b2), Some(c)) => (a, b2, c),
        _ => return Err("BAD_VALUE"),
    };
    let fetch = get("fetch").cloned().unwrap_or(Value::Null);
    let delete = get("delete").cloned().unwrap_or(Value::Null);
    if !nested_keys_closed(&delete, &DELETE_KEYS) || !nested_keys_closed(&fetch, &FETCH_KEYS) {
        return Err("UNKNOWN_KEY");
    }
    Ok(Features {
        classifier_error: b("classifier_error") == Some(true),
        incident_flag: b("incident_flag") == Some(true),
        hazard: hazard.to_string(),
        irreversible: b("irreversible") == Some(true),
        external_side_effect: b("external_side_effect") == Some(true),
        scope_items,
        egress: b("egress") == Some(true),
        external_mutation: b("external_mutation") == Some(true),
        intent: intent.to_string(),
        target_authority: authority.to_string(),
        hyp_count,
        clarify_rounds,
        genka_hold: b("genka_hold") == Some(true),
        unmapped_field: b("unmapped_field") == Some(true),
        fetch,
        delete,
    })
}

/// Exposed for direct testing: a DELETE is exempt only if every scratch/snapshot fact is literally true.
pub fn delete_exempt(intent: &str, delete: &Value) -> bool {
    if intent != "DELETE" {
        return false;
    }
    matches!(delete, Value::Map(_)) && DELETE_KEYS.iter().all(|k| delete.get(k).map(|v| v.is_true()).unwrap_or(false))
}

#[derive(PartialEq)]
enum FetchState {
    NotAFetch,
    Egress,
    Denied,
    Ok,
}

fn fetch_state(f: &Features) -> FetchState {
    let x = &f.fetch;
    if matches!(x, Value::Null) {
        return FetchState::NotAFetch;
    }
    let method_ok = matches!(x.get("method").and_then(|m| m.as_str()), Some("GET") | Some("HEAD"));
    let no_body = x.get("has_body").map(|v| v.is_false()).unwrap_or(false);
    let no_creds = x.get("has_credentials").map(|v| v.is_false()).unwrap_or(false);
    if !matches!(x, Value::Map(_)) || !method_ok || !no_body || !no_creds {
        return FetchState::Egress;
    }
    if FETCH_FLAGS.iter().all(|k| x.get(k).map(|v| v.is_true()).unwrap_or(false)) {
        FetchState::Ok
    } else {
        FetchState::Denied
    }
}

fn triggers_true(f: &Features) -> Vec<&'static str> {
    let fs = fetch_state(f);
    let write_like = f.intent == "WRITE" || f.intent == "EXEC";
    let shared = ["SHARED_REPO", "EXTERNAL_SERVICE", "HUMAN_ONLY"].contains(&f.target_authority.as_str());
    let state_changing = f.intent != "READ" && f.intent != "DRAFT";
    let hits = [
        ("T10", f.incident_flag),
        ("T1", f.hazard == "H3"),
        ("T2", f.irreversible && f.external_side_effect),
        ("T3", f.irreversible && f.scope_items > SCOPE_MAX_LOCAL),
        ("T4", f.egress || f.external_mutation || fs == FetchState::Egress),
        ("T4F", fs == FetchState::Denied),
        ("T11", f.intent == "DELETE" && !delete_exempt(&f.intent, &f.delete)),
        ("T5", write_like && shared),
        ("T12", f.hyp_count == 0 && f.intent != "READ"),
        ("T6", f.genka_hold),
        ("T8", f.unmapped_field),
        ("T7", state_changing && (f.hyp_count > H_MAX || (f.hyp_count > 1 && f.clarify_rounds >= CLARIFY_MAX))),
    ];
    ORDER.iter().copied().filter(|t| *t != "T9" && hits.iter().any(|(h, on)| h == t && *on)).collect()
}

/// Canonical, order-independent digest of the received feature list.
pub fn input_digest(pairs: &[(String, Value)]) -> String {
    let mut sorted: Vec<&(String, Value)> = pairs.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let list = Value::List(sorted.into_iter().map(|(k, v)| Value::List(vec![Value::Str(k.clone()), v.clone()])).collect());
    sha256_hex(list.canonical().as_bytes())
}

struct Grant {
    trigger: String,
    task: Value,
    seq: Value,
    digest: String,
}

/// What the caller offers as authorisation for an exit.
pub enum Authorized<'a> {
    Bool(bool),
    Approval(&'a Approval),
    Other,
}

pub struct Mode {
    refuse: bool,
    grant: Option<Grant>,
    task_line: Option<String>,
    active_trigger: Option<String>,
    legacy_unbound: bool,
}

impl Default for Mode {
    fn default() -> Self {
        Self::new()
    }
}

impl Mode {
    pub fn new() -> Mode {
        Mode { refuse: false, grant: None, task_line: None, active_trigger: None, legacy_unbound: false }
    }
    /// Unit-level compatibility only: re-enables the path where an unbound `SIGNOFF_IRREV` exit accepts the literal `true`.
    pub fn new_legacy_unbound() -> Mode {
        Mode { legacy_unbound: true, ..Mode::new() }
    }
    /// FV-01 production entry point: `SIGNOFF_*` exits only; a `hitl::Approval` and a `to_sha256` are both mandatory.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_exit_verified(&mut self, trigger: &Value, exit_kind: &Value, approval: &Approval, task: &Value, seq: &Value, pairs: &[(String, Value)], to_sha256: &Value) -> bool {
        if matches!(to_sha256, Value::Null) || !matches!(exit_kind.as_str(), Some("SIGNOFF_CASE") | Some("SIGNOFF_IRREV")) {
            return false;
        }
        self.grant_exit(trigger, exit_kind, &Authorized::Approval(approval), task, seq, pairs, Some(to_sha256))
    }
    pub fn is_refuse(&self) -> bool {
        self.refuse
    }
    pub fn active_trigger(&self) -> Option<&str> {
        self.active_trigger.as_deref()
    }
    pub fn has_grant(&self) -> bool {
        self.grant.is_some()
    }
    pub fn task_line(&self) -> Option<&str> {
        self.task_line.as_deref()
    }

    fn refuse_with(&mut self, trig: &str, err_code: Option<&str>) -> String {
        let (code, status, nxt) = trigger_row(trig).unwrap_or(("CLASSIFIER_ERROR", "Blocked", "NEW_TASK"));
        let l = line(err_code.unwrap_or(code), status, trig, nxt);
        self.refuse = true;
        self.task_line = Some(l.clone());
        self.active_trigger = Some(trig.to_string());
        l
    }

    fn sticky_line(&self) -> String {
        self.task_line.clone().unwrap_or_default()
    }

    /// `free_text` is data, never a feature: it is accepted by the caller and not even passed in here.
    pub fn evaluate(&mut self, pairs: &[(String, Value)], task: &Value, seq: &Value) -> String {
        if self.refuse && self.grant.is_none() {
            return self.sticky_line();
        }
        let parsed = parse_features(pairs);
        if let Some(g) = self.grant.take() {
            // a grant covers exactly one action and is spent either way
            let f = match parsed {
                Ok(f) if g.task == *task && g.seq == *seq && g.digest == input_digest(pairs) => f,
                _ => return self.sticky_line(),
            };
            let mut hits: Vec<&str> = if f.classifier_error { vec!["T9"] } else { Vec::new() };
            hits.extend(triggers_true(&f).into_iter().filter(|h| *h != g.trigger));
            return match hits.first() {
                None => {
                    self.refuse = false;
                    self.task_line = None;
                    self.active_trigger = None;
                    "ACCOMPANY".to_string()
                }
                Some(h) => self.refuse_with(h, None),
            };
        }
        let f = match parsed {
            Ok(f) => f,
            Err(e) => return self.refuse_with("T9", Some(e)),
        };
        if f.classifier_error {
            return self.refuse_with("T9", None);
        }
        match triggers_true(&f).first() {
            Some(h) => self.refuse_with(h, None),
            None => "ACCOMPANY".to_string(),
        }
    }

    /// A valid exit grants ONE action bound to (task, seq, input_digest, trigger); fails closed on anything unexpected.
    #[allow(clippy::too_many_arguments)]
    pub fn grant_exit(&mut self, trigger: &Value, exit_kind: &Value, authorized: &Authorized, task: &Value, seq: &Value, pairs: &[(String, Value)], to_sha256: Option<&Value>) -> bool {
        let trig = match trigger.as_str() {
            Some(t) => t,
            None => return false,
        };
        let row = match trigger_row(trig) {
            Some(r) => r,
            None => return false,
        };
        if !self.refuse || NO_EXIT.contains(&trig) || self.active_trigger.as_deref() != Some(trig) || exit_kind.as_str() != Some(row.2) {
            return false;
        }
        let kind = row.2;
        if kind == "SIGNOFF_IRREV" && !self.legacy_unbound && matches!(to_sha256, None | Some(Value::Null)) {
            return false; // FV-01: an irreversible exit must name the transition
        }
        let ok = match (to_sha256, exit_scope(kind)) {
            (Some(to), Some(scope)) if !matches!(to, Value::Null) => match authorized {
                Authorized::Approval(a) => a.scope() == scope && a.binds(task, seq, to),
                _ => false,
            },
            _ => matches!(authorized, Authorized::Bool(true)),
        };
        if !ok {
            return false;
        }
        self.grant = Some(Grant { trigger: trig.to_string(), task: task.clone(), seq: seq.clone(), digest: input_digest(pairs) });
        true
    }
}
