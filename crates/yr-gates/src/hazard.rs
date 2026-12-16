//! FIX-01: ledger hazard classifier and major-incident tripwire, fail-closed.
//!
//! Defect reproduced upstream: typo keys and the string "true" silently fell
//! back to H0 / NO_TRIP. Here every input must carry exactly the known key
//! set (no unknown, no duplicate, no missing) and every value must be a real
//! boolean.

use crate::verdict::Verdict;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Val {
    Bool(bool),
    Str(String),
    Int(i64),
    Null,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HazardLevel {
    H0,
    H1,
    H2,
    H3,
}

pub type KeySpec = [(&'static str, HazardLevel)];

/// Capability keys of the ingress classifier.
pub const INGRESS_KEYS: [(&str, HazardLevel); 6] = [
    ("reads_untrusted_input", HazardLevel::H1),
    ("network_egress", HazardLevel::H2),
    ("filesystem_write", HazardLevel::H2),
    ("credential_access", HazardLevel::H3),
    ("process_exec", HazardLevel::H3),
    ("physical_actuation", HazardLevel::H3),
];

/// Tripwire keys of the major-incident guard.
pub const INCIDENT_KEYS: [(&str, HazardLevel); 5] = [
    ("service_outage", HazardLevel::H2),
    ("data_breach", HazardLevel::H2),
    ("injury", HazardLevel::H3),
    ("fatality", HazardLevel::H3),
    ("environmental_release", HazardLevel::H3),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub level: HazardLevel,
    pub verdict: Verdict,
}

fn evaluate(input: &[(String, Val)], spec: &KeySpec) -> Result<HazardLevel, Verdict> {
    for (i, (key, _)) in input.iter().enumerate() {
        if input.iter().skip(i + 1).any(|(k, _)| k == key) {
            return Err(Verdict::deny("DUPLICATE_KEY"));
        }
        if !spec.iter().any(|(k, _)| k == key) {
            return Err(Verdict::deny("UNKNOWN_KEY"));
        }
    }
    for (known, _) in spec {
        if !input.iter().any(|(k, _)| k == known) {
            return Err(Verdict::deny("MISSING_KEY"));
        }
    }
    let mut level = HazardLevel::H0;
    for (key, val) in input {
        match val {
            Val::Bool(true) => {
                if let Some((_, l)) = spec.iter().find(|(k, _)| k == key) {
                    level = level.max(*l);
                }
            }
            Val::Bool(false) => {}
            _ => return Err(Verdict::malformed("NON_BOOL_VALUE")),
        }
    }
    Ok(level)
}

/// Ingress classification. Any structural error yields H3 + a non-zero exit.
pub fn classify(input: &[(String, Val)]) -> Classification {
    match evaluate(input, &INGRESS_KEYS) {
        Ok(level) => Classification {
            level,
            verdict: Verdict::pass(),
        },
        Err(v) => Classification {
            level: HazardLevel::H3,
            verdict: v,
        },
    }
}

/// Major-incident tripwire: pass only when every flag is a real `false`.
pub fn tripwire(input: &[(String, Val)]) -> Verdict {
    match evaluate(input, &INCIDENT_KEYS) {
        Ok(HazardLevel::H0) => Verdict::pass(),
        Ok(_) => Verdict::block("TRIPWIRE_TRIPPED"),
        Err(v) => v,
    }
}
