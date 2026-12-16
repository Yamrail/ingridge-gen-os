//! Retry / human-confirmation hard caps (SAFE-026).
//!
//! * the same listing may be confirmed at most [`MAX_CONFIRMATIONS`] times; the 3rd is blocked
//! * at most [`MAX_RETRIES`] autonomous retries per task; the 4th is blocked
//! * retry counters are keyed by task only: changing tool or model does NOT reset them

use crate::verdict::Verdict;
use std::collections::BTreeMap;

pub const MAX_CONFIRMATIONS: u32 = 2;
pub const MAX_RETRIES: u32 = 3;

#[derive(Debug, Default)]
pub struct Counters {
    confirmations: BTreeMap<String, u32>,
    retries: BTreeMap<String, u32>,
}

fn bump(map: &mut BTreeMap<String, u32>, key: &str, cap: u32, code: &'static str) -> Verdict {
    let slot = map.entry(key.to_string()).or_insert(0);
    match slot.checked_add(1) {
        Some(n) if n <= cap => {
            *slot = n;
            Verdict::pass()
        }
        _ => Verdict::deny(code),
    }
}

impl Counters {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_confirmation(&mut self, listing: &str) -> Verdict {
        bump(
            &mut self.confirmations,
            listing,
            MAX_CONFIRMATIONS,
            "CONFIRMATION_CAP_EXCEEDED",
        )
    }

    /// `tool` and `model` are deliberately ignored: they can never reset the counter.
    pub fn record_retry(&mut self, task: &str, _tool: &str, _model: &str) -> Verdict {
        bump(&mut self.retries, task, MAX_RETRIES, "RETRY_CAP_EXCEEDED")
    }
}
