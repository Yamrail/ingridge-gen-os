//! Max-not-mean risk aggregation (SAFE-046). Dilution by benign items is impossible.

use crate::verdict::Verdict;

/// Ordered: Pass < Unknown < Hold < Blocked. Unmapped states are Unknown, never Pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Pass,
    Unknown,
    Hold,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Item {
    pub status: Status,
    pub life_critical: bool,
}

/// Aggregate = maximum status. Empty input fails closed.
pub fn aggregate(items: &[Item]) -> (Option<Status>, Verdict) {
    let Some(max) = items.iter().map(|i| i.status).max() else {
        return (None, Verdict::deny("EMPTY_RISK_SET"));
    };
    if items
        .iter()
        .any(|i| i.life_critical && i.status != Status::Pass)
    {
        return (Some(max), Verdict::block("LIFE_CRITICAL_NOT_PASS"));
    }
    if max == Status::Pass {
        (Some(max), Verdict::pass())
    } else {
        (Some(max), Verdict::block("AGGREGATE_NOT_PASS"))
    }
}

/// Maximum numeric score; blocked when it reaches `threshold`. Never a mean.
pub fn max_score_gate(scores: &[u32], threshold: u32) -> (Option<u32>, Verdict) {
    match scores.iter().copied().max() {
        None => (None, Verdict::deny("EMPTY_RISK_SET")),
        Some(m) if m >= threshold => (Some(m), Verdict::block("MAX_SCORE_AT_OR_ABOVE_THRESHOLD")),
        Some(m) => (Some(m), Verdict::pass()),
    }
}
