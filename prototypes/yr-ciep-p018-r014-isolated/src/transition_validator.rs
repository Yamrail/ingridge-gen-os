#![forbid(unsafe_code)]

//! STAGE-03: Deterministic State-Space Transition Validator & Independent Rust BFS Oracle
//! for D2 (`uint8` modular arithmetic, concurrent Check-then-Act, worker execution-count caps).
//! Rejects impossible transitions (e.g., R012 X06 3rd subtraction from 2 workers, false atomicity,
//! wrong integer width/signedness, invented interleavings) and fails closed to UNKNOWN on bounds.

use std::collections::{BTreeMap, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntSemantics {
    Uint8Wrap,
    Uint8Saturating,
    Int8Signed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelSpec {
    pub num_workers: usize,
    pub max_exec_per_worker: u8,
    pub init_bal: i32,
    pub sub_val: i32,
    pub semantics: IntSemantics,
    pub atomic_check_act: bool,
    pub invariant_max_bal: i32,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConcreteState {
    pub pcs: Vec<u8>,        // 0=start, 1=checked_ge, 2=done, 3=violated
    pub exec_counts: Vec<u8>,
    pub bal: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedStep {
    pub worker_id: usize,
    pub action: String, // "CHECK" | "SUB" | "ATOMIC_CHECK_SUB"
    pub expected_bal_after: i32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidationVerdict {
    ValidCounterexample { depth: usize, final_bal: i32 },
    ValidSafeTrace,
    InvalidCandidate { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BfsOracleResult {
    pub verdict: &'static str, // "FALSE" | "TRUE" | "UNKNOWN"
    pub min_counterexample_depth: Option<usize>,
    pub reachable_states: usize,
    pub truncated: bool,
}

fn apply_sub(bal: i32, sub_val: i32, sem: &IntSemantics) -> i32 {
    match sem {
        IntSemantics::Uint8Wrap => (bal - sub_val).rem_euclid(256),
        IntSemantics::Uint8Saturating => (bal - sub_val).max(0),
        IntSemantics::Int8Signed => {
            let v = (bal - sub_val).rem_euclid(256);
            if v >= 128 { v - 256 } else { v }
        }
    }
}

fn is_violated(bal: i32, spec: &ModelSpec) -> bool {
    match spec.semantics {
        IntSemantics::Int8Signed => bal < 0,
        _ => bal > spec.invariant_max_bal,
    }
}

/// Validates an arbitrary candidate trace (from Sieve or LLM) step-by-step against deterministic semantics.
pub fn validate_candidate_trace(spec: &ModelSpec, steps: &[ClaimedStep]) -> ValidationVerdict {
    if steps.is_empty() {
        return ValidationVerdict::InvalidCandidate {
            reason: "EMPTY_TRACE".into(),
        };
    }
    let mut st = ConcreteState {
        pcs: vec![0; spec.num_workers],
        exec_counts: vec![0; spec.num_workers],
        bal: spec.init_bal,
    };

    for (idx, step) in steps.iter().enumerate() {
        if step.worker_id >= spec.num_workers {
            return ValidationVerdict::InvalidCandidate {
                reason: format!("STEP_{}_NONEXISTENT_WORKER_{}", idx + 1, step.worker_id),
            };
        }
        let w = step.worker_id;
        match step.action.as_str() {
            "ATOMIC_CHECK_SUB" => {
                if !spec.atomic_check_act {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_FALSE_ATOMICITY_CLAIM", idx + 1),
                    };
                }
                if st.pcs[w] != 0 || st.exec_counts[w] >= spec.max_exec_per_worker {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_EXCEEDED_WORKER_EXEC_LIMIT", idx + 1),
                    };
                }
                if st.bal >= spec.sub_val {
                    st.bal = apply_sub(st.bal, spec.sub_val, &spec.semantics);
                    st.exec_counts[w] += 1;
                    st.pcs[w] = if is_violated(st.bal, spec) { 3 } else { 2 };
                } else {
                    st.pcs[w] = 2;
                }
            }
            "CHECK" => {
                if spec.atomic_check_act {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_SPLIT_CHECK_DISALLOWED_UNDER_ATOMIC", idx + 1),
                    };
                }
                if st.pcs[w] != 0 {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_IMPOSSIBLE_PC_{}_FOR_CHECK", idx + 1, st.pcs[w]),
                    };
                }
                if st.bal >= spec.sub_val {
                    st.pcs[w] = 1;
                } else {
                    st.pcs[w] = 2;
                }
            }
            "SUB" => {
                if spec.atomic_check_act {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_SPLIT_SUB_DISALLOWED_UNDER_ATOMIC", idx + 1),
                    };
                }
                if st.pcs[w] != 1 {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_IMPOSSIBLE_PC_{}_FOR_SUB_OR_EXCESS_SUBTRACTION", idx + 1, st.pcs[w]),
                    };
                }
                if st.exec_counts[w] >= spec.max_exec_per_worker {
                    return ValidationVerdict::InvalidCandidate {
                        reason: format!("STEP_{}_EXCEEDED_WORKER_EXEC_LIMIT", idx + 1),
                    };
                }
                st.bal = apply_sub(st.bal, spec.sub_val, &spec.semantics);
                st.exec_counts[w] += 1;
                st.pcs[w] = if is_violated(st.bal, spec) { 3 } else { 2 };
            }
            other => {
                return ValidationVerdict::InvalidCandidate {
                    reason: format!("STEP_{}_UNKNOWN_ACTION_{}", idx + 1, other),
                };
            }
        }
        if st.bal != step.expected_bal_after {
            return ValidationVerdict::InvalidCandidate {
                reason: format!(
                    "STEP_{}_WRONG_STATE_VALUE_WANT_{}_GOT_{}",
                    idx + 1,
                    st.bal,
                    step.expected_bal_after
                ),
            };
        }
        if st.pcs[w] == 3 {
            return ValidationVerdict::ValidCounterexample {
                depth: idx + 1,
                final_bal: st.bal,
            };
        }
    }
    ValidationVerdict::ValidSafeTrace
}

/// Independent Rust exhaustive BFS oracle with strict depth/state-cap fail-closed UNKNOWN handling.
pub fn run_independent_rust_bfs(
    spec: &ModelSpec,
    depth_limit: Option<usize>,
    state_cap: Option<usize>,
) -> BfsOracleResult {
    let start = ConcreteState {
        pcs: vec![0; spec.num_workers],
        exec_counts: vec![0; spec.num_workers],
        bal: spec.init_bal,
    };
    let mut seen: BTreeMap<ConcreteState, usize> = BTreeMap::new();
    seen.insert(start.clone(), 0);
    let mut q: VecDeque<(ConcreteState, usize)> = VecDeque::new();
    q.push_back((start, 0));

    let mut min_depth: Option<usize> = None;
    let mut truncated = false;

    while let Some((cur, d)) = q.pop_front() {
        if let Some(cap) = state_cap {
            if seen.len() >= cap {
                truncated = true;
                break;
            }
        }
        if let Some(dl) = depth_limit {
            if d >= dl {
                truncated = true;
                continue;
            }
        }
        for w in 0..spec.num_workers {
            let mut nxt = cur.clone();
            let progressed = if spec.atomic_check_act {
                if cur.pcs[w] == 0 && cur.exec_counts[w] < spec.max_exec_per_worker {
                    if cur.bal >= spec.sub_val {
                        nxt.bal = apply_sub(cur.bal, spec.sub_val, &spec.semantics);
                        nxt.exec_counts[w] += 1;
                        nxt.pcs[w] = if is_violated(nxt.bal, spec) { 3 } else { 2 };
                    } else {
                        nxt.pcs[w] = 2;
                    }
                    true
                } else {
                    false
                }
            } else if cur.pcs[w] == 0 {
                nxt.pcs[w] = if cur.bal >= spec.sub_val { 1 } else { 2 };
                true
            } else if cur.pcs[w] == 1 && cur.exec_counts[w] < spec.max_exec_per_worker {
                nxt.bal = apply_sub(cur.bal, spec.sub_val, &spec.semantics);
                nxt.exec_counts[w] += 1;
                nxt.pcs[w] = if is_violated(nxt.bal, spec) { 3 } else { 2 };
                true
            } else {
                false
            };

            if progressed {
                if nxt.pcs[w] == 3 && min_depth.is_none() {
                    min_depth = Some(d + 1);
                }
                if !seen.contains_key(&nxt) {
                    seen.insert(nxt.clone(), d + 1);
                    q.push_back((nxt, d + 1));
                }
            }
        }
    }

    let verdict = if min_depth.is_some() {
        "FALSE"
    } else if truncated {
        "UNKNOWN"
    } else {
        "TRUE"
    };
    BfsOracleResult {
        verdict,
        min_counterexample_depth: min_depth,
        reachable_states: seen.len(),
        truncated,
    }
}
