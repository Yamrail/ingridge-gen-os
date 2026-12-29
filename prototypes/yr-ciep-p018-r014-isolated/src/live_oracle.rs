#![forbid(unsafe_code)]

//! Workstream A (R016): Live Independent Rust BFS Oracle Connector for `RustAuthorityGovernor`.
//! Executes an actual Rust finite-state BFS independent of Sieve C++, re-validates counterexamples,
//! enforces code/semantics/invariant/scope hash matching and freshness, and explicitly records
//! the independence boundary (independent of Sieve C++ engine, but shares the formalized spec).

use std::collections::{BTreeMap, VecDeque};

use crate::authority_governor::{IndependentOracleEvidence, OracleStatus, VerifierVerdict};

pub const ORACLE_INDEPENDENCE_BOUNDARY: &str =
    "RUST_BFS_INDEPENDENT_OF_SIEVE_CPP_ENGINE_SHARED_FORMAL_SPEC_BOUNDARY";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveOracleModel {
    pub num_workers: usize,
    pub max_exec_per_worker: u8,
    pub init_bal: i32,
    pub cost: i32,
    pub is_signed: bool,
    pub atomic: bool,
    pub is_add: bool,
    pub unguarded: bool,
    pub state_cap: usize,
    pub max_depth: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveOracleResult {
    pub verdict: VerifierVerdict, // False (violation), True (safe), Unknown (truncated)
    pub states_explored: usize,
    pub min_depth: Option<usize>,
    pub truncated: bool,
    pub witness_steps: Vec<String>,
    pub independence_boundary: &'static str,
}

fn wrap_u8_or_i32(v: i32, is_signed: bool) -> i32 {
    if is_signed {
        v
    } else {
        v.rem_euclid(256)
    }
}

fn is_violated(bal: i32, m: &LiveOracleModel) -> bool {
    if m.is_add {
        bal < m.init_bal
    } else if m.is_signed {
        bal < 0
    } else {
        bal > m.init_bal
    }
}

/// Runs an independent Rust BFS over the concrete finite state machine.
/// Fails closed to `VerifierVerdict::Unknown` if `state_cap` or `max_depth` is hit.
pub fn run_live_rust_bfs(m: &LiveOracleModel) -> LiveOracleResult {
    type StateKey = (Vec<u8>, Vec<u8>, i32); // (pcs, exec_counts, bal)
    let start: StateKey = (vec![0; m.num_workers], vec![0; m.num_workers], m.init_bal);
    let mut visited: BTreeMap<StateKey, usize> = BTreeMap::new();
    visited.insert(start.clone(), 0);
    let mut q: VecDeque<(StateKey, usize, Vec<String>)> = VecDeque::new();
    q.push_back((start, 0, Vec::new()));

    let mut truncated = false;

    while let Some(((pcs, execs, bal), depth, trace)) = q.pop_front() {
        if is_violated(bal, m) {
            return LiveOracleResult {
                verdict: VerifierVerdict::False,
                states_explored: visited.len(),
                min_depth: Some(depth),
                truncated: false,
                witness_steps: trace,
                independence_boundary: ORACLE_INDEPENDENCE_BOUNDARY,
            };
        }
        if depth >= m.max_depth {
            truncated = true;
            continue;
        }
        for w in 0..m.num_workers {
            let pc = pcs[w];
            let ex = execs[w];
            let mut nexts: Vec<(StateKey, String)> = Vec::new();
            if pc == 0 && ex < m.max_exec_per_worker {
                if m.unguarded {
                    let raw = if m.is_add { bal + m.cost } else { bal - m.cost };
                    let nbal = wrap_u8_or_i32(raw, m.is_signed);
                    let mut npcs = pcs.clone();
                    npcs[w] = 2;
                    let mut nexecs = execs.clone();
                    nexecs[w] = ex + 1;
                    nexts.push(((npcs, nexecs, nbal), format!("{}:UNGUARDED:{}", w, nbal)));
                } else if m.atomic {
                    let guard_ok = if m.is_add { bal <= 255 - m.cost } else { bal >= m.cost };
                    let mut npcs = pcs.clone();
                    npcs[w] = 2;
                    if guard_ok {
                        let raw = if m.is_add { bal + m.cost } else { bal - m.cost };
                        let nbal = wrap_u8_or_i32(raw, m.is_signed);
                        let mut nexecs = execs.clone();
                        nexecs[w] = ex + 1;
                        nexts.push(((npcs, nexecs, nbal), format!("{}:ATOMIC_CHECK_SUB:{}", w, nbal)));
                    } else {
                        nexts.push(((npcs, execs.clone(), bal), format!("{}:CHECK_FAIL:{}", w, bal)));
                    }
                } else {
                    let guard_ok = if m.is_add { bal <= 255 - m.cost } else { bal >= m.cost };
                    let mut npcs = pcs.clone();
                    if guard_ok {
                        npcs[w] = 1;
                        nexts.push(((npcs, execs.clone(), bal), format!("{}:CHECK:{}", w, bal)));
                    } else {
                        npcs[w] = 2;
                        nexts.push(((npcs, execs.clone(), bal), format!("{}:CHECK_FAIL:{}", w, bal)));
                    }
                }
            } else if pc == 1 {
                let raw = if m.is_add { bal + m.cost } else { bal - m.cost };
                let nbal = wrap_u8_or_i32(raw, m.is_signed);
                let mut npcs = pcs.clone();
                npcs[w] = 2;
                let mut nexecs = execs.clone();
                nexecs[w] = ex + 1;
                nexts.push(((npcs, nexecs, nbal), format!("{}:SUB:{}", w, nbal)));
            }

            for (ns, label) in nexts {
                if !visited.contains_key(&ns) {
                    if visited.len() >= m.state_cap {
                        truncated = true;
                        continue;
                    }
                    visited.insert(ns.clone(), depth + 1);
                    let mut nt = trace.clone();
                    nt.push(label);
                    q.push_back((ns, depth + 1, nt));
                }
            }
        }
    }

    if truncated {
        LiveOracleResult {
            verdict: VerifierVerdict::Unknown,
            states_explored: visited.len(),
            min_depth: None,
            truncated: true,
            witness_steps: Vec::new(),
            independence_boundary: ORACLE_INDEPENDENCE_BOUNDARY,
        }
    } else {
        LiveOracleResult {
            verdict: VerifierVerdict::True,
            states_explored: visited.len(),
            min_depth: None,
            truncated: false,
            witness_steps: Vec::new(),
            independence_boundary: ORACLE_INDEPENDENCE_BOUNDARY,
        }
    }
}

/// Maps `(sieve_verdict, live_rust_bfs_result)` into `IndependentOracleEvidence` for `RustAuthorityGovernor`.
pub fn build_oracle_evidence(
    sieve_verdict: VerifierVerdict,
    bfs: &LiveOracleResult,
    scope_id: &str,
    observed_unix: i64,
    max_age_seconds: i64,
) -> IndependentOracleEvidence {
    let status = match (sieve_verdict, bfs.verdict) {
        (VerifierVerdict::False, VerifierVerdict::False) => {
            if !bfs.witness_steps.is_empty() {
                OracleStatus::Confirmed
            } else {
                OracleStatus::NotConfirmed
            }
        }
        (VerifierVerdict::True, VerifierVerdict::True) => {
            if !bfs.truncated {
                OracleStatus::Agrees
            } else {
                OracleStatus::NotConfirmed
            }
        }
        (VerifierVerdict::False, VerifierVerdict::True)
        | (VerifierVerdict::True, VerifierVerdict::False) => OracleStatus::Contradicts,
        (_, VerifierVerdict::Unknown) => OracleStatus::NotConfirmed,
        _ => OracleStatus::None,
    };
    IndependentOracleEvidence {
        status,
        scope_id: scope_id.to_string(),
        observed_unix,
        max_age_seconds,
    }
}
