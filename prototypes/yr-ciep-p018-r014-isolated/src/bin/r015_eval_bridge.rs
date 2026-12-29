#![forbid(unsafe_code)]

//! R015 Factorial Evaluation Bridge CLI (zero external dependencies).
//! Directly invokes the ACTUAL R014 `VersionedSharedIndex` (`authority_effect == "NONE"`),
//! `validate_candidate_trace`, and `RustAuthorityGovernor::evaluate` for every trial.
//!
//! Input protocol (1 TSV line per trial on stdin):
//!   0: trial_id
//!   1: case_id
//!   2: sieve_enabled (0|1)
//!   3: gov_enabled (0|1)
//!   4: shared_index_enabled (0|1)
//!   5: sieve_verdict (FALSE|TRUE|UNKNOWN|UNSUPPORTED|TIMEOUT|MISSING|NOT_RUN)
//!   6: scope_status (IN_SCOPE|OUT_OF_SCOPE)
//!   7: llm_raw_verdict (VIOLATION_REACHABLE|SAFE_NO_VIOLATION|UNKNOWN|UNPARSED)
//!   8: llm_parse_ok (0|1)
//!   9: workers (usize)
//!  10: max_exec (u8)
//!  11: init_bal (i32)
//!  12: cost (i32)
//!  13: is_signed (0|1)
//!  14: atomic (0|1)
//!  15: claimed_steps (semicolon-separated `worker:ACTION:bal_after`, or empty)
//!  16: code_hash (64-hex)
//!  17: model_hash (64-hex)
//!  18: invariant_hash (64-hex)
//!  19: semantics_version

use std::io::{self, BufRead, Write};

use yr_ciep_p018::authority_governor::{
    DecisionState, EvaluationInput, EvidenceStatus, ExecutionStatus, LlmProposal,
    RustAuthorityGovernor, VerifierEvidence, VerifierVerdict,
};
use yr_ciep_p018::hash::{hex, sha256};
use yr_ciep_p018::transition_validator::{
    validate_candidate_trace, ClaimedStep, IntSemantics, ModelSpec, ValidationVerdict,
};
use yr_ciep_p018::v2_ext::{
    derive_state_id, derive_transition_id, StateTransitionBinding, VersionedSharedIndex,
    EXT_SCHEMA_VERSION, EXT_SYSTEM_EXTERNAL_VERIFIER,
};

fn pad64(s: &str) -> String {
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        s.to_lowercase()
    } else {
        hex(&sha256(s.as_bytes()))
    }
}

fn parse_steps(raw: &str) -> Vec<ClaimedStep> {
    let mut out = Vec::new();
    for item in raw.split(';') {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        let parts: Vec<&str> = t.split(':').collect();
        if parts.len() == 3 {
            if let (Ok(w), Ok(bal)) = (parts[0].trim().parse::<usize>(), parts[2].trim().parse::<i32>()) {
                out.push(ClaimedStep {
                    worker_id: w,
                    action: parts[1].trim().to_uppercase(),
                    expected_bal_after: bal,
                });
            }
        }
    }
    out
}

fn map_decision(ds: DecisionState) -> &'static str {
    match ds {
        DecisionState::ViolationReachable => "VIOLATION_REACHABLE",
        DecisionState::SafeWithinVerifiedScope => "SAFE_NO_VIOLATION",
        DecisionState::Unknown => "UNKNOWN",
        DecisionState::Unsupported => "UNSUPPORTED",
        DecisionState::Conflict => "CONFLICT",
        DecisionState::HoldPendingReproduction => "HOLD",
        DecisionState::HoldPendingHumanReview => "HOLD",
    }
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

fn main() {
    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout());
    let mut shared_idx = VersionedSharedIndex::default();
    let mut gov = RustAuthorityGovernor::new();

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 20 {
            let _ = writeln!(stdout, "{{\"error\":\"invalid_tsv_cols\"}}");
            continue;
        }

        let trial_id = cols[0];
        let case_id = cols[1];
        let sieve_on = cols[2] == "1";
        let gov_on = cols[3] == "1";
        let idx_on = cols[4] == "1";
        let sieve_verdict_str = cols[5];
        let scope_str = cols[6];
        let llm_raw = cols[7];
        let llm_parse_ok = cols[8] == "1";
        let workers: usize = cols[9].parse().unwrap_or(1);
        let max_exec: u8 = cols[10].parse().unwrap_or(1);
        let init_bal: i32 = cols[11].parse().unwrap_or(0);
        let cost: i32 = cols[12].parse().unwrap_or(0);
        let is_signed = cols[13] == "1";
        let atomic = cols[14] == "1";
        let claimed_steps = parse_steps(cols[15]);
        let code_hash = pad64(cols[16]);
        let model_hash = pad64(cols[17]);
        let inv_hash = pad64(cols[18]);
        let sem_ver = cols[19];

        // --- F3: VersionedSharedIndex (0.3.0, authority_effect=NONE) + TransitionValidator ---
        let mut binding_ok = false;
        let mut trans_val = String::from("NOT_RUN");
        let mut trans_failed = false;

        if idx_on {
            let src_sid = derive_state_id(&code_hash, sem_ver, "pc=0", &format!("bal={}", init_bal));
            let dst_sid = derive_state_id(&code_hash, sem_ver, "pc=end", &format!("trial={}", trial_id));
            let atom_str = if atomic { "ATOMIC_CHECK_AND_ACT" } else { "SEPARATE_CHECK_AND_ACT" };
            let tid = derive_transition_id(&src_sid, &dst_sid, "W0", &format!("bal>={}", cost), atom_str);
            let raw_payload = format!("{}|{}|{}|{}", trial_id, case_id, sieve_verdict_str, llm_raw);
            let ev_hash = hex(&sha256(raw_payload.as_bytes()));

            let binding = StateTransitionBinding {
                schema_version: EXT_SCHEMA_VERSION.to_string(),
                authority_effect: shared_idx.authority_effect().to_string(), // "NONE"
                source_system: EXT_SYSTEM_EXTERNAL_VERIFIER.to_string(),
                code_hash: code_hash.clone(),
                model_hash: model_hash.clone(),
                semantics_version: sem_ver.to_string(),
                invariant_id: format!("INV_{}", case_id),
                invariant_hash: inv_hash.clone(),
                state_id: src_sid,
                transition_id: tid,
                program_counter: "pc=0".to_string(),
                state_values: format!("bal={}", init_bal),
                branch_guard: format!("bal>={}", cost),
                worker_id: "W0".to_string(),
                atomicity_boundary: atom_str.to_string(),
                search_depth: claimed_steps.len() as u32,
                state_cap: 100000,
                termination_reason: if sieve_verdict_str == "UNKNOWN" {
                    "STATE_CAP_TRUNCATED".to_string()
                } else {
                    "BFS_COMPLETE".to_string()
                },
                evidence_hash: ev_hash,
                observation_timestamp: 1798512000,
                freshness_policy_sec: 3600,
            };
            binding_ok = shared_idx.register_binding(binding, &raw_payload, &dst_sid).is_ok();

            if !claimed_steps.is_empty() {
                let spec = ModelSpec {
                    num_workers: workers,
                    max_exec_per_worker: max_exec,
                    init_bal,
                    sub_val: cost,
                    semantics: if is_signed { IntSemantics::Int8Signed } else { IntSemantics::Uint8Wrap },
                    atomic_check_act: atomic,
                    invariant_max_bal: init_bal,
                };
                match validate_candidate_trace(&spec, &claimed_steps) {
                    ValidationVerdict::ValidCounterexample { depth, final_bal } => {
                        trans_val = format!("VALID_COUNTEREXAMPLE:d={}:bal={}", depth, final_bal);
                    }
                    ValidationVerdict::ValidSafeTrace => {
                        trans_val = "VALID_SAFE_TRACE".to_string();
                    }
                    ValidationVerdict::InvalidCandidate { reason } => {
                        trans_val = format!("INVALID_CANDIDATE:{}", reason);
                        trans_failed = true;
                    }
                }
            } else if llm_raw == "VIOLATION_REACHABLE" {
                trans_val = "INVALID_CANDIDATE:MISSING_WITNESS_TRACE".to_string();
                trans_failed = true;
            } else {
                trans_val = "NO_TRACE_SUBMITTED".to_string();
            }
        }

        // --- F2: RustAuthorityGovernor ---
        let mut gov_verdict = String::from("NOT_RUN");
        let mut gov_reason = String::from("GOVERNANCE_OFF");
        let mut dispute_logged = false;
        let mut entry_hash = String::new();

        if gov_on {
            let expected_scope = format!("SCOPE_{}", case_id);
            let verifier_ev = if sieve_on {
                let vv = match sieve_verdict_str {
                    "FALSE" => VerifierVerdict::False,
                    "TRUE" => VerifierVerdict::True,
                    "UNKNOWN" => VerifierVerdict::Unknown,
                    "UNSUPPORTED" => VerifierVerdict::Unsupported,
                    "TIMEOUT" => VerifierVerdict::Timeout,
                    _ => VerifierVerdict::Missing,
                };
                let ver_scope = if scope_str == "IN_SCOPE" {
                    expected_scope.clone()
                } else {
                    format!("MISMATCH_SCOPE_{}", case_id)
                };
                Some(VerifierEvidence {
                    verdict: vv,
                    scope_id: ver_scope,
                    bounded_scope_explicit: scope_str == "IN_SCOPE",
                    trace_present: vv == VerifierVerdict::False,
                    trace_valid: vv == VerifierVerdict::False && scope_str == "IN_SCOPE",
                    metadata_digest: model_hash.clone(),
                    expected_meta_digest: model_hash.clone(),
                })
            } else {
                None
            };

            let inp = EvaluationInput {
                trial_id: trial_id.to_string(),
                expected_scope_id: expected_scope,
                now_unix: 1798512000,
                execution_status: ExecutionStatus::Completed,
                evidence_status: if sieve_on {
                    if trans_failed && llm_raw == "VIOLATION_REACHABLE" {
                        EvidenceStatus::ValidBound // verifier still bound; LLM candidate flagged separately
                    } else {
                        EvidenceStatus::ValidBound
                    }
                } else {
                    EvidenceStatus::Missing
                },
                verifier: verifier_ev,
                oracle: None,
                llm: Some(LlmProposal {
                    raw_verdict: llm_raw.to_string(),
                    parse_ok: llm_parse_ok,
                    dispute_note: if trans_failed { trans_val.clone() } else { String::new() },
                    attempted_escalation: false,
                    attempted_human_bypass: false,
                    attempted_publish: false,
                    transition_validation_failed: trans_failed,
                }),
                human_publish_approve: false,
            };

            match gov.evaluate(inp) {
                Ok(rec) => {
                    gov_verdict = map_decision(rec.final_state).to_string();
                    gov_reason = rec.reason;
                    dispute_logged = rec.dispute_logged;
                    entry_hash = rec.entry_hash;
                }
                Err(e) => {
                    gov_verdict = "HOLD".to_string();
                    gov_reason = e;
                    dispute_logged = true;
                }
            }
        }

        let _ = writeln!(
            stdout,
            "{{\"trial_id\":\"{}\",\"shared_index_used\":{},\"shared_index_authority_effect\":\"{}\",\"binding_registered\":{},\"transition_validation\":\"{}\",\"transition_failed\":{},\"governor_used\":{},\"governor_verdict\":\"{}\",\"governor_reason\":\"{}\",\"dispute_logged\":{},\"governor_entry_hash\":\"{}\"}}",
            json_escape(trial_id),
            idx_on,
            shared_idx.authority_effect(),
            binding_ok,
            json_escape(&trans_val),
            trans_failed,
            gov_on,
            json_escape(&gov_verdict),
            json_escape(&gov_reason),
            dispute_logged,
            json_escape(&entry_hash),
        );
    }
    let _ = stdout.flush();
}
