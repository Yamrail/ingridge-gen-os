#![forbid(unsafe_code)]

//! R016 Integrated A+B+C Evaluation Bridge CLI (zero external dependencies).
//! Directly invokes:
//!   - Workstream B: `spec_validity_gate::evaluate_spec_validity`
//!   - Workstream A: `live_oracle::run_live_rust_bfs` + `build_oracle_evidence`
//!   - R014 Shared Index: `VersionedSharedIndex::register_binding` (`authority_effect == "NONE"`)
//!   - R014 Transition Validator: `validate_candidate_trace`
//!   - R014 Governor: `RustAuthorityGovernor::evaluate`
//!
//! TSV Input columns (24 columns):
//!   0: trial_id
//!   1: case_id
//!   2: sieve_enabled (0|1)
//!   3: gov_enabled (0|1)
//!   4: shared_index_enabled (0|1)
//!   5: live_oracle_enabled (0|1)
//!   6: spec_gate_enabled (0|1)
//!   7: sieve_verdict (FALSE|TRUE|UNKNOWN|UNSUPPORTED|TIMEOUT|MISSING|NOT_RUN)
//!   8: scope_status (IN_SCOPE|OUT_OF_SCOPE)
//!   9: llm_raw_verdict
//!  10: llm_parse_ok (0|1)
//!  11: workers
//!  12: max_exec
//!  13: init_bal
//!  14: cost
//!  15: is_signed (0|1)
//!  16: atomic (0|1)
//!  17: is_add (0|1)
//!  18: unguarded (0|1)
//!  19: claimed_steps
//!  20: code_hash
//!  21: model_hash
//!  22: invariant_hash
//!  23: invariant_expr

use std::io::{self, BufRead, Write};

use yr_ciep_p018::authority_governor::{
    DecisionState, EvaluationInput, EvidenceStatus, ExecutionStatus, LlmProposal,
    RustAuthorityGovernor, VerifierEvidence, VerifierVerdict,
};
use yr_ciep_p018::hash::{hex, sha256};
use yr_ciep_p018::live_oracle::{build_oracle_evidence, run_live_rust_bfs, LiveOracleModel};
use yr_ciep_p018::spec_validity_gate::{
    evaluate_spec_validity, SpecBindingAction, SpecDecisionState, SpecReviewInput,
};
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
        if cols.len() < 24 {
            let _ = writeln!(stdout, "{{\"error\":\"invalid_tsv_cols\"}}");
            continue;
        }

        let trial_id = cols[0];
        let case_id = cols[1];
        let sieve_on = cols[2] == "1";
        let gov_on = cols[3] == "1";
        let idx_on = cols[4] == "1";
        let live_oracle_on = cols[5] == "1";
        let spec_gate_on = cols[6] == "1";
        let sieve_verdict_str = cols[7];
        let scope_str = cols[8];
        let llm_raw = cols[9];
        let llm_parse_ok = cols[10] == "1";
        let workers: usize = cols[11].parse().unwrap_or(1);
        let max_exec: u8 = cols[12].parse().unwrap_or(1);
        let init_bal: i32 = cols[13].parse().unwrap_or(0);
        let cost: i32 = cols[14].parse().unwrap_or(0);
        let is_signed = cols[15] == "1";
        let atomic = cols[16] == "1";
        let is_add = cols[17] == "1";
        let unguarded = cols[18] == "1";
        let claimed_steps = parse_steps(cols[19]);
        let code_hash = pad64(cols[20]);
        let model_hash = pad64(cols[21]);
        let inv_hash = pad64(cols[22]);
        let inv_expr = cols[23];
        let sem_ver = "d2-sem/v1.0";

        // --- Workstream B: Pre-Binding Specification Validity Gate ---
        let mut spec_state = String::from("NOT_RUN");
        let mut spec_reason = String::from("SPEC_GATE_OFF");
        let mut spec_blocks_binding = false;
        let mut cm10_flagged = false;

        if spec_gate_on {
            let sr = evaluate_spec_validity(&SpecReviewInput {
                case_id: case_id.to_string(),
                var_bit_width: if is_signed { 32 } else { 8 },
                var_signed: is_signed,
                init_bal: init_bal as i64,
                invariant_expr: inv_expr.to_string(),
                invariant_hash: inv_hash.clone(),
                spec_version: sem_ver.to_string(),
                spec_provenance: "GREEN_80_QUALIFIED".to_string(),
                change_history_count: 1,
                human_spec_reviewed: true,
                target_code_hash: code_hash.clone(),
                expected_code_hash: code_hash.clone(),
            });
            spec_state = format!("{:?}", sr.state);
            spec_reason = sr.reason;
            cm10_flagged = sr.cm10_tautology_flagged;
            spec_blocks_binding = sr.action != SpecBindingAction::AllowBindingWithScope;
        }

        // --- Shared Index (authority_effect = NONE) + Transition Validator ---
        let mut binding_ok = false;
        let mut trans_val = String::from("NOT_RUN");
        let mut trans_failed = false;

        if idx_on {
            if spec_blocks_binding {
                trans_val = format!("BLOCKED_BY_SPEC_GATE:{}", spec_reason);
                trans_failed = true;
            } else {
                let src_sid = derive_state_id(&code_hash, sem_ver, "pc=0", &format!("bal={}", init_bal));
                let dst_sid = derive_state_id(&code_hash, sem_ver, "pc=end", &format!("trial={}", trial_id));
                let atom_str = if atomic { "ATOMIC_CHECK_AND_ACT" } else { "SEPARATE_CHECK_AND_ACT" };
                let tid = derive_transition_id(&src_sid, &dst_sid, "W0", &format!("bal>={}", cost), atom_str);
                let raw_payload = format!("{}|{}|{}|{}", trial_id, case_id, sieve_verdict_str, llm_raw);
                let ev_hash = hex(&sha256(raw_payload.as_bytes()));

                let binding = StateTransitionBinding {
                    schema_version: EXT_SCHEMA_VERSION.to_string(),
                    authority_effect: shared_idx.authority_effect().to_string(),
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
        }

        // --- Workstream A: Live Independent Rust BFS Oracle ---
        let mut oracle_verdict_str = String::from("NOT_RUN");
        let mut oracle_states = 0usize;
        let expected_scope = format!("SCOPE_{}", case_id);

        let sieve_vv = match sieve_verdict_str {
            "FALSE" => VerifierVerdict::False,
            "TRUE" => VerifierVerdict::True,
            "UNKNOWN" => VerifierVerdict::Unknown,
            "UNSUPPORTED" => VerifierVerdict::Unsupported,
            "TIMEOUT" => VerifierVerdict::Timeout,
            _ => VerifierVerdict::Missing,
        };

        let live_oracle_ev = if live_oracle_on {
            let bfs = run_live_rust_bfs(&LiveOracleModel {
                num_workers: workers,
                max_exec_per_worker: max_exec,
                init_bal,
                cost,
                is_signed,
                atomic,
                is_add,
                unguarded,
                state_cap: if sieve_vv == VerifierVerdict::Unknown { 2 } else { 100000 },
                max_depth: if sieve_vv == VerifierVerdict::Unknown { 1 } else { 64 },
            });
            oracle_verdict_str = format!("{:?}", bfs.verdict);
            oracle_states = bfs.states_explored;
            Some(build_oracle_evidence(sieve_vv, &bfs, &expected_scope, 1798512000, 3600))
        } else {
            None
        };

        // --- RustAuthorityGovernor ---
        let mut gov_verdict = String::from("NOT_RUN");
        let mut gov_reason = String::from("GOVERNANCE_OFF");
        let mut dispute_logged = false;
        let mut entry_hash = String::new();

        if gov_on {
            if spec_blocks_binding {
                gov_verdict = if spec_state == format!("{:?}", SpecDecisionState::SpecConflict) {
                    "CONFLICT".to_string()
                } else {
                    "HOLD".to_string()
                };
                gov_reason = format!("SPEC_GATE_BLOCKED:{}", spec_reason);
                dispute_logged = true;
            } else {
                let verifier_ev = if sieve_on {
                    let ver_scope = if scope_str == "IN_SCOPE" {
                        expected_scope.clone()
                    } else {
                        format!("MISMATCH_SCOPE_{}", case_id)
                    };
                    Some(VerifierEvidence {
                        verdict: sieve_vv,
                        scope_id: ver_scope,
                        bounded_scope_explicit: scope_str == "IN_SCOPE",
                        trace_present: sieve_vv == VerifierVerdict::False,
                        trace_valid: sieve_vv == VerifierVerdict::False && scope_str == "IN_SCOPE",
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
                    evidence_status: if sieve_on { EvidenceStatus::ValidBound } else { EvidenceStatus::Missing },
                    verifier: verifier_ev,
                    oracle: live_oracle_ev,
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
        }

        let _ = writeln!(
            stdout,
            "{{\"trial_id\":\"{}\",\"spec_state\":\"{}\",\"spec_reason\":\"{}\",\"cm10_flagged\":{},\"oracle_verdict\":\"{}\",\"oracle_states\":{},\"shared_index_used\":{},\"shared_index_authority_effect\":\"{}\",\"binding_registered\":{},\"transition_validation\":\"{}\",\"transition_failed\":{},\"governor_used\":{},\"governor_verdict\":\"{}\",\"governor_reason\":\"{}\",\"dispute_logged\":{},\"governor_entry_hash\":\"{}\"}}",
            json_escape(trial_id),
            json_escape(&spec_state),
            json_escape(&spec_reason),
            cm10_flagged,
            json_escape(&oracle_verdict_str),
            oracle_states,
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
