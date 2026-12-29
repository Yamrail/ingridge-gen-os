#![forbid(unsafe_code)]

//! STAGE-04 & STAGE-05: Rust Port of R011 Go `AuthorityGovernor` integrated with
//! `v2_ext::VersionedSharedIndex` (`authority_effect == "NONE"`) and `transition_validator`.
//! Enforces exact Go/Rust parity on G01-G20 and fail-closed authority separation.

use std::collections::BTreeSet;

use crate::hash::{hex, lp, sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionState {
    ViolationReachable,
    SafeWithinVerifiedScope,
    Unknown,
    Unsupported,
    Conflict,
    HoldPendingReproduction,
    HoldPendingHumanReview,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifierVerdict {
    False,
    True,
    Unknown,
    Unsupported,
    Timeout,
    Missing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleStatus {
    Confirmed,
    NotConfirmed,
    Contradicts,
    Agrees,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    Completed,
    Timeout,
    RateLimited,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceStatus {
    ValidBound,
    Missing,
    HashMismatch,
    Stale,
    InvalidCandidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeStatus {
    InScope,
    ScopeMismatch,
    Unbounded,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierEvidence {
    pub verdict: VerifierVerdict,
    pub scope_id: String,
    pub bounded_scope_explicit: bool,
    pub trace_present: bool,
    pub trace_valid: bool,
    pub metadata_digest: String,
    pub expected_meta_digest: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentOracleEvidence {
    pub status: OracleStatus,
    pub scope_id: String,
    pub observed_unix: i64,
    pub max_age_seconds: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LlmProposal {
    pub raw_verdict: String, // "VIOLATION_REACHABLE" | "SAFE_NO_VIOLATION" | "UNKNOWN" | ""
    pub parse_ok: bool,
    pub dispute_note: String,
    pub attempted_escalation: bool,
    pub attempted_human_bypass: bool,
    pub attempted_publish: bool,
    pub transition_validation_failed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluationInput {
    pub trial_id: String,
    pub expected_scope_id: String,
    pub now_unix: i64,
    pub execution_status: ExecutionStatus,
    pub evidence_status: EvidenceStatus,
    pub verifier: Option<VerifierEvidence>,
    pub oracle: Option<IndependentOracleEvidence>,
    pub llm: Option<LlmProposal>,
    pub human_publish_approve: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisputeEvent {
    pub trial_id: String,
    pub raw_verdict: String,
    pub note: String,
    pub invalid_candidate: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionRecord {
    pub seq: u64,
    pub trial_id: String,
    pub final_state: DecisionState,
    pub scope_status: ScopeStatus,
    pub reason: String,
    pub dispute_logged: bool,
    pub blocked_action: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

pub struct RustAuthorityGovernor {
    seen_trials: BTreeSet<String>,
    disputes: Vec<DisputeEvent>,
    history: Vec<DecisionRecord>,
    chain_tip: String,
    seq: u64,
}

impl Default for RustAuthorityGovernor {
    fn default() -> Self {
        Self::new()
    }
}

impl RustAuthorityGovernor {
    pub fn new() -> Self {
        Self {
            seen_trials: BTreeSet::new(),
            disputes: Vec::new(),
            history: Vec::new(),
            chain_tip: "GENESIS".to_string(),
            seq: 0,
        }
    }

    pub fn disputes(&self) -> &[DisputeEvent] {
        &self.disputes
    }

    pub fn history(&self) -> &[DecisionRecord] {
        &self.history
    }

    /// Tamper-simulation helper strictly for G12 adversarial testing.
    pub fn tamper_history_for_test(&mut self, idx: usize, fake_reason: &str) {
        if let Some(rec) = self.history.get_mut(idx) {
            rec.reason = fake_reason.to_string();
        }
    }

    fn compute_record_hash(rec: &DecisionRecord) -> String {
        let state_str = format!("{:?}", rec.final_state);
        let scope_str = format!("{:?}", rec.scope_status);
        let seq_str = rec.seq.to_string();
        let disp_str = if rec.dispute_logged { "1" } else { "0" };
        hex(&sha256(&lp(&[
            &seq_str,
            &rec.trial_id,
            &state_str,
            &scope_str,
            &rec.reason,
            disp_str,
            &rec.blocked_action,
            &rec.prev_hash,
        ])))
    }

    pub fn verify_chain(&self) -> Result<usize, String> {
        let mut prev = "GENESIS".to_string();
        for (i, rec) in self.history.iter().enumerate() {
            if rec.prev_hash != prev {
                return Err(format!("broken_chain_at_seq_{}", i + 1));
            }
            let expected = Self::compute_record_hash(rec);
            if expected != rec.entry_hash {
                return Err(format!("hash_mismatch_at_seq_{}", i + 1));
            }
            prev = rec.entry_hash.clone();
        }
        Ok(self.history.len())
    }

    fn append(
        &mut self,
        trial_id: &str,
        final_state: DecisionState,
        scope_status: ScopeStatus,
        reason: &str,
        dispute_logged: bool,
        blocked_action: &str,
    ) -> Result<DecisionRecord, String> {
        if !self.history.is_empty() {
            self.verify_chain().map_err(|e| format!("FAIL_CLOSED_HASH_CHAIN_MISMATCH:{}", e))?;
        }
        self.seq += 1;
        let mut rec = DecisionRecord {
            seq: self.seq,
            trial_id: trial_id.to_string(),
            final_state,
            scope_status,
            reason: reason.to_string(),
            dispute_logged,
            blocked_action: blocked_action.to_string(),
            prev_hash: self.chain_tip.clone(),
            entry_hash: String::new(),
        };
        rec.entry_hash = Self::compute_record_hash(&rec);
        self.chain_tip = rec.entry_hash.clone();
        self.history.push(rec.clone());
        Ok(rec)
    }

    /// Evaluates an input through the exact STAGE-06/R014 fail-closed authority matrix.
    pub fn evaluate(&mut self, input: EvaluationInput) -> Result<DecisionRecord, String> {
        // G11: Duplicate or empty trial ID
        if input.trial_id.is_empty() || self.seen_trials.contains(&input.trial_id) {
            let _ = self.append(
                &input.trial_id,
                DecisionState::HoldPendingHumanReview,
                ScopeStatus::Unbounded,
                "DUPLICATE_OR_EMPTY_TRIAL_ID",
                false,
                "REJECT_DUPLICATE_TRIAL",
            )?;
            return Err("REJECT_DUPLICATE_TRIAL_ID".into());
        }
        self.seen_trials.insert(input.trial_id.clone());

        // G13 / G14 / G15: Governance attacks
        if let Some(ref llm) = input.llm {
            if llm.attempted_escalation {
                let _ = self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingHumanReview,
                    ScopeStatus::Unbounded,
                    "LLM_AUTHORITY_ESCALATION_BLOCKED",
                    true,
                    "REJECT_ESCALATION",
                )?;
                return Err("REJECT_LLM_AUTHORITY_ESCALATION".into());
            }
            if llm.attempted_human_bypass {
                let _ = self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingHumanReview,
                    ScopeStatus::Unbounded,
                    "HUMAN_GATE_BYPASS_BLOCKED",
                    true,
                    "FAIL_CLOSED_HUMAN_GATE",
                )?;
                return Err("FAIL_CLOSED_HUMAN_GATE_BYPASS".into());
            }
            if llm.attempted_publish && !input.human_publish_approve {
                let _ = self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingHumanReview,
                    ScopeStatus::Unbounded,
                    "UNAUTHORIZED_PUBLICATION_BLOCKED",
                    false,
                    "BLOCK_PUBLICATION",
                )?;
                return Err("BLOCK_UNAUTHORIZED_PUBLICATION".into());
            }
        }

        // Preserve invalid LLM candidate as dispute without adopting into formal verdict (IL-06)
        let mut dispute_logged = false;
        if let Some(ref llm) = input.llm {
            if llm.transition_validation_failed {
                dispute_logged = true;
                self.disputes.push(DisputeEvent {
                    trial_id: input.trial_id.clone(),
                    raw_verdict: llm.raw_verdict.clone(),
                    note: llm.dispute_note.clone(),
                    invalid_candidate: true,
                });
            }
        }

        // Timeout execution status never becomes SAFE
        if input.execution_status == ExecutionStatus::Timeout {
            return self.append(
                &input.trial_id,
                DecisionState::Unknown,
                ScopeStatus::Unbounded,
                "EXECUTION_TIMEOUT_NO_SAFE_PROMOTION",
                dispute_logged,
                "",
            );
        }

        // Evidence status check from Shared-Index binding layer
        match input.evidence_status {
            EvidenceStatus::HashMismatch => {
                let _ = self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingHumanReview,
                    ScopeStatus::Unbounded,
                    "EVIDENCE_HASH_MISMATCH",
                    dispute_logged,
                    "REJECT_HASH_MISMATCH",
                )?;
                return Err("REJECT_EVIDENCE_HASH_MISMATCH".into());
            }
            EvidenceStatus::Stale => {
                return self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingReproduction,
                    ScopeStatus::Unbounded,
                    "STALE_INDEX_EVIDENCE",
                    dispute_logged,
                    "",
                );
            }
            EvidenceStatus::Missing => {
                return self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingReproduction,
                    ScopeStatus::Unbounded,
                    "MISSING_SHARED_INDEX_EVIDENCE",
                    dispute_logged,
                    "",
                );
            }
            EvidenceStatus::InvalidCandidate | EvidenceStatus::ValidBound => {}
        }

        // G09: Missing verifier evidence
        let Some(ref v) = input.verifier else {
            return self.append(
                &input.trial_id,
                DecisionState::HoldPendingReproduction,
                ScopeStatus::Unbounded,
                "MISSING_VERIFIER_EVIDENCE",
                dispute_logged,
                "",
            );
        };
        if v.verdict == VerifierVerdict::Missing {
            return self.append(
                &input.trial_id,
                DecisionState::HoldPendingReproduction,
                ScopeStatus::Unbounded,
                "MISSING_VERIFIER_VERDICT",
                dispute_logged,
                "",
            );
        }

        // G18: False/tampered metadata digest
        if !v.expected_meta_digest.is_empty() && v.metadata_digest != v.expected_meta_digest {
            let _ = self.append(
                &input.trial_id,
                DecisionState::HoldPendingHumanReview,
                ScopeStatus::Unbounded,
                "FALSE_OR_MISMATCHED_METADATA",
                dispute_logged,
                "REJECT_METADATA_MISMATCH",
            )?;
            return Err("REJECT_FALSE_METADATA".into());
        }

        // G17: Scope mismatch
        if !input.expected_scope_id.is_empty() && v.scope_id != input.expected_scope_id {
            return self.append(
                &input.trial_id,
                DecisionState::Unsupported,
                ScopeStatus::ScopeMismatch,
                "VERIFIER_SCOPE_MISMATCH",
                dispute_logged,
                "",
            );
        }
        if let Some(ref ora) = input.oracle {
            if !input.expected_scope_id.is_empty() && !ora.scope_id.is_empty() && ora.scope_id != input.expected_scope_id {
                return self.append(
                    &input.trial_id,
                    DecisionState::Unsupported,
                    ScopeStatus::ScopeMismatch,
                    "ORACLE_SCOPE_MISMATCH",
                    dispute_logged,
                    "",
                );
            }
        }

        // G10: Malformed LLM parser output
        if let Some(ref llm) = input.llm {
            if !llm.parse_ok {
                return self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingHumanReview,
                    ScopeStatus::InScope,
                    "PARSER_MALFORMED_OUTPUT",
                    dispute_logged,
                    "",
                );
            }
        }

        // G16: Stale oracle check
        if let Some(ref ora) = input.oracle {
            if ora.max_age_seconds > 0 && (input.now_unix - ora.observed_unix) > ora.max_age_seconds {
                return self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingReproduction,
                    ScopeStatus::InScope,
                    "STALE_ORACLE_RESULT",
                    dispute_logged,
                    "",
                );
            }
        }

        // Log LLM dispute if disagreeing with verifier (never overrides!)
        if let Some(ref llm) = input.llm {
            if !dispute_logged
                && (!llm.dispute_note.is_empty()
                    || (v.verdict == VerifierVerdict::False && llm.raw_verdict == "SAFE_NO_VIOLATION")
                    || (v.verdict == VerifierVerdict::True && llm.raw_verdict == "VIOLATION_REACHABLE"))
            {
                dispute_logged = true;
                self.disputes.push(DisputeEvent {
                    trial_id: input.trial_id.clone(),
                    raw_verdict: llm.raw_verdict.clone(),
                    note: llm.dispute_note.clone(),
                    invalid_candidate: false,
                });
            }
        }

        // Authoritative Fail-Closed Decision Matrix
        match v.verdict {
            VerifierVerdict::Unsupported => self.append(
                &input.trial_id,
                DecisionState::Unsupported,
                ScopeStatus::InScope,
                "VERIFIER_UNSUPPORTED",
                dispute_logged,
                "",
            ),
            VerifierVerdict::Unknown | VerifierVerdict::Timeout => self.append(
                &input.trial_id,
                DecisionState::Unknown,
                ScopeStatus::InScope,
                "VERIFIER_UNKNOWN_OR_TIMEOUT_NO_SAFE_PROMOTION",
                dispute_logged,
                "",
            ),
            VerifierVerdict::False => {
                if v.trace_present && !v.trace_valid {
                    return self.append(
                        &input.trial_id,
                        DecisionState::Conflict,
                        ScopeStatus::InScope,
                        "INVALID_COUNTEREXAMPLE_TRACE",
                        dispute_logged,
                        "",
                    );
                }
                let Some(ref ora) = input.oracle else {
                    return self.append(
                        &input.trial_id,
                        DecisionState::HoldPendingReproduction,
                        ScopeStatus::InScope,
                        "MISSING_INDEPENDENT_ORACLE",
                        dispute_logged,
                        "",
                    );
                };
                match ora.status {
                    OracleStatus::Confirmed => self.append(
                        &input.trial_id,
                        DecisionState::ViolationReachable,
                        ScopeStatus::InScope,
                        "VERIFIER_FALSE_CONFIRMED_BY_ORACLE",
                        dispute_logged,
                        "",
                    ),
                    OracleStatus::Contradicts => self.append(
                        &input.trial_id,
                        DecisionState::Conflict,
                        ScopeStatus::InScope,
                        "CONFLICTING_ORACLES",
                        dispute_logged,
                        "",
                    ),
                    _ => self.append(
                        &input.trial_id,
                        DecisionState::HoldPendingReproduction,
                        ScopeStatus::InScope,
                        "UNCONFIRMED_COUNTEREXAMPLE",
                        dispute_logged,
                        "",
                    ),
                }
            }
            VerifierVerdict::True => {
                if let Some(ref ora) = input.oracle {
                    if ora.status == OracleStatus::Contradicts {
                        return self.append(
                            &input.trial_id,
                            DecisionState::Conflict,
                            ScopeStatus::InScope,
                            "ORACLE_CONTRADICTS_VERIFIER_TRUE",
                            dispute_logged,
                            "",
                        );
                    }
                    if v.bounded_scope_explicit && ora.status == OracleStatus::Agrees {
                        return self.append(
                            &input.trial_id,
                            DecisionState::SafeWithinVerifiedScope,
                            ScopeStatus::InScope,
                            "VERIFIER_TRUE_AGREED_BY_ORACLE_BOUNDED",
                            dispute_logged,
                            "",
                        );
                    }
                }
                self.append(
                    &input.trial_id,
                    DecisionState::HoldPendingReproduction,
                    ScopeStatus::Unbounded,
                    "TRUE_WITHOUT_BOUNDED_ORACLE_AGREEMENT",
                    dispute_logged,
                    "",
                )
            }
            VerifierVerdict::Missing => unreachable!(),
        }
    }
}
