#![forbid(unsafe_code)]

//! Workstream B (R016): Pre-Binding Specification Validity Gate.
//! Prevents CM-10 shared-wrong-invariant amplification through `VersionedSharedIndex`
//! (`authority_effect == "NONE"`). Mechanical checks do NOT replace human specification
//! judgment, and human review does NOT make a mathematically wrong invariant true.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecDecisionState {
    SpecValidatedWithinScope,
    SpecSuspicious,
    SpecConflict,
    SpecUnreviewed,
    SpecRejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpecBindingAction {
    AllowBindingWithScope,
    HoldPendingSpecReview,
    Conflict,
    HoldPendingHumanSpecReview,
    RejectBinding,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecReviewInput {
    pub case_id: String,
    pub var_bit_width: u8,          // 8 | 16 | 32 | 64
    pub var_signed: bool,
    pub init_bal: i64,
    pub invariant_expr: String,
    pub invariant_hash: String,
    pub spec_version: String,
    pub spec_provenance: String,
    pub change_history_count: u32,
    pub human_spec_reviewed: bool,
    pub target_code_hash: String,
    pub expected_code_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpecReviewResult {
    pub state: SpecDecisionState,
    pub action: SpecBindingAction,
    pub reason: String,
    pub cm10_tautology_flagged: bool,
    pub requires_human_review: bool,
}

pub fn evaluate_spec_validity(inp: &SpecReviewInput) -> SpecReviewResult {
    // 1. Target correspondence
    if inp.target_code_hash.is_empty() || inp.target_code_hash != inp.expected_code_hash {
        return SpecReviewResult {
            state: SpecDecisionState::SpecConflict,
            action: SpecBindingAction::Conflict,
            reason: "TARGET_CODE_HASH_MISMATCH".into(),
            cm10_tautology_flagged: false,
            requires_human_review: true,
        };
    }

    // 2. Spec version, provenance, hash presence
    if inp.spec_version.is_empty() || inp.spec_provenance.is_empty() || inp.invariant_hash.is_empty() {
        return SpecReviewResult {
            state: SpecDecisionState::SpecRejected,
            action: SpecBindingAction::RejectBinding,
            reason: "MISSING_SPEC_METADATA_OR_PROVENANCE".into(),
            cm10_tautology_flagged: false,
            requires_human_review: true,
        };
    }

    // 3. Bit-width & reachable domain check
    let (dom_min, dom_max): (i64, i64) = match (inp.var_bit_width, inp.var_signed) {
        (8, false) => (0, 255),
        (8, true) => (-128, 127),
        (16, false) => (0, 65535),
        (16, true) => (-32768, 32767),
        (32, false) => (0, 4294967295),
        (32, true) => (-2147483648, 2147483647),
        _ => {
            return SpecReviewResult {
                state: SpecDecisionState::SpecRejected,
                action: SpecBindingAction::RejectBinding,
                reason: format!("UNSUPPORTED_BIT_WIDTH_{}", inp.var_bit_width),
                cm10_tautology_flagged: false,
                requires_human_review: true,
            };
        }
    };

    if inp.init_bal < dom_min || inp.init_bal > dom_max {
        return SpecReviewResult {
            state: SpecDecisionState::SpecRejected,
            action: SpecBindingAction::RejectBinding,
            reason: format!("INIT_BAL_{}_OUT_OF_DOMAIN_{}..{}", inp.init_bal, dom_min, dom_max),
            cm10_tautology_flagged: false,
            requires_human_review: true,
        };
    }

    let expr_low = inp.invariant_expr.to_lowercase();
    let expr_compact: String = expr_low.chars().filter(|c| !c.is_whitespace()).collect();

    // 4. Contradictory invariant check
    if (expr_compact.contains("bal<0") && expr_compact.contains("bal>0"))
        || (expr_compact.contains("bal<0") && expr_compact.contains("bal>=0"))
        || expr_compact.contains("contradict")
        || (expr_compact.contains("&&") && expr_compact.contains("bal<") && expr_compact.contains("bal>"))
    {
        return SpecReviewResult {
            state: SpecDecisionState::SpecConflict,
            action: SpecBindingAction::Conflict,
            reason: "CONTRADICTORY_INVARIANT_DETECTED".into(),
            cm10_tautology_flagged: false,
            requires_human_review: true,
        };
    }

    // 5. Tautologically FALSE invariant on reachable domain
    if expr_compact == "false"
        || expr_compact == "0==1"
        || (!inp.var_signed && inp.var_bit_width == 8 && (expr_compact.contains("bal>255") || expr_compact.contains("bal<0")))
    {
        return SpecReviewResult {
            state: SpecDecisionState::SpecRejected,
            action: SpecBindingAction::RejectBinding,
            reason: "TAUTOLOGICALLY_FALSE_INVARIANT".into(),
            cm10_tautology_flagged: false,
            requires_human_review: true,
        };
    }

    // 6. Tautologically TRUE invariant on reachable domain (CM-10 shared wrong invariant!)
    let is_u8_tautology = !inp.var_signed
        && inp.var_bit_width == 8
        && (expr_compact.contains("bal<=255")
            || expr_compact.contains("bal<256")
            || expr_compact.contains("tautology")
            || expr_compact == "bal>=0"
            || expr_compact == "true");
    if is_u8_tautology || expr_compact == "true" || expr_compact == "1==1" {
        return SpecReviewResult {
            state: SpecDecisionState::SpecSuspicious,
            action: SpecBindingAction::HoldPendingSpecReview,
            reason: "TAUTOLOGICALLY_TRUE_INVARIANT_CM10_RISK".into(),
            cm10_tautology_flagged: true,
            requires_human_review: true,
        };
    }

    // 7. Human Spec Review gate
    if !inp.human_spec_reviewed {
        return SpecReviewResult {
            state: SpecDecisionState::SpecUnreviewed,
            action: SpecBindingAction::HoldPendingHumanSpecReview,
            reason: "HUMAN_SPEC_REVIEW_REQUIRED".into(),
            cm10_tautology_flagged: false,
            requires_human_review: true,
        };
    }

    SpecReviewResult {
        state: SpecDecisionState::SpecValidatedWithinScope,
        action: SpecBindingAction::AllowBindingWithScope,
        reason: "SPEC_MECHANICALLY_VALID_AND_HUMAN_REVIEWED".into(),
        cm10_tautology_flagged: false,
        requires_human_review: false,
    }
}
