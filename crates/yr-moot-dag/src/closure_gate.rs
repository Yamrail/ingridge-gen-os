/// External L1-L2 input (RAG_HIT / SEARCH_HIT) cannot be promoted directly to Evidence or Authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RagSearchHit {
    pub source_label: String,
    pub snippet_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptScope {
    VisualOnly,
    Security,
    Data,
    Docs,
    FullRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptStatus {
    Accepted,
    Rejected,
    Hold,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanApprovalReceipt {
    pub receipt_id: String,
    pub target_node_id: String,
    pub accepted_commit_sha: String,
    pub scope: ReceiptScope,
    pub status: ReceiptStatus,
    pub approver_role: String,
    pub receipt_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureError {
    ToolSuccessInsufficient,
    ExternalHitNotAuthority,
    MissingHumanReceipt,
    InvalidReceiptScope,
    InvalidReceiptStatus,
    InvalidApproverRole,
    InvalidSha256Format,
    ReceiptDigestMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePermit {
    pub target_node_id: String,
    pub receipt_sha256: String,
}

/// Canonical SHA-256 validator: requires exactly 64 lowercase hexadecimal characters (`0-9a-f`).
pub fn is_canonical_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn evaluate_closure(
    node_id: &str,
    tool_success: bool,
    external_hits: &[RagSearchHit],
    receipt: Option<&HumanApprovalReceipt>,
) -> Result<ClosurePermit, ClosureError> {
    evaluate_closure_with_expected_digest(node_id, tool_success, external_hits, receipt, None)
}

/// Evaluates closure with canonical lowercase SHA-256 format validation and optional
/// independent digest-content verification (separating format from identity).
pub fn evaluate_closure_with_expected_digest(
    node_id: &str,
    tool_success: bool,
    _external_hits: &[RagSearchHit],
    receipt: Option<&HumanApprovalReceipt>,
    expected_receipt_sha256: Option<&str>,
) -> Result<ClosurePermit, ClosureError> {
    let r = receipt.ok_or(if tool_success {
        ClosureError::ToolSuccessInsufficient
    } else {
        ClosureError::MissingHumanReceipt
    })?;
    if r.approver_role != "HUMAN_ONLY" {
        return Err(ClosureError::InvalidApproverRole);
    }
    if r.status != ReceiptStatus::Accepted {
        return Err(ClosureError::InvalidReceiptStatus);
    }
    if r.scope != ReceiptScope::FullRelease {
        return Err(ClosureError::InvalidReceiptScope);
    }
    if !is_canonical_sha256_hex(&r.receipt_sha256) {
        return Err(ClosureError::InvalidSha256Format);
    }
    if let Some(exp) = expected_receipt_sha256 {
        if !is_canonical_sha256_hex(exp) || r.receipt_sha256 != exp {
            return Err(ClosureError::ReceiptDigestMismatch);
        }
    }
    if r.target_node_id != node_id {
        return Err(ClosureError::MissingHumanReceipt);
    }
    Ok(ClosurePermit {
        target_node_id: node_id.to_string(),
        receipt_sha256: r.receipt_sha256.clone(),
    })
}

/// Explicitly blocks promoting a raw RAG_HIT / SEARCH_HIT into ClosurePermit.
pub fn promote_external_hit(_hit: &RagSearchHit) -> Result<ClosurePermit, ClosureError> {
    Err(ClosureError::ExternalHitNotAuthority)
}
