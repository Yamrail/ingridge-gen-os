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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePermit {
    pub target_node_id: String,
    pub receipt_sha256: String,
}

pub fn evaluate_closure(
    node_id: &str,
    tool_success: bool,
    _external_hits: &[RagSearchHit],
    receipt: Option<&HumanApprovalReceipt>,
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
    if r.receipt_sha256.len() != 64 || !r.receipt_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ClosureError::InvalidSha256Format);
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
