//! YamRail Factory layer (Campaign Gate) — rapid prototype v0.5.2.
//!
//! 経理・総務部門: the Fleet layer (mcaf-router) closes a single task.
//! This layer wraps it from outside and closes the campaign: parent budget,
//! spec dedup with spend inheritance, HOLD aggregation, wall-clock /
//! read-token caps, and progress-gated escalation.
//!
//! Design principles (YAMRAIL-FACTORY-PROTO-Q001, hardened by
//! YAMRAIL-FACTORY-PROTO-FIX-Q002 / Gemini edge & concurrency audit):
//! - Never trust self/host-reported values (e.g. `fleet_remaining`).
//!   The gate owns the ledger; callers only present requests and proofs.
//! - Non-destructive: existing router/genka/hitl/fingerprint logic is not
//!   modified. This crate only decides task issuance, budget allocation,
//!   escalation, and HOLD presentation.
//! - Fail-closed: cap reached, inconsistency, zero progress, or reservation
//!   contention all return an explicit `Denied`. No silent degradation,
//!   no automatic reset. Integer overflow is `Denied`, never a panic.
//! - Atomicity (FIX-C3): `admit_task` / `settle_task` precompute every
//!   checked operation in locals and commit at the end. On `Err`, `self`
//!   is completely unchanged — no ghost settlement, no reservation leak.
//! - Audit-ready: clear types and invariant comments for later review
//!   (Claude: authority/ledger integrity; Gemini: edge/concurrency).
//!
//! Invariants:
//! - F1: campaign total (spent + reserved) never exceeds parent budget;
//!   reissue does not increase it. `reserved <= remaining` always holds,
//!   including after an overrun settle (FIX-C2: deduction clamps so other
//!   tasks' reservations stay covered, and the campaign freezes).
//! - F2: reissue of an identical spec fingerprint inherits past spend;
//!   without progress advance it is denied, not re-funded. The presented
//!   proof is consumed at admit time (FIX-C1), and the same fingerprint
//!   cannot be in-flight twice.
//! - F3: promotion/topup never fires on failure streak alone; it requires
//!   a valid progress proof that strictly advanced (FIX-M8 validity).
//! - F4: human-presented HOLDs are aggregated per reason code; presentation
//!   count <= bucket count (+ irreversible items, never aggregated;
//!   irreversible detection is trim + ASCII case-insensitive, FIX-M6).
//!   Bulk approval is bound to count + aggregate hash, and that binding is
//!   recorded inside the hash-chained ledger entry (FIX-M7).
//! - F5: wall-clock deadline and read-token total have caps independent
//!   of the Fleet step cap (GLOBAL_CAP). Read tokens are reserved at
//!   admit time, not only counted at settle (FIX-H4).
//! - F7: ledger transitions are SHA-256 hash-chained with length-prefixed
//!   string fields (FIX-M8); host-reported balances are never accepted.
//! - F8: every cap hit is an explicit HOLD/Denied (fail-closed).
//! - Lease (FIX-H5): an admitted task that never settles is force-settled
//!   at its worst-case estimate after `lease_ttl_secs`, so a crashed
//!   worker cannot freeze reservations forever.
//! - Freeze/thaw (V030-1, Q005): any overrun freezes the campaign
//!   instantly (`HOLD_CAMPAIGN_FROZEN` for every later admit). Thaw is
//!   possible only via an explicit Human Gate `ThawApproval` recorded in
//!   the hash-chained ledger; a re-overrun after thaw re-freezes. There
//!   is no unconditional unfreeze path in the production build.
//! - Dedup granularity (V030-2, Q005): the F2 dedup key includes trial
//!   context (`model_id` / `run_id`) when presented. Same spec + same
//!   context reissue without progress advance denies; a model switch or
//!   a different run is a legitimate retry and admits (still bounded by
//!   F1 parent budget). Empty context reproduces v0.2.0 spec-only dedup.
//!   Context is caller-asserted: rotating run ids bypasses F2 exactly
//!   like paraphrase does, and F1 remains the bounded-damage layer.
//!   Approximate (similarity) dedup never auto-blocks.
//! - Signed authority (V040, Q006): context and progress are no longer
//!   caller-asserted. Every admit must carry an Orchestrator-signed
//!   RunContext (campaign/spec/model/run bound, nonce-unique, distinct
//!   run_id issuance capped per campaign), and every escalation or
//!   reissue-progress claim must carry a Verifier-signed
//!   SignedProgressProof (artifact-hash transition, proof_id single-use).
//!   Keys are role-separated (Orchestrator != Verifier) and their
//!   registration/revocation is a Human Gate operation recorded in the
//!   hash-chained ledger. Unsigned, mis-signed, cross-role, revoked-key,
//!   or replayed tokens deny fail-closed. This closes CASE04e run_id
//!   rotation and CASE04b forged-proof slip-throughs measured in Q005;
//!   paraphrase reissue with legitimately signed context remains
//!   possible and stays bounded by F1.
//! - Settle carries no progress (FIX-V041, Q005 Option B): settle_task
//!   is accounting only (actuals, read tokens, reservation release).
//!   It takes no progress argument at all, so an unsigned progress
//!   claim is unrepresentable in the public API, not merely rejected.
//!   Progress baselines move only when a Verifier-signed
//!   SignedProgressProof is consumed at reissue admit or escalation.
//!   (v0.4.0 settle accepted an unsigned ProgressProof; a poisoned
//!   checks_passed = u64::MAX permanently locked its dedup context.)
//! - Stop design (V050, Q008, from 2.5ch thread 5733 takeaways):
//!   revival-path inventory (reservations/leases, escalation surface,
//!   active keys, HOLD queue, dedup contexts, entry point, resumed
//! - Crypto hardening (V051, Q013, closing Q012 V1-V6): authenticated
//!   control plane (bootstrap HumanGate key mandatory; register /
//!   revoke / stop / thaw / HOLD approval / quiet reissue are signed
//!   control commands binding domain+campaign+control_seq+expiry+op;
//!   settle is a signed settlement), funding-epoch fencing + token
//!   expiry on run contexts and progress proofs, monotonic clock
//!   watermark + signed timestamps for quiet checks, two-layer revival
//!   accounting (unauthenticated probes never brick; only attributed
//!   attempts count, with capped HumanGate quiet reissue), bound
//!   genesis + rich ADMIT/SETTLE metadata + external ledger anchor,
//!   SecretKeyBytes zeroization and injective Option TLV encoding.
//!   quota) enumerated explicitly; stop confirmation closes only when
//!   no path blocks it for the stop kind. Quiet-window check: one
//!   scheduled confirmation after the next would-have-run instant,
//!   consumed exactly once, so the check itself never becomes a
//!   watcher. Stop kinds pause / retire / emergency-stop declare what
//!   may remain (reservations, queue, keys, dedup records) and are
//!   enforced at admit / escalation / key-registration / HOLD-approval
//!   / thaw. Denied revival attempts while stopped are counted
//!   (`revival_attempts`); that counter is the one deliberate exception
//!   to admit Err-atomicity, and it changes no accounting state.

pub mod authority;
pub mod containment;
pub mod ed25519;
pub mod generation;
pub mod kern_boundary;
mod persist;
pub mod sha256;
pub mod sha512;

pub use generation::{
    GenerationBinding, GenerationError, GenerationEventType, IsolationProfile,
};

use std::collections::{BTreeMap, BTreeSet};

use ed25519::{public_key_from_seed_material, validate_verifying_key, AsymmetricVerifier, Ed25519Verifier, SigningKey};
pub use containment::{
    capability_token_hash_hex, containment_public_key, CapabilityMinter, CapabilityScope,
    CapabilityToken, DeterministicProofAnchor, EgressProxy, EpochSync, FsMode, MeteredCall,
    ProxyHoldReceipt, ProxySettlementReceipt, CAPABILITY_TTL_HARD_MAX_SECS, IRREVERSIBLE_TOOLS,
};
pub use authority::SecretKeyBytes;
use sha256::{hex, sha256};

/// Money unit: integer micro-USD, same accounting unit as GENKA.
pub type MicroUsd = u64;

/// Reason code that must never be aggregated into a bucket: irreversible
/// actions always get individual human review (F4).
pub const REASON_AWAIT_HITL_IRREVERSIBLE: &str = "AWAIT_HITL_IRREVERSIBLE";

/// Reason code submitted when a lease expires and the gate force-settles
/// the task at its worst-case estimate (FIX-H5).
pub const REASON_HOLD_LEASE_EXPIRED: &str = "HOLD_LEASE_EXPIRED";

/// Maximum sample ids retained per HOLD bucket for human presentation.
pub const HOLD_SAMPLE_MAX: usize = 5;

/// FIX-M6: irreversible detection is whitespace- and ASCII-case-insensitive,
/// so `" await_hitl_irreversible "` cannot slip into an aggregate bucket.
pub fn is_irreversible_reason(reason_code: &str) -> bool {
    // Q015 T4: any reason code naming irreversibility is bucket-
    // ineligible, not only the canonical code, so a catastrophic
    // item cannot hide under a near-miss label. Scope-based
    // routing (submit_hold_scoped) covers labels that hide it
    // entirely; the gate cannot infer semantics from a bare code.
    reason_code
        .trim()
        .to_ascii_uppercase()
        .contains("IRREVERSIBLE")
}

/// Length-prefixed string encoding for hash inputs (FIX-M8). A `\0`
/// separator is ambiguous when the input itself contains `\0`; a u64
/// length prefix is not.
fn push_length_prefixed(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

/// Q013 H6: injective Option encoding for hash/MAC inputs:
/// 0x00 = None, 0x01 || bytes = Some. Replaces `unwrap_or(0)`, under
/// which None and Some(0) collided (Q012 V2-2).
fn push_option_u64(buf: &mut Vec<u8>, v: Option<u64>) {
    match v {
        None => buf.push(0x00),
        Some(n) => {
            buf.push(0x01);
            buf.extend_from_slice(&n.to_be_bytes());
        }
    }
}

fn push_option_str(buf: &mut Vec<u8>, v: Option<&str>) {
    match v {
        None => buf.push(0x00),
        Some(s) => {
            buf.push(0x01);
            push_length_prefixed(buf, s);
        }
    }
}

// ---------------------------------------------------------------------------
// Denials
// ---------------------------------------------------------------------------

/// Explicit fail-closed denial. `code()` is the stable reason string that
/// would surface in receipts / HOLD queues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    /// F1: parent budget (remaining minus reserved) cannot cover estimate,
    /// or the campaign is frozen after an overrun (FIX-C2).
    HoldCampaignBudget,
    /// F2: identical spec reissued without progress advance, same spec
    /// already in-flight, or task_id reuse (FIX-C1 / FIX-M8).
    HoldDuplicateSpec,
    /// F5: wall-clock deadline or read-token cap exceeded.
    HoldWallOrReadCap,
    /// Campaign task-count cap reached.
    HoldTasksCap,
    /// F3: escalation/topup/reissue without progress advance, or an
    /// invalid progress proof (FIX-M8).
    HoldNoProgress,
    /// Checked arithmetic overflowed; treated as denial, never panic.
    HoldOverflow,
    /// settle/escalate referenced a task/spec the gate does not know.
    HoldUnknownTask,
    /// F4: bulk-approval binding (count + aggregate hash) mismatch.
    HoldBucketBindingMismatch,
    /// F4: bucket does not exist (already approved or never created).
    HoldUnknownBucket,
    /// F4/FIX-M6: irreversible item not in the individual-review queue.
    HoldUnknownIrreversible,
    /// V030-1: campaign frozen after an overrun; thaw requires an
    /// explicit Human Gate approval. Distinct from budget exhaustion
    /// so receipts/queues can route to the thaw-approval path.
    HoldCampaignFrozen,
    /// V030-1: thaw requested while the campaign is not frozen.
    HoldNotFrozen,
    /// V030-1: thaw approval structurally invalid (empty ids/reason,
    /// non-positive revised cap, zero resumed-task quota, ...).
    HoldInvalidThawApproval,
    /// V040-2: missing/invalid Orchestrator-signed RunContext (unknown,
    /// revoked, or wrong-role key; field mismatch; bad signature; nonce
    /// replay; run_id issuance cap exceeded).
    HoldInvalidRunContext,
    /// V040-3: missing/invalid Verifier-signed progress proof (unsigned
    /// claim, unknown/revoked/wrong-role key, field mismatch, bad signature,
    /// prev == next artifact hash, proof_id replay).
    HoldInvalidProgressProof,
    /// V040-1: key registration/revocation rejected (duplicate key_id,
    /// empty id/material, unknown or already-revoked key).
    HoldInvalidKey,
    /// V050: explicit pause stop; thaw approval is the only way back.
    HoldCampaignPaused,
    /// V050: retired campaign; terminal, no thaw, no new keys.
    HoldCampaignRetired,
    /// V050: emergency stop; thaw gated on inventory-clear stop
    /// confirmation plus a recorded quiet check.
    HoldEmergencyStopped,
    /// V050: stop confirmation refused; revival paths still block it.
    HoldRevivalPathsOpen,
    /// V050: quiet check not yet due, already consumed, or none
    /// scheduled. The check fires exactly once and then closes.
    HoldQuietCheckPending,
    /// Q013 H1: control command missing/forged/replayed/expired,
    /// wrong role, or operation mismatch. One code for all
    /// unauthenticated control-plane presentations (no oracle).
    HoldInvalidControlCommand,
    /// Q013 H1: settlement instruction missing/forged/replayed/
    /// expired or wrong role.
    HoldInvalidSettlement,
    /// Q013 H3: caller time rolled back or jumped beyond
    /// `max_clock_advance_secs` from the gate watermark.
    HoldClockAnomaly,
    /// Q013 H3: signed timestamp missing/forged/replayed, wrong
    /// role, or bound to a stale ledger head.
    HoldInvalidTimestamp,
    /// Q013 H5: ledger does not extend the external anchor
    /// (truncated, forked, or another campaign's chain).
    HoldAnchorMismatch,
    /// Q014 P2: snapshot write failed or store lock held by another
    /// gate/process. Mutations deny fail-closed once persistence
    /// has failed; the last durable snapshot remains intact.
    HoldPersistence,
    /// Q014 P2: store file corrupt/truncated/tampered/foreign or
    /// missing on open. Never silently repaired.
    HoldStoreCorrupt,
    /// Q015: capability token / proxy receipt / epoch sync invalid,
    /// expired, old-epoch, revoked, out-of-scope, or over ceiling.
    /// One code for all containment presentations (no oracle).
    HoldInvalidCapability,
    /// Q015 T5: per-campaign escalation grant cap reached; further
    /// topups deny regardless of proof count (injection bound).
    HoldEscalationCap,
}

impl Deny {
    pub fn code(self) -> &'static str {
        match self {
            Deny::HoldCampaignBudget => "HOLD_CAMPAIGN_BUDGET",
            Deny::HoldDuplicateSpec => "HOLD_DUPLICATE_SPEC",
            Deny::HoldWallOrReadCap => "HOLD_WALL_OR_READ_CAP",
            Deny::HoldTasksCap => "HOLD_TASKS_CAP",
            Deny::HoldNoProgress => "HOLD_NO_PROGRESS",
            Deny::HoldOverflow => "HOLD_OVERFLOW",
            Deny::HoldUnknownTask => "HOLD_UNKNOWN_TASK",
            Deny::HoldBucketBindingMismatch => "HOLD_BUCKET_BINDING_MISMATCH",
            Deny::HoldUnknownBucket => "HOLD_UNKNOWN_BUCKET",
            Deny::HoldUnknownIrreversible => "HOLD_UNKNOWN_IRREVERSIBLE",
            Deny::HoldCampaignFrozen => "HOLD_CAMPAIGN_FROZEN",
            Deny::HoldNotFrozen => "HOLD_NOT_FROZEN",
            Deny::HoldInvalidThawApproval => "HOLD_INVALID_THAW_APPROVAL",
            Deny::HoldInvalidRunContext => "HOLD_INVALID_RUN_CONTEXT",
            Deny::HoldInvalidProgressProof => "HOLD_INVALID_PROGRESS_PROOF",
            Deny::HoldInvalidKey => "HOLD_INVALID_KEY",
            Deny::HoldCampaignPaused => "HOLD_CAMPAIGN_PAUSED",
            Deny::HoldCampaignRetired => "HOLD_CAMPAIGN_RETIRED",
            Deny::HoldEmergencyStopped => "HOLD_EMERGENCY_STOPPED",
            Deny::HoldRevivalPathsOpen => "HOLD_REVIVAL_PATHS_OPEN",
            Deny::HoldQuietCheckPending => "HOLD_QUIET_CHECK_PENDING",
            Deny::HoldInvalidControlCommand => "HOLD_INVALID_CONTROL_COMMAND",
            Deny::HoldInvalidSettlement => "HOLD_INVALID_SETTLEMENT",
            Deny::HoldClockAnomaly => "HOLD_CLOCK_ANOMALY",
            Deny::HoldInvalidTimestamp => "HOLD_INVALID_TIMESTAMP",
            Deny::HoldAnchorMismatch => "HOLD_ANCHOR_MISMATCH",
            Deny::HoldPersistence => "HOLD_PERSISTENCE",
            Deny::HoldStoreCorrupt => "HOLD_STORE_CORRUPT",
            Deny::HoldInvalidCapability => "HOLD_INVALID_CAPABILITY",
            Deny::HoldEscalationCap => "HOLD_ESCALATION_CAP",
        }
    }
}

// ---------------------------------------------------------------------------
// Progress proof (F3)
// ---------------------------------------------------------------------------

/// Deterministic progress evidence, e.g. Grounding Gate VERIFIED count.
/// This bare struct is never accepted by any public entry point: it
/// exists only as the authenticated inner claim of a Verifier-signed
/// SignedProgressProof and as the gate's internal baseline record.
/// Self-reported progress is therefore unrepresentable in the API
/// (FIX-V041: settle_task's unsigned progress parameter was removed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgressProof {
    pub checks_passed: u64,
    pub checks_total: u64,
    pub evidence_sha256: [u8; 32],
}

impl ProgressProof {
    pub fn zero() -> Self {
        ProgressProof {
            checks_passed: 0,
            checks_total: 0,
            evidence_sha256: [0u8; 32],
        }
    }

    /// FIX-M8: structural validity. `checks_passed > checks_total` and a
    /// zero evidence hash are not proofs; presenting one denies with
    /// `HoldNoProgress` wherever a proof is consumed.
    pub fn is_valid(&self) -> bool {
        self.checks_passed <= self.checks_total && self.evidence_sha256 != [0u8; 32]
    }

    /// Strict advance over `prev`: more checks passed, no regression.
    /// Equal passed count (even with a different evidence hash) is NOT
    /// advance — churn is not progress.
    pub fn advanced_over(&self, prev: &ProgressProof) -> bool {
        self.checks_passed > prev.checks_passed
    }
}

// ---------------------------------------------------------------------------
// Spec fingerprint (F2)
// ---------------------------------------------------------------------------

/// Normalize spec text for fingerprinting. Full text, no line truncation
/// (the Fleet fingerprint's 12-line truncation is for failure bodies and
/// is too short for spec identity).
///
/// Normalization is deliberately conservative: line endings unified,
/// per-line trailing whitespace stripped, blank edge lines dropped,
/// internal space/tab runs collapsed to one space. It does NOT fold case,
/// punctuation, or wording: paraphrase reissue is a known residual
/// (approximate dedup is a human decision, not silently implemented).
pub fn normalize_spec(spec: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for raw in spec.lines() {
        let mut line = String::with_capacity(raw.len());
        let mut last_was_space = false;
        for ch in raw.trim_end().chars() {
            if ch == ' ' || ch == '\t' {
                if !last_was_space {
                    line.push(' ');
                }
                last_was_space = true;
            } else {
                line.push(ch);
                last_was_space = false;
            }
        }
        lines.push(line.trim_start().to_string());
    }
    while lines.first().map(|l| l.is_empty()).unwrap_or(false) {
        lines.remove(0);
    }
    while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    lines.join("\n")
}

/// Spec fingerprint: SHA-256 over a domain separator + length-prefixed
/// normalized full text (FIX-M8 length prefixing).
pub fn spec_fingerprint(spec: &str) -> String {
    let normalized = normalize_spec(spec);
    let mut buf = Vec::with_capacity(normalized.len() + 32);
    push_length_prefixed(&mut buf, "factory-spec-v2");
    push_length_prefixed(&mut buf, &normalized);
    hex(&sha256(&buf))
}

/// V030-2: F2 dedup key = spec fingerprint scoped by trial context.
/// Both context fields empty -> the bare spec fingerprint (v0.2.0
/// behavior, so existing callers/tests keep their semantics). Any
/// context present -> domain-separated hash over spec + model + run,
/// length-prefixed. Same-condition reissue collides; model switch or
/// different run does not.
pub fn dedup_key(spec_fingerprint_hex: &str, model_id: &str, run_id: &str) -> String {
    if model_id.is_empty() && run_id.is_empty() {
        return spec_fingerprint_hex.to_string();
    }
    let mut buf = Vec::with_capacity(spec_fingerprint_hex.len() + model_id.len() + run_id.len() + 48);
    push_length_prefixed(&mut buf, "factory-dedup-v3");
    push_length_prefixed(&mut buf, spec_fingerprint_hex);
    push_length_prefixed(&mut buf, model_id);
    push_length_prefixed(&mut buf, run_id);
    hex(&sha256(&buf))
}

// ---------------------------------------------------------------------------
// Signed authority (V040, Q006)
// ---------------------------------------------------------------------------

/// Key roles are strictly separated: an Orchestrator key cannot sign a
/// progress proof and a Verifier key cannot sign a run context. Role is
/// bound at registration (Human Gate) and checked at every verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    Orchestrator,
    Verifier,
    /// Q013 H1: signs control-plane commands. Bootstrap key is
    /// mandatory at campaign open; last active HumanGate key cannot
    /// be revoked (lockout prevention).
    HumanGate,
    /// Q013 H3: signs timestamps for quiet-window checks (HumanGate
    /// may also sign timestamps).
    TimeOracle,
    /// Q015: Egress/Execution Proxy; signs authoritative
    /// settlement receipts and interception HOLDs.
    Proxy,
    /// Q015: capability minter public key (signing seed lives in
    /// the separate CapabilityMinter component, never in the gate).
    GateMinter,
}

impl KeyRole {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyRole::Orchestrator => "ORCHESTRATOR",
            KeyRole::Verifier => "VERIFIER",
            KeyRole::HumanGate => "HUMAN_GATE",
            KeyRole::TimeOracle => "TIME_ORACLE",
            KeyRole::Proxy => "PROXY",
            KeyRole::GateMinter => "GATE_MINTER",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Active,
    Revoked,
}

/// Orchestrator-signed run context (V040-2). Binds campaign, spec,
/// model, and run; `issued_at_seq` is a per-key nonce (single-use at
/// the gate, so a captured token cannot be replayed for another admit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRunContext {
    pub key_id: String,
    pub campaign_id: String,
    pub spec_fingerprint: String,
    pub model_id: String,
    pub run_id: String,
    pub issued_at_seq: u64,
    /// Q013 H2: funding epoch this token was issued under. Any
    /// freeze/stop/thaw boundary increments the epoch and permanently
    /// invalidates older tokens (delayed-use fencing).
    pub epoch: u64,
    /// Q013 H2: expiry (unix seconds); verified against admit time.
    pub expires_at_unix: i64,
    pub signature_hex: String,
}

/// Verifier-signed progress proof (V040-3). Binds campaign and dedup
/// scope, and requires a real artifact transition
/// (`prev_artifact_sha256 != next_artifact_sha256`): churn with no
/// artifact change is not progress. `proof_id` is single-use at the
/// gate. Check counts ride inside the signed envelope so the F2/F3
/// monotonic-advance logic consumes authenticated numbers only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedProgressProof {
    pub proof_id: String,
    pub key_id: String,
    pub campaign_id: String,
    pub dedup_key: String,
    pub prev_artifact_sha256: [u8; 32],
    pub next_artifact_sha256: [u8; 32],
    pub checks_passed: u64,
    pub checks_total: u64,
    /// Q013 H2: funding epoch fencing (see SignedRunContext).
    pub epoch: u64,
    /// Q013 H2: expiry (unix seconds).
    pub expires_at_unix: i64,
    pub signature_hex: String,
}

impl SignedProgressProof {
    /// The authenticated inner progress claim (evidence = next artifact).
    pub fn progress(&self) -> ProgressProof {
        ProgressProof {
            checks_passed: self.checks_passed,
            checks_total: self.checks_total,
            evidence_sha256: self.next_artifact_sha256,
        }
    }
}

fn run_context_canonical(ctx: &SignedRunContext) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160);
    push_length_prefixed(&mut buf, "factory-run-context-v52");
    push_length_prefixed(&mut buf, &ctx.key_id);
    push_length_prefixed(&mut buf, &ctx.campaign_id);
    push_length_prefixed(&mut buf, &ctx.spec_fingerprint);
    push_length_prefixed(&mut buf, &ctx.model_id);
    push_length_prefixed(&mut buf, &ctx.run_id);
    buf.extend_from_slice(&ctx.issued_at_seq.to_be_bytes());
    buf.extend_from_slice(&ctx.epoch.to_be_bytes());
    buf.extend_from_slice(&ctx.expires_at_unix.to_be_bytes());
    buf
}

fn progress_proof_canonical(proof: &SignedProgressProof) -> Vec<u8> {
    let mut buf = Vec::with_capacity(224);
    push_length_prefixed(&mut buf, "factory-progress-proof-v52");
    push_length_prefixed(&mut buf, &proof.proof_id);
    push_length_prefixed(&mut buf, &proof.key_id);
    push_length_prefixed(&mut buf, &proof.campaign_id);
    push_length_prefixed(&mut buf, &proof.dedup_key);
    buf.extend_from_slice(&proof.prev_artifact_sha256);
    buf.extend_from_slice(&proof.next_artifact_sha256);
    buf.extend_from_slice(&proof.checks_passed.to_be_bytes());
    buf.extend_from_slice(&proof.checks_total.to_be_bytes());
    buf.extend_from_slice(&proof.epoch.to_be_bytes());
    buf.extend_from_slice(&proof.expires_at_unix.to_be_bytes());
    buf
}

/// Orchestrator-side signer helper. In production the Orchestrator
/// holds its key outside the gate; the gate only verifies.
#[allow(clippy::too_many_arguments)]
pub fn sign_run_context(
    seed_material: &[u8],
    key_id: &str,
    campaign_id: &str,
    spec_fingerprint_hex: &str,
    model_id: &str,
    run_id: &str,
    issued_at_seq: u64,
    epoch: u64,
    expires_at_unix: i64,
) -> SignedRunContext {
    let mut ctx = SignedRunContext {
        key_id: key_id.to_string(),
        campaign_id: campaign_id.to_string(),
        spec_fingerprint: spec_fingerprint_hex.to_string(),
        model_id: model_id.to_string(),
        run_id: run_id.to_string(),
        issued_at_seq,
        epoch,
        expires_at_unix,
        signature_hex: String::new(),
    };
    let sig = SigningKey::from_seed_material(seed_material).sign(&run_context_canonical(&ctx));
    ctx.signature_hex = hex(&sig);
    ctx
}

/// Verifier-side signer helper (deterministic gate outside the worker).
#[allow(clippy::too_many_arguments)]
pub fn sign_progress_proof(
    seed_material: &[u8],
    proof_id: &str,
    key_id: &str,
    campaign_id: &str,
    dedup_key_hex: &str,
    prev_artifact_sha256: [u8; 32],
    next_artifact_sha256: [u8; 32],
    checks_passed: u64,
    checks_total: u64,
    epoch: u64,
    expires_at_unix: i64,
) -> SignedProgressProof {
    let mut proof = SignedProgressProof {
        proof_id: proof_id.to_string(),
        key_id: key_id.to_string(),
        campaign_id: campaign_id.to_string(),
        dedup_key: dedup_key_hex.to_string(),
        prev_artifact_sha256,
        next_artifact_sha256,
        checks_passed,
        checks_total,
        epoch,
        expires_at_unix,
        signature_hex: String::new(),
    };
    let sig = SigningKey::from_seed_material(seed_material).sign(&progress_proof_canonical(&proof));
    proof.signature_hex = hex(&sig);
    proof
}

/// Decode a 128-char hex Ed25519 signature. Malformed is None.
fn decode_signature(signature_hex: &str) -> Option<[u8; 64]> {
    let bytes = signature_hex.as_bytes();
    if bytes.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    for i in 0..64 {
        let hi = char::from(bytes[i * 2]).to_digit(16)?;
        let lo = char::from(bytes[i * 2 + 1]).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}


// ---------------------------------------------------------------------------
// Q013 H1/H3/H5: authenticated control plane, signed settlement,
// signed timestamps, external ledger anchor.
// ---------------------------------------------------------------------------

/// Bootstrap HumanGate VERIFYING (public) key, mandatory at
/// campaign open (Q013 H1, Q014 P1). The gate holds no signing
/// material: `new` takes the 32-byte Ed25519 public key, and
/// `try_new` denies empty id, wrong length, non-canonical or
/// small-order keys rather than opening an unsigned gate.
#[derive(Debug, Clone)]
pub struct BootstrapKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
}

impl BootstrapKey {
    pub fn new(key_id: &str, public_key: &[u8]) -> Self {
        BootstrapKey {
            key_id: key_id.to_string(),
            public_key: public_key.to_vec(),
        }
    }
    /// Signer-side convenience: derive the public key from secret
    /// seed material held OUTSIDE the gate (test/CLI migration).
    pub fn from_seed_material(key_id: &str, seed_material: &[u8]) -> Self {
        BootstrapKey::new(key_id, &public_key_from_seed_material(seed_material))
    }
    pub fn public_key_array(&self) -> Option<[u8; 32]> {
        self.public_key.as_slice().try_into().ok()
    }
    /// Domain-separated fingerprint bound into genesis (H5).
    pub fn fingerprint_hex(&self) -> String {
        key_fingerprint_hex(&self.key_id, KeyRole::HumanGate, &self.public_key)
    }
}

/// Domain-separated key fingerprint (id + role + PUBLIC key hash).
pub fn key_fingerprint_hex(key_id: &str, role: KeyRole, public_key: &[u8]) -> String {
    let mut buf = Vec::with_capacity(key_id.len() + public_key.len() + 48);
    push_length_prefixed(&mut buf, "factory-key-fingerprint-v52");
    push_length_prefixed(&mut buf, key_id);
    push_length_prefixed(&mut buf, role.as_str());
    buf.extend_from_slice(&(public_key.len() as u64).to_be_bytes());
    buf.extend_from_slice(public_key);
    hex(&sha256(&buf))
}

/// One control-plane operation with all its arguments (Q013 H1).
/// Every field is bound into the command MAC; there is no unsigned
/// variant of any of these operations in the public API.
#[derive(Clone)]
pub enum ControlOperation {
    RegisterKey {
        key_id: String,
        role: KeyRole,
        /// 32-byte Ed25519 verifying (public) key only (Q014 P1).
        public_key: Vec<u8>,
    },
    RevokeKey {
        key_id: String,
    },
    StopCampaign {
        kind: StopKind,
        reason: String,
        now_unix: i64,
    },
    ThawCampaign {
        approval: ThawApproval,
    },
    ApproveHoldBucket {
        reason_code: String,
        expected_count: u64,
        expected_aggregate_sha256_hex: String,
    },
    ApproveIrreversible {
        item_id: String,
    },
    /// Q013 H4: reissue a quiet window after investigation.
    ReissueQuietWindow {
        reason: String,
        now_unix: i64,
    },
}

impl ControlOperation {
    pub fn tag(&self) -> &'static str {
        match self {
            ControlOperation::RegisterKey { .. } => "REGISTER_KEY",
            ControlOperation::RevokeKey { .. } => "REVOKE_KEY",
            ControlOperation::StopCampaign { .. } => "STOP_CAMPAIGN",
            ControlOperation::ThawCampaign { .. } => "THAW_CAMPAIGN",
            ControlOperation::ApproveHoldBucket { .. } => "APPROVE_HOLD_BUCKET",
            ControlOperation::ApproveIrreversible { .. } => "APPROVE_IRREVERSIBLE",
            ControlOperation::ReissueQuietWindow { .. } => "REISSUE_QUIET_WINDOW",
        }
    }
    fn canonical(&self, buf: &mut Vec<u8>) {
        push_length_prefixed(buf, self.tag());
        match self {
            ControlOperation::RegisterKey { key_id, role, public_key } => {
                push_length_prefixed(buf, key_id);
                push_length_prefixed(buf, role.as_str());
                buf.extend_from_slice(&(public_key.len() as u64).to_be_bytes());
                buf.extend_from_slice(public_key);
            }
            ControlOperation::RevokeKey { key_id } => push_length_prefixed(buf, key_id),
            ControlOperation::StopCampaign { kind, reason, now_unix } => {
                push_length_prefixed(buf, kind.code());
                push_length_prefixed(buf, reason);
                buf.extend_from_slice(&now_unix.to_be_bytes());
            }
            ControlOperation::ThawCampaign { approval } => {
                push_length_prefixed(buf, &approval.approval_id);
                push_length_prefixed(buf, &approval.approver_id);
                push_length_prefixed(buf, &approval.reason);
                buf.extend_from_slice(&approval.additional_budget_micro_usd.to_be_bytes());
                push_option_u64(buf, approval.revised_budget_cap_micro_usd);
                push_option_u64(buf, approval.max_resumed_tasks);
                push_length_prefixed(buf, &approval.issued_at_utc);
            }
            ControlOperation::ApproveHoldBucket {
                reason_code,
                expected_count,
                expected_aggregate_sha256_hex,
            } => {
                push_length_prefixed(buf, reason_code);
                buf.extend_from_slice(&expected_count.to_be_bytes());
                push_length_prefixed(buf, &expected_aggregate_sha256_hex.to_ascii_lowercase());
            }
            ControlOperation::ApproveIrreversible { item_id } => {
                push_length_prefixed(buf, item_id)
            }
            ControlOperation::ReissueQuietWindow { reason, now_unix } => {
                push_length_prefixed(buf, reason);
                buf.extend_from_slice(&now_unix.to_be_bytes());
            }
        }
    }
}

/// HumanGate-signed control command (Q013 H1). Payload binds
/// (domain_tag, campaign_id, control_seq strictly increasing,
/// expires_at_unix, operation + all arguments), length-prefixed.
/// Replay, cross-campaign transplant, and argument tampering deny.
#[derive(Clone)]
pub struct SignedControlCommand {
    pub key_id: String,
    pub campaign_id: String,
    pub control_seq: u64,
    pub expires_at_unix: i64,
    pub operation: ControlOperation,
    pub signature_hex: String,
}

fn control_command_canonical(cmd: &SignedControlCommand) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    push_length_prefixed(&mut buf, "factory-control-command-v52");
    push_length_prefixed(&mut buf, &cmd.key_id);
    push_length_prefixed(&mut buf, &cmd.campaign_id);
    buf.extend_from_slice(&cmd.control_seq.to_be_bytes());
    buf.extend_from_slice(&cmd.expires_at_unix.to_be_bytes());
    cmd.operation.canonical(&mut buf);
    buf
}

/// HumanGate-side signer helper.
pub fn sign_control_command(
    seed_material: &[u8],
    key_id: &str,
    campaign_id: &str,
    control_seq: u64,
    expires_at_unix: i64,
    operation: ControlOperation,
) -> SignedControlCommand {
    let mut cmd = SignedControlCommand {
        key_id: key_id.to_string(),
        campaign_id: campaign_id.to_string(),
        control_seq,
        expires_at_unix,
        operation,
        signature_hex: String::new(),
    };
    let sig = SigningKey::from_seed_material(seed_material).sign(&control_command_canonical(&cmd));
    cmd.signature_hex = hex(&sig);
    cmd
}

/// Signed settlement instruction (Q013 H1). Settle is no longer an
/// unsigned accounting call: an active Orchestrator or Verifier key
/// must sign (domain, campaign, task, actuals, settle_seq, expiry).
/// Deliberately NOT funding-epoch fenced: settlement is the drain
/// path and must keep working while frozen/stopped. It still carries
/// no progress argument (FIX-V041 unrepresentability preserved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSettlement {
    pub key_id: String,
    pub campaign_id: String,
    pub task_id: String,
    pub actual_micro_usd: MicroUsd,
    pub actual_read_tokens: u64,
    pub hold_reason: Option<String>,
    pub settle_seq: u64,
    pub expires_at_unix: i64,
    pub signature_hex: String,
}

fn settlement_canonical(st: &SignedSettlement) -> Vec<u8> {
    let mut buf = Vec::with_capacity(192);
    push_length_prefixed(&mut buf, "factory-settlement-v52");
    push_length_prefixed(&mut buf, &st.key_id);
    push_length_prefixed(&mut buf, &st.campaign_id);
    push_length_prefixed(&mut buf, &st.task_id);
    buf.extend_from_slice(&st.actual_micro_usd.to_be_bytes());
    buf.extend_from_slice(&st.actual_read_tokens.to_be_bytes());
    push_option_str(&mut buf, st.hold_reason.as_deref());
    buf.extend_from_slice(&st.settle_seq.to_be_bytes());
    buf.extend_from_slice(&st.expires_at_unix.to_be_bytes());
    buf
}

/// Orchestrator/Verifier-side settlement signer helper.
#[allow(clippy::too_many_arguments)]
pub fn sign_settlement(
    seed_material: &[u8],
    key_id: &str,
    campaign_id: &str,
    task_id: &str,
    actual_micro_usd: MicroUsd,
    actual_read_tokens: u64,
    hold_reason: Option<&str>,
    settle_seq: u64,
    expires_at_unix: i64,
) -> SignedSettlement {
    let mut st = SignedSettlement {
        key_id: key_id.to_string(),
        campaign_id: campaign_id.to_string(),
        task_id: task_id.to_string(),
        actual_micro_usd,
        actual_read_tokens,
        hold_reason: hold_reason.map(|s| s.to_string()),
        settle_seq,
        expires_at_unix,
        signature_hex: String::new(),
    };
    let sig = SigningKey::from_seed_material(seed_material).sign(&settlement_canonical(&st));
    st.signature_hex = hex(&sig);
    st
}

/// Signed timestamp for quiet-window checks (Q013 H3): HumanGate or
/// TimeOracle signs (domain, campaign, now, ledger head, ts_seq).
/// Caller-fabricated time (Q012 V5-2 i64::MAX) cannot pass: the MAC,
/// the head binding, the seq, and the clock watermark all gate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTimestamp {
    pub key_id: String,
    pub campaign_id: String,
    pub now_unix: i64,
    pub ledger_head_sha256_hex: String,
    pub ts_seq: u64,
    pub signature_hex: String,
}

fn timestamp_canonical(ts: &SignedTimestamp) -> Vec<u8> {
    let mut buf = Vec::with_capacity(192);
    push_length_prefixed(&mut buf, "factory-timestamp-v52");
    push_length_prefixed(&mut buf, &ts.key_id);
    push_length_prefixed(&mut buf, &ts.campaign_id);
    buf.extend_from_slice(&ts.now_unix.to_be_bytes());
    push_length_prefixed(&mut buf, &ts.ledger_head_sha256_hex.to_ascii_lowercase());
    buf.extend_from_slice(&ts.ts_seq.to_be_bytes());
    buf
}

pub fn sign_timestamp(
    seed_material: &[u8],
    key_id: &str,
    campaign_id: &str,
    now_unix: i64,
    ledger_head_sha256_hex: &str,
    ts_seq: u64,
) -> SignedTimestamp {
    let mut ts = SignedTimestamp {
        key_id: key_id.to_string(),
        campaign_id: campaign_id.to_string(),
        now_unix,
        ledger_head_sha256_hex: ledger_head_sha256_hex.to_ascii_lowercase(),
        ts_seq,
        signature_hex: String::new(),
    };
    let sig = SigningKey::from_seed_material(seed_material).sign(&timestamp_canonical(&ts));
    ts.signature_hex = hex(&sig);
    ts
}

/// External ledger anchor (Q013 H5). Export and store outside the
/// gate (another system / signed receipt); `verify_chain_against_anchor`
/// then detects truncation and forks that `verify_chain` alone
/// cannot (Q012 V6 DESIGN_LIMIT mitigation, not elimination: an
/// anchor nobody exports anchors nothing).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCheckpoint {
    pub campaign_id: String,
    pub seq: u64,
    pub chain_head_hex: String,
    pub funding_epoch: u64,
    pub stop_kind: Option<StopKind>,
}

struct RegisteredKey {
    role: KeyRole,
    state: KeyState,
    /// Q014 P1: verifying (public) key ONLY. Revoked keys keep the
    /// public key so revival attempts stay attributable (H4);
    /// authority is revoked, identity is not erased.
    public_key: [u8; 32],
}

// ---------------------------------------------------------------------------
// Campaign configuration and records
// ---------------------------------------------------------------------------

// No Debug: config carries bootstrap secret material (Q013 H6).
#[derive(Clone)]
pub struct CampaignConfig {
    pub campaign_id: String,
    /// Issuing principal. The budget binds here, not to task ids.
    pub principal: String,
    pub budget_micro_usd: MicroUsd,
    pub tasks_cap: u64,
    /// F5: absolute wall-clock deadline (unix seconds).
    pub wall_deadline_unix: i64,
    /// F5: campaign-total context read-token cap.
    pub read_tokens_cap: u64,
    /// FIX-H5: reservation lease TTL in seconds, gate-owned policy.
    /// Must be > 0; a non-positive TTL makes every lease expire at the
    /// first sweep (fail-closed direction, never silently infinite).
    pub lease_ttl_secs: i64,
    /// V040-2: cap on distinct run_ids admitted in this campaign
    /// (Human Gate framework policy). Unauthorized rotation beyond the
    /// cap denies HoldInvalidRunContext even with a valid signature,
    /// so a compromised/over-eager Orchestrator cannot mint unbounded
    /// fresh dedup scopes. 0 admits no run context at all.
    pub run_id_issuance_cap: u64,
    /// Q013 H1: mandatory bootstrap HumanGate key. Empty id/material
    /// refuses campaign open (try_new denies, new panics).
    pub initial_human_gate_key: BootstrapKey,
    /// Q013 H3: maximum accepted forward jump of caller time from
    /// the gate watermark, seconds. Rollback always denies.
    pub max_clock_advance_secs: i64,
    /// Q013 H4: cap on HumanGate quiet-window reissues per stop
    /// episode. Beyond the cap, Retire is the only path.
    pub max_quiet_reissues: u64,
    /// Q015 F6: hard cap on total queued HOLD items (buckets +
    /// irreversible queue) from unsigned submission.
    pub hold_queue_cap: u64,
    /// Q015 F6: hard cap per reason-code bucket.
    pub hold_per_reason_cap: u64,
    /// Q015 F6: hard cap on distinct reason codes (map growth).
    pub hold_reason_code_cap: u64,
    /// Q015 T3: capability TTL ceiling seconds (hard max 300).
    pub capability_ttl_max_secs: i64,
    /// Q015 S1: estimates below this are dust tasks.
    pub dust_est_threshold_micro_usd: MicroUsd,
    /// Q015 S1: cap on dust tasks per campaign (rate bound).
    pub dust_tasks_cap: u64,
    /// Q015 T5: cap on granted escalations per campaign.
    pub max_escalations_per_campaign: u64,
}

#[derive(Debug, Clone)]
pub struct SpecRecord {
    pub spec_fingerprint: String,
    /// V030-2: trial context this record is scoped to (empty = v0.2.0
    /// spec-only scope).
    pub model_id: String,
    pub run_id: String,
    /// F2: cumulative spend inherited across reissues. Never reset.
    /// Records actuals (including overrun amounts) so reissue cannot
    /// launder real burn.
    pub spent_micro_usd: MicroUsd,
    pub issues: u64,
    pub settles: u64,
    /// Best (max) progress proof consumed so far. Raised only when a
    /// Verifier-signed proof is consumed at reissue admit (FIX-C1) or
    /// escalation; settle never touches it (FIX-V041).
    pub last_progress: ProgressProof,
    /// Progress baseline consumed by the last granted escalation.
    pub escalation_baseline: ProgressProof,
}

#[derive(Debug, Clone)]
pub struct HoldBucket {
    pub reason_code: String,
    pub count: u64,
    /// At most HOLD_SAMPLE_MAX ids, for human spot-checking.
    pub sample_ids: Vec<String>,
    /// Rolling hash over every aggregated item id (order-sensitive,
    /// length-prefixed fields, FIX-M8). Bulk approval must present
    /// count + this hash (F4 binding).
    pub aggregate_sha256: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldDisposition {
    /// Folded into a bucket; human sees the bucket, not the item.
    Aggregated { reason_code: String, bucket_count: u64 },
    /// Irreversible: never aggregated, individual review required.
    IndividualReview { item_id: String },
    /// Q015 F6: dropped under batch-total / per-reason / distinct-
    /// code / length caps (backpressure). Counted in
    /// `hold_dropped_total`; never silently aggregated, never
    /// triggers persistence growth.
    Dropped { reason_code: String, dropped_total: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscalationKind {
    Promotion,
    Topup,
}

#[derive(Debug, Clone)]
pub struct TaskRequest {
    pub task_id: String,
    pub spec_text: String,
    /// Worst-case estimate. The gate reserves this atomically (F1).
    pub est_worst_case_micro_usd: MicroUsd,
    /// Estimated context read tokens. Reserved at admit time (FIX-H4).
    pub est_read_tokens: u64,
    pub now_unix: i64,
    /// V040-2: Orchestrator-signed run context. Mandatory: `None`,
    /// mismatched fields, bad signature, nonce replay, or issuance-cap
    /// overflow all deny HoldInvalidRunContext. Worker-asserted
    /// model_id/run_id alone are never trusted.
    pub run_context: Option<SignedRunContext>,
    /// V040-3: Verifier-signed progress proof presented on reissue to
    /// show advance (F2). Consumed (proof_id burned) at admit time
    /// (FIX-C1). An unsigned progress claim cannot be expressed in
    /// this API at all; a forged/invalid signed envelope denies
    /// HoldInvalidProgressProof wherever presented.
    pub signed_progress: Option<SignedProgressProof>,
    /// V030-2 trial context: model identity for this attempt. Empty =
    /// unspecified (spec-only dedup scope).
    pub model_id: String,
    /// V030-2 trial context: run identity. Must match the signed
    /// RunContext exactly (V040-2); the signed token is authoritative.
    pub run_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    pub task_id: String,
    pub spec_fingerprint: String,
    /// V030-2: context-scoped dedup key actually used for F2 and for
    /// escalation lookups. Equals `spec_fingerprint` when no context.
    pub dedup_key: String,
    pub reserved_micro_usd: MicroUsd,
    /// Read tokens reserved for this task (FIX-H4).
    pub reserved_read_tokens: u64,
    /// Lease expiry (unix seconds) after which the gate may force-settle
    /// this task at its worst-case estimate (FIX-H5).
    pub lease_expires_unix: i64,
    /// Spend inherited from previous issues of the same spec (F2).
    pub inherited_spent_micro_usd: MicroUsd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub task_id: String,
    pub spec_fingerprint: String,
    pub actual_micro_usd: MicroUsd,
    /// FIX-C2: amount by which actuals exceeded this task's own
    /// reservation (not the campaign remaining). Any non-zero overrun
    /// freezes the campaign: all later admits deny HoldCampaignBudget.
    /// The unbookable part is recorded here and in `overrun_total`,
    /// never silently absorbed by other tasks' reservations.
    pub overrun_micro_usd: MicroUsd,
    pub remaining_micro_usd: MicroUsd,
    pub read_tokens_used_total: u64,
    pub read_cap_exceeded: bool,
    /// True if this settlement froze the campaign (overrun > 0).
    pub campaign_frozen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedBucket {
    pub reason_code: String,
    pub count: u64,
    pub aggregate_sha256_hex: String,
}

/// V030-1: Human Gate thaw approval （解凍稟議）. The only path out of
/// an overrun freeze. All fields are recorded (binding-hashed) in the
/// ledger; an approval with empty identifiers/reason denies.
#[derive(Debug, Clone)]
pub struct ThawApproval {
    pub approval_id: String,
    pub approver_id: String,
    pub reason: String,
    /// Budget added to remaining (and to the campaign cap) on thaw.
    /// Ignored when `revised_budget_cap_micro_usd` is set.
    pub additional_budget_micro_usd: MicroUsd,
    /// Alternative to additional budget: revised total campaign cap.
    /// Must exceed the current cap; the delta is what gets added.
    pub revised_budget_cap_micro_usd: Option<MicroUsd>,
    /// Optional bound on tasks admitted after this thaw. When the quota
    /// is exhausted the campaign re-freezes and needs a fresh approval.
    pub max_resumed_tasks: Option<u64>,
    /// Issuance timestamp (ISO-8601 UTC string, caller-supplied; the
    /// gate has no trusted clock and records it as presented).
    pub issued_at_utc: String,
}

/// Receipt of a granted thaw, mirroring the ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThawReceipt {
    pub approval_id: String,
    pub added_budget_micro_usd: MicroUsd,
    pub new_budget_cap_micro_usd: MicroUsd,
    pub remaining_micro_usd: MicroUsd,
    /// Cumulative overrun recorded at freeze time, carried into the
    /// thaw audit entry.
    pub cumulative_overrun_micro_usd: MicroUsd,
    pub max_resumed_tasks: Option<u64>,
    pub freeze_count: u64,
    pub thaw_count: u64,
}

// ---------------------------------------------------------------------------
// Stop design (V050, Q008): revival-path inventory, quiet-window check,
// stop kinds. 経理・総務の「止め方」: stopping is one action, but what may
// remain, which paths could revive work, and who may reopen are declared
// in advance and enforced mechanically, not left to operator memory.
// ---------------------------------------------------------------------------

/// How a campaign is stopped. The kind declares what may remain;
/// enforcement lives at admit / escalation / key registration /
/// HOLD approval / thaw, mapped onto HOLD reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    /// Temporary stop (incl. overrun freeze). Reservations, HOLD
    /// queue, active keys and dedup records may remain; entry point
    /// closed. Reopens only via Human Gate thaw approval.
    Pause,
    /// Terminal stop. Reservations must drain to zero and keys must
    /// be revoked before stop confirmation closes; HOLD queue and
    /// dedup records remain for audit. No thaw, ever.
    Retire,
    /// Emergency stop. Like retire for reservations/keys, plus the
    /// HOLD queue is frozen (no approvals) and thaw additionally
    /// requires inventory-clear confirmation + recorded quiet check.
    EmergencyStop,
}

impl StopKind {
    pub fn code(self) -> &'static str {
        match self {
            StopKind::Pause => "STOP_PAUSE",
            StopKind::Retire => "STOP_RETIRE",
            StopKind::EmergencyStop => "STOP_EMERGENCY",
        }
    }
    /// Severity order for stop escalation: a stop may be upgraded
    /// (pause -> emergency -> retire) but never downgraded silently.
    fn severity(self) -> u8 {
        match self {
            StopKind::Pause => 1,
            StopKind::EmergencyStop => 2,
            StopKind::Retire => 3,
        }
    }
    pub fn remains(self) -> StopRemains {
        match self {
            StopKind::Pause => StopRemains {
                reservations_may_remain: true,
                hold_queue_may_remain: true,
                active_keys_may_remain: true,
                dedup_records_may_remain: true,
                entry_points_open: false,
                thawable: true,
            },
            StopKind::Retire => StopRemains {
                reservations_may_remain: false,
                hold_queue_may_remain: true,
                active_keys_may_remain: false,
                dedup_records_may_remain: true,
                entry_points_open: false,
                thawable: false,
            },
            StopKind::EmergencyStop => StopRemains {
                reservations_may_remain: false,
                hold_queue_may_remain: true,
                active_keys_may_remain: false,
                dedup_records_may_remain: true,
                entry_points_open: false,
                thawable: true,
            },
        }
    }
    fn deny(self) -> Deny {
        match self {
            StopKind::Pause => Deny::HoldCampaignPaused,
            StopKind::Retire => Deny::HoldCampaignRetired,
            StopKind::EmergencyStop => Deny::HoldEmergencyStopped,
        }
    }
}

/// What may remain after a stop of each kind (V050-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRemains {
    pub reservations_may_remain: bool,
    pub hold_queue_may_remain: bool,
    pub active_keys_may_remain: bool,
    pub dedup_records_may_remain: bool,
    pub entry_points_open: bool,
    pub thawable: bool,
}

/// A path by which stopped work could revive (V050-1). The inventory
/// enumerates all of them; confirmation closes only when none block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevivalPath {
    /// Admit entry point still open.
    EntryPoint,
    /// In-flight tasks holding money/read reservations.
    ActiveReservations,
    /// Leases not yet expired/swept (would-have-run instants ahead).
    PendingLeases,
    /// Dedup contexts an escalation could fund again.
    EscalationSurface,
    /// Signing keys still Active (tokens under them verify).
    ActiveKeys,
    /// HOLD buckets + irreversible queue awaiting human action.
    HoldQueue,
    /// Dedup/spec records (spend + progress baselines).
    DedupContexts,
    /// Post-thaw resumed-task quota still armed.
    ResumedQuota,
}

impl RevivalPath {
    pub fn code(self) -> &'static str {
        match self {
            RevivalPath::EntryPoint => "ENTRY_POINT",
            RevivalPath::ActiveReservations => "ACTIVE_RESERVATIONS",
            RevivalPath::PendingLeases => "PENDING_LEASES",
            RevivalPath::EscalationSurface => "ESCALATION_SURFACE",
            RevivalPath::ActiveKeys => "ACTIVE_KEYS",
            RevivalPath::HoldQueue => "HOLD_QUEUE",
            RevivalPath::DedupContexts => "DEDUP_CONTEXTS",
            RevivalPath::ResumedQuota => "RESUMED_QUOTA",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevivalPathState {
    pub path: RevivalPath,
    pub count: u64,
    /// The stop kind permits this path to remain as-is.
    pub may_remain: bool,
    /// This path currently prevents stop confirmation from closing.
    pub blocks_confirmation: bool,
}

/// Explicit revival-path inventory (V050-1). `clear` is true only
/// when no enumerated path blocks confirmation for the stop kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevivalInventory {
    pub stop_kind: Option<StopKind>,
    pub paths: Vec<RevivalPathState>,
    pub clear: bool,
    /// Denied revival attempts counted since this stop began.
    pub revival_attempts: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopReceipt {
    pub kind: StopKind,
    pub stopped_at_unix: i64,
    /// When the single quiet-window check becomes due.
    pub quiet_check_due_unix: i64,
    pub inventory: RevivalInventory,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopConfirmation {
    pub kind: StopKind,
    pub inventory: RevivalInventory,
}

/// Outcome of the single quiet-window check (V050-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuietOutcome {
    /// The would-have-run instant passed with no revival attempt.
    Quiet,
    /// Revival was attempted during the window (all denied, counted).
    RevivalAttempted { attempts: u64 },
}

#[derive(Debug, Clone, Copy)]
struct QuietCheck {
    due_unix: i64,
    recorded: Option<QuietOutcome>,
}

/// One hash-chained ledger transition (F7). `metadata_count` /
/// `metadata_sha256` carry the binding for approval-type entries
/// (FIX-M7: bucket count + aggregate hash; escalation proof; overrun
/// amount on settle), so post-hoc audit can prove from the chain alone
/// what set was approved.
#[derive(Debug, Clone)]
pub struct LedgerEntry {
    pub seq: u64,
    pub kind: &'static str,
    pub task_id: String,
    pub amount_micro_usd: MicroUsd,
    pub remaining_after: MicroUsd,
    pub reserved_after: MicroUsd,
    pub metadata_count: u64,
    pub metadata_sha256: [u8; 32],
    /// N-02 / BC-D03 generation & environment manifest binding (None for non-generation entries).
    pub generation: Option<GenerationBinding>,
    pub entry_sha256: [u8; 32],
}

#[derive(Clone)]
struct ActiveTask {
    spec_fingerprint: String,
    dedup_key: String,
    reserved_micro_usd: MicroUsd,
    reserved_read_tokens: u64,
    lease_expires_unix: i64,
}

// ---------------------------------------------------------------------------
// Factory Gate
// ---------------------------------------------------------------------------

/// The Campaign Gate. Owns the parent ledger; callers cannot inject a
/// balance. Wrap in `Mutex` for concurrent admission (see concurrency
/// test): reservation happens inside `admit_task`, so two concurrent
/// admits cannot double-spend the same remaining budget (F1) or the
/// same read-token cap (FIX-H4).
pub struct FactoryGate {
    config: CampaignConfig,
    // ParentLedger (F1). Invariant: reserved <= remaining <= budget.
    remaining_micro_usd: MicroUsd,
    reserved_micro_usd: MicroUsd,
    spent_total_micro_usd: MicroUsd,
    /// FIX-C2: cumulative overrun (actual above own reservation). The
    /// part that could not be booked without breaking
    /// `reserved <= remaining` lives here, explicitly.
    overrun_total_micro_usd: MicroUsd,
    /// FIX-C2/V030-1: frozen after any overrun. All later admits deny
    /// HoldCampaignFrozen until a ThawApproval. Settlement of
    /// already-active tasks remains possible.
    frozen: bool,
    /// V030-1: freeze/thaw transition counters (audit + receipts).
    freeze_count: u64,
    thaw_count: u64,
    /// V030-1: remaining post-thaw admission quota, if the approval
    /// bounded it. Exhaustion re-freezes.
    resumed_tasks_remaining: Option<u64>,
    read_tokens_used: u64,
    /// FIX-H4: read tokens reserved by in-flight tasks.
    reserved_read_tokens: u64,
    tasks_issued: u64,
    seen_specs: BTreeMap<String, SpecRecord>,
    /// FIX-M8: every task_id ever admitted; reuse denies forever,
    /// including after settle.
    seen_task_ids: BTreeSet<String>,
    active: BTreeMap<String, ActiveTask>,
    /// V040-1: Human-Gate-managed key registry (role-separated).
    keys: BTreeMap<String, RegisteredKey>,
    /// V040-2: consumed (key_id, issued_at_seq) nonces; token replay
    /// denies. Grows with admissions (residual: pruning policy).
    used_run_nonces: BTreeSet<(String, u64)>,
    /// V040-2: distinct run_ids admitted, bounded by issuance cap.
    issued_run_ids: BTreeSet<String>,
    /// V040-3: consumed proof_ids; proof replay denies forever.
    used_proof_ids: BTreeSet<String>,
    /// V050: explicit stop kind (None = running, or overrun-frozen
    /// which maps to Pause implicitly in `stop_kind()`).
    stop_kind: Option<StopKind>,
    stop_reason: String,
    stopped_at_unix: Option<i64>,
    stop_confirmed: bool,
    quiet_check: Option<QuietCheck>,
    /// V050: denied revival attempts since the current stop began.
    /// Q013 H4: only cryptographically attributed attempts count
    /// here (valid signature under an active registered key).
    revival_attempts: u64,
    /// Q013 H4: unauthenticated garbage packets denied while
    /// stopped/frozen. Audited, but never brick the quiet window.
    unauthenticated_probes: u64,
    /// Q013 H4: quiet-window reissues consumed this stop episode.
    quiet_reissues: u64,
    /// Q013 H2: funding epoch, starts at 1, +1 at every
    /// freeze/stop/thaw boundary. Old-epoch tokens deny forever.
    funding_epoch: u64,
    /// Q013 H1: last consumed control_seq (strictly increasing).
    last_control_seq: u64,
    /// Q013 H1: last consumed settle_seq per signing key.
    last_settle_seq: BTreeMap<String, u64>,
    /// Q013 H3: last consumed timestamp seq.
    last_ts_seq: u64,
    /// Q013 H3: monotonic non-decreasing observed-time watermark.
    last_observed_unix: Option<i64>,
    hold_buckets: BTreeMap<String, HoldBucket>,
    irreversible_queue: Vec<String>,
    ledger: Vec<LedgerEntry>,
    chain_head: [u8; 32],
    /// Q014 P2: attached store path (None = in-memory only).
    /// Q015 F6: unsigned HOLD items dropped under caps.
    hold_dropped_total: u64,
    /// Q015 S1: dust tasks admitted.
    dust_tasks_issued: u64,
    /// Q015 T5: escalations granted.
    escalations_granted: u64,
    /// Q015: capability mint sequence / minted ids / consumed
    /// proxy receipt ids / individually approved irreversible ids.
    last_capability_seq: u64,
    minted_capability_ids: BTreeSet<String>,
    used_proxy_receipt_ids: BTreeSet<String>,
    approved_irreversible_items: BTreeSet<String>,
    store_path: Option<std::path::PathBuf>,
    /// Q014 P2: a snapshot write failed; mutations deny
    /// HoldPersistence from then on (fail-closed).
    persistence_failed: bool,
}

impl Drop for FactoryGate {
    fn drop(&mut self) {
        if let Some(path) = &self.store_path {
            persist::release_lock(path);
        }
    }
}

impl FactoryGate {
    /// Open a campaign. Panics if the bootstrap HumanGate key is
    /// missing/empty: an unsigned control plane must never start
    /// (Q013 H1). Use `try_new` for a fallible open.
    pub fn new(config: CampaignConfig) -> Self {
        Self::try_new(config).expect("bootstrap HumanGate key required (Q013 H1)")
    }

    pub fn try_new(config: CampaignConfig) -> Result<Self, Deny> {
        let bootstrap_public = config.initial_human_gate_key.public_key_array();
        if config.initial_human_gate_key.key_id.trim().is_empty()
            || bootstrap_public
                .map(|pk| !validate_verifying_key(&pk))
                .unwrap_or(true)
            || config.max_clock_advance_secs < 0
            || config.capability_ttl_max_secs <= 0
            || config.capability_ttl_max_secs > CAPABILITY_TTL_HARD_MAX_SECS
        {
            return Err(Deny::HoldInvalidKey);
        }
        let bootstrap_public = match bootstrap_public {
            Some(pk) => pk,
            None => return Err(Deny::HoldInvalidKey),
        };
        // Q013 H5: genesis binds campaign identity + full config +
        // bootstrap key fingerprint, so distinct campaigns cannot
        // share a chain head (Q012 V6-2).
        let genesis = {
            let mut buf = Vec::with_capacity(320);
            push_length_prefixed(&mut buf, "factory-campaign-open-v52");
            push_length_prefixed(&mut buf, &config.campaign_id);
            push_length_prefixed(&mut buf, &config.principal);
            buf.extend_from_slice(&config.budget_micro_usd.to_be_bytes());
            buf.extend_from_slice(&config.tasks_cap.to_be_bytes());
            buf.extend_from_slice(&config.wall_deadline_unix.to_be_bytes());
            buf.extend_from_slice(&config.read_tokens_cap.to_be_bytes());
            buf.extend_from_slice(&config.lease_ttl_secs.to_be_bytes());
            buf.extend_from_slice(&config.run_id_issuance_cap.to_be_bytes());
            buf.extend_from_slice(&config.max_clock_advance_secs.to_be_bytes());
            buf.extend_from_slice(&config.max_quiet_reissues.to_be_bytes());
            buf.extend_from_slice(&config.hold_queue_cap.to_be_bytes());
            buf.extend_from_slice(&config.hold_per_reason_cap.to_be_bytes());
            buf.extend_from_slice(&config.hold_reason_code_cap.to_be_bytes());
            buf.extend_from_slice(&config.capability_ttl_max_secs.to_be_bytes());
            buf.extend_from_slice(&config.dust_est_threshold_micro_usd.to_be_bytes());
            buf.extend_from_slice(&config.dust_tasks_cap.to_be_bytes());
            buf.extend_from_slice(&config.max_escalations_per_campaign.to_be_bytes());
            push_length_prefixed(&mut buf, &config.initial_human_gate_key.key_id);
            push_length_prefixed(&mut buf, &config.initial_human_gate_key.fingerprint_hex());
            sha256(&buf)
        };
        let mut keys = BTreeMap::new();
        keys.insert(
            config.initial_human_gate_key.key_id.clone(),
            RegisteredKey {
                role: KeyRole::HumanGate,
                state: KeyState::Active,
                public_key: bootstrap_public,
            },
        );
        let mut gate = FactoryGate {
            remaining_micro_usd: config.budget_micro_usd,
            reserved_micro_usd: 0,
            spent_total_micro_usd: 0,
            overrun_total_micro_usd: 0,
            frozen: false,
            freeze_count: 0,
            thaw_count: 0,
            resumed_tasks_remaining: None,
            read_tokens_used: 0,
            reserved_read_tokens: 0,
            tasks_issued: 0,
            seen_specs: BTreeMap::new(),
            seen_task_ids: BTreeSet::new(),
            keys,
            used_run_nonces: BTreeSet::new(),
            issued_run_ids: BTreeSet::new(),
            used_proof_ids: BTreeSet::new(),
            active: BTreeMap::new(),
            stop_kind: None,
            stop_reason: String::new(),
            stopped_at_unix: None,
            stop_confirmed: false,
            quiet_check: None,
            revival_attempts: 0,
            unauthenticated_probes: 0,
            quiet_reissues: 0,
            funding_epoch: 1,
            last_control_seq: 0,
            last_settle_seq: BTreeMap::new(),
            last_ts_seq: 0,
            last_observed_unix: None,
            hold_buckets: BTreeMap::new(),
            irreversible_queue: Vec::new(),
            hold_dropped_total: 0,
            dust_tasks_issued: 0,
            escalations_granted: 0,
            last_capability_seq: 0,
            minted_capability_ids: BTreeSet::new(),
            used_proxy_receipt_ids: BTreeSet::new(),
            approved_irreversible_items: BTreeSet::new(),
            ledger: Vec::new(),
            chain_head: [0u8; 32],
            store_path: None,
            persistence_failed: false,
            config,
        };
        gate.append_ledger(
            "CAMPAIGN_OPEN",
            "",
            gate.config.budget_micro_usd,
            1,
            genesis,
        );
        Ok(gate)
    }

    /// Q014 P2: open a NEW campaign attached to a store file.
    /// Refuses if the store already exists (use `open_from_store`)
    /// or another gate holds the store lock. The genesis snapshot
    /// is durable before this returns.
    pub fn try_new_with_store(
        config: CampaignConfig,
        store_path: &std::path::Path,
    ) -> Result<Self, Deny> {
        if store_path.exists() {
            return Err(Deny::HoldStoreCorrupt);
        }
        let mut gate = Self::try_new(config)?;
        persist::acquire_lock(store_path)?;
        gate.store_path = Some(store_path.to_path_buf());
        if let Err(e) = gate.persist_now() {
            gate.persistence_failed = true;
            return Err(e);
        }
        Ok(gate)
    }

    /// Q014 P2: reopen a campaign from its store. Re-verifies
    /// checksum, hash chain, invariants, and `expected_anchor`
    /// when supplied. Corruption/truncation/tamper/foreign store
    /// denies fail-closed; nothing is silently repaired.
    pub fn open_from_store(
        store_path: &std::path::Path,
        expected_anchor: Option<&LedgerCheckpoint>,
    ) -> Result<Self, Deny> {
        let mut gate = persist::read_store(store_path, expected_anchor)?;
        persist::acquire_lock(store_path)?;
        gate.store_path = Some(store_path.to_path_buf());
        Ok(gate)
    }

    /// Q014 P2: write the current snapshot now (also done
    /// automatically after every mutating operation when a store
    /// is attached). No-op success for in-memory gates.
    pub fn persist(&mut self) -> Result<(), Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        match self.persist_now() {
            Ok(()) => Ok(()),
            Err(e) => {
                self.persistence_failed = true;
                Err(e)
            }
        }
    }

    fn persist_now(&self) -> Result<(), Deny> {
        match &self.store_path {
            None => Ok(()),
            Some(path) => persist::write_snapshot(path, self),
        }
    }

    /// Post-mutation persistence hook: snapshot regardless of the
    /// operation result (seq consumption and audit counters mutate
    /// on some Err paths by design). A write failure bricks further
    /// mutation fail-closed; the last durable snapshot is intact.
    fn after_mutation(&mut self) {
        if self.store_path.is_some() && !self.persistence_failed && self.persist_now().is_err() {
            self.persistence_failed = true;
        }
    }

    /// Q015 S4: test-only persist fault injection (feature-gated).
    #[cfg(feature = "fault-injection")]
    pub fn __inject_persist_fault(phase: u8) {
        persist::FAULT_PHASE.store(phase, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn persistence_failed(&self) -> bool {
        self.persistence_failed
    }

    // -- read-only views (for receipts/audit; no mutation path) ----------

    pub fn remaining_micro_usd(&self) -> MicroUsd {
        self.remaining_micro_usd
    }
    pub fn reserved_micro_usd(&self) -> MicroUsd {
        self.reserved_micro_usd
    }
    pub fn spent_total_micro_usd(&self) -> MicroUsd {
        self.spent_total_micro_usd
    }
    pub fn overrun_total_micro_usd(&self) -> MicroUsd {
        self.overrun_total_micro_usd
    }
    /// FIX-C2: true once any settle overran its reservation.
    pub fn campaign_frozen(&self) -> bool {
        self.frozen
    }
    pub fn freeze_count(&self) -> u64 {
        self.freeze_count
    }
    pub fn thaw_count(&self) -> u64 {
        self.thaw_count
    }
    pub fn resumed_tasks_remaining(&self) -> Option<u64> {
        self.resumed_tasks_remaining
    }
    /// Current campaign cap (grows only via thaw approvals, V030-1).
    pub fn budget_cap_micro_usd(&self) -> MicroUsd {
        self.config.budget_micro_usd
    }
    /// ABLATION ONLY (Q004 A6): clear the overrun freeze so the bench can
    /// measure availability vs overspend with soft-F1. Compiled out unless
    /// `--features ablation`; production fail-closed behavior is unchanged.
    /// Overrun accounting is retained; only the admit stop is lifted.
    #[cfg(feature = "ablation")]
    pub fn ablation_clear_freeze(&mut self) {
        // Ablation only: restores the pre-freeze epoch as well, so
        // A6 measures soft-F1 alone without epoch fencing (Q004
        // isolation). Never compiled into production builds.
        self.funding_epoch = 1;
        self.frozen = false;
        self.stop_kind = None;
        self.stop_confirmed = false;
        self.quiet_check = None;
    }
    pub fn available_micro_usd(&self) -> MicroUsd {
        // Invariant reserved <= remaining, so this cannot underflow;
        // saturating_sub keeps it panic-free even if a future bug breaks it.
        self.remaining_micro_usd.saturating_sub(self.reserved_micro_usd)
    }
    pub fn tasks_issued(&self) -> u64 {
        self.tasks_issued
    }
    pub fn read_tokens_used(&self) -> u64 {
        self.read_tokens_used
    }
    pub fn reserved_read_tokens(&self) -> u64 {
        self.reserved_read_tokens
    }
    pub fn active_task_count(&self) -> usize {
        self.active.len()
    }
    pub fn spec_record(&self, fingerprint: &str) -> Option<&SpecRecord> {
        self.seen_specs.get(fingerprint)
    }
    pub fn hold_bucket(&self, reason_code: &str) -> Option<&HoldBucket> {
        self.hold_buckets.get(reason_code)
    }
    /// Number of items a human must actually look at: one per bucket plus
    /// each irreversible item individually (F4).
    pub fn human_presentation_count(&self) -> usize {
        self.hold_buckets.len() + self.irreversible_queue.len()
    }
    pub fn irreversible_queue(&self) -> &[String] {
        &self.irreversible_queue
    }
    pub fn ledger(&self) -> &[LedgerEntry] {
        &self.ledger
    }
    pub fn chain_head_hex(&self) -> String {
        hex(&self.chain_head)
    }
    /// V040-1: registered key state/role view (never material).
    pub fn key_state(&self, key_id: &str) -> Option<(KeyRole, KeyState)> {
        self.keys.get(key_id).map(|k| (k.role, k.state))
    }
    pub fn issued_run_id_count(&self) -> usize {
        self.issued_run_ids.len()
    }
    pub fn used_proof_count(&self) -> usize {
        self.used_proof_ids.len()
    }
    /// V050: current stop kind. An overrun freeze with no explicit
    /// stop maps to Pause (thawable, remains permitted).
    pub fn stop_kind(&self) -> Option<StopKind> {
        match self.stop_kind {
            Some(kind) => Some(kind),
            None if self.frozen => Some(StopKind::Pause),
            None => None,
        }
    }
    pub fn stop_confirmed(&self) -> bool {
        self.stop_confirmed
    }
    pub fn revival_attempts(&self) -> u64 {
        self.revival_attempts
    }
    /// Q013 H4: unauthenticated probes denied while stopped.
    pub fn unauthenticated_probes(&self) -> u64 {
        self.unauthenticated_probes
    }
    pub fn hold_dropped_total(&self) -> u64 {
        self.hold_dropped_total
    }
    pub fn dust_tasks_issued(&self) -> u64 {
        self.dust_tasks_issued
    }
    pub fn escalations_granted(&self) -> u64 {
        self.escalations_granted
    }
    pub fn minted_capability_count(&self) -> usize {
        self.minted_capability_ids.len()
    }
    pub fn quiet_reissues(&self) -> u64 {
        self.quiet_reissues
    }
    /// Q013 H2: current funding epoch (tokens must match exactly).
    pub fn funding_epoch(&self) -> u64 {
        self.funding_epoch
    }
    pub fn campaign_id(&self) -> &str {
        &self.config.campaign_id
    }
    pub fn last_observed_unix(&self) -> Option<i64> {
        self.last_observed_unix
    }
    /// Q013 H5: export an external anchor checkpoint.
    pub fn export_checkpoint(&self) -> LedgerCheckpoint {
        LedgerCheckpoint {
            campaign_id: self.config.campaign_id.clone(),
            seq: self.ledger.len().saturating_sub(1) as u64,
            chain_head_hex: self.chain_head_hex(),
            funding_epoch: self.funding_epoch,
            stop_kind: self.stop_kind(),
        }
    }
    /// Q013 H5: verify this ledger extends `anchor`. Truncated
    /// (anchor beyond our tip), forked (different hash at anchor
    /// seq), and cross-campaign anchors deny. An anchor at our tip
    /// must also match epoch/stop-kind.
    pub fn verify_chain_against_anchor(
        &self,
        anchor: &LedgerCheckpoint,
    ) -> Result<(), Deny> {
        if anchor.campaign_id != self.config.campaign_id || !self.verify_chain() {
            return Err(Deny::HoldAnchorMismatch);
        }
        let entry = self
            .ledger
            .get(anchor.seq as usize)
            .ok_or(Deny::HoldAnchorMismatch)?;
        if entry.seq != anchor.seq
            || hex(&entry.entry_sha256) != anchor.chain_head_hex.to_ascii_lowercase()
        {
            return Err(Deny::HoldAnchorMismatch);
        }
        if anchor.seq as usize + 1 == self.ledger.len()
            && (anchor.funding_epoch != self.funding_epoch
                || anchor.stop_kind != self.stop_kind())
        {
            return Err(Deny::HoldAnchorMismatch);
        }
        Ok(())
    }
    pub fn quiet_check_due_unix(&self) -> Option<i64> {
        self.quiet_check.map(|q| q.due_unix)
    }
    pub fn quiet_outcome(&self) -> Option<QuietOutcome> {
        self.quiet_check.and_then(|q| q.recorded)
    }

    // -- Q013 H1/H3/H4: authentication, clock, attribution -------------

    /// Q013 H3: check caller time against the monotonic watermark.
    /// Rollback or a forward jump beyond policy denies. Does not
    /// advance the watermark; `observe_clock` does, on success only,
    /// so a denied far-future packet cannot poison later honest time.
    fn check_clock(&self, now_unix: i64) -> Result<(), Deny> {
        // Q014 Sieve 3: negative unix time is never legitimate here;
        // without this, a first admit at i64::MIN poisons the
        // watermark and bricks every later operation.
        if now_unix < 0 {
            return Err(Deny::HoldClockAnomaly);
        }
        if let Some(wm) = self.last_observed_unix {
            let advance = now_unix.checked_sub(wm).ok_or(Deny::HoldClockAnomaly)?;
            if advance < 0 || advance > self.config.max_clock_advance_secs {
                return Err(Deny::HoldClockAnomaly);
            }
        }
        Ok(())
    }

    fn observe_clock(&mut self, now_unix: i64) {
        self.last_observed_unix = Some(match self.last_observed_unix {
            Some(wm) => wm.max(now_unix),
            None => now_unix,
        });
    }

    /// Q013 H4: count a denied revival attempt in the right layer.
    /// Attributed (valid signature under an active registered key)
    /// counts toward RevivalAttempted; garbage only probes.
    fn count_denied_attempt(&mut self, attributed: bool) {
        if attributed {
            self.revival_attempts = self.revival_attempts.saturating_add(1);
        } else {
            self.unauthenticated_probes = self.unauthenticated_probes.saturating_add(1);
        }
    }

    /// Attribution check for a run context presented while stopped:
    /// signature valid under a REGISTERED Orchestrator key (active
    /// or revoked — Q014 P1 keeps revoked public keys precisely so
    /// this attribution survives revocation), fields matching this
    /// campaign/spec. Epoch/expiry deliberately ignored: a pre-stop
    /// token replayed after stop is exactly the attributed revival
    /// attempt H4 wants counted. Garbage/unknown-key packets are
    /// unauthenticated probes and cannot brick the quiet window.
    fn run_context_attributed(&self, req: &TaskRequest) -> bool {
        let Some(ctx) = &req.run_context else { return false };
        if ctx.campaign_id != self.config.campaign_id
            || ctx.spec_fingerprint != spec_fingerprint(&req.spec_text)
            || ctx.model_id != req.model_id
            || ctx.run_id != req.run_id
        {
            return false;
        }
        let Some(public) = self.registered_public_key(&ctx.key_id, KeyRole::Orchestrator)
        else {
            return false;
        };
        let Some(sig) = decode_signature(&ctx.signature_hex) else { return false };
        Ed25519Verifier.verify(&public, &run_context_canonical(ctx), &sig)
    }

    fn progress_attributed(&self, proof: &SignedProgressProof) -> bool {
        if proof.campaign_id != self.config.campaign_id {
            return false;
        }
        let Some(public) = self.registered_public_key(&proof.key_id, KeyRole::Verifier)
        else {
            return false;
        };
        let Some(sig) = decode_signature(&proof.signature_hex) else { return false };
        Ed25519Verifier.verify(&public, &progress_proof_canonical(proof), &sig)
    }

    /// Control-command attribution while stopped (active or revoked
    /// HumanGate key, valid signature, this campaign).
    fn control_attributed(&self, cmd: &SignedControlCommand) -> bool {
        if cmd.campaign_id != self.config.campaign_id {
            return false;
        }
        let Some(public) = self.registered_public_key(&cmd.key_id, KeyRole::HumanGate)
        else {
            return false;
        };
        let Some(sig) = decode_signature(&cmd.signature_hex) else { return false };
        Ed25519Verifier.verify(&public, &control_command_canonical(cmd), &sig)
    }

    /// Q013 H1: authenticate a control command. On success the
    /// control_seq is consumed immediately (even if the operation
    /// then denies on state), so a captured command can never be
    /// replayed into a later state. All failures share one code.
    fn authenticate_control(
        &mut self,
        cmd: &SignedControlCommand,
    ) -> Result<(), Deny> {
        let ok = cmd.campaign_id == self.config.campaign_id
            && cmd.control_seq > self.last_control_seq
            && self
                .last_observed_unix
                .map(|wm| cmd.expires_at_unix >= wm)
                .unwrap_or(true);
        let public = self.verify_key(&cmd.key_id, KeyRole::HumanGate);
        let sig = decode_signature(&cmd.signature_hex);
        let verified = match (public, sig) {
            (Some(pk), Some(sg)) => {
                Ed25519Verifier.verify(&pk, &control_command_canonical(cmd), &sg)
            }
            _ => false,
        };
        if !ok || !verified {
            if self.stop_kind().is_some() {
                // Q014 P1/H4: revoked-key signed attempts are
                // attributed revival; garbage stays a probe. A
                // replayed/expired but validly signed command from
                // an active key is likewise attributed.
                let attributed = self.control_attributed(cmd);
                self.count_denied_attempt(attributed);
            }
            return Err(Deny::HoldInvalidControlCommand);
        }
        self.last_control_seq = cmd.control_seq;
        Ok(())
    }

    /// Q013 H3: authenticate a signed timestamp (HumanGate or
    /// TimeOracle), bound to the current ledger head, seq strictly
    /// increasing, clock-anomaly checked. Consumes ts_seq on success.
    fn authenticate_timestamp(
        &mut self,
        ts: &SignedTimestamp,
    ) -> Result<i64, Deny> {
        let role_ok = self
            .keys
            .get(&ts.key_id)
            .map(|k| {
                k.state == KeyState::Active
                    && matches!(k.role, KeyRole::HumanGate | KeyRole::TimeOracle)
            })
            .unwrap_or(false);
        let ok = role_ok
            && ts.campaign_id == self.config.campaign_id
            && ts.ts_seq > self.last_ts_seq
            && ts.ledger_head_sha256_hex.to_ascii_lowercase() == self.chain_head_hex();
        if !ok {
            return Err(Deny::HoldInvalidTimestamp);
        }
        let public = self.keys[&ts.key_id].public_key;
        let sig = decode_signature(&ts.signature_hex).ok_or(Deny::HoldInvalidTimestamp)?;
        if !Ed25519Verifier.verify(&public, &timestamp_canonical(ts), &sig) {
            return Err(Deny::HoldInvalidTimestamp);
        }
        self.check_clock(ts.now_unix)?;
        self.last_ts_seq = ts.ts_seq;
        Ok(ts.now_unix)
    }

    // -- V040-1/Q013 H1: key registry (signed HumanGate commands) -------

    /// Register a signing key via HumanGate-signed command (Q013 H1;
    /// unsigned registration was Q012 V5-1 takeover). Recorded as
    /// KEY_REGISTERED binding campaign + key_id + role + fingerprint.
    pub fn register_key(&mut self, cmd: &SignedControlCommand) -> Result<(), Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.register_key_inner(cmd);
        self.after_mutation();
        result
    }

    fn register_key_inner(&mut self, cmd: &SignedControlCommand) -> Result<(), Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::RegisterKey { key_id, role, public_key } = &cmd.operation
        else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        // V050-3: retire/emergency closes key issuance; authenticated
        // attempt counts as attributed revival (H4).
        if let Some(kind @ (StopKind::Retire | StopKind::EmergencyStop)) = self.stop_kind {
            self.count_denied_attempt(true);
            return Err(kind.deny());
        }
        let public_array: Option<[u8; 32]> = public_key.as_slice().try_into().ok();
        if key_id.trim().is_empty()
            || public_array.map(|pk| !validate_verifying_key(&pk)).unwrap_or(true)
            || self.keys.contains_key(key_id)
        {
            return Err(Deny::HoldInvalidKey);
        }
        let public_array = match public_array {
            Some(pk) => pk,
            None => return Err(Deny::HoldInvalidKey),
        };
        let mut buf = Vec::with_capacity(key_id.len() + 96);
        push_length_prefixed(&mut buf, "factory-key-registered-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, key_id);
        push_length_prefixed(&mut buf, role.as_str());
        push_length_prefixed(
            &mut buf,
            &key_fingerprint_hex(key_id, *role, public_key),
        );
        let binding = sha256(&buf);
        self.keys.insert(
            key_id.clone(),
            RegisteredKey {
                role: *role,
                state: KeyState::Active,
                public_key: public_array,
            },
        );
        self.append_ledger("KEY_REGISTERED", key_id, 0, 0, binding);
        Ok(())
    }

    /// Revoke a key via HumanGate-signed command. Immediate effect;
    /// public key retained for attribution (Q014 P1). Revoking the
    /// last active HumanGate
    /// key denies (lockout prevention, H1).
    pub fn revoke_key(&mut self, cmd: &SignedControlCommand) -> Result<(), Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.revoke_key_inner(cmd);
        self.after_mutation();
        result
    }

    fn revoke_key_inner(&mut self, cmd: &SignedControlCommand) -> Result<(), Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::RevokeKey { key_id } = &cmd.operation else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        let (role, state) = match self.keys.get(key_id) {
            Some(k) => (k.role, k.state),
            None => return Err(Deny::HoldInvalidKey),
        };
        if state == KeyState::Revoked {
            return Err(Deny::HoldInvalidKey);
        }
        if role == KeyRole::HumanGate {
            let active_hg = self
                .keys
                .values()
                .filter(|k| k.role == KeyRole::HumanGate && k.state == KeyState::Active)
                .count();
            if active_hg <= 1 {
                return Err(Deny::HoldInvalidKey);
            }
        }
        if let Some(key) = self.keys.get_mut(key_id) {
            // Q014 P1: authority revoked immediately; public key
            // retained for revival attribution. Nothing secret to
            // zeroize — the gate never held it.
            key.state = KeyState::Revoked;
        }
        let mut buf = Vec::with_capacity(key_id.len() + 96);
        push_length_prefixed(&mut buf, "factory-key-revoked-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, key_id);
        push_length_prefixed(&mut buf, role.as_str());
        let binding = sha256(&buf);
        self.append_ledger("KEY_REVOKED", key_id, 0, 0, binding);
        Ok(())
    }

    /// Verify a signed token's key: exists, Active, exact role.
    /// Returns the PUBLIC key (Q014 P1: nothing else exists here).
    fn verify_key(&self, key_id: &str, role: KeyRole) -> Option<[u8; 32]> {
        let key = self.keys.get(key_id)?;
        if key.state != KeyState::Active || key.role != role {
            return None;
        }
        Some(key.public_key)
    }

    /// Registered public key regardless of state (attribution only;
    /// never sufficient for authorization).
    fn registered_public_key(&self, key_id: &str, role: KeyRole) -> Option<[u8; 32]> {
        let key = self.keys.get(key_id)?;
        if key.role != role {
            return None;
        }
        Some(key.public_key)
    }

    /// V040-3/Q013 H2 envelope verification: key/role/state, campaign
    /// + dedup scope, artifact transition, MAC, proof_id unused,
    ///   epoch == current funding epoch, not expired at reference time.
    fn verify_signed_progress(
        &self,
        proof: &SignedProgressProof,
        expected_dedup_key: &str,
        reference_now_unix: Option<i64>,
    ) -> Result<ProgressProof, Deny> {
        if proof.proof_id.trim().is_empty()
            || proof.campaign_id != self.config.campaign_id
            || proof.dedup_key != expected_dedup_key
            || proof.prev_artifact_sha256 == proof.next_artifact_sha256
            || self.used_proof_ids.contains(&proof.proof_id)
            || proof.epoch != self.funding_epoch
            || reference_now_unix
                .map(|now| now > proof.expires_at_unix)
                .unwrap_or(false)
        {
            return Err(Deny::HoldInvalidProgressProof);
        }
        let public = self
            .verify_key(&proof.key_id, KeyRole::Verifier)
            .ok_or(Deny::HoldInvalidProgressProof)?;
        let sig = decode_signature(&proof.signature_hex).ok_or(Deny::HoldInvalidProgressProof)?;
        if !Ed25519Verifier.verify(&public, &progress_proof_canonical(proof), &sig) {
            return Err(Deny::HoldInvalidProgressProof);
        }
        let inner = proof.progress();
        if !inner.is_valid() {
            return Err(Deny::HoldNoProgress);
        }
        Ok(inner)
    }

    /// Recompute the hash chain from genesis; false if any entry was
    /// altered after the fact (F7/FIX-M7 tamper evidence, metadata
    /// included).
    pub fn verify_chain(&self) -> bool {
        let mut prev = [0u8; 32];
        for entry in &self.ledger {
            if let Some(g) = &entry.generation {
                if g.validate().is_err() || g.event_type.as_str() != entry.kind {
                    return false;
                }
            }
            let expect = Self::entry_hash(
                &prev,
                entry.seq,
                entry.kind,
                &entry.task_id,
                entry.amount_micro_usd,
                entry.remaining_after,
                entry.reserved_after,
                entry.metadata_count,
                &entry.metadata_sha256,
                entry.generation.as_ref(),
            );
            if expect != entry.entry_sha256 {
                return false;
            }
            prev = entry.entry_sha256;
        }
        prev == self.chain_head
    }

    fn freeze_binding(&self, task_id: &str) -> [u8; 32] {
        let mut buf = Vec::with_capacity(160);
        push_length_prefixed(&mut buf, "factory-frozen-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, task_id);
        buf.extend_from_slice(&self.funding_epoch.to_be_bytes());
        buf.extend_from_slice(&self.overrun_total_micro_usd.to_be_bytes());
        sha256(&buf)
    }

    // -- F1/F2/F5: admission ----------------------------------------------

    /// Admit a task. Check order is deliberate: frozen campaign (FIX-C2),
    /// wall clock (F5), read-token reservation (FIX-H4), task cap,
    /// task_id reuse (FIX-M8), in-flight duplicate + spec dedup with
    /// proof consumption (FIX-C1), then money reservation (F1) last.
    /// FIX-C3: every checked operation is precomputed in locals; the
    /// commit block at the end cannot fail, so `Err` leaves `self`
    /// completely unchanged.
    pub fn admit_task(&mut self, req: &TaskRequest) -> Result<Admission, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.admit_task_inner(req);
        self.after_mutation();
        result
    }

    fn admit_task_inner(&mut self, req: &TaskRequest) -> Result<Admission, Deny> {
        // V050-3: explicit stop kinds deny with their own codes so the
        // queue routes correctly (pause -> thaw, retire -> terminal,
        // emergency -> confirmation + quiet check first). The denied
        // attempt is counted as a revival attempt.
        if let Some(kind) = self.stop_kind {
            // Q013 H4: attributed vs garbage-packet accounting.
            let attributed = self.run_context_attributed(req);
            self.count_denied_attempt(attributed);
            return Err(kind.deny());
        }
        // V030-1: frozen campaign admits nothing, whatever the request.
        if self.frozen {
            let attributed = self.run_context_attributed(req);
            self.count_denied_attempt(attributed);
            return Err(Deny::HoldCampaignFrozen);
        }
        // Q013 H3: clock integrity before any time-based decision.
        self.check_clock(req.now_unix)?;
        // F5: wall clock. Deadline is absolute; no grace, no extension path.
        if req.now_unix > self.config.wall_deadline_unix {
            return Err(Deny::HoldWallOrReadCap);
        }
        // V040-2: signed run context is mandatory and verified before
        // any resource accounting. Worker-asserted model/run ids must
        // match the Orchestrator-signed token exactly.
        let fp = spec_fingerprint(&req.spec_text);
        let ctx = req
            .run_context
            .as_ref()
            .ok_or(Deny::HoldInvalidRunContext)?;
        if ctx.campaign_id != self.config.campaign_id
            || ctx.spec_fingerprint != fp
            || ctx.model_id != req.model_id
            || ctx.run_id != req.run_id
            || ctx.epoch != self.funding_epoch
            || req.now_unix > ctx.expires_at_unix
            || self
                .used_run_nonces
                .contains(&(ctx.key_id.clone(), ctx.issued_at_seq))
            || (!self.issued_run_ids.contains(&ctx.run_id)
                && (self.issued_run_ids.len() as u64) >= self.config.run_id_issuance_cap)
        {
            return Err(Deny::HoldInvalidRunContext);
        }
        let orch_public = self
            .verify_key(&ctx.key_id, KeyRole::Orchestrator)
            .ok_or(Deny::HoldInvalidRunContext)?;
        let ctx_sig = decode_signature(&ctx.signature_hex).ok_or(Deny::HoldInvalidRunContext)?;
        if !Ed25519Verifier.verify(&orch_public, &run_context_canonical(ctx), &ctx_sig) {
            return Err(Deny::HoldInvalidRunContext);
        }
        // FIX-H4: read-token cap counts used + already-reserved + estimate,
        // so concurrent admits cannot each pass against the same cap.
        let read_committed = self
            .read_tokens_used
            .checked_add(self.reserved_read_tokens)
            .and_then(|v| v.checked_add(req.est_read_tokens))
            .ok_or(Deny::HoldOverflow)?;
        if read_committed > self.config.read_tokens_cap {
            return Err(Deny::HoldWallOrReadCap);
        }
        // Campaign task-count cap.
        if self.tasks_issued >= self.config.tasks_cap {
            return Err(Deny::HoldTasksCap);
        }
        // Q015 S1: dust bound. est=0..threshold tasks bypass the
        // budget almost entirely; bound their count separately so
        // lease lockup / task-cap exhaustion stays recoverable.
        let is_dust = req.est_worst_case_micro_usd
            < self.config.dust_est_threshold_micro_usd;
        if is_dust && self.dust_tasks_issued >= self.config.dust_tasks_cap {
            return Err(Deny::HoldTasksCap);
        }
        // FIX-M8: task_id reuse denies forever (active or settled).
        if self.seen_task_ids.contains(&req.task_id) {
            return Err(Deny::HoldDuplicateSpec);
        }

        // V030-2: dedup scope = spec + trial context.
        let dkey = dedup_key(&fp, &req.model_id, &req.run_id);
        // FIX-C1: same dedup scope already in-flight -> deny, proof or not.
        if self.active.values().any(|t| t.dedup_key == dkey) {
            return Err(Deny::HoldDuplicateSpec);
        }
        // V040-3: a presented progress claim must be a valid
        // Verifier-signed envelope wherever presented (fail-closed);
        // unsigned claims cannot be expressed in this API.
        let presented_progress = match &req.signed_progress {
            Some(signed) => Some(self.verify_signed_progress(signed, &dkey, Some(req.now_unix))?),
            None => None,
        };
        let (inherited_spent, consumed_proof) = match self.seen_specs.get(&dkey) {
            Some(record) => {
                // F2: reissue must present strictly advanced progress.
                // No proof, equal proof, or regressed proof all deny.
                match &presented_progress {
                    Some(proof) if proof.advanced_over(&record.last_progress) => {
                        (record.spent_micro_usd, Some(*proof))
                    }
                    _ => return Err(Deny::HoldDuplicateSpec),
                }
            }
            None => (0, None),
        };

        // F1: reservation against available (remaining - reserved).
        // This is the anti-double-spend point: a second concurrent admit
        // sees the first one's reservation already subtracted.
        if req.est_worst_case_micro_usd > self.available_micro_usd() {
            return Err(Deny::HoldCampaignBudget);
        }

        // ---- FIX-C3 precompute: all fallible arithmetic in locals ----
        let new_reserved = self
            .reserved_micro_usd
            .checked_add(req.est_worst_case_micro_usd)
            .ok_or(Deny::HoldOverflow)?;
        let new_reserved_read = self
            .reserved_read_tokens
            .checked_add(req.est_read_tokens)
            .ok_or(Deny::HoldOverflow)?;
        let new_tasks_issued = self
            .tasks_issued
            .checked_add(1)
            .ok_or(Deny::HoldOverflow)?;
        let new_issues = match self.seen_specs.get(&dkey) {
            Some(record) => record.issues.checked_add(1).ok_or(Deny::HoldOverflow)?,
            None => 1,
        };
        let lease_expires_unix = req
            .now_unix
            .checked_add(self.config.lease_ttl_secs)
            .ok_or(Deny::HoldOverflow)?;
        // V030-1: post-thaw quota consumption, precomputed for atomicity.
        let (new_resumed_remaining, quota_refreeze) = match self.resumed_tasks_remaining {
            Some(0) => (None, true),
            Some(1) => (None, true),
            Some(n) => (Some(n - 1), false),
            None => (None, false),
        };

        // ---- commit: nothing below can fail ----
        if is_dust {
            self.dust_tasks_issued = self.dust_tasks_issued.saturating_add(1);
        }
        self.reserved_micro_usd = new_reserved;
        self.reserved_read_tokens = new_reserved_read;
        self.tasks_issued = new_tasks_issued;
        let record = self.seen_specs.entry(dkey.clone()).or_insert(SpecRecord {
            spec_fingerprint: fp.clone(),
            model_id: req.model_id.clone(),
            run_id: req.run_id.clone(),
            spent_micro_usd: 0,
            issues: 0,
            settles: 0,
            last_progress: ProgressProof::zero(),
            escalation_baseline: ProgressProof::zero(),
        });
        record.issues = new_issues;
        // FIX-C1: consume the reissue proof immediately, so the same
        // proof(1) cannot be photocopied across task ids.
        if let Some(proof) = consumed_proof {
            record.last_progress = proof;
        }
        self.seen_task_ids.insert(req.task_id.clone());
        // V040-2/3 commit: burn the run-context nonce, record the
        // issued run_id, and burn the proof_id if one was presented.
        self.used_run_nonces
            .insert((ctx.key_id.clone(), ctx.issued_at_seq));
        self.issued_run_ids.insert(ctx.run_id.clone());
        if let Some(signed) = &req.signed_progress {
            self.used_proof_ids.insert(signed.proof_id.clone());
        }
        self.active.insert(
            req.task_id.clone(),
            ActiveTask {
                spec_fingerprint: fp.clone(),
                dedup_key: dkey.clone(),
                reserved_micro_usd: req.est_worst_case_micro_usd,
                reserved_read_tokens: req.est_read_tokens,
                lease_expires_unix,
            },
        );
        // Q013 H5: rich ADMIT metadata (was zero-filled, Q012 V3-3).
        let admit_binding = {
            let mut buf = Vec::with_capacity(256);
            push_length_prefixed(&mut buf, "factory-admit-v52");
            push_length_prefixed(&mut buf, &self.config.campaign_id);
            push_length_prefixed(&mut buf, &fp);
            push_length_prefixed(&mut buf, &dkey);
            buf.extend_from_slice(&sha256(&ctx_sig));
            push_option_str(
                &mut buf,
                req.signed_progress.as_ref().map(|p| p.proof_id.as_str()),
            );
            buf.extend_from_slice(&self.funding_epoch.to_be_bytes());
            sha256(&buf)
        };
        self.observe_clock(req.now_unix);
        self.append_ledger(
            "ADMIT_RESERVE",
            &req.task_id,
            req.est_worst_case_micro_usd,
            req.est_read_tokens,
            admit_binding,
        );
        // V030-1: bounded thaw quota exhausted by this admission ->
        // re-freeze immediately; further admits need a fresh approval.
        self.resumed_tasks_remaining = new_resumed_remaining;
        if quota_refreeze {
            self.frozen = true;
            self.freeze_count = self.freeze_count.saturating_add(1);
            // Q013 H2: freeze boundary fences old-epoch tokens.
            self.funding_epoch = self.funding_epoch.saturating_add(1);
            let binding = self.freeze_binding(&req.task_id);
            self.append_ledger(
                "CAMPAIGN_FROZEN",
                &req.task_id,
                0,
                self.overrun_total_micro_usd,
                binding,
            );
        }
        Ok(Admission {
            task_id: req.task_id.clone(),
            spec_fingerprint: fp,
            dedup_key: dkey,
            reserved_micro_usd: req.est_worst_case_micro_usd,
            reserved_read_tokens: req.est_read_tokens,
            lease_expires_unix,
            inherited_spent_micro_usd: inherited_spent,
        })
    }

    // -- settle ------------------------------------------------------------

    /// Settle a task: release its reservations (money + read tokens),
    /// deduct actuals from the parent ledger, inherit spend into the
    /// spec record (F2), and fold any HOLD reason into aggregation (F4).
    ///
    /// FIX-C2 overrun semantics: overrun is judged against this task's
    /// own reservation, not against campaign remaining. Any overrun
    /// freezes the campaign (all later admits deny) and is recorded
    /// exactly. The deduction clamps so `reserved <= remaining` keeps
    /// holding for other in-flight tasks — an overrunning task cannot
    /// make an innocent parallel task's reservation uncovered; the
    /// unbookable excess sits in `overrun_total_micro_usd`, explicit.
    ///
    /// FIX-V041 (Q005 Option B): settle is accounting only and takes
    /// NO progress argument. An unsigned progress claim is thus
    /// unrepresentable here; progress enters the gate exclusively as
    /// a Verifier-signed SignedProgressProof at reissue admit or
    /// escalation. The caller is the trusted Orchestrator, but the
    /// type-level removal also defeats Orchestrator bugs that might
    /// forward raw worker output into settle (defense in depth).
    ///
    /// FIX-C3: fully atomic. On `Err` (unknown task, overflow)
    /// `self` is completely unchanged and the task stays active
    /// (lease sweep remains the recovery path).
    pub fn settle_task(&mut self, instruction: &SignedSettlement) -> Result<Settlement, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.settle_task_inner(instruction);
        self.after_mutation();
        result
    }

    fn settle_task_inner(
        &mut self,
        instruction: &SignedSettlement,
    ) -> Result<Settlement, Deny> {
        // Q013 H1: authenticate first; unsigned/forged/replayed
        // settlement denies with one code. Seq consumed on auth
        // success even if accounting then denies (anti-replay).
        let role_ok = self
            .keys
            .get(&instruction.key_id)
            .map(|k| {
                k.state == KeyState::Active
                    && matches!(k.role, KeyRole::Orchestrator | KeyRole::Verifier)
            })
            .unwrap_or(false);
        let last_seq = self
            .last_settle_seq
            .get(&instruction.key_id)
            .copied()
            .unwrap_or(0);
        let ok = role_ok
            && instruction.campaign_id == self.config.campaign_id
            && instruction.settle_seq > last_seq
            && self
                .last_observed_unix
                .map(|wm| instruction.expires_at_unix >= wm)
                .unwrap_or(true);
        if !ok {
            return Err(Deny::HoldInvalidSettlement);
        }
        let public = self.keys[&instruction.key_id].public_key;
        let sig = decode_signature(&instruction.signature_hex).ok_or(Deny::HoldInvalidSettlement)?;
        if !Ed25519Verifier.verify(&public, &settlement_canonical(instruction), &sig) {
            return Err(Deny::HoldInvalidSettlement);
        }
        self.last_settle_seq
            .insert(instruction.key_id.clone(), instruction.settle_seq);
        self.settle_impl(
            &instruction.task_id,
            instruction.actual_micro_usd,
            instruction.actual_read_tokens,
            instruction.hold_reason.as_deref(),
            "SETTLE",
            instruction.settle_seq,
        )
    }

    fn settle_impl(
        &mut self,
        task_id: &str,
        actual_micro_usd: MicroUsd,
        actual_read_tokens: u64,
        hold_reason: Option<&str>,
        ledger_kind: &'static str,
        settle_seq: u64,
    ) -> Result<Settlement, Deny> {
        // Peek, do not remove: nothing mutates until commit (FIX-C3).
        let active = self.active.get(task_id).cloned().ok_or(Deny::HoldUnknownTask)?;

        // ---- precompute ----
        let new_reserved = self
            .reserved_micro_usd
            .checked_sub(active.reserved_micro_usd)
            .ok_or(Deny::HoldOverflow)?;
        let new_reserved_read = self
            .reserved_read_tokens
            .checked_sub(active.reserved_read_tokens)
            .ok_or(Deny::HoldOverflow)?;
        // FIX-C2: overrun against own reservation.
        let overrun = actual_micro_usd.saturating_sub(active.reserved_micro_usd);
        // Book at most what keeps reserved <= remaining after deduction.
        let max_bookable = self.remaining_micro_usd.saturating_sub(new_reserved);
        let booked = actual_micro_usd.min(max_bookable);
        let new_remaining = self.remaining_micro_usd - booked;
        let new_spent_total = self
            .spent_total_micro_usd
            .checked_add(booked)
            .ok_or(Deny::HoldOverflow)?;
        let new_overrun_total = self
            .overrun_total_micro_usd
            .checked_add(overrun)
            .ok_or(Deny::HoldOverflow)?;
        let new_read_used = self
            .read_tokens_used
            .checked_add(actual_read_tokens)
            .ok_or(Deny::HoldOverflow)?;
        let read_cap_exceeded = new_read_used > self.config.read_tokens_cap;
        // FIX-V041: settle updates spend/settle counts only. The
        // progress baseline is deliberately not read or written here.
        let (new_spec_spent, new_settles) = match self.seen_specs.get(&active.dedup_key) {
            Some(record) => {
                let spent = record
                    .spent_micro_usd
                    .checked_add(actual_micro_usd)
                    .ok_or(Deny::HoldOverflow)?;
                let settles = record.settles.checked_add(1).ok_or(Deny::HoldOverflow)?;
                (spent, settles)
            }
            None => (actual_micro_usd, 1),
        };
        let freeze_now = overrun > 0;

        // ---- commit: nothing below can fail ----
        self.active.remove(task_id);
        self.reserved_micro_usd = new_reserved;
        self.reserved_read_tokens = new_reserved_read;
        self.remaining_micro_usd = new_remaining;
        self.spent_total_micro_usd = new_spent_total;
        self.overrun_total_micro_usd = new_overrun_total;
        self.read_tokens_used = new_read_used;
        let was_frozen = self.frozen;
        if freeze_now {
            self.frozen = true;
            self.resumed_tasks_remaining = None;
            if !was_frozen {
                self.freeze_count = self.freeze_count.saturating_add(1);
                // Q013 H2: freeze boundary fences old-epoch tokens.
                self.funding_epoch = self.funding_epoch.saturating_add(1);
            }
        }
        if let Some(record) = self.seen_specs.get_mut(&active.dedup_key) {
            record.spent_micro_usd = new_spec_spent;
            record.settles = new_settles;
        }
        if let Some(reason) = hold_reason {
            self.submit_hold_capped(task_id, reason, false, true);
        }
        // Q013 H5: rich SETTLE metadata (was zero-filled).
        let settle_binding = {
            let mut buf = Vec::with_capacity(192);
            push_length_prefixed(&mut buf, "factory-settle-v52");
            push_length_prefixed(&mut buf, &self.config.campaign_id);
            push_length_prefixed(&mut buf, task_id);
            buf.extend_from_slice(&actual_micro_usd.to_be_bytes());
            buf.extend_from_slice(&actual_read_tokens.to_be_bytes());
            buf.extend_from_slice(&settle_seq.to_be_bytes());
            buf.extend_from_slice(&self.funding_epoch.to_be_bytes());
            sha256(&buf)
        };
        self.append_ledger(
            ledger_kind,
            task_id,
            actual_micro_usd,
            overrun,
            settle_binding,
        );
        // V030-1: freeze transition is its own tamper-evident audit
        // entry carrying cumulative overrun at freeze time.
        if freeze_now && !was_frozen {
            let binding = self.freeze_binding(task_id);
            self.append_ledger(
                "CAMPAIGN_FROZEN",
                task_id,
                overrun,
                self.overrun_total_micro_usd,
                binding,
            );
        }
        Ok(Settlement {
            task_id: task_id.to_string(),
            spec_fingerprint: active.spec_fingerprint,
            actual_micro_usd,
            overrun_micro_usd: overrun,
            remaining_micro_usd: self.remaining_micro_usd,
            read_tokens_used_total: self.read_tokens_used,
            read_cap_exceeded,
            campaign_frozen: self.frozen,
        })
    }

    /// FIX-H5: force-settle every task whose lease has expired
    /// (`now_unix > lease_expires_unix`) at its worst-case estimate
    /// (budget and read tokens), submit HOLD_LEASE_EXPIRED for human
    /// visibility, and record each in the ledger. Returns the
    /// settlements in task_id order. A crashed worker thus releases its
    /// reservations deterministically instead of freezing them forever;
    /// the worst-case charge means crashing is never cheaper than
    /// settling honestly at or below estimate.
    pub fn sweep_expired_leases(&mut self, now_unix: i64) -> Vec<Settlement> {
        if self.persistence_failed {
            return Vec::new();
        }
        let result = self.sweep_expired_leases_inner(now_unix);
        self.after_mutation();
        result
    }

    fn sweep_expired_leases_inner(&mut self, now_unix: i64) -> Vec<Settlement> {
        // Q013 H3: anomalous caller time sweeps nothing.
        if self.check_clock(now_unix).is_err() {
            return Vec::new();
        }
        self.observe_clock(now_unix);
        let expired: Vec<String> = self
            .active
            .iter()
            .filter(|(_, t)| now_unix > t.lease_expires_unix)
            .map(|(id, _)| id.clone())
            .collect();
        let mut settlements = Vec::new();
        for task_id in expired {
            let (est, est_read) = match self.active.get(&task_id) {
                Some(t) => (t.reserved_micro_usd, t.reserved_read_tokens),
                None => continue,
            };
            // actual == reservation by construction: no overrun, and
            // arithmetic was already validated at admit time. A failure
            // here would leave the task active for the next sweep
            // (fail-closed), never silently dropped.
            if let Ok(s) = self.settle_impl(
                &task_id,
                est,
                est_read,
                Some(REASON_HOLD_LEASE_EXPIRED),
                "LEASE_EXPIRED_FORCE_SETTLE",
                0,
            ) {
                settlements.push(s);
            }
        }
        settlements
    }

    // -- V030-1: thaw approval ---------------------------------------------

    /// Thaw a frozen campaign. Only an explicit, structurally valid
    /// Human Gate approval unfreezes; there is no other path (the
    /// ablation clear-freeze hook is feature-isolated, not production).
    /// The approval, cumulative overrun at freeze, and new budget frame
    /// are recorded in the hash-chained ledger (append-only audit).
    /// Atomic: on `Err`, `self` is unchanged and the campaign stays
    /// frozen (fail-closed).
    pub fn thaw_campaign(&mut self, cmd: &SignedControlCommand) -> Result<ThawReceipt, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.thaw_campaign_inner(cmd);
        self.after_mutation();
        result
    }

    fn thaw_campaign_inner(
        &mut self,
        cmd: &SignedControlCommand,
    ) -> Result<ThawReceipt, Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::ThawCampaign { approval } = &cmd.operation else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        // V050-3: retire is terminal; emergency thaw additionally
        // requires inventory-clear confirmation and a recorded quiet
        // outcome. Pause (incl. overrun freeze) thaws as in V030-1.
        match self.stop_kind {
            Some(StopKind::Retire) => {
                self.count_denied_attempt(true);
                return Err(Deny::HoldCampaignRetired);
            }
            Some(StopKind::EmergencyStop) => {
                // Q014 Sieve 3 investigated: late unsigned HOLD
                // submissions / denied attempts after confirmation
                // deliberately do NOT re-block thaw (unsigned flood
                // must not brick emergency recovery, Q013 H4);
                // budget paths stayed denied throughout.
                if !self.stop_confirmed
                    || self.quiet_check.and_then(|q| q.recorded) != Some(QuietOutcome::Quiet)
                {
                    self.count_denied_attempt(true);
                    return Err(Deny::HoldEmergencyStopped);
                }
            }
            _ => {}
        }
        if !self.frozen {
            return Err(Deny::HoldNotFrozen);
        }
        if approval.approval_id.trim().is_empty()
            || approval.approver_id.trim().is_empty()
            || approval.reason.trim().is_empty()
            || approval.issued_at_utc.trim().is_empty()
            || approval.max_resumed_tasks == Some(0)
        {
            return Err(Deny::HoldInvalidThawApproval);
        }
        // ---- precompute (atomicity, FIX-C3 discipline) ----
        let delta = match approval.revised_budget_cap_micro_usd {
            Some(revised) => revised
                .checked_sub(self.config.budget_micro_usd)
                .filter(|d| *d > 0)
                .ok_or(Deny::HoldInvalidThawApproval)?,
            None => approval.additional_budget_micro_usd,
        };
        let new_cap = self
            .config
            .budget_micro_usd
            .checked_add(delta)
            .ok_or(Deny::HoldOverflow)?;
        let new_remaining = self
            .remaining_micro_usd
            .checked_add(delta)
            .ok_or(Deny::HoldOverflow)?;
        let new_thaw_count = self.thaw_count.checked_add(1).ok_or(Deny::HoldOverflow)?;
        // Binding hash over the full approval as presented.
        let mut buf = Vec::with_capacity(192);
        push_length_prefixed(&mut buf, "factory-thaw-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, &approval.approval_id);
        push_length_prefixed(&mut buf, &approval.approver_id);
        push_length_prefixed(&mut buf, &approval.reason);
        push_length_prefixed(&mut buf, &approval.issued_at_utc);
        buf.extend_from_slice(&delta.to_be_bytes());
        // Q013 H6: injective Option TLV (None != Some(0)).
        push_option_u64(&mut buf, approval.revised_budget_cap_micro_usd);
        push_option_u64(&mut buf, approval.max_resumed_tasks);
        let binding = sha256(&buf);
        let cumulative_overrun = self.overrun_total_micro_usd;

        // ---- commit: nothing below can fail ----
        self.config.budget_micro_usd = new_cap;
        self.remaining_micro_usd = new_remaining;
        self.frozen = false;
        // V050: thaw closes the stop episode; attempts reset next stop.
        self.stop_kind = None;
        self.stop_reason.clear();
        self.stopped_at_unix = None;
        self.stop_confirmed = false;
        self.quiet_check = None;
        self.quiet_reissues = 0;
        // Q013 H2: thaw boundary fences pre-thaw tokens forever.
        self.funding_epoch = self.funding_epoch.saturating_add(1);
        self.thaw_count = new_thaw_count;
        self.resumed_tasks_remaining = approval.max_resumed_tasks;
        self.append_ledger(
            "CAMPAIGN_THAWED",
            &approval.approval_id,
            delta,
            cumulative_overrun,
            binding,
        );
        Ok(ThawReceipt {
            approval_id: approval.approval_id.clone(),
            added_budget_micro_usd: delta,
            new_budget_cap_micro_usd: new_cap,
            remaining_micro_usd: new_remaining,
            cumulative_overrun_micro_usd: cumulative_overrun,
            max_resumed_tasks: approval.max_resumed_tasks,
            freeze_count: self.freeze_count,
            thaw_count: self.thaw_count,
        })
    }

    // -- F3: progress-gated escalation -------------------------------------

    /// Promotion/topup requires a Verifier-signed progress proof (V040-3)
    /// whose authenticated counts strictly advanced
    /// over the baseline consumed by the last granted escalation for this
    /// spec. Failure streak alone never suffices (F3). Each grant
    /// consumes the proof: the same proof cannot fund two escalations.
    pub fn request_escalation(
        &mut self,
        dedup_key: &str,
        kind: EscalationKind,
        signed_proof: &SignedProgressProof,
    ) -> Result<(), Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.request_escalation_inner(dedup_key, kind, signed_proof);
        self.after_mutation();
        result
    }

    fn request_escalation_inner(
        &mut self,
        dedup_key: &str,
        _kind: EscalationKind,
        signed_proof: &SignedProgressProof,
    ) -> Result<(), Deny> {
        // V050-1: escalation is a revival path; a stopped/frozen
        // campaign funds nothing, proof or not. Denial is counted.
        if let Some(kind) = self.stop_kind {
            let attributed = self.progress_attributed(signed_proof);
            self.count_denied_attempt(attributed);
            return Err(kind.deny());
        }
        if self.frozen {
            let attributed = self.progress_attributed(signed_proof);
            self.count_denied_attempt(attributed);
            return Err(Deny::HoldCampaignFrozen);
        }
        // Q013 H2 order: stop/frozen -> signature/epoch/expiry ->
        // scope existence, with existence unified into
        // HoldInvalidProgressProof (Err-path oracle closed, Q012 V4-2).
        let proof = self.verify_signed_progress(
            signed_proof,
            dedup_key,
            self.last_observed_unix,
        )?;
        // Q015 T5: hard cap on granted escalations regardless of
        // proof count (Verifier injection bound).
        if self.escalations_granted >= self.config.max_escalations_per_campaign {
            return Err(Deny::HoldEscalationCap);
        }
        let record = self
            .seen_specs
            .get_mut(dedup_key)
            .ok_or(Deny::HoldInvalidProgressProof)?;
        if !proof.advanced_over(&record.escalation_baseline) {
            return Err(Deny::HoldNoProgress);
        }
        self.escalations_granted = self.escalations_granted.saturating_add(1);
        record.escalation_baseline = proof;
        if proof.advanced_over(&record.last_progress) {
            record.last_progress = proof;
        }
        self.used_proof_ids.insert(signed_proof.proof_id.clone());
        // Q013 H5: campaign-bound escalation binding.
        let binding = {
            let mut buf = Vec::with_capacity(192);
            push_length_prefixed(&mut buf, "factory-escalation-v52");
            push_length_prefixed(&mut buf, &self.config.campaign_id);
            push_length_prefixed(&mut buf, dedup_key);
            buf.extend_from_slice(&proof.evidence_sha256);
            buf.extend_from_slice(&proof.checks_passed.to_be_bytes());
            buf.extend_from_slice(&self.funding_epoch.to_be_bytes());
            sha256(&buf)
        };
        self.append_ledger(
            "ESCALATION_GRANTED",
            dedup_key,
            0,
            proof.checks_passed,
            binding,
        );
        Ok(())
    }

    // -- F4: HOLD aggregation ----------------------------------------------

    /// Submit a HOLD/withheld item. Same reason code folds into one bucket
    /// (count + up to 5 samples + rolling aggregate hash). Irreversible
    /// items are never aggregated (FIX-M6 insensitive matching).
    pub fn submit_hold(&mut self, item_id: &str, reason_code: &str) -> HoldDisposition {
        let result = self.submit_hold_inner(item_id, reason_code);
        self.after_mutation();
        result
    }

    fn submit_hold_inner(&mut self, item_id: &str, reason_code: &str) -> HoldDisposition {
        self.submit_hold_capped(item_id, reason_code, false, false)
    }

    /// Q015 T2/T4: scope-aware HOLD submission. A high-risk scope
    /// is physically ineligible for bucketed approval whatever
    /// reason_code label the (possibly adversarial) Orchestrator
    /// chose; it routes to individual review.
    pub fn submit_hold_scoped(
        &mut self,
        item_id: &str,
        reason_code: &str,
        scope: &CapabilityScope,
    ) -> HoldDisposition {
        let result = self.submit_hold_capped(item_id, reason_code, scope.high_risk, false);
        self.after_mutation();
        result
    }

    fn hold_total(&self) -> u64 {
        self.hold_buckets
            .values()
            .fold(0u64, |a, b| a.saturating_add(b.count))
            .saturating_add(self.irreversible_queue.len() as u64)
    }

    fn submit_hold_capped(
        &mut self,
        item_id: &str,
        reason_code: &str,
        force_individual: bool,
        trusted_internal: bool,
    ) -> HoldDisposition {
        // Q015 F6/S2: unsigned flood bounds. Length caps stop
        // memory amplification; total/per-reason/distinct caps
        // bound state (and therefore O(state) snapshot cost).
        // Gate-generated internal HOLDs (lease expiry) bypass caps:
        // they are bounded by tasks_cap already.
        if !trusted_internal {
            let over = item_id.len() > 512
                || reason_code.len() > 128
                || self.hold_total() >= self.config.hold_queue_cap
                || (!is_irreversible_reason(reason_code)
                    && !force_individual
                    && self
                        .hold_buckets
                        .get(reason_code)
                        .map(|b| b.count >= self.config.hold_per_reason_cap)
                        .unwrap_or(
                            self.hold_buckets.len() as u64
                                >= self.config.hold_reason_code_cap,
                        ));
            if over {
                self.hold_dropped_total = self.hold_dropped_total.saturating_add(1);
                return HoldDisposition::Dropped {
                    reason_code: reason_code.to_string(),
                    dropped_total: self.hold_dropped_total,
                };
            }
        }
        if force_individual || is_irreversible_reason(reason_code) {
            self.irreversible_queue.push(item_id.to_string());
            return HoldDisposition::IndividualReview {
                item_id: item_id.to_string(),
            };
        }
        let bucket = self
            .hold_buckets
            .entry(reason_code.to_string())
            .or_insert(HoldBucket {
                reason_code: reason_code.to_string(),
                count: 0,
                sample_ids: Vec::new(),
                aggregate_sha256: [0u8; 32],
            });
        bucket.count = bucket.count.saturating_add(1);
        if bucket.sample_ids.len() < HOLD_SAMPLE_MAX {
            bucket.sample_ids.push(item_id.to_string());
        }
        let mut buf = Vec::with_capacity(64 + reason_code.len() + item_id.len() + 16);
        push_length_prefixed(&mut buf, "factory-hold-aggregate-v52");
        buf.extend_from_slice(&bucket.aggregate_sha256);
        push_length_prefixed(&mut buf, reason_code);
        push_length_prefixed(&mut buf, item_id);
        bucket.aggregate_sha256 = sha256(&buf);
        HoldDisposition::Aggregated {
            reason_code: reason_code.to_string(),
            bucket_count: bucket.count,
        }
    }

    /// Bulk-approve a bucket. The approver must present the exact count
    /// and aggregate hash they reviewed; if more items arrived since, the
    /// binding mismatches and approval denies (no rubber-stamping a
    /// changed set). Approved bucket is removed; later items start a
    /// fresh bucket. FIX-M7: count + aggregate hash are stored inside
    /// the hash-chained ledger entry.
    pub fn approve_hold_bucket(&mut self, cmd: &SignedControlCommand) -> Result<ApprovedBucket, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.approve_hold_bucket_inner(cmd);
        self.after_mutation();
        result
    }

    fn approve_hold_bucket_inner(
        &mut self,
        cmd: &SignedControlCommand,
    ) -> Result<ApprovedBucket, Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::ApproveHoldBucket {
            reason_code,
            expected_count,
            expected_aggregate_sha256_hex,
        } = &cmd.operation
        else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        let (reason_code, expected_count, expected_aggregate_sha256_hex) = (
            reason_code.as_str(),
            *expected_count,
            expected_aggregate_sha256_hex.as_str(),
        );
        if self.stop_kind == Some(StopKind::EmergencyStop) {
            self.count_denied_attempt(true);
            return Err(Deny::HoldEmergencyStopped);
        }
        if is_irreversible_reason(reason_code) {
            // Irreversible items have no bucket by construction.
            return Err(Deny::HoldUnknownBucket);
        }
        let bucket = self
            .hold_buckets
            .get(reason_code)
            .ok_or(Deny::HoldUnknownBucket)?;
        // Q013 H6: hex comparison normalized to lowercase.
        if bucket.count != expected_count
            || hex(&bucket.aggregate_sha256)
                != expected_aggregate_sha256_hex.to_ascii_lowercase()
        {
            return Err(Deny::HoldBucketBindingMismatch);
        }
        let bucket = match self.hold_buckets.remove(reason_code) {
            Some(b) => b,
            None => return Err(Deny::HoldUnknownBucket),
        };
        self.append_ledger(
            "HOLD_BUCKET_APPROVED",
            reason_code,
            0,
            bucket.count,
            bucket.aggregate_sha256,
        );
        Ok(ApprovedBucket {
            reason_code: bucket.reason_code,
            count: bucket.count,
            aggregate_sha256_hex: hex(&bucket.aggregate_sha256),
        })
    }

    /// FIX-M6: individually approve one irreversible item: remove it from
    /// the queue and record the approval in the hash-chained ledger
    /// (metadata hash binds the exact item id).
    pub fn approve_irreversible(&mut self, cmd: &SignedControlCommand) -> Result<(), Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.approve_irreversible_inner(cmd);
        self.after_mutation();
        result
    }

    fn approve_irreversible_inner(
        &mut self,
        cmd: &SignedControlCommand,
    ) -> Result<(), Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::ApproveIrreversible { item_id } = &cmd.operation else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        let item_id = item_id.as_str();
        if self.stop_kind == Some(StopKind::EmergencyStop) {
            self.count_denied_attempt(true);
            return Err(Deny::HoldEmergencyStopped);
        }
        let pos = self
            .irreversible_queue
            .iter()
            .position(|id| id == item_id)
            .ok_or(Deny::HoldUnknownIrreversible)?;
        self.irreversible_queue.remove(pos);
        self.approved_irreversible_items.insert(item_id.to_string());
        let mut buf = Vec::with_capacity(item_id.len() + 96);
        push_length_prefixed(&mut buf, "factory-irreversible-approved-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, item_id);
        let binding = sha256(&buf);
        self.append_ledger("IRREVERSIBLE_APPROVED", item_id, 0, 1, binding);
        Ok(())
    }


    // -- Q015: orchestrator containment --------------------------------

    /// Mint a capability token for an active task via the separate
    /// CapabilityMinter component. The gate holds no signing seed:
    /// it verifies the minted token against the registered
    /// GateMinter PUBLIC key, binds ceilings to the task's actual
    /// reservation, clamps TTL, fences to the current epoch, and
    /// records the mint in the ledger. High-risk scope requires a
    /// previously individually-approved irreversible item (consumed).
    #[allow(clippy::too_many_arguments)]
    pub fn mint_capability(
        &mut self,
        task_id: &str,
        scope: CapabilityScope,
        budget_ceiling_micro_usd: MicroUsd,
        read_ceiling_tokens: u64,
        ttl_secs: i64,
        now_unix: i64,
        minter: &CapabilityMinter,
    ) -> Result<CapabilityToken, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.mint_capability_inner(
            task_id, scope, budget_ceiling_micro_usd, read_ceiling_tokens,
            ttl_secs, now_unix, minter,
        );
        self.after_mutation();
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn mint_capability_inner(
        &mut self,
        task_id: &str,
        scope: CapabilityScope,
        budget_ceiling_micro_usd: MicroUsd,
        read_ceiling_tokens: u64,
        ttl_secs: i64,
        now_unix: i64,
        minter: &CapabilityMinter,
    ) -> Result<CapabilityToken, Deny> {
        if let Some(kind) = self.stop_kind {
            self.count_denied_attempt(true);
            return Err(kind.deny());
        }
        if self.frozen {
            self.count_denied_attempt(true);
            return Err(Deny::HoldCampaignFrozen);
        }
        self.check_clock(now_unix)?;
        let ttl_cap = self
            .config
            .capability_ttl_max_secs
            .min(CAPABILITY_TTL_HARD_MAX_SECS);
        let active = self.active.get(task_id).cloned().ok_or(Deny::HoldUnknownTask)?;
        if ttl_secs <= 0
            || ttl_secs > ttl_cap
            || budget_ceiling_micro_usd > active.reserved_micro_usd
            || read_ceiling_tokens > active.reserved_read_tokens
            || scope.allowed_tools.is_empty()
            || scope.allowed_tools.iter().any(|t| t.trim().is_empty() || t.len() > 128)
            || scope.egress_allowlist.iter().any(|h| h.trim().is_empty() || h.len() > 256)
        {
            return Err(Deny::HoldInvalidCapability);
        }
        if scope.high_risk {
            let approved = scope
                .irreversible_approved_item_id
                .as_ref()
                .map(|id| self.approved_irreversible_items.contains(id))
                .unwrap_or(false);
            if !approved {
                return Err(Deny::HoldInvalidCapability);
            }
        }
        let minter_public = self
            .verify_key(minter.key_id(), KeyRole::GateMinter)
            .ok_or(Deny::HoldInvalidCapability)?;
        if minter_public != minter.public_key() {
            return Err(Deny::HoldInvalidCapability);
        }
        let seq = self.last_capability_seq.checked_add(1).ok_or(Deny::HoldOverflow)?;
        let expires = now_unix.checked_add(ttl_secs).ok_or(Deny::HoldOverflow)?;
        let mut tok = CapabilityToken {
            token_id: format!("cap-{seq}"),
            minter_key_id: minter.key_id().to_string(),
            campaign_id: self.config.campaign_id.clone(),
            task_id: task_id.to_string(),
            spec_fingerprint: active.spec_fingerprint.clone(),
            budget_ceiling_micro_usd,
            read_ceiling_tokens,
            funding_epoch: self.funding_epoch,
            issued_at_unix: now_unix,
            expires_at_unix: expires,
            scope,
            signature_hex: String::new(),
        };
        minter.sign_token(&mut tok);
        // Gate-side verification of the separate component's output.
        let sig = decode_signature(&tok.signature_hex).ok_or(Deny::HoldInvalidCapability)?;
        if !Ed25519Verifier.verify(
            &minter_public,
            &containment::capability_canonical(&tok),
            &sig,
        ) {
            return Err(Deny::HoldInvalidCapability);
        }
        // Commit.
        self.last_capability_seq = seq;
        self.minted_capability_ids.insert(tok.token_id.clone());
        if tok.scope.high_risk {
            if let Some(id) = &tok.scope.irreversible_approved_item_id {
                self.approved_irreversible_items.remove(id);
            }
        }
        self.observe_clock(now_unix);
        let binding = sha256(&containment::capability_canonical(&tok));
        self.append_ledger(
            "CAPABILITY_MINTED",
            task_id,
            budget_ceiling_micro_usd,
            seq,
            binding,
        );
        Ok(tok)
    }

    /// Build (but do not sign) an epoch sync statement; the minter
    /// component signs it for proxy distribution (T3).
    pub fn epoch_sync_statement(
        &self,
        sync_seq: u64,
        issued_at_unix: i64,
        revoked_token_ids: Vec<String>,
    ) -> EpochSync {
        EpochSync {
            minter_key_id: String::new(),
            campaign_id: self.config.campaign_id.clone(),
            funding_epoch: self.funding_epoch,
            sync_seq,
            issued_at_unix,
            revoked_token_ids,
            signature_hex: String::new(),
        }
    }

    /// Settle from authoritative proxy metering (T1). The
    /// Orchestrator's self-reported actuals are not consulted.
    pub fn settle_via_proxy(
        &mut self,
        receipt: &ProxySettlementReceipt,
    ) -> Result<Settlement, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.settle_via_proxy_inner(receipt);
        self.after_mutation();
        result
    }

    fn settle_via_proxy_inner(
        &mut self,
        receipt: &ProxySettlementReceipt,
    ) -> Result<Settlement, Deny> {
        if receipt.campaign_id != self.config.campaign_id
            || self.used_proxy_receipt_ids.contains(&receipt.receipt_id)
            || !self.minted_capability_ids.contains(&receipt.token_id)
        {
            return Err(Deny::HoldInvalidCapability);
        }
        let public = self
            .verify_key(&receipt.proxy_key_id, KeyRole::Proxy)
            .ok_or(Deny::HoldInvalidCapability)?;
        let sig = decode_signature(&receipt.signature_hex)
            .ok_or(Deny::HoldInvalidCapability)?;
        if !Ed25519Verifier.verify(
            &public,
            &containment::proxy_receipt_canonical(receipt),
            &sig,
        ) {
            return Err(Deny::HoldInvalidCapability);
        }
        // Consume before booking so a replay cannot double-settle;
        // settle_impl Err (unknown task) still burns the receipt.
        self.used_proxy_receipt_ids.insert(receipt.receipt_id.clone());
        self.settle_impl(
            &receipt.task_id,
            receipt.metered_micro_usd,
            receipt.metered_read_tokens,
            None,
            "PROXY_SETTLE",
            0,
        )
    }

    /// Queue a proxy-intercepted irreversible attempt for
    /// individual review (T2). Orchestrator self-report not needed.
    pub fn submit_proxy_hold(
        &mut self,
        receipt: &ProxyHoldReceipt,
    ) -> Result<HoldDisposition, Deny> {
        if receipt.campaign_id != self.config.campaign_id {
            return Err(Deny::HoldInvalidCapability);
        }
        let public = self
            .verify_key(&receipt.proxy_key_id, KeyRole::Proxy)
            .ok_or(Deny::HoldInvalidCapability)?;
        let sig = decode_signature(&receipt.signature_hex)
            .ok_or(Deny::HoldInvalidCapability)?;
        if !Ed25519Verifier.verify(
            &public,
            &containment::proxy_hold_canonical(receipt),
            &sig,
        ) {
            return Err(Deny::HoldInvalidCapability);
        }
        let result = self.submit_hold_capped(&receipt.item_id, REASON_AWAIT_HITL_IRREVERSIBLE, true, false);
        self.after_mutation();
        Ok(result)
    }

    /// Deterministic-first escalation (T5): Verifier proof plus an
    /// objective anchor (compiler exit 0, test + holdout hashes,
    /// artifact == proof next artifact, spec fingerprint match).
    pub fn request_escalation_deterministic(
        &mut self,
        dedup_key: &str,
        kind: EscalationKind,
        signed_proof: &SignedProgressProof,
        anchor: &DeterministicProofAnchor,
    ) -> Result<(), Deny> {
        let record_fp = self
            .seen_specs
            .get(dedup_key)
            .map(|r| r.spec_fingerprint.clone());
        if !anchor.is_objectively_valid()
            || anchor.artifact_sha256 != signed_proof.next_artifact_sha256
            || record_fp.as_deref() != Some(anchor.spec_fingerprint.as_str())
        {
            return Err(Deny::HoldInvalidProgressProof);
        }
        self.request_escalation(dedup_key, kind, signed_proof)
    }

    // -- V050: stop design -------------------------------------------------

    /// V050-1: enumerate every path by which stopped work could
    /// revive, with counts and whether each blocks stop confirmation
    /// for the current stop kind. Running campaign: entry point open,
    /// never clear. Overrun freeze maps to Pause remains.
    pub fn revival_inventory(&self) -> RevivalInventory {
        let kind = self.stop_kind();
        let remains = kind.map(|k| k.remains());
        let entry_open = !self.frozen && self.stop_kind.is_none();
        let active = self.active.len() as u64;
        // Q013: HumanGate/TimeOracle are control-plane keys, not
        // funding revival paths; they must remain to thaw/reissue,
        // and the last HumanGate key cannot be revoked (H1), so
        // counting them would deadlock retire confirmation.
        let active_keys = self
            .keys
            .values()
            .filter(|k| {
                k.state == KeyState::Active
                    && matches!(k.role, KeyRole::Orchestrator | KeyRole::Verifier)
            })
            .count() as u64;
        let hold_items: u64 = self
            .hold_buckets
            .values()
            .fold(0u64, |acc, b| acc.saturating_add(b.count))
            .saturating_add(self.irreversible_queue.len() as u64);
        let dedup = self.seen_specs.len() as u64;
        let quota = self.resumed_tasks_remaining.unwrap_or(0);
        let may = |f: fn(&StopRemains) -> bool| remains.map(|r| f(&r)).unwrap_or(false);
        let paths = vec![
            RevivalPathState {
                path: RevivalPath::EntryPoint,
                count: u64::from(entry_open),
                may_remain: false,
                blocks_confirmation: entry_open,
            },
            RevivalPathState {
                path: RevivalPath::ActiveReservations,
                count: active,
                may_remain: may(|r| r.reservations_may_remain),
                blocks_confirmation: active > 0 && !may(|r| r.reservations_may_remain),
            },
            RevivalPathState {
                path: RevivalPath::PendingLeases,
                count: active,
                may_remain: may(|r| r.reservations_may_remain),
                blocks_confirmation: active > 0 && !may(|r| r.reservations_may_remain),
            },
            RevivalPathState {
                path: RevivalPath::EscalationSurface,
                count: dedup,
                may_remain: may(|r| r.dedup_records_may_remain),
                // Escalation denies while stopped/frozen, so the
                // surface blocks only while the entry point is open.
                blocks_confirmation: entry_open && dedup > 0,
            },
            RevivalPathState {
                path: RevivalPath::ActiveKeys,
                count: active_keys,
                may_remain: may(|r| r.active_keys_may_remain),
                blocks_confirmation: active_keys > 0 && !may(|r| r.active_keys_may_remain),
            },
            RevivalPathState {
                path: RevivalPath::HoldQueue,
                count: hold_items,
                may_remain: may(|r| r.hold_queue_may_remain),
                blocks_confirmation: hold_items > 0 && !may(|r| r.hold_queue_may_remain),
            },
            RevivalPathState {
                path: RevivalPath::DedupContexts,
                count: dedup,
                may_remain: may(|r| r.dedup_records_may_remain),
                blocks_confirmation: dedup > 0 && !may(|r| r.dedup_records_may_remain),
            },
            RevivalPathState {
                path: RevivalPath::ResumedQuota,
                count: quota,
                may_remain: false,
                blocks_confirmation: quota > 0,
            },
        ];
        let clear = kind.is_some() && paths.iter().all(|p| !p.blocks_confirmation);
        RevivalInventory {
            stop_kind: kind,
            paths,
            clear,
            revival_attempts: self.revival_attempts,
        }
    }

    /// Would-have-run instant for the quiet check: the latest lease
    /// expiry among active tasks (the last moment work would have
    /// acted), or one lease TTL after `now_unix` when nothing is
    /// in flight. Saturating, never panics.
    fn quiet_due_unix(&self, now_unix: i64) -> i64 {
        match self.active.values().map(|t| t.lease_expires_unix).max() {
            Some(latest) => latest.max(now_unix),
            None => now_unix.saturating_add(self.config.lease_ttl_secs.max(0)),
        }
    }

    /// V050-3: stop the campaign with an explicit kind and reason.
    /// Stops may be upgraded (pause -> emergency -> retire) but never
    /// downgraded; retire is terminal. Schedules the single
    /// quiet-window check and records CAMPAIGN_STOPPED in the ledger
    /// (binding kind + reason). Settlement/sweep/revocation remain
    /// available so reservations and keys can drain.
    pub fn stop_campaign(&mut self, cmd: &SignedControlCommand) -> Result<StopReceipt, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.stop_campaign_inner(cmd);
        self.after_mutation();
        result
    }

    fn stop_campaign_inner(
        &mut self,
        cmd: &SignedControlCommand,
    ) -> Result<StopReceipt, Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::StopCampaign { kind, reason, now_unix } = &cmd.operation
        else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        let (kind, reason, now_unix) = (*kind, reason.as_str(), *now_unix);
        if reason.trim().is_empty() {
            return Err(Deny::HoldInvalidThawApproval);
        }
        self.check_clock(now_unix)?;
        if let Some(current) = self.stop_kind {
            if kind.severity() < current.severity() {
                self.count_denied_attempt(true);
                return Err(current.deny());
            }
            if kind == current {
                return Err(current.deny());
            }
        }
        let due = self.quiet_due_unix(now_unix);
        let mut buf = Vec::with_capacity(reason.len() + 128);
        push_length_prefixed(&mut buf, "factory-stop-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, kind.code());
        push_length_prefixed(&mut buf, reason);
        buf.extend_from_slice(&now_unix.to_be_bytes());
        let binding = sha256(&buf);
        self.stop_kind = Some(kind);
        self.stop_reason = reason.to_string();
        self.stopped_at_unix = Some(now_unix);
        self.stop_confirmed = false;
        self.frozen = true;
        self.resumed_tasks_remaining = None;
        self.revival_attempts = 0;
        self.unauthenticated_probes = 0;
        self.quiet_reissues = 0;
        // Q013 H2: stop boundary fences old-epoch tokens.
        self.funding_epoch = self.funding_epoch.saturating_add(1);
        self.observe_clock(now_unix);
        self.quiet_check = Some(QuietCheck {
            due_unix: due,
            recorded: None,
        });
        self.append_ledger("CAMPAIGN_STOPPED", kind.code(), 0, 0, binding);
        Ok(StopReceipt {
            kind,
            stopped_at_unix: now_unix,
            quiet_check_due_unix: due,
            inventory: self.revival_inventory(),
        })
    }

    /// V050-2: schedule the quiet check for a stop that has none
    /// (e.g. an overrun freeze, whose settle path has no clock).
    /// Returns the due instant. Already-scheduled checks are kept.
    pub fn schedule_quiet_check(&mut self, ts: &SignedTimestamp) -> Result<i64, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.schedule_quiet_check_inner(ts);
        self.after_mutation();
        result
    }

    fn schedule_quiet_check_inner(
        &mut self,
        ts: &SignedTimestamp,
    ) -> Result<i64, Deny> {
        let now_unix = self.authenticate_timestamp(ts)?;
        if self.stop_kind().is_none() {
            return Err(Deny::HoldNotFrozen);
        }
        if let Some(q) = self.quiet_check {
            return Ok(q.due_unix);
        }
        let due = self.quiet_due_unix(now_unix);
        self.observe_clock(now_unix);
        self.quiet_check = Some(QuietCheck {
            due_unix: due,
            recorded: None,
        });
        Ok(due)
    }

    /// Q013 H4: HumanGate-signed quiet-window reissue after
    /// investigation of a RevivalAttempted window. Bounded by
    /// `max_quiet_reissues`; beyond the cap Retire is the only path.
    /// Previous outcome + reason are ledger-bound.
    pub fn reissue_quiet_window(&mut self, cmd: &SignedControlCommand) -> Result<i64, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.reissue_quiet_window_inner(cmd);
        self.after_mutation();
        result
    }

    fn reissue_quiet_window_inner(
        &mut self,
        cmd: &SignedControlCommand,
    ) -> Result<i64, Deny> {
        self.authenticate_control(cmd)?;
        let ControlOperation::ReissueQuietWindow { reason, now_unix } = &cmd.operation
        else {
            return Err(Deny::HoldInvalidControlCommand);
        };
        let (reason, now_unix) = (reason.clone(), *now_unix);
        if reason.trim().is_empty() || self.stop_kind().is_none() {
            return Err(Deny::HoldInvalidControlCommand);
        }
        self.check_clock(now_unix)?;
        let prev = self
            .quiet_check
            .and_then(|q| q.recorded)
            .ok_or(Deny::HoldQuietCheckPending)?;
        if self.quiet_reissues >= self.config.max_quiet_reissues {
            return Err(Deny::HoldInvalidControlCommand);
        }
        let prev_attempts = match prev {
            QuietOutcome::Quiet => 0,
            QuietOutcome::RevivalAttempted { attempts } => attempts,
        };
        let due = self.quiet_due_unix(now_unix);
        self.quiet_reissues = self.quiet_reissues.saturating_add(1);
        self.revival_attempts = 0;
        self.unauthenticated_probes = 0;
        self.observe_clock(now_unix);
        self.quiet_check = Some(QuietCheck {
            due_unix: due,
            recorded: None,
        });
        let mut buf = Vec::with_capacity(reason.len() + 160);
        push_length_prefixed(&mut buf, "factory-quiet-reissue-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        push_length_prefixed(&mut buf, &reason);
        buf.extend_from_slice(&prev_attempts.to_be_bytes());
        buf.extend_from_slice(&due.to_be_bytes());
        buf.extend_from_slice(&self.quiet_reissues.to_be_bytes());
        let binding = sha256(&buf);
        self.append_ledger(
            "QUIET_WINDOW_REISSUED",
            self.stop_kind().map(|k| k.code()).unwrap_or(""),
            0,
            prev_attempts,
            binding,
        );
        Ok(due)
    }

    /// V050-2: run the single quiet-window check. Before the due
    /// instant it denies HoldQuietCheckPending and is NOT consumed;
    /// at/after due it records the outcome exactly once (ledger
    /// QUIET_CHECK_RECORDED, binding attempts) and closes — a second
    /// call denies. The check never becomes a watcher.
    pub fn run_quiet_check(&mut self, ts: &SignedTimestamp) -> Result<QuietOutcome, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.run_quiet_check_inner(ts);
        self.after_mutation();
        result
    }

    fn run_quiet_check_inner(
        &mut self,
        ts: &SignedTimestamp,
    ) -> Result<QuietOutcome, Deny> {
        let now_unix = self.authenticate_timestamp(ts)?;
        let check = self.quiet_check.ok_or(Deny::HoldQuietCheckPending)?;
        if check.recorded.is_some() || now_unix < check.due_unix {
            return Err(Deny::HoldQuietCheckPending);
        }
        let outcome = if self.revival_attempts == 0 {
            QuietOutcome::Quiet
        } else {
            QuietOutcome::RevivalAttempted {
                attempts: self.revival_attempts,
            }
        };
        self.quiet_check = Some(QuietCheck {
            due_unix: check.due_unix,
            recorded: Some(outcome),
        });
        self.observe_clock(now_unix);
        let mut buf = Vec::with_capacity(128);
        push_length_prefixed(&mut buf, "factory-quiet-check-v52");
        push_length_prefixed(&mut buf, &self.config.campaign_id);
        buf.extend_from_slice(&check.due_unix.to_be_bytes());
        buf.extend_from_slice(&self.revival_attempts.to_be_bytes());
        buf.extend_from_slice(&self.unauthenticated_probes.to_be_bytes());
        let binding = sha256(&buf);
        self.append_ledger(
            "QUIET_CHECK_RECORDED",
            self.stop_kind().map(|k| k.code()).unwrap_or(""),
            0,
            self.revival_attempts,
            binding,
        );
        Ok(outcome)
    }

    /// V050-1: close stop confirmation only when the revival-path
    /// inventory is clear for the stop kind. Blocked confirmation
    /// denies HoldRevivalPathsOpen (inventory shows what blocks).
    /// Idempotent once confirmed; recorded as STOP_CONFIRMED with
    /// the inventory binding hash.
    pub fn confirm_stop(&mut self) -> Result<StopConfirmation, Deny> {
        if self.persistence_failed {
            return Err(Deny::HoldPersistence);
        }
        let result = self.confirm_stop_inner();
        self.after_mutation();
        result
    }

    fn confirm_stop_inner(&mut self) -> Result<StopConfirmation, Deny> {
        let kind = self.stop_kind().ok_or(Deny::HoldNotFrozen)?;
        let inventory = self.revival_inventory();
        if !inventory.clear {
            return Err(Deny::HoldRevivalPathsOpen);
        }
        if !self.stop_confirmed {
            self.stop_confirmed = true;
            let mut buf = Vec::with_capacity(160);
            push_length_prefixed(&mut buf, "factory-stop-confirmed-v52");
            push_length_prefixed(&mut buf, &self.config.campaign_id);
            push_length_prefixed(&mut buf, kind.code());
            for p in &inventory.paths {
                push_length_prefixed(&mut buf, p.path.code());
                buf.extend_from_slice(&p.count.to_be_bytes());
            }
            let binding = sha256(&buf);
            self.append_ledger("STOP_CONFIRMED", kind.code(), 0, 0, binding);
        }
        Ok(StopConfirmation { kind, inventory })
    }

    /// Record an N-02 generation lifecycle event into the hash-chained ledger.
    ///
    /// Fail-closed: rejects invalid `generation_id`, malformed SHA-256,
    /// `boot_eligible == false` on `GEN_BOOT_ALLOW`/`GEN_EXEC_VERDICT`,
    /// `boot_eligible == true` on `GEN_BOOT_HOLD`, or `GEN_ROLLBACK` without a
    /// distinct `previous_generation_id`.
    pub fn record_generation_event(
        &mut self,
        binding: GenerationBinding,
        detail_sha256: [u8; 32],
    ) -> Result<u64, GenerationError> {
        binding.validate()?;
        let kind = binding.event_type.as_str();
        let task_id = binding.generation_id.clone();
        let seq = self.ledger.len() as u64;
        let entry_sha256 = Self::entry_hash(
            &self.chain_head,
            seq,
            kind,
            &task_id,
            0,
            self.remaining_micro_usd,
            self.reserved_micro_usd,
            0,
            &detail_sha256,
            Some(&binding),
        );
        self.chain_head = entry_sha256;
        self.ledger.push(LedgerEntry {
            seq,
            kind,
            task_id,
            amount_micro_usd: 0,
            remaining_after: self.remaining_micro_usd,
            reserved_after: self.reserved_micro_usd,
            metadata_count: 0,
            metadata_sha256: detail_sha256,
            generation: Some(binding),
            entry_sha256,
        });
        if self.store_path.is_some() && !self.persistence_failed && self.persist_now().is_err() {
            self.persistence_failed = true;
        }
        Ok(seq)
    }

    /// Recompute the entire ledger hash chain from genesis and verify every
    /// `LedgerEntry` (including any N-02 `GenerationBinding`) matches `entry_sha256`
    /// and `chain_head`.
    pub fn verify_ledger_chain(&self) -> bool {
        let mut prev = [0u8; 32];
        for (idx, e) in self.ledger.iter().enumerate() {
            if e.seq != idx as u64 {
                return false;
            }
            if let Some(g) = &e.generation {
                if g.validate().is_err() || g.event_type.as_str() != e.kind {
                    return false;
                }
            }
            let computed = Self::entry_hash(
                &prev,
                e.seq,
                e.kind,
                &e.task_id,
                e.amount_micro_usd,
                e.remaining_after,
                e.reserved_after,
                e.metadata_count,
                &e.metadata_sha256,
                e.generation.as_ref(),
            );
            if computed != e.entry_sha256 {
                return false;
            }
            prev = computed;
        }
        prev == self.chain_head
    }

    // -- ledger internals ---------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn entry_hash(
        prev: &[u8; 32],
        seq: u64,
        kind: &str,
        task_id: &str,
        amount: MicroUsd,
        remaining_after: MicroUsd,
        reserved_after: MicroUsd,
        metadata_count: u64,
        metadata_sha256: &[u8; 32],
        generation: Option<&GenerationBinding>,
    ) -> [u8; 32] {
        // FIX-M8: length-prefixed strings, no `\0` separator ambiguity.
        let mut buf =
            Vec::with_capacity(32 + 8 + kind.len() + task_id.len() + 24 + 16 + 8 + 32 + 33);
        buf.extend_from_slice(prev);
        buf.extend_from_slice(&seq.to_be_bytes());
        push_length_prefixed(&mut buf, kind);
        push_length_prefixed(&mut buf, task_id);
        buf.extend_from_slice(&amount.to_be_bytes());
        buf.extend_from_slice(&remaining_after.to_be_bytes());
        buf.extend_from_slice(&reserved_after.to_be_bytes());
        buf.extend_from_slice(&metadata_count.to_be_bytes());
        buf.extend_from_slice(metadata_sha256);
        if let Some(g) = generation {
            buf.push(1);
            buf.extend_from_slice(&g.digest());
        }
        sha256(&buf)
    }

    fn append_ledger(
        &mut self,
        kind: &'static str,
        task_id: &str,
        amount: MicroUsd,
        metadata_count: u64,
        metadata_sha256: [u8; 32],
    ) {
        let seq = self.ledger.len() as u64;
        let entry_sha256 = Self::entry_hash(
            &self.chain_head,
            seq,
            kind,
            task_id,
            amount,
            self.remaining_micro_usd,
            self.reserved_micro_usd,
            metadata_count,
            &metadata_sha256,
            None,
        );
        self.chain_head = entry_sha256;
        self.ledger.push(LedgerEntry {
            seq,
            kind,
            task_id: task_id.to_string(),
            amount_micro_usd: amount,
            remaining_after: self.remaining_micro_usd,
            reserved_after: self.reserved_micro_usd,
            metadata_count,
            metadata_sha256,
            generation: None,
            entry_sha256,
        });
    }
}
