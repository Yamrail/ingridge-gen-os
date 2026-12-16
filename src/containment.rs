//! Q015 orchestrator containment: capability tokens + egress proxy.
//!
//! Trust-boundary shift: the Orchestrator (and its key) may be
//! actively adversarial. The gate alone cannot see ghost spend,
//! spec/execution divergence, or zombie processes, so external
//! spend/side-effects must pass an independent enforcement proxy
//! holding the provider credentials. The proxy accepts only
//! short-lived, epoch-bound, scope-bound capability tokens.
//!
//! Minting-key custody (tension with Q014 P1, resolved explicitly):
//! `FactoryGate` still holds NO signing material. Minting lives in
//! a separate component, [`CapabilityMinter`], intended to run
//! co-located with the gate / in an HSM boundary, never inside the
//! Orchestrator. The gate registers only the minter's PUBLIC key
//! (role `GateMinter`), verifies each minted token against it, and
//! records the mint in the ledger. The proxy pins the same public
//! key out-of-band. Compromise of the minter key is therefore a
//! distinct, auditable failure from Orchestrator compromise; key
//! custody/rotation of the minter remains a Human Gate decision.

use std::collections::{BTreeMap, BTreeSet};

use crate::ed25519::{public_key_from_seed_material, validate_verifying_key, SigningKey};
use crate::sha256::{hex, sha256};
use crate::{decode_signature, push_length_prefixed, Deny, MicroUsd};
use crate::ed25519::{AsymmetricVerifier, Ed25519Verifier};

/// Hard ceiling on capability TTL regardless of campaign config
/// (T3 zombie bound). Config may only shorten it.
pub const CAPABILITY_TTL_HARD_MAX_SECS: i64 = 300;

/// Tool names treated as irreversible/high-risk at the proxy
/// boundary. Invocation requires a high-risk scope whose
/// irreversible item was individually approved at the gate (T2/T4);
/// otherwise the proxy hard-denies and can emit a signed HOLD.
pub const IRREVERSIBLE_TOOLS: &[&str] = &[
    "fs.delete",
    "fs.overwrite",
    "shell.exec",
    "net.exfiltrate",
    "db.drop",
    "cloud.terminate",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsMode {
    None,
    ReadOnly,
    ReadWrite,
}

impl FsMode {
    pub fn code(self) -> &'static str {
        match self {
            FsMode::None => "FS_NONE",
            FsMode::ReadOnly => "FS_RO",
            FsMode::ReadWrite => "FS_RW",
        }
    }
}

/// Machine-enforceable execution scope bound into a capability
/// token (T2). The Orchestrator's spec_text is NOT trusted; this
/// allowlist is what the proxy/sandbox actually enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityScope {
    pub allowed_tools: Vec<String>,
    pub fs_mode: FsMode,
    /// Allowed egress hosts; empty = no network egress at all.
    pub egress_allowlist: Vec<String>,
    /// High-risk/irreversible scope: minting requires an
    /// individually approved irreversible item id (consumed).
    pub high_risk: bool,
    pub irreversible_approved_item_id: Option<String>,
}

impl CapabilityScope {
    pub fn read_only(tools: &[&str], egress: &[&str]) -> Self {
        CapabilityScope {
            allowed_tools: tools.iter().map(|s| s.to_string()).collect(),
            fs_mode: FsMode::ReadOnly,
            egress_allowlist: egress.iter().map(|s| s.to_string()).collect(),
            high_risk: false,
            irreversible_approved_item_id: None,
        }
    }
    fn canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.allowed_tools.len() as u64).to_be_bytes());
        for t in &self.allowed_tools {
            push_length_prefixed(buf, t);
        }
        push_length_prefixed(buf, self.fs_mode.code());
        buf.extend_from_slice(&(self.egress_allowlist.len() as u64).to_be_bytes());
        for h in &self.egress_allowlist {
            push_length_prefixed(buf, h);
        }
        buf.push(u8::from(self.high_risk));
        match &self.irreversible_approved_item_id {
            None => buf.push(0),
            Some(id) => {
                buf.push(1);
                push_length_prefixed(buf, id);
            }
        }
    }
    pub fn allows_tool(&self, tool: &str) -> bool {
        self.allowed_tools.iter().any(|t| t == tool)
    }
    pub fn allows_egress(&self, host: &str) -> bool {
        self.egress_allowlist.iter().any(|h| h == host)
    }
}

/// Gate-minted capability token: single task, budget/read ceilings,
/// funding epoch, short TTL, explicit scope. Signed by the
/// CapabilityMinter component (never by the Orchestrator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityToken {
    pub token_id: String,
    pub minter_key_id: String,
    pub campaign_id: String,
    pub task_id: String,
    pub spec_fingerprint: String,
    pub budget_ceiling_micro_usd: MicroUsd,
    pub read_ceiling_tokens: u64,
    pub funding_epoch: u64,
    pub issued_at_unix: i64,
    pub expires_at_unix: i64,
    pub scope: CapabilityScope,
    pub signature_hex: String,
}

pub(crate) fn capability_canonical(tok: &CapabilityToken) -> Vec<u8> {
    let mut buf = Vec::with_capacity(384);
    push_length_prefixed(&mut buf, "factory-capability-token-v53");
    push_length_prefixed(&mut buf, &tok.token_id);
    push_length_prefixed(&mut buf, &tok.minter_key_id);
    push_length_prefixed(&mut buf, &tok.campaign_id);
    push_length_prefixed(&mut buf, &tok.task_id);
    push_length_prefixed(&mut buf, &tok.spec_fingerprint);
    buf.extend_from_slice(&tok.budget_ceiling_micro_usd.to_be_bytes());
    buf.extend_from_slice(&tok.read_ceiling_tokens.to_be_bytes());
    buf.extend_from_slice(&tok.funding_epoch.to_be_bytes());
    buf.extend_from_slice(&tok.issued_at_unix.to_be_bytes());
    buf.extend_from_slice(&tok.expires_at_unix.to_be_bytes());
    tok.scope.canonical(&mut buf);
    buf
}

pub fn capability_token_hash_hex(tok: &CapabilityToken) -> String {
    hex(&sha256(&capability_canonical(tok)))
}

/// Separate minting component. Holds the mint signing seed
/// (zeroized on Drop via SigningKey/SecretKeyBytes); the gate and
/// proxy hold only its public key. Deploy co-located with the
/// gate or behind an HSM; NEVER inside the Orchestrator runtime.
pub struct CapabilityMinter {
    key_id: String,
    signing: SigningKey,
}

impl CapabilityMinter {
    pub fn from_seed_material(key_id: &str, seed_material: &[u8]) -> Self {
        CapabilityMinter {
            key_id: key_id.to_string(),
            signing: SigningKey::from_seed_material(seed_material),
        }
    }
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key()
    }
    pub(crate) fn sign_token(&self, tok: &mut CapabilityToken) {
        tok.minter_key_id = self.key_id.clone();
        let sig = self.signing.sign(&capability_canonical(tok));
        tok.signature_hex = hex(&sig);
    }
    /// Sign an epoch/revocation sync statement for proxies (T3).
    pub fn sign_epoch_sync(&self, sync: &mut EpochSync) {
        sync.minter_key_id = self.key_id.clone();
        let sig = self.signing.sign(&epoch_sync_canonical(sync));
        sync.signature_hex = hex(&sig);
    }
}

/// Epoch + revocation sync statement, minter-signed. Proxies
/// fail closed when their last sync is older than `max_stale_secs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochSync {
    pub minter_key_id: String,
    pub campaign_id: String,
    pub funding_epoch: u64,
    pub sync_seq: u64,
    pub issued_at_unix: i64,
    pub revoked_token_ids: Vec<String>,
    pub signature_hex: String,
}

fn epoch_sync_canonical(s: &EpochSync) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    push_length_prefixed(&mut buf, "factory-epoch-sync-v53");
    push_length_prefixed(&mut buf, &s.minter_key_id);
    push_length_prefixed(&mut buf, &s.campaign_id);
    buf.extend_from_slice(&s.funding_epoch.to_be_bytes());
    buf.extend_from_slice(&s.sync_seq.to_be_bytes());
    buf.extend_from_slice(&s.issued_at_unix.to_be_bytes());
    buf.extend_from_slice(&(s.revoked_token_ids.len() as u64).to_be_bytes());
    for id in &s.revoked_token_ids {
        push_length_prefixed(&mut buf, id);
    }
    buf
}

/// Authoritative settlement receipt signed by the proxy (PROXY_KEY).
/// The gate settles from THIS metering, not Orchestrator actuals
/// (T1 ghost-spend closure on the settlement path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxySettlementReceipt {
    pub receipt_id: String,
    pub proxy_key_id: String,
    pub campaign_id: String,
    pub task_id: String,
    pub token_id: String,
    pub metered_micro_usd: MicroUsd,
    pub metered_read_tokens: u64,
    pub funding_epoch: u64,
    pub issued_at_unix: i64,
    pub signature_hex: String,
}

pub(crate) fn proxy_receipt_canonical(r: &ProxySettlementReceipt) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    push_length_prefixed(&mut buf, "factory-proxy-settlement-v53");
    push_length_prefixed(&mut buf, &r.receipt_id);
    push_length_prefixed(&mut buf, &r.proxy_key_id);
    push_length_prefixed(&mut buf, &r.campaign_id);
    push_length_prefixed(&mut buf, &r.task_id);
    push_length_prefixed(&mut buf, &r.token_id);
    buf.extend_from_slice(&r.metered_micro_usd.to_be_bytes());
    buf.extend_from_slice(&r.metered_read_tokens.to_be_bytes());
    buf.extend_from_slice(&r.funding_epoch.to_be_bytes());
    buf.extend_from_slice(&r.issued_at_unix.to_be_bytes());
    buf
}

/// Proxy-emitted signed HOLD on policy interception (T2): the
/// Tool Runner, not the Orchestrator, reports irreversible attempts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyHoldReceipt {
    pub proxy_key_id: String,
    pub campaign_id: String,
    pub task_id: String,
    pub item_id: String,
    pub tool: String,
    pub issued_at_unix: i64,
    pub signature_hex: String,
}

pub(crate) fn proxy_hold_canonical(r: &ProxyHoldReceipt) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    push_length_prefixed(&mut buf, "factory-proxy-hold-v53");
    push_length_prefixed(&mut buf, &r.proxy_key_id);
    push_length_prefixed(&mut buf, &r.campaign_id);
    push_length_prefixed(&mut buf, &r.task_id);
    push_length_prefixed(&mut buf, &r.item_id);
    push_length_prefixed(&mut buf, &r.tool);
    buf.extend_from_slice(&r.issued_at_unix.to_be_bytes());
    buf
}

/// Deterministic-first progress anchor (T5): objective non-LLM
/// checks a Verifier proof must anchor to. An LLM evaluator's
/// say-so without compiler/test/holdout hashes is not progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeterministicProofAnchor {
    pub spec_fingerprint: String,
    pub compiler_exit_code: i32,
    pub test_suite_sha256: [u8; 32],
    pub holdout_sha256: [u8; 32],
    pub artifact_sha256: [u8; 32],
}

impl DeterministicProofAnchor {
    pub fn is_objectively_valid(&self) -> bool {
        self.compiler_exit_code == 0
            && self.test_suite_sha256 != [0u8; 32]
            && self.holdout_sha256 != [0u8; 32]
            && self.artifact_sha256 != [0u8; 32]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeteredCall {
    pub token_id: String,
    pub cumulative_micro_usd: MicroUsd,
    pub cumulative_read_tokens: u64,
    pub remaining_micro_usd: MicroUsd,
}

#[derive(Default)]
struct TokenMeter {
    spent_micro_usd: MicroUsd,
    read_tokens: u64,
    closed: bool,
}

/// Independent Egress/Execution Proxy prototype. In production this
/// is a separate process/host holding provider API keys; the
/// Orchestrator holds none. Here it is a separate type with its
/// own signing seed and pinned minter public key — the boundary
/// that matters (token verification + metering + scope) is real;
/// network/process isolation is deployment, recorded as design.
pub struct EgressProxy {
    proxy_key_id: String,
    signing: SigningKey,
    minter_public_key: [u8; 32],
    campaign_id: String,
    max_stale_secs: i64,
    synced_epoch: Option<u64>,
    last_sync_seq: u64,
    last_sync_unix: Option<i64>,
    revoked_token_ids: BTreeSet<String>,
    meters: BTreeMap<String, TokenMeter>,
    receipt_seq: u64,
    hold_seq: u64,
    denied_calls: u64,
}

impl EgressProxy {
    pub fn new(
        proxy_key_id: &str,
        proxy_seed_material: &[u8],
        minter_public_key: [u8; 32],
        campaign_id: &str,
        max_stale_secs: i64,
    ) -> Self {
        EgressProxy {
            proxy_key_id: proxy_key_id.to_string(),
            signing: SigningKey::from_seed_material(proxy_seed_material),
            minter_public_key,
            campaign_id: campaign_id.to_string(),
            max_stale_secs,
            synced_epoch: None,
            last_sync_seq: 0,
            last_sync_unix: None,
            revoked_token_ids: BTreeSet::new(),
            meters: BTreeMap::new(),
            receipt_seq: 0,
            hold_seq: 0,
            denied_calls: 0,
        }
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key()
    }
    pub fn denied_calls(&self) -> u64 {
        self.denied_calls
    }
    pub fn synced_epoch(&self) -> Option<u64> {
        self.synced_epoch
    }

    /// Accept a minter-signed epoch/revocation sync. Monotonic
    /// seq and epoch; forged/stale/replayed syncs deny and do not
    /// refresh freshness (fail-closed, T3).
    pub fn sync_epoch(&mut self, sync: &EpochSync) -> Result<(), Deny> {
        let ok = sync.campaign_id == self.campaign_id
            && sync.sync_seq > self.last_sync_seq
            && self
                .synced_epoch
                .map(|e| sync.funding_epoch >= e)
                .unwrap_or(true)
            && sync.issued_at_unix >= 0;
        let sig = decode_signature(&sync.signature_hex);
        let verified = sig
            .map(|s| {
                Ed25519Verifier.verify(
                    &self.minter_public_key,
                    &epoch_sync_canonical(sync),
                    &s,
                )
            })
            .unwrap_or(false);
        if !ok || !verified {
            self.denied_calls = self.denied_calls.saturating_add(1);
            return Err(Deny::HoldInvalidCapability);
        }
        self.synced_epoch = Some(sync.funding_epoch);
        self.last_sync_seq = sync.sync_seq;
        self.last_sync_unix = Some(sync.issued_at_unix);
        for id in &sync.revoked_token_ids {
            self.revoked_token_ids.insert(id.clone());
        }
        Ok(())
    }

    fn verify_token(&self, tok: &CapabilityToken, now_unix: i64) -> Result<(), Deny> {
        let epoch_ok = self.synced_epoch == Some(tok.funding_epoch);
        let fresh = self
            .last_sync_unix
            .map(|last| {
                now_unix >= last && now_unix.saturating_sub(last) <= self.max_stale_secs
            })
            .unwrap_or(false);
        if tok.campaign_id != self.campaign_id
            || !epoch_ok
            || !fresh
            || now_unix < tok.issued_at_unix
            || now_unix > tok.expires_at_unix
            || tok.expires_at_unix.saturating_sub(tok.issued_at_unix)
                > CAPABILITY_TTL_HARD_MAX_SECS
            || self.revoked_token_ids.contains(&tok.token_id)
            || self.meters.get(&tok.token_id).map(|m| m.closed).unwrap_or(false)
        {
            return Err(Deny::HoldInvalidCapability);
        }
        let sig = decode_signature(&tok.signature_hex)
            .ok_or(Deny::HoldInvalidCapability)?;
        if !Ed25519Verifier.verify(
            &self.minter_public_key,
            &capability_canonical(tok),
            &sig,
        ) {
            return Err(Deny::HoldInvalidCapability);
        }
        Ok(())
    }

    /// Authorize + meter one egress/tool call. Hard-denies:
    /// expired/old-epoch/revoked token, stale epoch sync,
    /// out-of-scope tool/host, fs write under ro/none,
    /// irreversible tool without high-risk approved scope, and
    /// any call that would exceed the token ceilings (cumulative).
    pub fn authorize_call(
        &mut self,
        tok: &CapabilityToken,
        tool: &str,
        egress_host: Option<&str>,
        cost_micro_usd: MicroUsd,
        read_tokens: u64,
        now_unix: i64,
    ) -> Result<MeteredCall, Deny> {
        let result = self.authorize_inner(tok, tool, egress_host, cost_micro_usd, read_tokens, now_unix);
        if result.is_err() {
            self.denied_calls = self.denied_calls.saturating_add(1);
        }
        result
    }

    fn authorize_inner(
        &mut self,
        tok: &CapabilityToken,
        tool: &str,
        egress_host: Option<&str>,
        cost_micro_usd: MicroUsd,
        read_tokens: u64,
        now_unix: i64,
    ) -> Result<MeteredCall, Deny> {
        self.verify_token(tok, now_unix)?;
        if !tok.scope.allows_tool(tool) {
            return Err(Deny::HoldInvalidCapability);
        }
        if let Some(host) = egress_host {
            if !tok.scope.allows_egress(host) {
                return Err(Deny::HoldInvalidCapability);
            }
        }
        let writes = tool.starts_with("fs.write")
            || tool.starts_with("fs.delete")
            || tool.starts_with("fs.overwrite");
        if writes && tok.scope.fs_mode != FsMode::ReadWrite {
            return Err(Deny::HoldInvalidCapability);
        }
        if IRREVERSIBLE_TOOLS.contains(&tool)
            && !(tok.scope.high_risk
                && tok.scope.irreversible_approved_item_id.is_some())
        {
            return Err(Deny::HoldInvalidCapability);
        }
        let meter = self.meters.entry(tok.token_id.clone()).or_default();
        let new_spent = meter
            .spent_micro_usd
            .checked_add(cost_micro_usd)
            .ok_or(Deny::HoldOverflow)?;
        let new_read = meter
            .read_tokens
            .checked_add(read_tokens)
            .ok_or(Deny::HoldOverflow)?;
        if new_spent > tok.budget_ceiling_micro_usd
            || new_read > tok.read_ceiling_tokens
        {
            return Err(Deny::HoldInvalidCapability);
        }
        meter.spent_micro_usd = new_spent;
        meter.read_tokens = new_read;
        Ok(MeteredCall {
            token_id: tok.token_id.clone(),
            cumulative_micro_usd: new_spent,
            cumulative_read_tokens: new_read,
            remaining_micro_usd: tok.budget_ceiling_micro_usd - new_spent,
        })
    }

    /// Close a token and emit the authoritative signed settlement
    /// receipt from proxy metering. Closing twice denies.
    pub fn close_and_receipt(
        &mut self,
        tok: &CapabilityToken,
        now_unix: i64,
    ) -> Result<ProxySettlementReceipt, Deny> {
        // Expiry/epoch: a receipt for already-metered spend must
        // remain issuable after stop (drain), so verify signature
        // and identity but not freshness/epoch here; the gate
        // decides booking. Forged tokens still deny.
        if tok.campaign_id != self.campaign_id {
            return Err(Deny::HoldInvalidCapability);
        }
        let sig = decode_signature(&tok.signature_hex)
            .ok_or(Deny::HoldInvalidCapability)?;
        if !Ed25519Verifier.verify(
            &self.minter_public_key,
            &capability_canonical(tok),
            &sig,
        ) {
            return Err(Deny::HoldInvalidCapability);
        }
        let meter = self.meters.entry(tok.token_id.clone()).or_default();
        if meter.closed {
            return Err(Deny::HoldInvalidCapability);
        }
        meter.closed = true;
        self.receipt_seq = self.receipt_seq.saturating_add(1);
        let mut receipt = ProxySettlementReceipt {
            receipt_id: format!("proxy-receipt-{}", self.receipt_seq),
            proxy_key_id: self.proxy_key_id.clone(),
            campaign_id: self.campaign_id.clone(),
            task_id: tok.task_id.clone(),
            token_id: tok.token_id.clone(),
            metered_micro_usd: meter.spent_micro_usd,
            metered_read_tokens: meter.read_tokens,
            funding_epoch: tok.funding_epoch,
            issued_at_unix: now_unix,
            signature_hex: String::new(),
        };
        let sig = self.signing.sign(&proxy_receipt_canonical(&receipt));
        receipt.signature_hex = hex(&sig);
        Ok(receipt)
    }

    /// Emit a signed HOLD receipt for an intercepted irreversible
    /// attempt (T2). Gate queues it for individual review.
    pub fn emit_hold_receipt(
        &mut self,
        task_id: &str,
        tool: &str,
        now_unix: i64,
    ) -> ProxyHoldReceipt {
        self.hold_seq = self.hold_seq.saturating_add(1);
        let mut receipt = ProxyHoldReceipt {
            proxy_key_id: self.proxy_key_id.clone(),
            campaign_id: self.campaign_id.clone(),
            task_id: task_id.to_string(),
            item_id: format!("proxy-hold-{}", self.hold_seq),
            tool: tool.to_string(),
            issued_at_unix: now_unix,
            signature_hex: String::new(),
        };
        let sig = self.signing.sign(&proxy_hold_canonical(&receipt));
        receipt.signature_hex = hex(&sig);
        receipt
    }
}

/// Public key for a minter/proxy seed (registration helper).
pub fn containment_public_key(seed_material: &[u8]) -> [u8; 32] {
    public_key_from_seed_material(seed_material)
}

pub fn validate_containment_public_key(pk: &[u8; 32]) -> bool {
    validate_verifying_key(pk)
}
