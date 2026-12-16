//! Crash-safe persistence (Q014 P2): atomic full-state snapshot.
//!
//! Format: magic + payload + SHA-256(payload) trailer. Writes go to
//! a temp file in the same directory, `sync_all`, then atomic
//! rename over the store, then directory sync. A crash therefore
//! leaves either the old or the new complete snapshot, never a torn
//! one; an operation returns only after its snapshot is durable.
//! Load re-verifies checksum, hash chain, basic invariants, and the
//! caller-supplied external anchor when present; any corruption,
//! truncation, tamper, or foreign-campaign store fails closed with
//! `HoldStoreCorrupt` / `HoldAnchorMismatch` — never silent repair.
//!
//! The snapshot contains public keys only (Q014 P1): no signing
//! material exists in the gate to persist.
//!
//! Multi-process: an advisory lock file (`<store>.lock`, created
//! with `create_new`) is held for the gate's lifetime and removed
//! on Drop. A second opener denies `HoldPersistence`. A crashed
//! process leaves a stale lock; an operator who has verified no
//! gate process is running removes it manually (documented
//! residual — automatic stale-lock breaking would defeat the lock).

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::sha256::sha256;
use crate::{
    ActiveTask, BootstrapKey, CampaignConfig, Deny, FactoryGate, HoldBucket, KeyRole,
    KeyState, LedgerCheckpoint, LedgerEntry, ProgressProof, QuietCheck, QuietOutcome,
    RegisteredKey, SpecRecord, StopKind,
};

const MAGIC: &[u8; 8] = b"FGST53\0\0";
const FORMAT_VERSION: u32 = 2;
const MAX_STRING: usize = 1_000_000;
const MAX_COUNT: usize = 10_000_000;

struct Writer(Vec<u8>);
impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u64(b.len() as u64);
        self.0.extend_from_slice(b);
    }
    fn string(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.u64(n);
            }
        }
    }
    fn opt_i64(&mut self, v: Option<i64>) {
        match v {
            None => self.u8(0),
            Some(n) => {
                self.u8(1);
                self.i64(n);
            }
        }
    }
    fn proof(&mut self, p: &ProgressProof) {
        self.u64(p.checks_passed);
        self.u64(p.checks_total);
        self.0.extend_from_slice(&p.evidence_sha256);
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.data.len() - self.pos < n {
            return None;
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(out)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn count(&mut self) -> Option<usize> {
        let n = self.u64()?;
        if n > MAX_COUNT as u64 {
            return None;
        }
        Some(n as usize)
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u64()?;
        if n > MAX_STRING as u64 {
            return None;
        }
        Some(self.take(n as usize)?.to_vec())
    }
    fn string(&mut self) -> Option<String> {
        String::from_utf8(self.bytes()?).ok()
    }
    fn opt_u64(&mut self) -> Option<Option<u64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.u64()?)),
            _ => None,
        }
    }
    fn opt_i64(&mut self) -> Option<Option<i64>> {
        match self.u8()? {
            0 => Some(None),
            1 => Some(Some(self.i64()?)),
            _ => None,
        }
    }
    fn array32(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    fn proof(&mut self) -> Option<ProgressProof> {
        Some(ProgressProof {
            checks_passed: self.u64()?,
            checks_total: self.u64()?,
            evidence_sha256: self.array32()?,
        })
    }
    fn done(&self) -> bool {
        self.pos == self.data.len()
    }
}

fn role_tag(role: KeyRole) -> u8 {
    match role {
        KeyRole::Orchestrator => 0,
        KeyRole::Verifier => 1,
        KeyRole::HumanGate => 2,
        KeyRole::TimeOracle => 3,
        KeyRole::Proxy => 4,
        KeyRole::GateMinter => 5,
    }
}
fn role_from(tag: u8) -> Option<KeyRole> {
    Some(match tag {
        0 => KeyRole::Orchestrator,
        1 => KeyRole::Verifier,
        2 => KeyRole::HumanGate,
        3 => KeyRole::TimeOracle,
        4 => KeyRole::Proxy,
        5 => KeyRole::GateMinter,
        _ => return None,
    })
}
fn stop_tag(kind: Option<StopKind>) -> u8 {
    match kind {
        None => 0,
        Some(StopKind::Pause) => 1,
        Some(StopKind::EmergencyStop) => 2,
        Some(StopKind::Retire) => 3,
    }
}
fn stop_from(tag: u8) -> Option<Option<StopKind>> {
    Some(match tag {
        0 => None,
        1 => Some(StopKind::Pause),
        2 => Some(StopKind::EmergencyStop),
        3 => Some(StopKind::Retire),
        _ => return None,
    })
}

/// Ledger kinds are `&'static str`; map back on load, unknown kinds
/// are corruption (fail-closed), never interned from file bytes.
fn ledger_kind(s: &str) -> Option<&'static str> {
    Some(match s {
        "CAMPAIGN_OPEN" => "CAMPAIGN_OPEN",
        "KEY_REGISTERED" => "KEY_REGISTERED",
        "KEY_REVOKED" => "KEY_REVOKED",
        "ADMIT_RESERVE" => "ADMIT_RESERVE",
        "SETTLE" => "SETTLE",
        "LEASE_EXPIRED_FORCE_SETTLE" => "LEASE_EXPIRED_FORCE_SETTLE",
        "CAMPAIGN_FROZEN" => "CAMPAIGN_FROZEN",
        "CAMPAIGN_THAWED" => "CAMPAIGN_THAWED",
        "ESCALATION_GRANTED" => "ESCALATION_GRANTED",
        "HOLD_BUCKET_APPROVED" => "HOLD_BUCKET_APPROVED",
        "IRREVERSIBLE_APPROVED" => "IRREVERSIBLE_APPROVED",
        "CAMPAIGN_STOPPED" => "CAMPAIGN_STOPPED",
        "QUIET_WINDOW_REISSUED" => "QUIET_WINDOW_REISSUED",
        "QUIET_CHECK_RECORDED" => "QUIET_CHECK_RECORDED",
        "STOP_CONFIRMED" => "STOP_CONFIRMED",
        "CAPABILITY_MINTED" => "CAPABILITY_MINTED",
        "PROXY_SETTLE" => "PROXY_SETTLE",
        "GEN_ACTIVATE" => "GEN_ACTIVATE",
        "GEN_BOOT_ALLOW" => "GEN_BOOT_ALLOW",
        "GEN_BOOT_HOLD" => "GEN_BOOT_HOLD",
        "GEN_ROLLBACK" => "GEN_ROLLBACK",
        "GEN_EXEC_VERDICT" => "GEN_EXEC_VERDICT",
        _ => return None,
    })
}

pub(crate) fn serialize(gate: &FactoryGate) -> Vec<u8> {
    let mut w = Writer(Vec::with_capacity(4096));
    w.u32(FORMAT_VERSION);
    let c = &gate.config;
    w.string(&c.campaign_id);
    w.string(&c.principal);
    w.u64(c.budget_micro_usd);
    w.u64(c.tasks_cap);
    w.i64(c.wall_deadline_unix);
    w.u64(c.read_tokens_cap);
    w.i64(c.lease_ttl_secs);
    w.u64(c.run_id_issuance_cap);
    w.string(&c.initial_human_gate_key.key_id);
    w.bytes(&c.initial_human_gate_key.public_key);
    w.i64(c.max_clock_advance_secs);
    w.u64(c.max_quiet_reissues);
    w.u64(c.hold_queue_cap);
    w.u64(c.hold_per_reason_cap);
    w.u64(c.hold_reason_code_cap);
    w.i64(c.capability_ttl_max_secs);
    w.u64(c.dust_est_threshold_micro_usd);
    w.u64(c.dust_tasks_cap);
    w.u64(c.max_escalations_per_campaign);
    w.u64(gate.remaining_micro_usd);
    w.u64(gate.reserved_micro_usd);
    w.u64(gate.spent_total_micro_usd);
    w.u64(gate.overrun_total_micro_usd);
    w.bool(gate.frozen);
    w.u64(gate.freeze_count);
    w.u64(gate.thaw_count);
    w.opt_u64(gate.resumed_tasks_remaining);
    w.u64(gate.read_tokens_used);
    w.u64(gate.reserved_read_tokens);
    w.u64(gate.tasks_issued);
    w.u64(gate.seen_specs.len() as u64);
    for (key, r) in &gate.seen_specs {
        w.string(key);
        w.string(&r.spec_fingerprint);
        w.string(&r.model_id);
        w.string(&r.run_id);
        w.u64(r.spent_micro_usd);
        w.u64(r.issues);
        w.u64(r.settles);
        w.proof(&r.last_progress);
        w.proof(&r.escalation_baseline);
    }
    w.u64(gate.seen_task_ids.len() as u64);
    for id in &gate.seen_task_ids {
        w.string(id);
    }
    w.u64(gate.active.len() as u64);
    for (id, t) in &gate.active {
        w.string(id);
        w.string(&t.spec_fingerprint);
        w.string(&t.dedup_key);
        w.u64(t.reserved_micro_usd);
        w.u64(t.reserved_read_tokens);
        w.i64(t.lease_expires_unix);
    }
    w.u64(gate.keys.len() as u64);
    for (id, k) in &gate.keys {
        w.string(id);
        w.u8(role_tag(k.role));
        w.u8(match k.state {
            KeyState::Active => 0,
            KeyState::Revoked => 1,
        });
        w.0.extend_from_slice(&k.public_key);
    }
    w.u64(gate.used_run_nonces.len() as u64);
    for (id, seq) in &gate.used_run_nonces {
        w.string(id);
        w.u64(*seq);
    }
    w.u64(gate.issued_run_ids.len() as u64);
    for id in &gate.issued_run_ids {
        w.string(id);
    }
    w.u64(gate.used_proof_ids.len() as u64);
    for id in &gate.used_proof_ids {
        w.string(id);
    }
    w.u8(stop_tag(gate.stop_kind));
    w.string(&gate.stop_reason);
    w.opt_i64(gate.stopped_at_unix);
    w.bool(gate.stop_confirmed);
    match gate.quiet_check {
        None => w.u8(0),
        Some(q) => {
            w.u8(1);
            w.i64(q.due_unix);
            match q.recorded {
                None => w.u8(0),
                Some(QuietOutcome::Quiet) => w.u8(1),
                Some(QuietOutcome::RevivalAttempted { attempts }) => {
                    w.u8(2);
                    w.u64(attempts);
                }
            }
        }
    }
    w.u64(gate.revival_attempts);
    w.u64(gate.unauthenticated_probes);
    w.u64(gate.quiet_reissues);
    w.u64(gate.funding_epoch);
    w.u64(gate.last_control_seq);
    w.u64(gate.last_settle_seq.len() as u64);
    for (id, seq) in &gate.last_settle_seq {
        w.string(id);
        w.u64(*seq);
    }
    w.u64(gate.last_ts_seq);
    w.opt_i64(gate.last_observed_unix);
    w.u64(gate.hold_buckets.len() as u64);
    for (code, b) in &gate.hold_buckets {
        w.string(code);
        w.u64(b.count);
        w.u64(b.sample_ids.len() as u64);
        for id in &b.sample_ids {
            w.string(id);
        }
        w.0.extend_from_slice(&b.aggregate_sha256);
    }
    w.u64(gate.irreversible_queue.len() as u64);
    for id in &gate.irreversible_queue {
        w.string(id);
    }
    w.u64(gate.hold_dropped_total);
    w.u64(gate.dust_tasks_issued);
    w.u64(gate.escalations_granted);
    w.u64(gate.last_capability_seq);
    w.u64(gate.minted_capability_ids.len() as u64);
    for id in &gate.minted_capability_ids { w.string(id); }
    w.u64(gate.used_proxy_receipt_ids.len() as u64);
    for id in &gate.used_proxy_receipt_ids { w.string(id); }
    w.u64(gate.approved_irreversible_items.len() as u64);
    for id in &gate.approved_irreversible_items { w.string(id); }
    w.u64(gate.ledger.len() as u64);
    for e in &gate.ledger {
        w.u64(e.seq);
        w.string(e.kind);
        w.string(&e.task_id);
        w.u64(e.amount_micro_usd);
        w.u64(e.remaining_after);
        w.u64(e.reserved_after);
        w.u64(e.metadata_count);
        w.0.extend_from_slice(&e.metadata_sha256);
        match &e.generation {
            Some(g) => {
                w.bool(true);
                w.string(&g.generation_id);
                match &g.previous_generation_id {
                    Some(prev) => {
                        w.bool(true);
                        w.string(prev);
                    }
                    None => w.bool(false),
                }
                w.string(&g.environment_manifest_sha256);
                w.bool(g.boot_eligible);
                w.string(g.isolation_profile.as_str());
                w.string(g.event_type.as_str());
            }
            None => w.bool(false),
        }
        w.0.extend_from_slice(&e.entry_sha256);
    }
    w.0.extend_from_slice(&gate.chain_head);
    let payload = w.0;
    let mut out = Vec::with_capacity(payload.len() + 40);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&sha256(&payload));
    out
}

pub(crate) fn deserialize(data: &[u8]) -> Option<FactoryGate> {
    if data.len() < MAGIC.len() + 32 || &data[..8] != MAGIC {
        return None;
    }
    let (payload, checksum) = data[8..].split_at(data.len() - 8 - 32);
    if sha256(payload).as_slice() != checksum {
        return None;
    }
    let mut r = Reader { data: payload, pos: 0 };
    if r.u32()? != FORMAT_VERSION {
        return None;
    }
    let config = CampaignConfig {
        campaign_id: r.string()?,
        principal: r.string()?,
        budget_micro_usd: r.u64()?,
        tasks_cap: r.u64()?,
        wall_deadline_unix: r.i64()?,
        read_tokens_cap: r.u64()?,
        lease_ttl_secs: r.i64()?,
        run_id_issuance_cap: r.u64()?,
        initial_human_gate_key: BootstrapKey {
            key_id: r.string()?,
            public_key: r.bytes()?,
        },
        max_clock_advance_secs: r.i64()?,
        max_quiet_reissues: r.u64()?,
        hold_queue_cap: r.u64()?,
        hold_per_reason_cap: r.u64()?,
        hold_reason_code_cap: r.u64()?,
        capability_ttl_max_secs: r.i64()?,
        dust_est_threshold_micro_usd: r.u64()?,
        dust_tasks_cap: r.u64()?,
        max_escalations_per_campaign: r.u64()?,
    };
    let remaining_micro_usd = r.u64()?;
    let reserved_micro_usd = r.u64()?;
    let spent_total_micro_usd = r.u64()?;
    let overrun_total_micro_usd = r.u64()?;
    let frozen = r.bool()?;
    let freeze_count = r.u64()?;
    let thaw_count = r.u64()?;
    let resumed_tasks_remaining = r.opt_u64()?;
    let read_tokens_used = r.u64()?;
    let reserved_read_tokens = r.u64()?;
    let tasks_issued = r.u64()?;
    let mut seen_specs = std::collections::BTreeMap::new();
    for _ in 0..r.count()? {
        let key = r.string()?;
        let record = SpecRecord {
            spec_fingerprint: r.string()?,
            model_id: r.string()?,
            run_id: r.string()?,
            spent_micro_usd: r.u64()?,
            issues: r.u64()?,
            settles: r.u64()?,
            last_progress: r.proof()?,
            escalation_baseline: r.proof()?,
        };
        if seen_specs.insert(key, record).is_some() {
            return None;
        }
    }
    let mut seen_task_ids = std::collections::BTreeSet::new();
    for _ in 0..r.count()? {
        if !seen_task_ids.insert(r.string()?) {
            return None;
        }
    }
    let mut active = std::collections::BTreeMap::new();
    for _ in 0..r.count()? {
        let id = r.string()?;
        let task = ActiveTask {
            spec_fingerprint: r.string()?,
            dedup_key: r.string()?,
            reserved_micro_usd: r.u64()?,
            reserved_read_tokens: r.u64()?,
            lease_expires_unix: r.i64()?,
        };
        if active.insert(id, task).is_some() {
            return None;
        }
    }
    let mut keys = std::collections::BTreeMap::new();
    for _ in 0..r.count()? {
        let id = r.string()?;
        let role = role_from(r.u8()?)?;
        let state = match r.u8()? {
            0 => KeyState::Active,
            1 => KeyState::Revoked,
            _ => return None,
        };
        let public_key = r.array32()?;
        if !crate::ed25519::validate_verifying_key(&public_key) {
            return None;
        }
        if keys
            .insert(id, RegisteredKey { role, state, public_key })
            .is_some()
        {
            return None;
        }
    }
    let mut used_run_nonces = std::collections::BTreeSet::new();
    for _ in 0..r.count()? {
        let id = r.string()?;
        let seq = r.u64()?;
        if !used_run_nonces.insert((id, seq)) {
            return None;
        }
    }
    let mut issued_run_ids = std::collections::BTreeSet::new();
    for _ in 0..r.count()? {
        if !issued_run_ids.insert(r.string()?) {
            return None;
        }
    }
    let mut used_proof_ids = std::collections::BTreeSet::new();
    for _ in 0..r.count()? {
        if !used_proof_ids.insert(r.string()?) {
            return None;
        }
    }
    let stop_kind = stop_from(r.u8()?)?;
    let stop_reason = r.string()?;
    let stopped_at_unix = r.opt_i64()?;
    let stop_confirmed = r.bool()?;
    let quiet_check = match r.u8()? {
        0 => None,
        1 => {
            let due_unix = r.i64()?;
            let recorded = match r.u8()? {
                0 => None,
                1 => Some(QuietOutcome::Quiet),
                2 => Some(QuietOutcome::RevivalAttempted {
                    attempts: r.u64()?,
                }),
                _ => return None,
            };
            Some(QuietCheck { due_unix, recorded })
        }
        _ => return None,
    };
    let revival_attempts = r.u64()?;
    let unauthenticated_probes = r.u64()?;
    let quiet_reissues = r.u64()?;
    let funding_epoch = r.u64()?;
    let last_control_seq = r.u64()?;
    let mut last_settle_seq = std::collections::BTreeMap::new();
    for _ in 0..r.count()? {
        let id = r.string()?;
        let seq = r.u64()?;
        if last_settle_seq.insert(id, seq).is_some() {
            return None;
        }
    }
    let last_ts_seq = r.u64()?;
    let last_observed_unix = r.opt_i64()?;
    let mut hold_buckets = std::collections::BTreeMap::new();
    for _ in 0..r.count()? {
        let code = r.string()?;
        let count = r.u64()?;
        let mut sample_ids = Vec::new();
        for _ in 0..r.count()? {
            sample_ids.push(r.string()?);
        }
        if sample_ids.len() > crate::HOLD_SAMPLE_MAX {
            return None;
        }
        let aggregate_sha256 = r.array32()?;
        let bucket = HoldBucket {
            reason_code: code.clone(),
            count,
            sample_ids,
            aggregate_sha256,
        };
        if hold_buckets.insert(code, bucket).is_some() {
            return None;
        }
    }
    let mut irreversible_queue = Vec::new();
    for _ in 0..r.count()? {
        irreversible_queue.push(r.string()?);
    }
    let hold_dropped_total = r.u64()?;
    let dust_tasks_issued = r.u64()?;
    let escalations_granted = r.u64()?;
    let last_capability_seq = r.u64()?;
    let mut minted_capability_ids = std::collections::BTreeSet::new();
    for _ in 0..r.count()? { if !minted_capability_ids.insert(r.string()?) { return None; } }
    let mut used_proxy_receipt_ids = std::collections::BTreeSet::new();
    for _ in 0..r.count()? { if !used_proxy_receipt_ids.insert(r.string()?) { return None; } }
    let mut approved_irreversible_items = std::collections::BTreeSet::new();
    for _ in 0..r.count()? { if !approved_irreversible_items.insert(r.string()?) { return None; } }
    let mut ledger = Vec::new();
    for _ in 0..r.count()? {
        let seq = r.u64()?;
        let kind = ledger_kind(&r.string()?)?;
        let task_id = r.string()?;
        let amount_micro_usd = r.u64()?;
        let remaining_after = r.u64()?;
        let reserved_after = r.u64()?;
        let metadata_count = r.u64()?;
        let metadata_sha256 = r.array32()?;
        let generation = if r.bool()? {
            let generation_id = r.string()?;
            let previous_generation_id = if r.bool()? { Some(r.string()?) } else { None };
            let environment_manifest_sha256 = r.string()?;
            let boot_eligible = r.bool()?;
            let isolation_profile = crate::IsolationProfile::parse_str(&r.string()?)?;
            let event_type = crate::GenerationEventType::parse_str(&r.string()?)?;
            let g = crate::GenerationBinding {
                generation_id,
                previous_generation_id,
                environment_manifest_sha256,
                boot_eligible,
                isolation_profile,
                event_type,
            };
            g.validate().ok()?;
            Some(g)
        } else {
            None
        };
        let entry_sha256 = r.array32()?;
        ledger.push(LedgerEntry {
            seq,
            kind,
            task_id,
            amount_micro_usd,
            remaining_after,
            reserved_after,
            metadata_count,
            metadata_sha256,
            generation,
            entry_sha256,
        });
    }
    let chain_head = r.array32()?;
    if !r.done() {
        return None;
    }
    // Basic invariants (fail-closed on a forged-but-checksummed file
    // whose state cannot have come from this gate).
    if funding_epoch == 0
        || reserved_micro_usd > remaining_micro_usd
        || ledger.is_empty()
        || ledger.first().map(|e| e.kind) != Some("CAMPAIGN_OPEN")
        || ledger.last().map(|e| e.entry_sha256) != Some(chain_head)
        || ledger.iter().enumerate().any(|(i, e)| e.seq != i as u64)
        || active
            .values()
            .try_fold(0u64, |acc, t| acc.checked_add(t.reserved_micro_usd))
            != Some(reserved_micro_usd)
        || active
            .values()
            .try_fold(0u64, |acc, t| acc.checked_add(t.reserved_read_tokens))
            != Some(reserved_read_tokens)
        || ledger.last().map(|e| e.remaining_after) != Some(remaining_micro_usd)
        || ledger.last().map(|e| e.reserved_after) != Some(reserved_micro_usd)
        || !keys.values().any(|k| {
            k.role == KeyRole::HumanGate && k.state == KeyState::Active
        })
    {
        return None;
    }
    // Q014 Sieve 2: bind config + key registry to the ledger, so a
    // checksum-recomputing file tamperer cannot swap config fields
    // or public keys without breaking genesis/registration bindings.
    // Original budget = current cap - sum of thaw deltas.
    let thaw_delta_total: Option<u64> = ledger
        .iter()
        .filter(|e| e.kind == "CAMPAIGN_THAWED")
        .try_fold(0u64, |acc, e| acc.checked_add(e.amount_micro_usd));
    let total = thaw_delta_total?;
    let original_budget = config.budget_micro_usd.checked_sub(total)?;
    let genesis_expect = {
        let mut buf = Vec::with_capacity(320);
        crate::push_length_prefixed(&mut buf, "factory-campaign-open-v52");
        crate::push_length_prefixed(&mut buf, &config.campaign_id);
        crate::push_length_prefixed(&mut buf, &config.principal);
        buf.extend_from_slice(&original_budget.to_be_bytes());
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
        crate::push_length_prefixed(&mut buf, &config.initial_human_gate_key.key_id);
        crate::push_length_prefixed(
            &mut buf,
            &config.initial_human_gate_key.fingerprint_hex(),
        );
        sha256(&buf)
    };
    if ledger[0].metadata_sha256 != genesis_expect
        || ledger[0].amount_micro_usd != original_budget
    {
        return None;
    }
    // Bootstrap key in registry must match config exactly.
    match keys.get(&config.initial_human_gate_key.key_id) {
        Some(k)
            if k.role == KeyRole::HumanGate
                && config
                    .initial_human_gate_key
                    .public_key_array()
                    .map(|pk| pk == k.public_key)
                    .unwrap_or(false) => {}
        _ => return None,
    }
    // Every non-bootstrap key: exactly one KEY_REGISTERED entry with
    // matching binding; revoked iff a KEY_REVOKED entry exists.
    for (id, k) in &keys {
        if *id == config.initial_human_gate_key.key_id {
            continue;
        }
        let mut buf = Vec::with_capacity(id.len() + 96);
        crate::push_length_prefixed(&mut buf, "factory-key-registered-v52");
        crate::push_length_prefixed(&mut buf, &config.campaign_id);
        crate::push_length_prefixed(&mut buf, id);
        crate::push_length_prefixed(&mut buf, k.role.as_str());
        crate::push_length_prefixed(
            &mut buf,
            &crate::key_fingerprint_hex(id, k.role, &k.public_key),
        );
        let binding = sha256(&buf);
        let registered = ledger
            .iter()
            .filter(|e| e.kind == "KEY_REGISTERED" && e.task_id == *id)
            .count();
        let binding_ok = ledger.iter().any(|e| {
            e.kind == "KEY_REGISTERED" && e.task_id == *id && e.metadata_sha256 == binding
        });
        let revoked_entries = ledger
            .iter()
            .filter(|e| e.kind == "KEY_REVOKED" && e.task_id == *id)
            .count();
        if registered != 1
            || !binding_ok
            || (k.state == KeyState::Revoked) != (revoked_entries == 1)
        {
            return None;
        }
    }
    let gate = FactoryGate {
        config,
        remaining_micro_usd,
        reserved_micro_usd,
        spent_total_micro_usd,
        overrun_total_micro_usd,
        frozen,
        freeze_count,
        thaw_count,
        resumed_tasks_remaining,
        read_tokens_used,
        reserved_read_tokens,
        tasks_issued,
        seen_specs,
        seen_task_ids,
        active,
        keys,
        used_run_nonces,
        issued_run_ids,
        used_proof_ids,
        stop_kind,
        stop_reason,
        stopped_at_unix,
        stop_confirmed,
        quiet_check,
        revival_attempts,
        unauthenticated_probes,
        quiet_reissues,
        funding_epoch,
        last_control_seq,
        last_settle_seq,
        last_ts_seq,
        last_observed_unix,
        hold_buckets,
        irreversible_queue,
        hold_dropped_total,
        dust_tasks_issued,
        escalations_granted,
        last_capability_seq,
        minted_capability_ids,
        used_proxy_receipt_ids,
        approved_irreversible_items,
        ledger,
        chain_head,
        store_path: None,
        persistence_failed: false,
    };
    if !gate.verify_chain() {
        return None;
    }
    Some(gate)
}

pub(crate) fn lock_path(store: &Path) -> PathBuf {
    let mut s = store.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

pub(crate) fn acquire_lock(store: &Path) -> Result<(), Deny> {
    let lock = lock_path(store);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock)
        .map_err(|_| Deny::HoldPersistence)?;
    let _ = writeln!(f, "{}", std::process::id());
    let _ = f.sync_all();
    Ok(())
}

pub(crate) fn release_lock(store: &Path) {
    let _ = std::fs::remove_file(lock_path(store));
}

/// Atomic snapshot write: temp in same dir -> sync_all -> rename ->
/// directory sync. On any error the previous snapshot is intact.
/// Q015 S4 fault injection (feature-gated, test builds only):
/// phases 1=write, 2=sync, 3=rename, 4=dir-sync. Production
/// builds compile this out entirely.
#[cfg(feature = "fault-injection")]
pub static FAULT_PHASE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

#[cfg(feature = "fault-injection")]
fn fault(phase: u8) -> std::io::Result<()> {
    if FAULT_PHASE.load(std::sync::atomic::Ordering::SeqCst) == phase {
        return Err(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "injected fault",
        ));
    }
    Ok(())
}
#[cfg(not(feature = "fault-injection"))]
fn fault(_phase: u8) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn write_snapshot(store: &Path, gate: &FactoryGate) -> Result<(), Deny> {
    let data = serialize(gate);
    let dir = store.parent().unwrap_or_else(|| Path::new("."));
    static TMP_COUNTER: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".factory-gate-tmp-{}-{}-{}",
        std::process::id(),
        store
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    let write = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        fault(1)?;
        f.write_all(&data)?;
        fault(2)?;
        f.sync_all()?;
        drop(f);
        fault(3)?;
        std::fs::rename(&tmp, store)?;
        fault(4)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err(Deny::HoldPersistence);
    }
    Ok(())
}

pub(crate) fn read_store(
    store: &Path,
    expected_anchor: Option<&LedgerCheckpoint>,
) -> Result<FactoryGate, Deny> {
    let data = std::fs::read(store).map_err(|_| Deny::HoldStoreCorrupt)?;
    let gate = deserialize(&data).ok_or(Deny::HoldStoreCorrupt)?;
    if let Some(anchor) = expected_anchor {
        gate.verify_chain_against_anchor(anchor)?;
    }
    Ok(gate)
}
