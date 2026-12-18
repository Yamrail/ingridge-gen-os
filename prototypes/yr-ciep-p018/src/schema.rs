#![forbid(unsafe_code)]

//! Core CIEP P018 schema, identity derivation, canonicalization policy (F06),
//! vocabulary normalization (F11), and structured gap keys (F10).

use crate::canonical::{enc_b, enc_o, enc_s, enc_u64, enc_v};
use crate::hash::{digest, hex, is_valid_sha256_hex, lp, sha256};

/// F11: Only systems with defined vocabularies are allowed in SYSTEMS.
/// EXTERNAL_VERIFIER is intentionally excluded until its vocabulary is defined.
pub const SYSTEMS: [&str; 2] = ["INGRIDGE_OS", "MCAF_FLEET"];

pub const RECORD_TYPES: [&str; 10] = [
    "WORK",
    "EXECUTION",
    "GENERATION",
    "ENVIRONMENT",
    "GATE",
    "EVIDENCE",
    "STATE_TRANSITION",
    "AUTHORIZATION",
    "COST",
    "VERIFICATION",
];

pub const REL_KINDS: [&str; 9] = [
    "DERIVED_FROM",
    "EXECUTED_UNDER",
    "VERIFIED_BY",
    "GENERATED_BY",
    "SUPERSEDES",
    "ROLLED_BACK_TO",
    "REFERENCES",
    "AUTHORIZED_BY",
    "COST_ACCOUNTED_BY",
];

pub const VOCAB_VERSION: &str = "vocab-1";

/// F08: Complete 7-section audit commitment scope (including pending_relationships and canonical rejected).
pub const AUDIT_FIELDS: [&str; 7] = [
    "records",
    "relationships",
    "pending_relationships",
    "gaps_current",
    "gaps_resolved",
    "conflicts",
    "rejected",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRecord {
    pub system: &'static str,
    pub namespace: String,
    pub record_id: String,
    pub record_type: &'static str,
    pub version: Option<String>,
    pub payload: String,
    pub raw_state: String,
    pub evidence: Vec<String>,
    pub work_id: Option<String>,
    pub execution_id: Option<String>,
    pub generation_id: Option<String>,
}

/// F06: Identity canonicalization policy hook (default strict fail-closed; real-adapter policy remains UNKNOWN until inventoried).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasePolicy {
    RejectCaseVariantCollision,
    ExactSensitive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalPolicy {
    pub reject_edge_whitespace: bool,
    pub reject_combining_marks: bool,
    pub case_policy: CasePolicy,
    pub real_adapter_policy_status: &'static str,
}

impl Default for CanonicalPolicy {
    fn default() -> Self {
        Self {
            reject_edge_whitespace: true,
            reject_combining_marks: true,
            case_policy: CasePolicy::RejectCaseVariantCollision,
            real_adapter_policy_status: "UNKNOWN_UNTIL_ADAPTER_INVENTORIED",
        }
    }
}

impl CanonicalPolicy {
    pub fn validate_identifier(&self, field: &str, value: &str) -> Result<(), String> {
        if value.is_empty() {
            return Err(format!("empty_{}", field));
        }
        if value.trim().is_empty() {
            return Err(format!("whitespace_only_{}", field));
        }
        if self.reject_edge_whitespace && value.trim() != value {
            return Err(format!("uncanonical_edge_whitespace_{}", field));
        }
        if value.chars().any(|c| c.is_control()) {
            return Err(format!("control_char_in_{}", field));
        }
        if self.reject_combining_marks
            && value
                .chars()
                .any(|c| matches!(c as u32, 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F))
        {
            return Err(format!("non_nfc_combining_mark_in_{}", field));
        }
        Ok(())
    }
}

/// F11: Returns (normalized_state, mapping_verified).
/// mapping_verified is true iff (system, raw) exists in the defined vocabulary.
pub fn normalize_with_status(system: &str, raw: &str) -> (&'static str, bool) {
    match (system, raw) {
        ("INGRIDGE_OS", "ALLOW") => ("PASS", true),
        ("INGRIDGE_OS", "DENY") => ("FAIL", true),
        ("INGRIDGE_OS", "HOLD") => ("HOLD", true),
        ("INGRIDGE_OS", "NOT_RUN") => ("NOT_RUN", true),
        ("MCAF_FLEET", "PASS") => ("PASS", true),
        ("MCAF_FLEET", "ESCALATE") => ("HOLD", true),
        ("MCAF_FLEET", "FAIL") => ("FAIL", true),
        ("MCAF_FLEET", "HOLD") => ("HOLD", true),
        _ => ("UNKNOWN", false), // unknown vocabulary never generates PASS (INV-STATE-002)
    }
}

pub fn normalize(system: &str, raw: &str) -> &'static str {
    normalize_with_status(system, raw).0
}

/// A1: Entity identity excludes content digest.
pub fn derive_entity_id(
    system: &str,
    namespace: &str,
    record_id: &str,
    record_type: &str,
) -> String {
    hex(&sha256(&lp(&[
        "entity",
        system,
        namespace,
        record_id,
        record_type,
    ])))
}

pub fn derive_revision_id(entity_id: &str, src_digest: &str) -> String {
    hex(&sha256(&lp(&["revision", entity_id, src_digest])))
}

pub fn derive_observation_id(
    entity_id: &str,
    revision_id: &str,
    raw_state: &str,
    sequence: u64,
) -> String {
    hex(&sha256(&lp(&[
        "observation",
        entity_id,
        revision_id,
        raw_state,
        &sequence.to_string(),
    ])))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexRecord {
    pub entity_id: String,
    pub revision_id: String,
    pub observation_id: String,
    pub common_index_id: String, // = entity_id
    pub schema_version: String,
    pub record_type: String,
    pub source_system: String,
    pub source_namespace: String,
    pub source_record_id: String,
    pub source_version: Option<String>,
    pub source_digest: String,
    /// F02: True only when source payload was hashed/verified at registration;
    /// false means payload-digest binding is UNKNOWN and cannot produce silent VERIFIED_PASS.
    pub payload_digest_bound: bool,
    pub raw_state: String,
    pub normalized_state: String,
    pub observed_state: String,
    pub vocab_version: String,
    /// F11: True iff (source_system, raw_state) was in the known vocabulary.
    pub mapping_verified: bool,
    pub evidence_reference: Vec<String>,
    pub authority_effect: String,
    pub work_id: Option<String>,
    pub execution_id: Option<String>,
    pub generation_id: Option<String>,
    pub sequence: u64,
}

impl IndexRecord {
    pub fn from_source(s: &SourceRecord, schema: &str) -> Self {
        Self::from_source_seq(s, schema, 0)
    }

    pub fn from_source_seq(s: &SourceRecord, schema: &str, sequence: u64) -> Self {
        let d = digest(&s.payload);
        let entity = derive_entity_id(s.system, &s.namespace, &s.record_id, s.record_type);
        let revision = derive_revision_id(&entity, &d);
        let observation = derive_observation_id(&entity, &revision, &s.raw_state, sequence);
        let (norm, verified) = normalize_with_status(s.system, &s.raw_state);
        IndexRecord {
            entity_id: entity.clone(),
            revision_id: revision,
            observation_id: observation,
            common_index_id: entity,
            schema_version: schema.to_string(),
            record_type: s.record_type.to_string(),
            source_system: s.system.to_string(),
            source_namespace: s.namespace.clone(),
            source_record_id: s.record_id.clone(),
            source_version: s.version.clone(),
            source_digest: d,
            payload_digest_bound: true,
            raw_state: s.raw_state.clone(),
            normalized_state: norm.to_string(),
            observed_state: norm.to_string(),
            vocab_version: VOCAB_VERSION.to_string(),
            mapping_verified: verified,
            evidence_reference: s.evidence.clone(),
            authority_effect: "NONE".to_string(),
            work_id: s.work_id.clone(),
            execution_id: s.execution_id.clone(),
            generation_id: s.generation_id.clone(),
            sequence,
        }
    }

    /// Construct a record when source payload bytes are absent (F02: payload_digest_bound = false).
    #[allow(clippy::too_many_arguments)]
    pub fn from_digest_only(
        system: &str,
        namespace: &str,
        record_id: &str,
        record_type: &str,
        source_digest: &str,
        raw_state: &str,
        evidence: Vec<String>,
        schema: &str,
        sequence: u64,
    ) -> Self {
        let entity = derive_entity_id(system, namespace, record_id, record_type);
        let revision = derive_revision_id(&entity, source_digest);
        let observation = derive_observation_id(&entity, &revision, raw_state, sequence);
        let (norm, verified) = normalize_with_status(system, raw_state);
        IndexRecord {
            entity_id: entity.clone(),
            revision_id: revision,
            observation_id: observation,
            common_index_id: entity,
            schema_version: schema.to_string(),
            record_type: record_type.to_string(),
            source_system: system.to_string(),
            source_namespace: namespace.to_string(),
            source_record_id: record_id.to_string(),
            source_version: None,
            source_digest: source_digest.to_string(),
            payload_digest_bound: false,
            raw_state: raw_state.to_string(),
            normalized_state: norm.to_string(),
            observed_state: norm.to_string(),
            vocab_version: VOCAB_VERSION.to_string(),
            mapping_verified: verified,
            evidence_reference: evidence,
            authority_effect: "NONE".to_string(),
            work_id: None,
            execution_id: None,
            generation_id: None,
            sequence,
        }
    }

    /// F12: Encodes ALL fields (including common_index_id, observed_state, payload_digest_bound).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(512);
        enc_s(&mut b, "entity_id", &self.entity_id);
        enc_s(&mut b, "revision_id", &self.revision_id);
        enc_s(&mut b, "observation_id", &self.observation_id);
        enc_s(&mut b, "common_index_id", &self.common_index_id);
        enc_s(&mut b, "schema_version", &self.schema_version);
        enc_s(&mut b, "record_type", &self.record_type);
        enc_s(&mut b, "source_system", &self.source_system);
        enc_s(&mut b, "source_namespace", &self.source_namespace);
        enc_s(&mut b, "source_record_id", &self.source_record_id);
        enc_o(&mut b, "source_version", &self.source_version);
        enc_s(&mut b, "source_digest", &self.source_digest);
        enc_b(&mut b, "payload_digest_bound", self.payload_digest_bound);
        enc_s(&mut b, "raw_state", &self.raw_state);
        enc_s(&mut b, "normalized_state", &self.normalized_state);
        enc_s(&mut b, "observed_state", &self.observed_state);
        enc_s(&mut b, "vocab_version", &self.vocab_version);
        enc_b(&mut b, "mapping_verified", self.mapping_verified);
        enc_v(&mut b, "evidence_reference", &self.evidence_reference);
        enc_s(&mut b, "authority_effect", &self.authority_effect);
        enc_o(&mut b, "work_id", &self.work_id);
        enc_o(&mut b, "execution_id", &self.execution_id);
        enc_o(&mut b, "generation_id", &self.generation_id);
        enc_u64(&mut b, "sequence", self.sequence);
        b
    }

    pub fn canonical(&self) -> String {
        hex(&self.canonical_bytes())
    }

    pub fn canonical_sha256(&self) -> String {
        hex(&sha256(&self.canonical_bytes()))
    }

    pub fn legacy_line(&self) -> String {
        format!(
            "v={}|id={}|auth={}",
            self.schema_version, self.entity_id, self.authority_effect
        )
    }

    pub fn internal_key(&self) -> String {
        self.observation_id.clone()
    }

    /// F13: Full 256-bit SHA-256 conflict key (no 64-bit prefix truncation).
    pub fn full_conflict_key(&self) -> String {
        format!("{}#{}", self.observation_id, self.canonical_sha256())
    }
}

/// F10: Structured, length-prefixed gap key (immune to delimiter collision).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapKey {
    Entity(String),
    Relationship {
        from: String,
        kind: String,
        to: String,
    },
}

impl GapKey {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        match self {
            GapKey::Entity(e) => lp(&["gap", "entity", e]),
            GapKey::Relationship { from, kind, to } => lp(&["gap", "rel", from, kind, to]),
        }
    }

    pub fn references_entity(&self, entity_id: &str) -> bool {
        match self {
            GapKey::Entity(e) => e == entity_id,
            GapKey::Relationship { from, to, .. } => from == entity_id || to == entity_id,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            GapKey::Entity(e) => {
                if !is_valid_sha256_hex(e) {
                    return Err("invalid_entity_id_format".into());
                }
            }
            GapKey::Relationship { from, kind, to } => {
                if !is_valid_sha256_hex(from) || !is_valid_sha256_hex(to) {
                    return Err("invalid_relationship_endpoint_format".into());
                }
                if !REL_KINDS.contains(&kind.as_str()) {
                    return Err("unknown_relationship_kind".into());
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relationship {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub evidence: Vec<String>,
    pub inferred: bool,
    /// F05: Provenance source system binding for relationship assertions.
    pub provenance_system: String,
}

impl Relationship {
    pub fn new(
        from: String,
        to: String,
        kind: &str,
        evidence: Vec<String>,
        inferred: bool,
        provenance_system: &str,
    ) -> Self {
        Self {
            from,
            to,
            kind: kind.to_string(),
            evidence,
            inferred,
            provenance_system: provenance_system.to_string(),
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        enc_s(&mut b, "from", &self.from);
        enc_s(&mut b, "to", &self.to);
        enc_s(&mut b, "kind", &self.kind);
        enc_v(&mut b, "evidence", &self.evidence);
        enc_b(&mut b, "inferred", self.inferred);
        enc_s(&mut b, "provenance_system", &self.provenance_system);
        b
    }

    pub fn gap_key(&self) -> GapKey {
        GapKey::Relationship {
            from: self.from.clone(),
            kind: self.kind.clone(),
            to: self.to.clone(),
        }
    }
}
