#![forbid(unsafe_code)]

//! Core CIEP P018 observer-only index with F01-F14 structural fixes.
//! Authority effect is strictly NONE; VERIFIED_PASS is never permission.

use std::collections::{BTreeMap, BTreeSet};

use crate::canonical::enc_section;
use crate::hash::{digest, digest_bytes, hex, is_valid_sha256_hex, lp, sha256};
use crate::schema::{
    derive_entity_id, derive_observation_id, derive_revision_id, normalize_with_status,
    CanonicalPolicy, CasePolicy, GapKey, IndexRecord, Relationship, RECORD_TYPES, REL_KINDS,
    SYSTEMS, VOCAB_VERSION,
};

#[derive(Default)]
pub struct Index {
    pub policy: CanonicalPolicy,
    /// internal_key -> observation record (append-only history retained; never overwritten)
    pub records: BTreeMap<String, IndexRecord>,
    /// entity_id -> internal_keys (O(1) entity lookup)
    pub entity_keys: BTreeMap<String, Vec<String>>,
    /// F01: entity_id -> distinct revision_ids seen
    entity_revisions: BTreeMap<String, BTreeSet<String>>,
    /// F01: entity_id -> most recent revision_id (head) for O(1) transition conflict recording
    entity_head_rev: BTreeMap<String, String>,
    /// F01: entity_id -> distinct normalized_states seen
    entity_states: BTreeMap<String, BTreeSet<String>>,
    /// F03: entities with unresolved OBSERVATION_CONTENT_CONFLICT
    pub entity_content_conflicts: BTreeSet<String>,
    /// F06: (system, ns_lower, rec_id_lower, record_type) -> canonical entity_id
    case_folded_identities: BTreeMap<(String, String, String, String), String>,
    pub relationships: Vec<Relationship>,
    pub pending_relationships: Vec<Relationship>,
    /// F01: deduplicated conflict records (BTreeSet avoids O(n^2) contains scan)
    pub conflicts: BTreeSet<String>,
    /// F10: structured, length-prefixed gap keys
    pub gaps: BTreeSet<GapKey>,
    pub resolved_gaps: BTreeSet<GapKey>,
    /// F08: deduplicated canonical rejected attempts (covers register, add_rel, try_delete, expect)
    pub rejected: BTreeSet<String>,
}

impl Index {
    pub fn with_policy(policy: CanonicalPolicy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    pub fn entity_present(&self, entity: &str) -> bool {
        self.entity_keys.contains_key(entity)
    }

    pub fn observations(&self, entity: &str) -> Vec<&IndexRecord> {
        self.entity_keys
            .get(entity)
            .map(|ks| ks.iter().filter_map(|k| self.records.get(k)).collect())
            .unwrap_or_default()
    }

    /// INV-STATE-007: CIEP never grants execution permission.
    pub fn permission_from_ciep(&self, _entity: &str) -> Option<()> {
        None
    }

    fn record_rejection(&mut self, why: &str, payload_bytes: &[u8]) {
        let h = digest_bytes(payload_bytes);
        self.rejected.insert(format!("{}:{}", why, h));
    }

    /// F10: Register an expected entity gap (validates 64-hex entity ID format).
    pub fn expect(&mut self, entity_id: &str) -> Result<(), String> {
        if !is_valid_sha256_hex(entity_id) {
            self.record_rejection("expect_invalid_id", lp(&["expect", entity_id]).as_slice());
            return Err("expect_invalid_entity_id".into());
        }
        if !self.entity_present(entity_id) {
            self.gaps.insert(GapKey::Entity(entity_id.to_string()));
        }
        Ok(())
    }

    /// E05 / F08: Deletion is forbidden; attempt is recorded in audit commitment.
    pub fn try_delete(&mut self, entity_id: &str) -> Result<(), String> {
        self.record_rejection("delete_forbidden", lp(&["delete", entity_id]).as_slice());
        Err("deletion_forbidden".into())
    }

    /// F02: Register with source payload verification. Rejects if digest(payload) != source_digest.
    pub fn register_with_payload(
        &mut self,
        mut rec: IndexRecord,
        payload: &str,
    ) -> Result<&'static str, String> {
        let actual = digest(payload);
        if actual != rec.source_digest {
            let mut proof = rec.canonical_bytes();
            proof.extend_from_slice(actual.as_bytes());
            self.record_rejection("payload_digest_mismatch", &proof);
            return Err("payload_digest_mismatch".into());
        }
        rec.payload_digest_bound = true;
        self.register(rec)
    }

    /// Register an IndexRecord with full F01-F14 boundary validation.
    pub fn register(&mut self, rec: IndexRecord) -> Result<&'static str, String> {
        let cbytes = rec.canonical_bytes();

        // Authority isolation (T06)
        if rec.authority_effect != "NONE" {
            self.record_rejection("authority_not_none", &cbytes);
            return Err("authority_effect_must_be_NONE".into());
        }
        // Schema version allowlist
        if rec.schema_version != "0.1.0" && rec.schema_version != "0.2.0" {
            self.record_rejection("unsupported_schema", &cbytes);
            return Err("unsupported_schema_version".into());
        }
        // System & record_type allowlists (A3, F11)
        if !SYSTEMS.contains(&rec.source_system.as_str()) {
            self.record_rejection("unknown_system", &cbytes);
            return Err("unknown_source_system".into());
        }
        if !RECORD_TYPES.contains(&rec.record_type.as_str()) {
            self.record_rejection("unknown_record_type", &cbytes);
            return Err("unknown_record_type".into());
        }
        if rec.vocab_version != VOCAB_VERSION {
            self.record_rejection("unknown_vocab_version", &cbytes);
            return Err("unknown_vocab_version".into());
        }

        // F06 / F07: Namespace and record_id canonicalization & non-empty checks
        if let Err(e) = self
            .policy
            .validate_identifier("namespace", &rec.source_namespace)
        {
            self.record_rejection(&e, &cbytes);
            return Err(e);
        }
        if let Err(e) = self
            .policy
            .validate_identifier("record_id", &rec.source_record_id)
        {
            self.record_rejection(&e, &cbytes);
            return Err(e);
        }

        // F07: Evidence items must be non-empty after trim; optional linkage IDs if Some must be non-empty after trim
        for ev in &rec.evidence_reference {
            if ev.trim().is_empty() {
                self.record_rejection("empty_evidence_item", &cbytes);
                return Err("empty_or_whitespace_evidence_item".into());
            }
        }
        for (lname, lval) in [
            ("work_id", &rec.work_id),
            ("execution_id", &rec.execution_id),
            ("generation_id", &rec.generation_id),
        ] {
            if let Some(v) = lval {
                if v.trim().is_empty() {
                    let why = format!("empty_{}", lname);
                    self.record_rejection(&why, &cbytes);
                    return Err(why);
                }
            }
        }

        // F02: Enforce 64-hex lowercase SHA-256 format on source_digest at boundary
        if !is_valid_sha256_hex(&rec.source_digest) {
            self.record_rejection("invalid_source_digest_format", &cbytes);
            return Err("invalid_source_digest_format".into());
        }

        // A1 / A3: Recompute and verify entity_id, revision_id, observation_id, common_index_id
        let exp_entity = derive_entity_id(
            &rec.source_system,
            &rec.source_namespace,
            &rec.source_record_id,
            &rec.record_type,
        );
        if rec.entity_id != exp_entity || rec.common_index_id != exp_entity {
            self.record_rejection("entity_id_mismatch", &cbytes);
            return Err("entity_id_mismatch".into());
        }
        let exp_rev = derive_revision_id(&exp_entity, &rec.source_digest);
        if rec.revision_id != exp_rev {
            self.record_rejection("revision_id_mismatch", &cbytes);
            return Err("revision_id_mismatch".into());
        }
        let exp_obs = derive_observation_id(&exp_entity, &exp_rev, &rec.raw_state, rec.sequence);
        if rec.observation_id != exp_obs {
            self.record_rejection("observation_id_mismatch", &cbytes);
            return Err("observation_id_mismatch".into());
        }

        // A3 / F11: Normalization & mapping_verified honesty check
        let (exp_norm, exp_verified) = normalize_with_status(&rec.source_system, &rec.raw_state);
        if rec.normalized_state != exp_norm || rec.observed_state != exp_norm {
            self.record_rejection("forged_normalized_state", &cbytes);
            return Err("normalized_state_mismatch".into());
        }
        if rec.mapping_verified != exp_verified {
            self.record_rejection("mapping_verified_mismatch", &cbytes);
            return Err("mapping_verified_mismatch".into());
        }

        // F06: Case-variant identity splitting guard
        if self.policy.case_policy == CasePolicy::RejectCaseVariantCollision {
            let fold_key = (
                rec.source_system.clone(),
                rec.source_namespace.to_ascii_lowercase(),
                rec.source_record_id.to_ascii_lowercase(),
                rec.record_type.clone(),
            );
            if let Some(existing_entity) = self.case_folded_identities.get(&fold_key) {
                if existing_entity != &rec.entity_id {
                    self.record_rejection("identity_case_variant_split", &cbytes);
                    return Err("identity_case_variant_split".into());
                }
            }
        }

        // Duplicate / content-conflict handling (E02, F03, F13)
        let base_key = rec.internal_key();
        let store_key = if let Some(existing) = self.records.get(&base_key) {
            if existing == &rec {
                return Ok("duplicate_idempotent");
            }
            // F13: Full 256-bit SHA-256 conflict key + explicit collision branch (no overwrite!)
            let ck = rec.full_conflict_key();
            if let Some(existing_ck) = self.records.get(&ck) {
                if existing_ck == &rec {
                    return Ok("duplicate_idempotent");
                }
                // Explicit collision branch: never overwrite distinct record
                let mut n = 1u64;
                let mut disambig = format!("{}#col{}", ck, n);
                while let Some(ex) = self.records.get(&disambig) {
                    if ex == &rec {
                        return Ok("duplicate_idempotent");
                    }
                    n += 1;
                    disambig = format!("{}#col{}", ck, n);
                }
                self.conflicts.insert(format!(
                    "OBSERVATION_CONTENT_CONFLICT entity={} obs={} collision_branch={}",
                    rec.entity_id, rec.observation_id, disambig
                ));
                self.entity_content_conflicts.insert(rec.entity_id.clone());
                disambig
            } else {
                self.conflicts.insert(format!(
                    "OBSERVATION_CONTENT_CONFLICT entity={} obs={}",
                    rec.entity_id, rec.observation_id
                ));
                self.entity_content_conflicts.insert(rec.entity_id.clone());
                ck
            }
        } else {
            base_key
        };

        // F01: O(1) revision transition conflict + O(1) state conflict (no O(n^2) / O(n^4) blowup!)
        let ent = rec.entity_id.clone();
        let revs = self.entity_revisions.entry(ent.clone()).or_default();
        if !revs.is_empty() && !revs.contains(&rec.revision_id) {
            let prev_head = self.entity_head_rev.get(&ent).cloned().unwrap_or_default();
            self.conflicts.insert(format!(
                "REVISION_CHANGE entity={} prev_head={} new_rev={} relation=UNKNOWN",
                ent, prev_head, rec.revision_id
            ));
        }
        revs.insert(rec.revision_id.clone());
        self.entity_head_rev
            .insert(ent.clone(), rec.revision_id.clone());

        let states = self.entity_states.entry(ent.clone()).or_default();
        if !states.is_empty() && !states.contains(&rec.normalized_state) {
            let existing_list: Vec<&str> = states.iter().map(String::as_str).collect();
            self.conflicts.insert(format!(
                "STATE_CONFLICT entity={} prior={:?} new={}",
                ent, existing_list, rec.normalized_state
            ));
        }
        states.insert(rec.normalized_state.clone());

        // Record case-folded identity for F06
        if self.policy.case_policy == CasePolicy::RejectCaseVariantCollision {
            let fold_key = (
                rec.source_system.clone(),
                rec.source_namespace.to_ascii_lowercase(),
                rec.source_record_id.to_ascii_lowercase(),
                rec.record_type.clone(),
            );
            self.case_folded_identities
                .entry(fold_key)
                .or_insert_with(|| ent.clone());
        }

        // Insert record
        self.records.insert(store_key.clone(), rec);
        self.entity_keys
            .entry(ent.clone())
            .or_default()
            .push(store_key);

        // Heal exact entity gap if expected
        let ent_gap = GapKey::Entity(ent.clone());
        if self.gaps.remove(&ent_gap) {
            self.resolved_gaps.insert(ent_gap);
        }

        // Heal pending relationships whose endpoints are now both present (A6, F05)
        self.heal_pending_relationships();

        Ok("registered")
    }

    fn heal_pending_relationships(&mut self) {
        let mut still_pending = Vec::new();
        let pending = std::mem::take(&mut self.pending_relationships);
        for rel in pending {
            if self.entity_present(&rel.from) && self.entity_present(&rel.to) {
                let gk = rel.gap_key();
                if self.gaps.remove(&gk) {
                    self.resolved_gaps.insert(gk);
                }
                if !self.relationships.contains(&rel) {
                    self.relationships.push(rel);
                }
            } else {
                still_pending.push(rel);
            }
        }
        self.pending_relationships = still_pending;
    }

    /// F05 / F10 / F08: Validated relationship registration boundary.
    pub fn add_rel(&mut self, rel: Relationship) -> Result<(), String> {
        let cbytes = rel.canonical_bytes();

        if rel.inferred {
            self.record_rejection("inferred_relationship_forbidden", &cbytes);
            return Err("inferred_relationship_forbidden".into());
        }
        if !REL_KINDS.contains(&rel.kind.as_str()) {
            self.record_rejection("unknown_relationship_kind", &cbytes);
            return Err("unknown_relationship_kind".into());
        }
        if !SYSTEMS.contains(&rel.provenance_system.as_str()) {
            self.record_rejection("unknown_relationship_provenance", &cbytes);
            return Err("unknown_relationship_provenance".into());
        }
        // F10: Validate endpoint ID format
        if !is_valid_sha256_hex(&rel.from) || !is_valid_sha256_hex(&rel.to) {
            self.record_rejection("invalid_relationship_endpoint_id", &cbytes);
            return Err("invalid_relationship_endpoint_id".into());
        }
        // F05: Reject empty or whitespace-only evidence
        if rel.evidence.is_empty() || rel.evidence.iter().any(|e| e.trim().is_empty()) {
            self.record_rejection("relationship_missing_evidence", &cbytes);
            return Err("relationship_evidence_required".into());
        }
        // F05: Forbid self AUTHORIZED_BY
        if rel.kind == "AUTHORIZED_BY" && rel.from == rel.to {
            self.record_rejection("self_authorization_forbidden", &cbytes);
            return Err("self_authorization_forbidden".into());
        }

        if !self.entity_present(&rel.from) || !self.entity_present(&rel.to) {
            let gk = rel.gap_key();
            self.gaps.insert(gk);
            if !self.pending_relationships.contains(&rel) {
                self.pending_relationships.push(rel);
            }
            return Err("missing_relationship_endpoint_recorded_as_gap".into());
        }

        let gk = rel.gap_key();
        if self.gaps.remove(&gk) {
            self.resolved_gaps.insert(gk);
        }
        if !self.relationships.contains(&rel) {
            self.relationships.push(rel);
        }
        Ok(())
    }

    /// Effective assessment incorporating F02, F03, F04, F05, and non-lossy DENY/CONFLICT semantics.
    pub fn effective_assessment(&self, entity: &str) -> &'static str {
        let obs = self.observations(entity);
        if obs.is_empty() {
            return "UNKNOWN";
        }

        // F03: Unresolved OBSERVATION_CONTENT_CONFLICT downgrades to CONFLICT
        if self.entity_content_conflicts.contains(entity) {
            return "CONFLICT";
        }

        // Multiple revisions -> CONFLICT (A1)
        let revs: BTreeSet<&str> = obs.iter().map(|o| o.revision_id.as_str()).collect();
        if revs.len() > 1 {
            return "CONFLICT";
        }

        let has_pass = obs.iter().any(|o| o.normalized_state == "PASS");
        let has_fail = obs.iter().any(|o| o.normalized_state == "FAIL");
        let has_hold = obs.iter().any(|o| o.normalized_state == "HOLD");
        let has_unknown = obs
            .iter()
            .any(|o| o.normalized_state == "UNKNOWN" || o.normalized_state == "NOT_RUN");

        // A2: PASS + FAIL -> CONFLICT (never silent PASS)
        if has_pass && has_fail {
            return "CONFLICT";
        }
        if has_fail {
            return "VERIFIED_NONPASS";
        }
        if has_hold {
            return "HOLD";
        }
        if has_unknown {
            return "UNKNOWN";
        }

        // All observations are PASS; check F02, F04, F05, and INV-STATE-005 evidence gates:
        // F02: If any observation lacks payload-digest binding, NEVER silent VERIFIED_PASS
        if obs.iter().any(|o| !o.payload_digest_bound) {
            return "UNKNOWN";
        }

        // INV-STATE-005 / F07: Empty evidence -> HOLD
        if obs.iter().any(|o| {
            o.evidence_reference.is_empty()
                || o.evidence_reference.iter().any(|e| e.trim().is_empty())
        }) {
            return "HOLD";
        }

        // F04: ANY pending gap referencing this entity (exact entity OR relationship endpoint) -> HOLD
        if self.gaps.iter().any(|g| g.references_entity(entity)) {
            return "HOLD";
        }

        // F05: AUTHORIZED_BY edges: if any authorizing target is non-PASS, downgrade appropriately
        for rel in &self.relationships {
            if rel.kind == "AUTHORIZED_BY" && rel.from == entity {
                let target_assess = self.effective_assessment_no_auth_recursion(&rel.to);
                match target_assess {
                    "VERIFIED_NONPASS" | "CONFLICT" => return "CONFLICT",
                    "HOLD" | "UNKNOWN" => return "HOLD",
                    _ => {}
                }
            }
        }

        "VERIFIED_PASS"
    }

    fn effective_assessment_no_auth_recursion(&self, entity: &str) -> &'static str {
        let obs = self.observations(entity);
        if obs.is_empty() {
            return "UNKNOWN";
        }
        if self.entity_content_conflicts.contains(entity) {
            return "CONFLICT";
        }
        let revs: BTreeSet<&str> = obs.iter().map(|o| o.revision_id.as_str()).collect();
        if revs.len() > 1 {
            return "CONFLICT";
        }
        let has_pass = obs.iter().any(|o| o.normalized_state == "PASS");
        let has_fail = obs.iter().any(|o| o.normalized_state == "FAIL");
        let has_hold = obs.iter().any(|o| o.normalized_state == "HOLD");
        let has_unknown = obs
            .iter()
            .any(|o| o.normalized_state == "UNKNOWN" || o.normalized_state == "NOT_RUN");
        if has_pass && has_fail {
            return "CONFLICT";
        }
        if has_fail {
            return "VERIFIED_NONPASS";
        }
        if has_hold {
            return "HOLD";
        }
        if has_unknown || obs.iter().any(|o| !o.payload_digest_bound) {
            return "UNKNOWN";
        }
        if obs.iter().any(|o| o.evidence_reference.is_empty())
            || self.gaps.iter().any(|g| g.references_entity(entity))
        {
            return "HOLD";
        }
        "VERIFIED_PASS"
    }

    /// F14: O(V + E) cycle detection via single adjacency-index build per call.
    pub fn find_cycle(&self) -> Option<Vec<String>> {
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut nodes: BTreeSet<&str> = BTreeSet::new();
        for r in &self.relationships {
            adj.entry(r.from.as_str()).or_default().push(r.to.as_str());
            nodes.insert(r.from.as_str());
            nodes.insert(r.to.as_str());
        }

        // 0 = unvisited, 1 = visiting (on stack), 2 = visited
        let mut color: BTreeMap<&str, u8> = BTreeMap::new();
        let mut parent: BTreeMap<&str, &str> = BTreeMap::new();

        for &start in &nodes {
            if *color.get(start).unwrap_or(&0) != 0 {
                continue;
            }
            // Iterative DFS to avoid stack overflow on deep chains (n=4000+)
            let mut stack: Vec<(&str, usize)> = vec![(start, 0)];
            color.insert(start, 1);

            while let Some((u, idx)) = stack.last_mut() {
                let u_str = *u;
                let nbrs = adj.get(u_str).map(Vec::as_slice).unwrap_or(&[]);
                if *idx < nbrs.len() {
                    let v = nbrs[*idx];
                    *idx += 1;
                    let c = *color.get(v).unwrap_or(&0);
                    if c == 1 {
                        // Cycle found: reconstruct
                        let mut cyc = vec![v.to_string()];
                        let mut cur = u_str;
                        while cur != v {
                            cyc.push(cur.to_string());
                            if let Some(&p) = parent.get(cur) {
                                cur = p;
                            } else {
                                break;
                            }
                        }
                        cyc.reverse();
                        return Some(cyc);
                    } else if c == 0 {
                        color.insert(v, 1);
                        parent.insert(v, u_str);
                        stack.push((v, 0));
                    }
                } else {
                    color.insert(u_str, 2);
                    stack.pop();
                }
            }
        }
        None
    }

    /// F08: Complete 7-section canonical audit dump bytes.
    pub fn canonical_dump_bytes(&self) -> Vec<u8> {
        let mut b = Vec::new();
        enc_section(
            &mut b,
            "records",
            self.records.values().map(|r| r.canonical_bytes()).collect(),
        );
        enc_section(
            &mut b,
            "relationships",
            self.relationships
                .iter()
                .map(|r| r.canonical_bytes())
                .collect(),
        );
        enc_section(
            &mut b,
            "pending_relationships",
            self.pending_relationships
                .iter()
                .map(|r| r.canonical_bytes())
                .collect(),
        );
        enc_section(
            &mut b,
            "gaps_current",
            self.gaps.iter().map(|g| g.canonical_bytes()).collect(),
        );
        enc_section(
            &mut b,
            "gaps_resolved",
            self.resolved_gaps
                .iter()
                .map(|g| g.canonical_bytes())
                .collect(),
        );
        enc_section(
            &mut b,
            "conflicts",
            self.conflicts
                .iter()
                .map(|c| c.as_bytes().to_vec())
                .collect(),
        );
        enc_section(
            &mut b,
            "rejected",
            self.rejected
                .iter()
                .map(|r| r.as_bytes().to_vec())
                .collect(),
        );
        b
    }

    pub fn dump_hash(&self) -> String {
        hex(&sha256(&self.canonical_dump_bytes()))
    }
}
