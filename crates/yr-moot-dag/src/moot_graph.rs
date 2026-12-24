use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalState {
    Observed,
    Draft,
    Hold,
    Active,
    Superseded,
    Conflict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacyV0State {
    Ready,
    Working,
    Unknown,
    Conflict,
    Hold,
    Review,
    Accepted,
}

impl LegacyV0State {
    /// Non-destructive mapping from legacy v0 state to V1 canonical state.
    pub fn to_canonical(self) -> CanonicalState {
        match self {
            LegacyV0State::Ready => CanonicalState::Active,
            LegacyV0State::Working => CanonicalState::Draft,
            LegacyV0State::Unknown => CanonicalState::Hold,
            LegacyV0State::Conflict => CanonicalState::Conflict,
            LegacyV0State::Hold => CanonicalState::Hold,
            LegacyV0State::Review => CanonicalState::Observed,
            LegacyV0State::Accepted => CanonicalState::Active,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EdgeKind {
    HardDependency,
    CurrentRouteOnly,
    UnknownHold,
    Blocks,
    ParallelCandidate,
    ReviewFeedback,
    VersionedBinding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MootEdge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
    pub revision_pin: Option<String>,
}

/// 25 logical fields (V1 standard specification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MootNode {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub state: CanonicalState,
    pub legacy_v0_state: Option<LegacyV0State>,
    pub owner: String,
    pub authority_class: String,
    pub source_repo: String,
    pub source_commit_sha: String,
    pub revision_tag: Option<String>,
    pub evidence_sha256: Option<String>,
    pub license_spdx: String,
    pub language_primary: String,
    pub language_secondary: Option<String>,
    pub is_unknown: bool,
    pub is_hold: bool,
    pub is_conflict: bool,
    pub scope_tag: String,
    pub lod_level: u8,
    pub parent_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub rationale: String,
    pub acceptance_receipt_sha256: Option<String>,
    pub schema_version: String,
}

impl MootNode {
    pub fn minimal(id: &str, title: &str, state: CanonicalState) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            summary: String::new(),
            state,
            legacy_v0_state: None,
            owner: "YamRail".to_string(),
            authority_class: "HUMAN_ONLY".to_string(),
            source_repo: "Yamrail/ingridge-gen-os".to_string(),
            source_commit_sha: "dd63f0578792147e3190fb50ed3a915197745005".to_string(),
            revision_tag: None,
            evidence_sha256: None,
            license_spdx: "Apache-2.0".to_string(),
            language_primary: "en".to_string(),
            language_secondary: Some("ja".to_string()),
            is_unknown: false,
            is_hold: state == CanonicalState::Hold,
            is_conflict: state == CanonicalState::Conflict,
            scope_tag: "default".to_string(),
            lod_level: 1,
            parent_id: None,
            created_at: "2026-12-24T00:00:00Z".to_string(),
            updated_at: "2026-12-24T00:00:00Z".to_string(),
            rationale: String::new(),
            acceptance_receipt_sha256: None,
            schema_version: "moot.v1.standard".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GraphError {
    MissingNode(String),
    DuplicateNode(String),
    HardDependencyCycle(String),
}

#[derive(Debug, Default, Clone)]
pub struct MootGraph {
    pub nodes: BTreeMap<String, MootNode>,
    pub edges: Vec<MootEdge>,
}

impl MootGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_node(&mut self, node: MootNode) -> Result<(), GraphError> {
        if self.nodes.contains_key(&node.id) {
            return Err(GraphError::DuplicateNode(node.id));
        }
        self.nodes.insert(node.id.clone(), node);
        Ok(())
    }

    pub fn add_edge(&mut self, edge: MootEdge) -> Result<(), GraphError> {
        if !self.nodes.contains_key(&edge.from) {
            return Err(GraphError::MissingNode(edge.from));
        }
        if !self.nodes.contains_key(&edge.to) {
            return Err(GraphError::MissingNode(edge.to));
        }
        self.edges.push(edge);
        if self.has_hard_dependency_cycle() {
            let popped = self.edges.pop().unwrap();
            return Err(GraphError::HardDependencyCycle(format!("{} -> {}", popped.from, popped.to)));
        }
        Ok(())
    }

    pub fn has_hard_dependency_cycle(&self) -> bool {
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        for id in self.nodes.keys() {
            if self.dfs_cycle(id, &mut visiting, &mut visited) {
                return true;
            }
        }
        false
    }

    fn dfs_cycle(&self, u: &str, visiting: &mut BTreeSet<String>, visited: &mut BTreeSet<String>) -> bool {
        if visited.contains(u) {
            return false;
        }
        if !visiting.insert(u.to_string()) {
            return true;
        }
        for e in &self.edges {
            if e.kind == EdgeKind::HardDependency && e.from == u {
                if self.dfs_cycle(&e.to, visiting, visited) {
                    return true;
                }
            }
        }
        visiting.remove(u);
        visited.insert(u.to_string());
        false
    }

    pub fn snapshot_hash(&self) -> String {
        let mut buf = String::new();
        for (id, n) in &self.nodes {
            buf.push_str(&format!("N:{}:{:?}:{}:{}:{};", id, n.state, n.is_hold, n.is_unknown, n.is_conflict));
        }
        let mut edges_sorted: Vec<String> = self.edges.iter()
            .map(|e| format!("E:{}:{}:{:?};", e.from, e.to, e.kind))
            .collect();
        edges_sorted.sort();
        for es in edges_sorted {
            buf.push_str(&es);
        }
        crate::sha256::sha256_hex(buf.as_bytes())
    }
}
