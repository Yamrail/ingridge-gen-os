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
    hard_adj: BTreeMap<String, Vec<String>>,
    synced_edge_len: usize,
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

    fn ensure_hard_adj_synced(&mut self) {
        if self.synced_edge_len != self.edges.len() {
            self.hard_adj.clear();
            for e in &self.edges {
                if e.kind == EdgeKind::HardDependency {
                    self.hard_adj.entry(e.from.clone()).or_default().push(e.to.clone());
                }
            }
            self.synced_edge_len = self.edges.len();
        }
    }

    /// Iterative reachability check (bounded heap stack, zero recursion) to verify
    /// whether `target` is reachable from `start` via existing HardDependency edges.
    fn hard_reachable(&self, start: &str, target: &str) -> bool {
        if start == target {
            return true;
        }
        let mut visited: BTreeSet<&str> = BTreeSet::new();
        let mut stack: Vec<&str> = vec![start];
        visited.insert(start);
        while let Some(u) = stack.pop() {
            if let Some(nbrs) = self.hard_adj.get(u) {
                for v in nbrs {
                    let vs = v.as_str();
                    if vs == target {
                        return true;
                    }
                    if visited.insert(vs) {
                        stack.push(vs);
                    }
                }
            }
        }
        false
    }

    /// Atomic edge insertion with O(V + E) worst-case (O(1) on forward linear chains)
    /// incremental cycle detection. Rejected edges never mutate graph state.
    pub fn add_edge(&mut self, edge: MootEdge) -> Result<(), GraphError> {
        if !self.nodes.contains_key(&edge.from) {
            return Err(GraphError::MissingNode(edge.from));
        }
        if !self.nodes.contains_key(&edge.to) {
            return Err(GraphError::MissingNode(edge.to));
        }
        self.ensure_hard_adj_synced();
        if edge.kind == EdgeKind::HardDependency {
            if self.hard_reachable(&edge.to, &edge.from) {
                return Err(GraphError::HardDependencyCycle(format!("{} -> {}", edge.from, edge.to)));
            }
            self.hard_adj.entry(edge.from.clone()).or_default().push(edge.to.clone());
        }
        self.edges.push(edge);
        self.synced_edge_len = self.edges.len();
        Ok(())
    }

    /// Iterative 3-color DFS cycle detection over HardDependency edges.
    /// Time: O(V + E), Heap Space: O(V + E), Call Stack: O(1) (immune to stack overflow).
    pub fn has_hard_dependency_cycle(&self) -> bool {
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for e in &self.edges {
            if e.kind == EdgeKind::HardDependency {
                adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
            }
        }
        // State: 0 = unvisited, 1 = visiting (on active path), 2 = visited (finished)
        let mut state: BTreeMap<&str, u8> = BTreeMap::new();
        let mut stack: Vec<(&str, usize)> = Vec::new();
        for id in self.nodes.keys() {
            let start = id.as_str();
            if *state.get(start).unwrap_or(&0) != 0 {
                continue;
            }
            state.insert(start, 1);
            stack.push((start, 0));
            while let Some((u, idx)) = stack.last_mut() {
                let u_str = *u;
                let next_nbr = adj.get(u_str).and_then(|v| v.get(*idx)).copied();
                if let Some(v_str) = next_nbr {
                    *idx += 1;
                    match *state.get(v_str).unwrap_or(&0) {
                        1 => return true,
                        0 => {
                            state.insert(v_str, 1);
                            stack.push((v_str, 0));
                        }
                        _ => {}
                    }
                } else {
                    state.insert(u_str, 2);
                    stack.pop();
                }
            }
        }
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
