use std::collections::{BTreeMap, BTreeSet, VecDeque};
use crate::moot_graph::{CanonicalState, EdgeKind, MootGraph};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceTag {
    pub anchor_id: String,
    pub upstream: BTreeSet<String>,
    pub downstream: BTreeSet<String>,
    pub downstream_transitive: BTreeSet<String>,
    pub snapshot_sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BranchStatus {
    StoppedLocalHold,
    AllowedParallel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FenceError {
    SnapshotHashMismatch,
    DependencyDriftDetected,
}

impl FenceTag {
    /// Only HARD_DEPENDENCY and BLOCKS propagate HOLD; CURRENT_ROUTE_ONLY never escalates.
    /// Adjacency-indexed O(V + E) BFS traversal (no O(V * E) quadratic edge scans).
    pub fn build(graph: &MootGraph, anchor_id: &str) -> Self {
        let mut upstream = BTreeSet::new();
        let mut downstream = BTreeSet::new();
        let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for e in &graph.edges {
            if matches!(e.kind, EdgeKind::HardDependency | EdgeKind::Blocks) {
                adj.entry(e.from.as_str()).or_default().push(e.to.as_str());
                if e.to == anchor_id {
                    upstream.insert(e.from.clone());
                }
                if e.from == anchor_id {
                    downstream.insert(e.to.clone());
                }
            }
        }
        let mut downstream_transitive = BTreeSet::new();
        let mut q = VecDeque::new();
        for d in &downstream {
            q.push_back(d.as_str());
        }
        while let Some(cur) = q.pop_front() {
            if downstream_transitive.insert(cur.to_string()) {
                if let Some(nbrs) = adj.get(cur) {
                    for &nxt in nbrs {
                        if !downstream_transitive.contains(nxt) {
                            q.push_back(nxt);
                        }
                    }
                }
            }
        }
        Self {
            anchor_id: anchor_id.to_string(),
            upstream,
            downstream,
            downstream_transitive,
            snapshot_sha256: graph.snapshot_hash(),
        }
    }

    pub fn evaluate_node(&self, graph: &MootGraph, node_id: &str) -> BranchStatus {
        let anchor_held = graph.nodes.get(&self.anchor_id)
            .map(|n| n.state == CanonicalState::Hold || n.is_hold)
            .unwrap_or(false);
        if anchor_held && (node_id == self.anchor_id || self.downstream_transitive.contains(node_id)) {
            BranchStatus::StoppedLocalHold
        } else {
            BranchStatus::AllowedParallel
        }
    }

    /// Fail-Closed unfence check: rejects if snapshot hash or dependencies drifted.
    pub fn try_unfence(&self, current_graph: &MootGraph) -> Result<(), FenceError> {
        let fresh = FenceTag::build(current_graph, &self.anchor_id);
        if fresh.upstream != self.upstream || fresh.downstream_transitive != self.downstream_transitive {
            return Err(FenceError::DependencyDriftDetected);
        }
        if fresh.snapshot_sha256 != self.snapshot_sha256 {
            return Err(FenceError::SnapshotHashMismatch);
        }
        Ok(())
    }
}
