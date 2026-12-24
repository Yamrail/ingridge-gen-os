use crate::moot_graph::{CanonicalState, MootGraph};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionCounts {
    pub hold: usize,
    pub unknown: usize,
    pub conflict: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedView {
    pub name: String,
    pub lod: u8,
    pub node_ids: Vec<String>,
    pub counts: ProjectionCounts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    InvalidLod(u8),
    InvariantLoss { view: String, expected: ProjectionCounts, actual: ProjectionCounts },
}

pub fn source_counts(graph: &MootGraph) -> ProjectionCounts {
    let mut hold = 0;
    let mut unknown = 0;
    let mut conflict = 0;
    for n in graph.nodes.values() {
        if n.is_hold || n.state == CanonicalState::Hold { hold += 1; }
        if n.is_unknown { unknown += 1; }
        if n.is_conflict || n.state == CanonicalState::Conflict { conflict += 1; }
    }
    ProjectionCounts { hold, unknown, conflict }
}

fn verify(view: ProjectedView, expected: &ProjectionCounts) -> Result<ProjectedView, ProjectionError> {
    if &view.counts != expected {
        return Err(ProjectionError::InvariantLoss {
            view: view.name,
            expected: expected.clone(),
            actual: view.counts,
        });
    }
    Ok(view)
}

/// Projects the same MootGraph into Kanban, DependencyGraph (LOD 0..3), and HoldUnknownConflict views.
/// Even at LOD-0 summary level, HOLD/UNKNOWN/CONFLICT counts MUST match the source graph.
pub fn project_dependency_graph(graph: &MootGraph, lod: u8) -> Result<ProjectedView, ProjectionError> {
    if lod > 3 {
        return Err(ProjectionError::InvalidLod(lod));
    }
    let expected = source_counts(graph);
    let node_ids: Vec<String> = graph.nodes.values()
        .filter(|n| n.lod_level <= lod || n.is_hold || n.is_unknown || n.is_conflict || n.state == CanonicalState::Hold || n.state == CanonicalState::Conflict)
        .map(|n| n.id.clone())
        .collect();
    let actual = count_subset(graph, &node_ids);
    verify(ProjectedView { name: format!("DependencyGraph_LOD{}", lod), lod, node_ids, counts: actual }, &expected)
}

pub fn project_kanban(graph: &MootGraph) -> Result<ProjectedView, ProjectionError> {
    let expected = source_counts(graph);
    let node_ids: Vec<String> = graph.nodes.keys().cloned().collect();
    let actual = count_subset(graph, &node_ids);
    verify(ProjectedView { name: "Kanban".to_string(), lod: 1, node_ids, counts: actual }, &expected)
}

pub fn project_hold_unknown_conflict(graph: &MootGraph) -> Result<ProjectedView, ProjectionError> {
    let expected = source_counts(graph);
    let node_ids: Vec<String> = graph.nodes.values()
        .filter(|n| n.is_hold || n.is_unknown || n.is_conflict || n.state == CanonicalState::Hold || n.state == CanonicalState::Conflict)
        .map(|n| n.id.clone())
        .collect();
    let actual = count_subset(graph, &node_ids);
    verify(ProjectedView { name: "HoldUnknownConflict".to_string(), lod: 0, node_ids, counts: actual }, &expected)
}

fn count_subset(graph: &MootGraph, ids: &[String]) -> ProjectionCounts {
    let mut hold = 0;
    let mut unknown = 0;
    let mut conflict = 0;
    for id in ids {
        if let Some(n) = graph.nodes.get(id) {
            if n.is_hold || n.state == CanonicalState::Hold { hold += 1; }
            if n.is_unknown { unknown += 1; }
            if n.is_conflict || n.state == CanonicalState::Conflict { conflict += 1; }
        }
    }
    ProjectionCounts { hold, unknown, conflict }
}
