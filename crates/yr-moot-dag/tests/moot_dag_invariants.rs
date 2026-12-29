use yr_moot_dag::closure_gate::{
    evaluate_closure, promote_external_hit, ClosureError, HumanApprovalReceipt, RagSearchHit,
    ReceiptScope, ReceiptStatus,
};
use yr_moot_dag::fence_guard::{BranchStatus, FenceError, FenceTag};
use yr_moot_dag::moot_graph::{CanonicalState, EdgeKind, GraphError, LegacyV0State, MootEdge, MootGraph, MootNode};
use yr_moot_dag::projection::{project_dependency_graph, project_hold_unknown_conflict, project_kanban};

#[test]
fn t01_cycle_fail_closed() {
    let mut g = MootGraph::new();
    g.add_node(MootNode::minimal("A", "Node A", CanonicalState::Active)).unwrap();
    g.add_node(MootNode::minimal("B", "Node B", CanonicalState::Active)).unwrap();
    g.add_edge(MootEdge { from: "A".into(), to: "B".into(), kind: EdgeKind::HardDependency, revision_pin: None }).unwrap();
    let res = g.add_edge(MootEdge { from: "B".into(), to: "A".into(), kind: EdgeKind::HardDependency, revision_pin: None });
    assert!(matches!(res, Err(GraphError::HardDependencyCycle(_))));
    assert!(!g.has_hard_dependency_cycle());
    // Legacy v0 non-destructive mapping sanity check
    assert_eq!(LegacyV0State::Unknown.to_canonical(), CanonicalState::Hold);
}

#[test]
fn t02_local_hold_isolation() {
    let mut g = MootGraph::new();
    g.add_node(MootNode::minimal("H", "Held", CanonicalState::Hold)).unwrap();
    g.add_node(MootNode::minimal("D", "Downstream", CanonicalState::Active)).unwrap();
    g.add_node(MootNode::minimal("P", "Parallel", CanonicalState::Active)).unwrap();
    g.add_edge(MootEdge { from: "H".into(), to: "D".into(), kind: EdgeKind::HardDependency, revision_pin: None }).unwrap();
    let fence = FenceTag::build(&g, "H");
    assert_eq!(fence.evaluate_node(&g, "H"), BranchStatus::StoppedLocalHold);
    assert_eq!(fence.evaluate_node(&g, "D"), BranchStatus::StoppedLocalHold);
    assert_eq!(fence.evaluate_node(&g, "P"), BranchStatus::AllowedParallel);
}

#[test]
fn t03_current_route_non_escalation() {
    let mut g = MootGraph::new();
    g.add_node(MootNode::minimal("H", "Held", CanonicalState::Hold)).unwrap();
    g.add_node(MootNode::minimal("R", "CurrentRouteTarget", CanonicalState::Active)).unwrap();
    g.add_edge(MootEdge { from: "H".into(), to: "R".into(), kind: EdgeKind::CurrentRouteOnly, revision_pin: None }).unwrap();
    let fence = FenceTag::build(&g, "H");
    assert_eq!(fence.evaluate_node(&g, "R"), BranchStatus::AllowedParallel);
}

#[test]
fn t04_fence_drift_block() {
    let mut g = MootGraph::new();
    g.add_node(MootNode::minimal("H", "Held", CanonicalState::Hold)).unwrap();
    g.add_node(MootNode::minimal("X", "Extra", CanonicalState::Active)).unwrap();
    let fence = FenceTag::build(&g, "H");
    assert!(fence.try_unfence(&g).is_ok());
    // Adding a new dependency must block unfence
    g.add_edge(MootEdge { from: "H".into(), to: "X".into(), kind: EdgeKind::HardDependency, revision_pin: None }).unwrap();
    assert_eq!(fence.try_unfence(&g), Err(FenceError::DependencyDriftDetected));
}

#[test]
fn t05_projection_preserves_hold() {
    let mut g = MootGraph::new();
    let mut h = MootNode::minimal("H", "Hold", CanonicalState::Hold);
    h.lod_level = 3;
    let mut u = MootNode::minimal("U", "Unknown", CanonicalState::Observed);
    u.is_unknown = true;
    u.lod_level = 3;
    let mut c = MootNode::minimal("C", "Conflict", CanonicalState::Conflict);
    c.lod_level = 2;
    g.add_node(h).unwrap();
    g.add_node(u).unwrap();
    g.add_node(c).unwrap();
    g.add_node(MootNode::minimal("A", "Active", CanonicalState::Active)).unwrap();

    for lod in 0..=3 {
        let v = project_dependency_graph(&g, lod).unwrap();
        assert_eq!(v.counts.hold, 1);
        assert_eq!(v.counts.unknown, 1);
        assert_eq!(v.counts.conflict, 1);
    }
    let kb = project_kanban(&g).unwrap();
    assert_eq!(kb.counts.hold, 1);
    let huc = project_hold_unknown_conflict(&g).unwrap();
    assert_eq!(huc.counts.unknown, 1);
    assert_eq!(huc.counts.conflict, 1);
}

#[test]
fn t06_closure_requires_human_gate() {
    let hit = RagSearchHit {
        source_label: "SPANNERCG_RAG_HIT".into(),
        snippet_sha256: "a".repeat(64),
    };
    assert_eq!(promote_external_hit(&hit), Err(ClosureError::ExternalHitNotAuthority));
    assert_eq!(evaluate_closure("M1", true, std::slice::from_ref(&hit), None), Err(ClosureError::ToolSuccessInsufficient));

    let visual_only = HumanApprovalReceipt {
        receipt_id: "r1".into(),
        target_node_id: "M1".into(),
        accepted_commit_sha: "dd63f0578792147e3190fb50ed3a915197745005".into(),
        scope: ReceiptScope::VisualOnly,
        status: ReceiptStatus::Accepted,
        approver_role: "HUMAN_ONLY".into(),
        receipt_sha256: "b".repeat(64),
    };
    assert_eq!(evaluate_closure("M1", true, std::slice::from_ref(&hit), Some(&visual_only)), Err(ClosureError::InvalidReceiptScope));

    let valid = HumanApprovalReceipt {
        scope: ReceiptScope::FullRelease,
        ..visual_only
    };
    assert!(evaluate_closure("M1", true, &[hit], Some(&valid)).is_ok());
}
