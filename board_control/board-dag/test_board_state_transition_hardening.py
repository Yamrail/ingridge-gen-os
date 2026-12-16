#!/usr/bin/env python3
"""R003 State-Transition Falsification Hardening Tests (ST01-ST15 + Fuzzer).

Covers all 15 state-transition / integrity holes demonstrated against R002:
ST01..ST15, exact 13-dim whitelist enumeration (1,658,880 / 44), and a
deterministic 2,000-step randomized state-transition sequence fuzzer.
"""
import dataclasses
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from board import (
    Board,
    Node,
    StopLedger,
    unfence_whitelist_state_space,
    _unfence_admits,
    UNFENCE_STATE_SPACE,
)

BASIS = dict(
    basis_code="KEY_COMPROMISE",
    assigner="tester",
    evidence_pointer="ev/init-001",
)


def crit_node(nid="c1", cvss=9.5, grade="confirmed", **kw):
    d = dict(
        severity="critical",
        cvss_estimate=cvss,
        estimate_grade=grade,
        summary="Critical summary",
        detail="Critical detail",
        **BASIS,
    )
    d.update(kw)
    return Node(nid, f"Critical {nid}", **d)


def high_node(nid="h1", cvss=8.2, grade="flash", **kw):
    d = dict(
        severity="high",
        cvss_estimate=cvss,
        estimate_grade=grade,
        summary="High summary",
        **BASIS,
    )
    d.update(kw)
    return Node(nid, f"High {nid}", **d)


class TestStateTransitionHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sev_ledger = os.path.join(self.tmp.name, "severity.jsonl")
        self.fence_ledger = os.path.join(self.tmp.name, "fence.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def make_board(self, version="0.5.3"):
        return Board(
            version=version,
            severity_ledger_path=self.sev_ledger,
            fence_ledger_path=self.fence_ledger,
        )

    # ---- ST01: Sieve finding overwrite laundering ----
    def test_st01_sieve_findings_accumulate_not_overwritten(self):
        b = self.make_board("0.5.3")
        b.add(Node("vuln_a", "Vuln A", severity="low"))
        b.record_sieve_run(finding_ids=["vuln_a"], pointer="sieve#1", actor="auditor")
        self.assertEqual(b.publish_gate()["verdict"], "HOLD")
        # Empty second sieve run must NOT wipe open finding vuln_a
        b.record_sieve_run(finding_ids=[], pointer="sieve#2", actor="auditor")
        self.assertIn("vuln_a", b.sieve_findings)
        self.assertEqual(b.publish_gate()["verdict"], "HOLD")
        self.assertIn("vuln_a", b.publish_gate()["sieve_findings_unhandled"])

    def test_st01_dismiss_sieve_finding_requires_full_procedure(self):
        b = self.make_board("0.5.3")
        b.add(Node("vuln_a", "Vuln A", severity="low"))
        b.record_sieve_run(finding_ids=["vuln_a"], pointer="sieve#1", actor="auditor")
        with self.assertRaises(ValueError):
            b.dismiss_sieve_finding("vuln_a", reason_code="", pointer="p#1", actor="auditor")
        with self.assertRaises(ValueError):
            b.dismiss_sieve_finding("vuln_a", reason_code="FALSE_POSITIVE", pointer="", actor="auditor")
        with self.assertRaises(ValueError):
            b.dismiss_sieve_finding("vuln_a", reason_code="FALSE_POSITIVE", pointer="p#1", actor="")
        rec = b.dismiss_sieve_finding(
            "vuln_a", reason_code="FALSE_POSITIVE", pointer="dismiss#1", actor="auditor"
        )
        self.assertEqual(rec["event"], "sieve_finding_dismissed")
        self.assertNotIn("vuln_a", b.sieve_findings)
        self.assertEqual(b.publish_gate()["verdict"], "PASS")

    # ---- ST02: Version bump wipes unhandled sieve findings ----
    def test_st02_version_bump_holds_on_unhandled_and_preserves_fenced_findings(self):
        b = self.make_board("0.5.3")
        b.add(Node("hole", "Hole", severity="low"))
        b.record_sieve_run(finding_ids=["hole"], pointer="sieve#053", actor="auditor")
        gate = b.version_bump_gate("0.6.0")
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertTrue(any("SIEVE_FINDINGS_UNHANDLED" in x for x in gate["blockers"]))
        with self.assertRaises(ValueError):
            b.bump_version("0.6.0", actor="release_mgr")
        # Fence it so bump is allowed, then verify finding persists across bump
        b.fence("hole", "SIEVE_FINDING", "issue/hole-1", actor="auditor")
        b.bump_version("0.6.0", actor="release_mgr")
        self.assertIn("hole", b.sieve_findings)
        self.assertEqual(b.sieve_finding_versions["hole"], "0.5.3")

    # ---- ST03: Fence reason laundering combo ----
    def test_st03_combo_attack_blocked_at_every_step(self):
        b = self.make_board("0.5.3")
        b.add(crit_node("hole1", cvss=9.5, grade="confirmed"))
        b.record_sieve_run(finding_ids=["hole1"], pointer="sieve#1", actor="auditor")
        # Step 1: cannot fence a confirmed sieve finding as FLASH_UNCONFIRMED or KNOWN_HOLE
        with self.assertRaises(ValueError):
            b.fence("hole1", "FLASH_UNCONFIRMED", "issue#1", actor="attacker")
        with self.assertRaises(ValueError):
            b.fence("hole1", "KNOWN_HOLE", "issue#1-kh", actor="attacker")
        # Even a flash-grade active sieve finding cannot be fenced as FLASH_UNCONFIRMED
        b.add(high_node("hole_flash", grade="flash"))
        b.record_sieve_run(finding_ids=["hole_flash"], pointer="sieve#1b", actor="auditor")
        with self.assertRaises(ValueError):
            b.fence("hole_flash", "FLASH_UNCONFIRMED", "issue#hf", actor="attacker")
        # Must fence as SIEVE_FINDING
        b.fence("hole1", "SIEVE_FINDING", "issue#1", actor="auditor")
        b.fence("hole_flash", "SIEVE_FINDING", "issue#hf-ok", actor="auditor")
        # Step 2: bump does NOT wipe sieve_findings
        b.bump_version("0.6.0", actor="release_mgr")
        self.assertIn("hole1", b.sieve_findings)
        # Step 3: cannot unfence while not done or with CONFIRMED reason or empty actor
        with self.assertRaises(ValueError):
            b.unfence(
                "hole1", [], reason_code="CONFIRMED",
                resolution_pointer="res#fake", actor=""
            )
        with self.assertRaises(ValueError):
            b.unfence(
                "hole1", [], reason_code="RESOLVED",
                resolution_pointer="res#fake", actor="auditor"
            )
        self.assertTrue(b.is_fenced("hole1"))

    def test_st03_sieve_finding_escalates_existing_flash_fence(self):
        b = self.make_board("0.5.3")
        b.add(high_node("h1"))
        b.fence("h1", "FLASH_UNCONFIRMED", "issue/h1", actor="auditor")
        b.confirm_estimate("h1", pointer="ev/confirm-h1", actor="auditor")
        b.record_sieve_run(finding_ids=["h1"], pointer="sieve#1", actor="auditor")
        self.assertEqual(b.fence_tag("h1").reason_code, "SIEVE_FINDING")
        # CONFIRMED reason is no longer valid for SIEVE_FINDING; must be done + RESOLVED/PLUGGED
        j = b.judge_unfence("h1", [], reason_code="CONFIRMED",
                            resolution_pointer="res#1", actor="auditor")
        self.assertEqual(j["verdict"], "HOLD")
        self.assertTrue(any("NODE_NOT_DONE" in x for x in j["substantive_blockers"]))
        self.assertTrue(any("UNKNOWN_UNFENCE_REASON" in x for x in j["procedural_blockers"]))

    # ---- ST04: Patch bump bypasses sieve_required ----
    def test_st04_patch_bump_blocked_while_sieve_pending(self):
        b = self.make_board("0.5.3")
        b.add(Node("ok", "OK", severity="none", state="done"))
        b.bump_version("0.6.0", actor="release_mgr")
        self.assertTrue(b.sieve_required)
        gate = b.version_bump_gate("0.6.1")
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertTrue(any("SIEVE_PENDING_FROM_PREVIOUS_BUMP" in x for x in gate["blockers"]))
        with self.assertRaises(ValueError):
            b.bump_version("0.6.1", actor="release_mgr")

    # ---- ST05: Flash unfence bypass via downgrade to none ----
    def test_st05_flash_fence_cannot_escape_via_cvss_removal(self):
        b = self.make_board("0.5.3")
        b.add(crit_node("c1", cvss=9.5, grade="flash"))
        b.fence("c1", "FLASH_UNCONFIRMED", "issue/c1", actor="auditor")
        b.change_severity(
            "c1", "medium", cvss_estimate=None,
            reason_code="REASSESSED", pointer="ev/drop-cvss", actor="auditor"
        )
        self.assertEqual(b.nodes["c1"].estimate_grade, "")
        j = b.judge_unfence(
            "c1", [], reason_code="CONFIRMED",
            resolution_pointer="res/escape", actor="auditor"
        )
        self.assertEqual(j["verdict"], "HOLD")
        self.assertTrue(any("FLASH_UNCONFIRMED" in x for x in j["substantive_blockers"]))

    # ---- ST06: Publish/bump gates blind to open Critical, undug, tamper, sieve_pending ----
    def test_st06_publish_gate_blocks_open_critical_and_undug(self):
        b = self.make_board("0.5.3")
        b.add(crit_node("c1", cvss=9.8, grade="confirmed"))
        b.add(Node("u1", "Undug scope", dug=False))
        b.record_sieve_run(finding_ids=[], pointer="sieve#053", actor="auditor")
        gate = b.publish_gate()
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertEqual(gate["critical_unhandled"], ["c1"])
        self.assertEqual(gate["undug_or_unclassified_unfenced"], ["u1"])
        self.assertTrue(any("CRITICAL_UNHANDLED" in x for x in gate["blockers"]))
        self.assertTrue(any("NOT_YET_DUG_OR_UNCLASSIFIED" in x for x in gate["blockers"]))

    def test_st06_tampered_node_blocks_publish_and_bump_gates(self):
        b = self.make_board("0.5.3")
        b.add(crit_node("c1", cvss=9.5, grade="confirmed", state="done"))
        b.record_sieve_run(finding_ids=[], pointer="sieve#053", actor="auditor")
        self.assertEqual(b.publish_gate()["verdict"], "PASS")
        # Inject out-of-band corrupted Node
        b.nodes["c1"] = dataclasses.replace(b.nodes["c1"], cvss_estimate=2.0)
        self.assertEqual(b.publish_gate()["verdict"], "HOLD")
        self.assertTrue(any("BOARD_INVARIANT_VIOLATED" in x for x in b.publish_gate()["blockers"]))
        self.assertEqual(b.version_bump_gate("0.6.0")["verdict"], "HOLD")

    def test_st06_sieve_finding_unfence_blocked_while_sieve_pending(self):
        b = self.make_board("0.5.3")
        b.add(Node("hole", "Hole", severity="low"))
        b.record_sieve_run(finding_ids=["hole"], pointer="sieve#053", actor="auditor")
        b.fence("hole", "SIEVE_FINDING", "issue/hole", actor="auditor")
        b.bump_version("0.6.0", actor="release_mgr")
        b.transition_state("hole", "done", pointer="ev/fix-hole", actor="dev")
        # Sieve not yet re-run at 0.6.0 -> unfence must HOLD
        j = b.judge_unfence(
            "hole", [], reason_code="PLUGGED",
            resolution_pointer="res/hole-1", actor="auditor"
        )
        self.assertEqual(j["verdict"], "HOLD")
        self.assertTrue(any("SIEVE_PENDING_BEFORE_UNFENCE" in x for x in j["substantive_blockers"]))
        # After Sieve re-run at 0.6.0, unfence PASSES
        b.record_sieve_run(finding_ids=[], pointer="sieve#060", actor="auditor")
        self.assertEqual(
            b.judge_unfence(
                "hole", [], reason_code="PLUGGED",
                resolution_pointer="res/hole-1", actor="auditor"
            )["verdict"],
            "PASS",
        )

    # ---- ST07: Frozen Node + transition_state FSM ----
    def test_st07_node_is_frozen_and_transition_state_enforces_fsm(self):
        b = self.make_board("0.5.3")
        b.add(Node("up", "Up", severity="low"))
        b.add(Node("dn", "Down", severity="low"), depends_on=["up"])
        b.add(Node("undug", "Undug", dug=False))
        # Direct mutation fails
        with self.assertRaises(dataclasses.FrozenInstanceError):
            b.nodes["up"].state = "done"
        # Cannot add dug=False + done
        with self.assertRaises(ValueError):
            b.add(Node("bad_undug", "Bad", dug=False, state="done"))
        # Cannot transition undug to done
        with self.assertRaises(ValueError):
            b.transition_state("undug", "done", pointer="p#1", actor="dev")
        # Cannot transition dn to done while upstream 'up' is not done
        with self.assertRaises(ValueError):
            b.transition_state("dn", "done", pointer="p#2", actor="dev")
        # Transition up -> done requires pointer & actor
        with self.assertRaises(ValueError):
            b.transition_state("up", "done", pointer="", actor="dev")
        with self.assertRaises(ValueError):
            b.transition_state("up", "done", pointer="p#up", actor="")
        b.transition_state("up", "done", pointer="p#up", actor="dev")
        b.transition_state("dn", "done", pointer="p#dn", actor="dev")
        # Reopen done -> in_progress requires reason_code, fresh pointer, actor
        with self.assertRaises(ValueError):
            b.transition_state("dn", "in_progress", pointer="p#reopen", actor="dev")
        rec = b.transition_state(
            "dn", "in_progress",
            reason_code="REGRESSION", pointer="p#reopen", actor="dev"
        )
        self.assertEqual(rec["event"], "state_transition")
        self.assertEqual(rec["from_state"], "done")
        self.assertEqual(rec["to_state"], "in_progress")
        self.assertEqual(b.nodes["dn"].state, "in_progress")

    # ---- ST08: frontier / fence_view / approve consistency ----
    def test_st08_frontier_fence_view_and_approve_consistent(self):
        b = self.make_board("0.5.3")
        b.add(Node("up", "Up", severity="low", state="done"))
        b.add(Node("mid", "Mid", severity="low"), depends_on=["up"])
        b.add(Node("undug", "Undug", dug=False))
        b.add(crit_node("c_flash", cvss=9.2, grade="flash", grade_kind=None)
              if False else Node(
                  "c_flash", "Flash Crit", kind="undecided", state="undecided",
                  grade="display", severity="critical", cvss_estimate=9.2,
                  estimate_grade="flash", summary="s", detail="d", **BASIS
              ))
        b.fence("up", "KNOWN_HOLE", "issue/up", actor="auditor")
        # mid has fenced upstream 'up' -> must NOT appear in frontier
        self.assertNotIn("mid", [n.id for n in b.frontier()])
        b.fence("mid", "KNOWN_HOLE", "issue/mid", actor="auditor")
        fv = b.fence_view("mid")
        # fence_view and judge_unfence must agree on upstream_unresolved
        self.assertEqual(fv["upstream_unresolved"], ["up"])
        self.assertIn("UPSTREAM_UNRESOLVED", fv["unfence_blockers"])
        # approve() unknown id -> ValueError
        with self.assertRaises(ValueError):
            b.approve(["nonexistent"])
        # approve() blocks fenced, undug, and unconfirmed flash Critical
        app = b.approve(["up", "undug", "c_flash"])
        self.assertEqual(app["no_stamp"], [])
        self.assertEqual(sorted(app["blocked_from_approval"]), ["c_flash", "undug", "up"])

    # ---- ST09: Board.add cycle, duplicate, and str depends_on ----
    def test_st09_add_rejects_str_depends_dup_and_forward_cycle(self):
        b = self.make_board("0.5.3")
        with self.assertRaises(ValueError):
            b.add(Node("x", "X", severity="low"), depends_on="abc")
        b.add(Node("a", "A", severity="low"), depends_on=["b", "b"])
        # Deduplicated to 1 edge
        self.assertEqual(len(b.edges), 1)
        # Forward-reference cycle b -> a must be rejected with rollback
        with self.assertRaises(ValueError):
            b.add(Node("b", "B", severity="low"), depends_on=["a"])
        self.assertNotIn("b", b.nodes)
        self.assertEqual(len(b.edges), 1)

    # ---- ST10: Anonymous actor & pointer replay ----
    def test_st10_anonymous_actor_and_pointer_replay_blocked(self):
        b = self.make_board("0.5.3")
        b.add(high_node("h1"))
        # Confirm with duplicate evidence_pointer fails
        with self.assertRaises(ValueError):
            b.confirm_estimate("h1", pointer="ev/init-001", actor="auditor")
        # Confirm with empty actor fails
        with self.assertRaises(ValueError):
            b.confirm_estimate("h1", pointer="ev/conf-1", actor="")
        b.confirm_estimate("h1", pointer="ev/conf-1", actor="auditor")
        # node.evidence_pointer updated to new pointer
        self.assertEqual(b.nodes["h1"].evidence_pointer, "ev/conf-1")
        # Fence and try to reuse ev/conf-1 as resolution_pointer
        b.fence("h1", "KNOWN_HOLE", "issue/h1", actor="auditor")
        b.transition_state("h1", "done", pointer="ev/done-h1", actor="dev")
        with self.assertRaises(ValueError):
            b.unfence("h1", [], reason_code="RESOLVED",
                      resolution_pointer="ev/conf-1", actor="auditor")
        with self.assertRaises(ValueError):
            b.unfence("h1", [], reason_code="RESOLVED",
                      resolution_pointer="ev/res-1", actor="")
        b.unfence("h1", [], reason_code="RESOLVED",
                  resolution_pointer="ev/res-1", actor="auditor")
        # Re-fence cannot reuse old issue/h1 or ev/res-1
        with self.assertRaises(ValueError):
            b.fence("h1", "KNOWN_HOLE", "issue/h1", actor="auditor")

    # ---- ST11: Sieve and version normalization ----
    def test_st11_version_normalization_and_sieve_guards(self):
        b_norm = Board(version="v0.5")
        self.assertEqual(b_norm.version, "0.5.0")
        b_unset = Board()
        with self.assertRaises(ValueError):
            b_unset.record_sieve_run(finding_ids=[], pointer="s#1", actor="auditor")
        b_undug = self.make_board("0.5.3")
        b_undug.add(Node("u1", "Undug", dug=False))
        with self.assertRaises(ValueError):
            b_undug.record_sieve_run(finding_ids=["u1"], pointer="s#1", actor="auditor")

    # ---- ST12: Direct confirmed jump via change_severity ----
    def test_st12_direct_confirmed_jump_requires_fresh_pointer_and_actor(self):
        b = self.make_board("0.5.3")
        b.add(Node("m1", "Med", severity="medium"))
        with self.assertRaises(ValueError):
            b.change_severity("m1", "medium", cvss_estimate=5.0,
                              estimate_grade="confirmed", **BASIS)
        rec = b.change_severity(
            "m1", "medium", cvss_estimate=5.0, estimate_grade="confirmed",
            pointer="ev/direct-conf", actor="auditor", **BASIS
        )
        self.assertEqual(rec["event"], "direct_confirmed")
        self.assertEqual(b.nodes["m1"].evidence_pointer, "ev/direct-conf")

    # ---- ST13: assert removal, empty fields, bool, 0.1 CVSS precision ----
    def test_st13_validation_guards_without_assert(self):
        b = self.make_board("0.5.3")
        with self.assertRaises(ValueError):
            b.add(Node("", "Title"))
        with self.assertRaises(ValueError):
            b.add(Node("x", "   "))
        with self.assertRaises(ValueError):
            b.add(Node("x", "Title", kind="invalid_kind"))
        with self.assertRaises(ValueError):
            b.add(high_node("h_ws", summary="   "))
        with self.assertRaises(ValueError):
            b.add(Node("b1", "Bool CVSS", severity="low", cvss_estimate=True))
        with self.assertRaises(ValueError):
            b.add(Node("s1", "Str CVSS", severity="low", cvss_estimate="5.0"))
        with self.assertRaises(ValueError):
            b.add(Node("g1", "Gap CVSS", severity="high", cvss_estimate=8.95,
                       summary="s", **BASIS))
        with self.assertRaises(ValueError):
            b.severity_view(high_summary_limit=True)

    # ---- ST14: UTF-8 & StopLedger handle safety & no in-place sample mutation ----
    def test_st14_stop_ledger_utf8_and_no_handle_leak(self):
        path = os.path.join(self.tmp.name, "stop_utf8.jsonl")
        led = StopLedger(path)
        led.record("n1", 3, "stop", "日本語理由—EM_DASH", "結果—OK")
        agg = led.aggregate()
        self.assertEqual(agg["records"], 1)
        self.assertEqual(agg["stops"], 1)
        # On Windows, if file handle leaked, removing it would raise PermissionError
        os.remove(path)
        self.assertFalse(os.path.exists(path))

    # ---- ST15: Render consistency & initial_severity audit ----
    def test_st15_render_hides_overflowed_high_and_records_initial_severity(self):
        b = self.make_board("0.5.3")
        b.add(high_node("h_top", cvss=8.9, kind="undecided", state="undecided"))
        b.add(high_node("h_drop", cvss=7.1, kind="undecided", state="undecided"))
        b.add(Node("m_low", "Med Undecided", kind="undecided", state="undecided",
                   severity="medium", cvss_estimate=5.0))
        # initial_severity recorded for all 3
        self.assertEqual(
            [r["event"] for r in b.severity_records],
            ["initial_severity", "initial_severity", "initial_severity"],
        )
        html_out = b.render_html(high_summary_limit=1)
        self.assertIn("h_top", html_out)
        self.assertNotIn("h_drop", html_out)
        self.assertNotIn("m_low", html_out)
        txt_out = b.render_text(high_summary_limit=1)
        # In shelf/frontier sections (between "-- 未決棚" and "-- 全ノード"), h_drop and m_low must not be listed
        shelf_part = txt_out.split("-- 未決棚")[1].split("-- 全ノード")[0]
        self.assertIn("h_top", shelf_part)
        self.assertNotIn("h_drop", shelf_part)
        self.assertNotIn("m_low", shelf_part)

    # ---- Whitelist 13-dim exact enumeration ----
    def test_whitelist_13_dimensions_exact(self):
        space = unfence_whitelist_state_space()
        self.assertEqual(len(UNFENCE_STATE_SPACE), 13)
        self.assertEqual(space["total_combinations"], 1658880)
        self.assertEqual(space["admitted_combinations"], 44)
        for st in space["admitted"]:
            self.assertTrue(_unfence_admits(st))
            self.assertEqual(st["actor_status"], "present")
            self.assertIn(st["sieve_status"], ("not_finding", "finding_done_verified"))
            if st["fence_reason"] == "FLASH_UNCONFIRMED":
                self.assertEqual(st["estimate_grade"], "confirmed")

    # ---- Randomized state-transition sequence fuzzer (2,000 steps) ----
    def test_randomized_state_transition_fuzzer_invariants(self):
        rng = random.Random(20261215)
        b = self.make_board("0.5.0")
        node_ids = [f"n{i}" for i in range(12)]
        step_ptr = 0

        def next_ptr(tag):
            nonlocal step_ptr
            step_ptr += 1
            return f"ev/{tag}-{step_ptr}"

        # Seed initial nodes
        for i, nid in enumerate(node_ids):
            if i < 3:
                b.add(crit_node(nid, cvss=9.0 + i * 0.2, grade="flash"))
            elif i < 7:
                b.add(high_node(nid, cvss=7.5 + (i - 3) * 0.3, grade="flash"))
            elif i < 10:
                b.add(Node(nid, f"Med {nid}", severity="medium", cvss_estimate=5.0))
            else:
                b.add(Node(nid, f"Undug {nid}", dug=False))

        ver_minor = 5
        ver_patch = 0

        for _ in range(2000):
            op = rng.choice([
                "add_dep", "transition", "change_sev", "confirm",
                "fence", "unfence", "sieve", "bump", "publish",
            ])
            nid = rng.choice(node_ids)
            try:
                if op == "add_dep":
                    other = rng.choice(node_ids)
                    b.add_dependency(nid, other)
                elif op == "transition":
                    st = rng.choice(["not_started", "in_progress", "done", "stopped"])
                    b.transition_state(
                        nid, st,
                        pointer=next_ptr("tr") if rng.random() > 0.2 else "",
                        reason_code="FUZZ_REASON" if rng.random() > 0.2 else "",
                        actor="fuzz_actor" if rng.random() > 0.2 else "",
                    )
                elif op == "change_sev":
                    sev = rng.choice(["critical", "high", "medium", "low", "none"])
                    cvss = {"critical": 9.3, "high": 8.1, "medium": 5.2, "low": 2.1, "none": 0.0}[sev]
                    b.change_severity(
                        nid, sev, cvss_estimate=cvss, dug=True,
                        summary="fuzz summary",
                        basis_code="OTHER", assigner="fuzz",
                        evidence_pointer=next_ptr("ev"),
                        reason_code="FUZZ_CHG" if rng.random() > 0.3 else "",
                        pointer=next_ptr("ptr") if rng.random() > 0.3 else "",
                        actor="fuzz_actor" if rng.random() > 0.3 else "",
                    )
                elif op == "confirm":
                    b.confirm_estimate(
                        nid, pointer=next_ptr("conf"),
                        actor="fuzz_actor" if rng.random() > 0.2 else "",
                    )
                elif op == "fence":
                    rc = rng.choice(["FLASH_UNCONFIRMED", "SIEVE_FINDING", "KNOWN_HOLE", "OTHER"])
                    b.fence(nid, rc, next_ptr("issue"), actor="fuzz_actor")
                elif op == "unfence":
                    cur = b.surrounding_dependencies(nid)
                    checked = sorted(set(cur["upstream"]) | set(cur["downstream"]))
                    rc = rng.choice(["CONFIRMED", "RESOLVED", "PLUGGED", "SUPERSEDED"])
                    b.unfence(
                        nid, checked, reason_code=rc,
                        resolution_pointer=next_ptr("res"),
                        actor="fuzz_actor" if rng.random() > 0.2 else "",
                    )
                elif op == "sieve":
                    sample_ids = rng.sample(node_ids, k=rng.randint(0, 3))
                    b.record_sieve_run(
                        finding_ids=sample_ids, pointer=next_ptr("sieve"),
                        actor="fuzz_actor",
                    )
                elif op == "bump":
                    if rng.random() < 0.5:
                        ver_minor += 1
                        ver_patch = 0
                    else:
                        ver_patch += 1
                    b.bump_version(f"0.{ver_minor}.{ver_patch}", actor="fuzz_actor")
                elif op == "publish":
                    g = b.publish_gate()
                    if g["verdict"] == "PASS":
                        self.assertEqual(g["sieve_findings_unhandled"], [])
                        self.assertEqual(g["flash_unfenced"], [])
                        self.assertEqual(g["critical_unhandled"], [])
                        self.assertEqual(g["undug_or_unclassified_unfenced"], [])
                        self.assertFalse(b.sieve_required)
            except ValueError:
                pass

            # Invariants MUST hold after every single step
            self.assertEqual(b._board_invariants_errors(), [])
            for n in b.nodes.values():
                if not n.dug:
                    self.assertNotEqual(n.state, "done")
            # Active sieve findings that are not done must never disappear on their own
            for fid in b.sieve_findings:
                self.assertIn(fid, b.nodes)


if __name__ == "__main__":
    unittest.main(verbosity=2)
