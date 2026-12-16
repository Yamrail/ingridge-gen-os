#!/usr/bin/env python3
"""カラーコーン囲い札 + 版上げゲート + Sieve/公開ゲート テスト。

要件 (2026-12-15 ユーザー):
- 版上げ (0.x x-up) 時に flash 未確定は対応必須。確定するか
  Issue行き＋囲い (カラーコーン) で囲う。囲われていない flash が
  あれば版上げ HOLD。版上げ後は Sieve 必須、公開するなら Sieve で
  見えた所は塞ぐ (done) か囲う (fence) かするまで公開 HOLD。
- 囲いの札に周囲への依存関係を独立で書く (外す時に見落とさない)。
- Moot との二重管理回避: 依存の正本は DAG、札は導出
  スナップショット。札を直接編集して依存を変える経路は作らない。
- 囲いを外す操作は依存照合必須。依存先 (upstream) が未解決なら
  外せない (fail-closed)。
"""
import dataclasses, inspect, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
from board import Board, Node

BASIS = dict(basis_code="KEY_COMPROMISE", assigner="tester",
             evidence_pointer="evidence/receipt-001")


def high_node(nid="h", cvss=8.2, **kw):
    d = dict(severity="high", cvss_estimate=cvss, summary="概要", **BASIS)
    d.update(kw)
    return Node(nid, "件名", **d)


def sample_board(**kw):
    """up(done) -> h(flash High) -> down、h -> down2 の盤面。"""
    b = Board(version="0.5.3", **kw)
    b.add(Node("up", "上流", state="done", severity="none"))
    b.add(high_node("h"), depends_on=["up"])
    b.add(Node("down", "下流", severity="none"), depends_on=["h"])
    b.add(Node("down2", "下流2", severity="none"), depends_on=["down"])
    return b


class TestFenceTag(unittest.TestCase):
    def test_tag_derives_surrounding_dependencies(self):
        b = sample_board()
        tag = b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        # 札に周囲依存が独立で書かれている (直接 + 推移)
        self.assertEqual(tag.upstream, ("up",))
        self.assertEqual(tag.downstream, ("down",))
        self.assertEqual(tag.downstream_transitive, ("down", "down2"))
        self.assertEqual(tag.fenced_at_version, "0.5.3")
        snap = {x[0]: x for x in tag.neighbor_snapshot}
        self.assertEqual(snap["up"][1:], ("upstream", "done",
                                          "display", "none", ""))
        self.assertEqual(snap["down"][1], "downstream")
        self.assertTrue(b.is_fenced("h"))
        self.assertEqual(tag.to_dict()["derived_from"], "dag")

    def test_fence_requires_reason_vocab_and_issue_pointer(self):
        b = sample_board()
        with self.assertRaises(ValueError):
            b.fence("h", "WHATEVER", "issue/1")     # 未知の理由コード
        with self.assertRaises(ValueError):
            b.fence("h", "FLASH_UNCONFIRMED", "")   # Issue指し先なし
        with self.assertRaises(ValueError):
            b.fence("h", "FLASH_UNCONFIRMED", "  ")
        with self.assertRaises(ValueError):
            b.fence("nope", "KNOWN_HOLE", "issue/1")
        self.assertFalse(b.is_fenced("h"))
        b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        with self.assertRaises(ValueError):
            b.fence("h", "KNOWN_HOLE", "issue/2")   # 二重囲い

    def test_tag_is_frozen_and_fence_takes_no_dependencies(self):
        b = sample_board()
        tag = b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        # 札を直接編集して依存を変える経路は無い (二重管理回避)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            tag.upstream = ()
        with self.assertRaises(dataclasses.FrozenInstanceError):
            tag.issue_pointer = "issue/other"
        self.assertNotIn("dependencies",
                         inspect.signature(Board.fence).parameters)
        with self.assertRaises(TypeError):
            b.fence("down", "KNOWN_HOLE", "issue/2",
                    dependencies=["up"])

    def test_dag_change_after_fence_shows_drift_tag_unchanged(self):
        b = sample_board()
        tag = b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        # 依存を変えるのは DAG 側だけ。札は書き換わらない
        b.add(Node("late", "後から増えた下流"), depends_on=["h"])
        b.add(Node("up2", "後から増えた上流", state="done"))
        b.add_dependency("up2", "h")
        self.assertEqual(tag.downstream, ("down",))
        view = b.fence_view("h")
        self.assertEqual(view["drift"]["downstream_added"], ["late"])
        self.assertEqual(view["drift"]["upstream_added"], ["up2"])
        self.assertEqual(view["current_dependencies"]["upstream"],
                         ["up", "up2"])

    def test_add_dependency_guards(self):
        b = sample_board()
        with self.assertRaises(ValueError):
            b.add_dependency("down", "up")      # 循環
        with self.assertRaises(ValueError):
            b.add_dependency("h", "h")          # 自己依存
        with self.assertRaises(ValueError):
            b.add_dependency("up", "h")         # 重複
        with self.assertRaises(ValueError):
            b.add_dependency("ghost", "h")      # 盤面に無い
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名"), depends_on=["x"])

    def test_missing_upstream_is_written_on_tag_and_blocks(self):
        b = Board(version="0.5.3")
        b.add(high_node("h"), depends_on=["ghost"])  # 前方参照
        tag = b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        self.assertEqual(tag.upstream, ("ghost",))
        snap = {x[0]: x for x in tag.neighbor_snapshot}
        self.assertEqual(snap["ghost"][2], "missing")
        view = b.fence_view("h")
        self.assertEqual(view["upstream_unresolved"], ["ghost"])
        self.assertIn("UPSTREAM_UNRESOLVED", view["unfence_blockers"])
        # 前方参照があっても盤面の面は落ちない
        self.assertIn("カラーコーン囲い 1件", b.render_severity_text())
        self.assertIn("カラーコーン囲い 1件", b.render_html())
        b.render_text()


class TestUnfence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "fence.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def ledger_records(self):
        if not os.path.exists(self.ledger):
            return []
        with open(self.ledger, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]

    def fenced_confirmed(self):
        """囲ってから確定した盤面 (解除手続きの前提が揃った状態)。"""
        b = sample_board(fence_ledger_path=self.ledger)
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        b.confirm_estimate("h", pointer="evidence/checked-1", actor="human")
        return b

    def test_unfence_blocked_while_flash_unconfirmed(self):
        b = sample_board(fence_ledger_path=self.ledger)
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        with self.assertRaises(ValueError) as cm:
            b.unfence("h", ["up", "down"], reason_code="CONFIRMED",
                      resolution_pointer="evidence/fix-1", actor="human")
        self.assertIn("FLASH_UNCONFIRMED", str(cm.exception))
        self.assertTrue(b.is_fenced("h"))

    def test_unfence_requires_exact_checked_dependencies(self):
        b = self.fenced_confirmed()
        # 下流を見落とした照合リストでは外せない (うっかり対策)
        for checked in (["up"], ["down"], [], None, "up",
                        ["up", "down", "down2"]):
            with self.assertRaises(ValueError, msg=str(checked)):
                b.unfence("h", checked, reason_code="CONFIRMED",
                          resolution_pointer="evidence/fix-1", actor="human")
            self.assertTrue(b.is_fenced("h"))

    def test_unfence_blocked_by_unresolved_upstream(self):
        b = Board(version="0.5.3", fence_ledger_path=self.ledger)
        b.add(Node("up", "上流", state="in_progress"))
        b.add(high_node("h", estimate_grade="confirmed"),
              depends_on=["up"])
        b.fence("h", "KNOWN_HOLE", "issue/7")
        with self.assertRaises(ValueError) as cm:
            b.unfence("h", ["up"], reason_code="RESOLVED",
                      resolution_pointer="evidence/fix-1", actor="human")
        self.assertIn("UPSTREAM_UNRESOLVED", str(cm.exception))
        self.assertTrue(b.is_fenced("h"))

    def test_unfence_requires_reason_pointer_and_ledger(self):
        b = self.fenced_confirmed()
        for kw in (dict(resolution_pointer="evidence/fix-1", actor="human"),
                   dict(reason_code="CONFIRMED", actor="human"),
                   dict(reason_code="CONFIRMED",
                        resolution_pointer="issue/42", actor="human")):
            with self.assertRaises(ValueError, msg=str(kw)):
                b.unfence("h", ["up", "down"], **kw)
            self.assertTrue(b.is_fenced("h"))
        # 台帳未設定では跡が残らない解除は拒否
        b2 = sample_board()
        b2.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        b2.confirm_estimate("h", pointer="evidence/checked-1", actor="human")
        with self.assertRaises(ValueError) as cm:
            b2.unfence("h", ["up", "down"], reason_code="CONFIRMED",
                       resolution_pointer="evidence/fix-1", actor="human")
        self.assertIn("FENCE_LEDGER_UNSET", str(cm.exception))

    def test_unfence_success_records_dependencies(self):
        b = self.fenced_confirmed()
        rec = b.unfence("h", ["down", "up"], reason_code="CONFIRMED",
                        resolution_pointer="evidence/fix-1",
                        actor="human")
        self.assertFalse(b.is_fenced("h"))
        self.assertEqual(rec["event"], "unfence")
        self.assertEqual(rec["checked_dependencies"], ["down", "up"])
        self.assertEqual(rec["issue_pointer"], "issue/42")
        # 下流の未解決は信号として記録に残るが解除は塞がない
        self.assertEqual(rec["downstream_unresolved"], ["down"])
        events = [r["event"] for r in self.ledger_records()]
        self.assertEqual(events, ["fence", "unfence"])

    def test_unfence_after_drift_needs_current_dependencies(self):
        b = self.fenced_confirmed()
        b.add(Node("late", "後から増えた下流"), depends_on=["h"])
        # 囲った時点の依存リストの記憶では通らない
        with self.assertRaises(ValueError) as cm:
            b.unfence("h", ["up", "down"], reason_code="CONFIRMED",
                      resolution_pointer="evidence/fix-1", actor="human")
        self.assertIn("missing=['late']", str(cm.exception))
        rec = b.unfence("h", ["up", "down", "late"],
                        reason_code="CONFIRMED",
                        resolution_pointer="evidence/fix-1", actor="human")
        self.assertEqual(rec["drift"]["downstream_added"], ["late"])

    def test_fence_ledger_write_failure_leaves_unfenced(self):
        bad = os.path.join(self.tmp.name, "no-dir", "fence.jsonl")
        b = sample_board(fence_ledger_path=bad)
        with self.assertRaises(OSError):
            b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        self.assertFalse(b.is_fenced("h"))


class TestVersionBumpGate(unittest.TestCase):
    def test_flash_unfenced_holds_bump(self):
        b = sample_board()
        gate = b.version_bump_gate("0.6.0")
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertTrue(gate["gate_applies"])
        self.assertEqual(gate["flash_unfenced"], ["h"])
        with self.assertRaises(ValueError):
            b.bump_version("0.6.0", actor="human")
        self.assertEqual(b.version, "0.5.3")  # 版は変わらない

    def test_fenced_flash_passes_bump_then_sieve_required(self):
        b = sample_board()
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        signal = b.bump_version("0.6.0", actor="human")
        self.assertEqual(signal["verdict"], "PASS")
        self.assertEqual(signal["flash_fenced"], ["h"])
        self.assertEqual(b.version, "0.6.0")
        self.assertTrue(b.sieve_required)
        # 版上げ後は Sieve 前に公開できない
        self.assertEqual(b.publish_gate()["verdict"], "HOLD")

    def test_confirmed_flash_passes_without_fence(self):
        b = sample_board()
        b.confirm_estimate("h", pointer="evidence/checked-1", actor="human")
        self.assertEqual(b.version_bump_gate("0.6")["verdict"], "PASS")

    def test_medium_flash_below_gate_scope_but_signaled(self):
        # Medium以下の flash は囲い必須にしない (囲いの量産防止)。
        # ただし信号には残す (隠さない)。線引きは要人間判断。
        b = Board(version="0.5.3")
        b.add(Node("med", "Medium速報", severity="medium",
                   cvss_estimate=5.5))
        b.add(Node("none0", "None概算", severity="none",
                   cvss_estimate=0.0))
        gate = b.version_bump_gate("0.6.0")
        self.assertEqual(gate["verdict"], "PASS")
        self.assertEqual(gate["flash_unconfirmed"], [])
        self.assertEqual(gate["flash_below_gate_scope"],
                         ["med", "none0"])

    def test_patch_bump_not_gated_but_flash_still_signaled(self):
        b = sample_board()
        gate = b.version_bump_gate("0.5.4")
        self.assertFalse(gate["gate_applies"])
        self.assertEqual(gate["verdict"], "PASS")
        self.assertEqual(gate["flash_unfenced"], ["h"])  # 隠さない

    def test_invalid_and_non_bump_versions_refused(self):
        b = sample_board()
        for v in ("0.5.3", "0.5.2", "0.4.9"):
            self.assertEqual(b.version_bump_gate(v)["verdict"], "HOLD",
                             msg=v)
        for v in ("", "0.x", "1", "0.5.3.1", "a.b.c"):
            with self.assertRaises(ValueError, msg=v):
                b.version_bump_gate(v)
        with self.assertRaises(ValueError):
            Board(version="bogus")

    def test_unset_version_cannot_bump(self):
        b = Board()
        b.add(Node("x", "件名"))
        gate = b.version_bump_gate("0.1.0")
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertIn("VERSION_UNSET", gate["blockers"][0])
        with self.assertRaises(ValueError):
            b.bump_version("0.1.0")

    def test_bumps_do_not_stack_without_sieve(self):
        b = sample_board()
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        b.bump_version("0.6.0", actor="human")
        gate = b.version_bump_gate("0.7.0")
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertIn("SIEVE_PENDING_FROM_PREVIOUS_BUMP",
                      gate["blockers"][0])
        b.record_sieve_run(pointer="evidence/sieve-060", actor="human")
        self.assertEqual(b.version_bump_gate("0.7.0")["verdict"],
                         "PASS")


class TestSievePublishGate(unittest.TestCase):
    def bumped_board(self):
        b = sample_board()
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        b.bump_version("0.6.0", actor="human")
        return b

    def test_publish_holds_until_sieve_at_current_version(self):
        b = self.bumped_board()
        gate = b.publish_gate()
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertTrue(any("SIEVE_NOT_RUN" in x
                            for x in gate["blockers"]))
        b.record_sieve_run(pointer="evidence/sieve-060", actor="human")
        gate = b.publish_gate()
        # 囲われた flash は信号に残したまま公開 PASS
        self.assertEqual(gate["verdict"], "PASS")
        self.assertEqual(gate["flash_fenced"], ["h"])

    def test_sieve_findings_must_be_plugged_or_fenced(self):
        b = self.bumped_board()
        b.add(Node("hole", "Sieveで見えた穴", severity="low"))
        with self.assertRaises(ValueError):
            b.record_sieve_run(finding_ids=["hole"], actor="human")
        with self.assertRaises(ValueError):
            b.record_sieve_run(finding_ids=["ghost"],
                               pointer="evidence/sieve-060", actor="human")
        b.record_sieve_run(finding_ids=["hole"],
                           pointer="evidence/sieve-060", actor="human")
        gate = b.publish_gate()
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertEqual(gate["sieve_findings_unhandled"], ["hole"])
        # カラーコーンで囲えば公開できる (見える状態で)
        b.fence("hole", "SIEVE_FINDING", "issue/99")
        self.assertEqual(b.publish_gate()["verdict"], "PASS")

    def test_sieve_finding_done_is_plugged(self):
        b = self.bumped_board()
        b.add(Node("hole", "塞いだ穴", state="done", severity="low"))
        b.record_sieve_run(finding_ids=["hole"],
                           pointer="evidence/sieve-060", actor="human")
        self.assertEqual(b.publish_gate()["verdict"], "PASS")

    def test_publish_holds_on_unfenced_flash(self):
        b = sample_board()
        b.record_sieve_run(pointer="evidence/sieve-053", actor="human")
        gate = b.publish_gate()
        self.assertEqual(gate["verdict"], "HOLD")
        self.assertEqual(gate["flash_unfenced"], ["h"])


class TestFenceDisplay(unittest.TestCase):
    def test_fence_box_always_present_even_zero(self):
        b = Board(version="0.5.3")
        b.add(Node("x", "件名"))
        self.assertIn("[カラーコーン囲い 0件]",
                      b.render_severity_text())
        self.assertIn("カラーコーン囲い 0件", b.render_html())
        self.assertEqual(b.severity_view()["fence_count"], 0)

    def test_medium_fence_listed_individually(self):
        # Medium以下は件数のみだが、囲いは集約に沈めない
        b = Board(version="0.5.3")
        b.add(Node("med", "Mediumの穴", severity="medium",
                   cvss_estimate=5.0))
        b.fence("med", "KNOWN_HOLE", "issue/5")
        text = b.render_severity_text()
        self.assertIn("[カラーコーン囲い 1件]", text)
        self.assertIn("[med] 理由=KNOWN_HOLE Issue=issue/5", text)
        html = b.render_html()
        self.assertIn("カラーコーン囲い 1件", html)
        self.assertIn("issue/5", html)
        view = b.severity_view()
        self.assertEqual(view["fences"][0]["node_id"], "med")

    def test_high_fenced_marked_in_summary(self):
        b = sample_board()
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        view = b.severity_view()
        self.assertTrue(view["high_summary"][0]["fenced"])
        self.assertEqual(view["high_summary"][0]["fence_issue_pointer"],
                         "issue/42")
        self.assertIn("[囲い]", b.render_html())
        d = b.to_dict()
        self.assertEqual(d["version"], "0.5.3")
        self.assertEqual(d["fences"][0]["upstream"], ["up"])
        self.assertEqual(d["publish_gate"]["verdict"], "HOLD")


if __name__ == "__main__":
    unittest.main(verbosity=2)
