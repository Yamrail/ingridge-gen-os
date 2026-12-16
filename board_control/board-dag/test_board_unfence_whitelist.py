#!/usr/bin/env python3
"""版上げ時の札外し判定 (機械的レッドチーム検査) テスト。

要件 (2026-12-15 ユーザー):
- 札を外す時に対処できてるかを機械的に調べる判定
- ホワイトリストの集合として見る: 通っていい状態遷移だけ列挙、
  それ以外は HOLD
- 状態空間を網羅する検査器として囲い解除の全条件を列挙検証
- 対処できてるかの実物照合: 指し先の先、依存先 done、速報確定、
  finding 処理済み等をホワイトリスト遷移として判定
- 版上げ時の札外し一括判定レポート (外せる札/外せない札と理由)
"""
import copy, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
from board import (Board, Node, unfence_whitelist_state_space,
                   _unfence_admits, UNFENCE_STATE_SPACE)

BASIS = dict(basis_code="KEY_COMPROMISE", assigner="tester",
             evidence_pointer="evidence/receipt-001")


def high_node(nid="h", cvss=8.2, **kw):
    d = dict(severity="high", cvss_estimate=cvss, summary="概要", **BASIS)
    d.update(kw)
    return Node(nid, "件名", **d)


class WhitelistBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "fence.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def board(self, **kw):
        kw.setdefault("version", "0.5.3")
        kw.setdefault("fence_ledger_path", self.ledger)
        return Board(**kw)

    def proposal(self, checked, **kw):
        p = dict(checked_dependencies=checked, reason_code="CONFIRMED",
                 resolution_pointer="evidence/fix-1", actor="human")
        p.update(kw)
        return p

    def judge(self, b, nid, checked, **kw):
        return b.judge_unfence(nid, **self.proposal(checked, **kw))


class TestStateSpaceWhitelist(unittest.TestCase):
    def test_state_space_enumerated_and_admission_is_rare(self):
        s = unfence_whitelist_state_space()
        # R003 (ST05/ST06/ST10): 13次元 = 1,658,880 組合せ / 44 許可
        self.assertEqual(s["total_combinations"], 1658880)
        # FLASH_UNCONFIRMED: 状態5×confirmed1×依存2×sieve2 = 20
        # 他3理由×(done1×概算格2×依存2×sieve2 = 8) = 24 -> 合計44
        self.assertEqual(s["admitted_combinations"], 44)
        for a in s["admitted"]:
            self.assertTrue(_unfence_admits(a))
            self.assertNotEqual(a["estimate_grade"], "flash")
            self.assertEqual(a["checked_status"], "exact")
            self.assertEqual(a["actor_status"], "present")
            if a["fence_reason"] == "FLASH_UNCONFIRMED":
                self.assertEqual(a["estimate_grade"], "confirmed")
            else:
                self.assertEqual(a["node_state"], "done")

    def test_unknown_values_never_admitted(self):
        # 未知の値はどの次元でも許可表に無い (新しい状態が増えたら
        # 明示で足すまで外せない)
        base = dict(fence_reason="FLASH_UNCONFIRMED",
                    estimate_grade="confirmed", dug=True,
                    severity_classified=True, node_valid=True,
                    upstream_status="all_done",
                    sieve_status="not_finding", node_state="undecided",
                    checked_status="exact", reason_status="valid",
                    pointer_status="valid", ledger_status="set",
                    actor_status="present")
        self.assertTrue(_unfence_admits(base))
        for dim in UNFENCE_STATE_SPACE:
            mutated = dict(base)
            mutated[dim] = "something_new"
            self.assertFalse(_unfence_admits(mutated), msg=dim)


class TestJudgeSubstantive(WhitelistBase):
    def test_flash_fence_removable_after_confirm(self):
        b = self.board()
        b.add(Node("up", "上流", state="done"))
        b.add(high_node("h"), depends_on=["up"])
        b.add(Node("down", "下流"), depends_on=["h"])
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        j = self.judge(b, "h", ["up", "down"])
        self.assertEqual(j["verdict"], "HOLD")
        self.assertFalse(j["substantive_ready"])
        self.assertTrue(any("FLASH_UNCONFIRMED" in x
                            for x in j["substantive_blockers"]))
        b.confirm_estimate("h", pointer="evidence/checked-1", actor="human")
        j = self.judge(b, "h", ["up", "down"])
        self.assertEqual(j["verdict"], "PASS")
        self.assertTrue(j["removable"])
        self.assertEqual(j["blockers"], [])
        # 判定は状態を変えない
        self.assertTrue(b.is_fenced("h"))

    def test_known_hole_requires_done_not_just_pointer(self):
        # 指し先を書くだけでは対処済みにならない。塞いだ (done)
        # 実物が要る
        b = self.board()
        b.add(Node("hole", "穴", severity="low",
                   state="in_progress"))
        b.fence("hole", "KNOWN_HOLE", "issue/7")
        j = self.judge(b, "hole", [], reason_code="PLUGGED")
        self.assertEqual(j["verdict"], "HOLD")
        self.assertTrue(any("NODE_NOT_DONE" in x
                            for x in j["substantive_blockers"]))
        with self.assertRaises(ValueError):
            b.unfence("hole", [], reason_code="PLUGGED",
                      resolution_pointer="evidence/fix-1", actor="human")
        b.transition_state("hole", "done", pointer="evidence/done-hole",
                           actor="human")
        j = self.judge(b, "hole", [], reason_code="PLUGGED")
        self.assertEqual(j["verdict"], "PASS")

    def test_sieve_finding_open_blocks_even_if_flash_confirmed(self):
        b = self.board()
        b.add(high_node("h"))
        b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        b.confirm_estimate("h", pointer="evidence/checked-h", actor="human")
        # ST03: Sieve finding 付与により実効理由が SIEVE_FINDING へ昇格
        b.record_sieve_run(finding_ids=["h"],
                           pointer="evidence/sieve-1", actor="human")
        j = self.judge(b, "h", [], reason_code="RESOLVED")
        self.assertEqual(j["verdict"], "HOLD")
        self.assertTrue(any("SIEVE_FINDING_UNHANDLED" in x
                            for x in j["substantive_blockers"]))
        b.transition_state("h", "done", pointer="evidence/done-h",
                           actor="human")
        self.assertEqual(
            self.judge(b, "h", [], reason_code="RESOLVED")["verdict"], "PASS")

    def test_transitive_upstream_unresolved_blocks(self):
        # 直接の依存先が done でも、その先が未解決なら状態が
        # 食い違っている。推移まで照合する
        b = self.board()
        b.add(Node("root", "根", state="in_progress"))
        b.add(Node("mid", "中間", state="done"), depends_on=["root"])
        b.add(high_node("h"), depends_on=["mid"])
        b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        b.confirm_estimate("h", pointer="evidence/checked-h", actor="human")
        j = self.judge(b, "h", ["mid"])
        self.assertEqual(j["verdict"], "HOLD")
        self.assertEqual(
            j["signals"]["upstream_transitive_unresolved"], ["root"])
        self.assertTrue(any("UPSTREAM_UNRESOLVED" in x
                            for x in j["substantive_blockers"]))

    def test_fenced_upstream_blocks_even_if_done(self):
        b = self.board()
        b.add(Node("up", "上流", state="done", severity="low",
                   cvss_estimate=1.0))
        b.add(high_node("h"), depends_on=["up"])
        b.fence("up", "KNOWN_HOLE", "issue/up")
        b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        b.confirm_estimate("h", pointer="evidence/checked-h", actor="human")
        j = self.judge(b, "h", ["up"])
        self.assertEqual(j["verdict"], "HOLD")
        self.assertIn("up", j["signals"]["upstream_unresolved"])

    def test_undug_and_unclassified_block(self):
        b = self.board()
        b.add(Node("undug", "未掘", dug=False))
        b.fence("undug", "KNOWN_HOLE", "issue/u")
        j = self.judge(b, "undug", [], reason_code="RESOLVED")
        codes = " ".join(j["substantive_blockers"])
        self.assertIn("NOT_YET_DUG", codes)
        self.assertIn("SEVERITY_UNCLASSIFIED", codes)
        self.assertIn("NODE_NOT_DONE", codes)

    def test_tampered_node_state_blocks(self):
        # ST07: Node は frozen なので直接書き換え自体を構造的に拒否し、
        # 万一辞書差し替えで帯域外ノードが注入されても judge_unfence が拒否する
        import dataclasses
        b = self.board()
        b.add(high_node("h"))
        b.fence("h", "FLASH_UNCONFIRMED", "issue/1")
        b.confirm_estimate("h", pointer="evidence/checked-h", actor="human")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            b.nodes["h"].cvss_estimate = 9.9
        # 強制差し替えでも INVALID_NODE_STATE でブロックされる
        b.nodes["h"] = dataclasses.replace(b.nodes["h"], cvss_estimate=9.9)
        j = self.judge(b, "h", [])
        self.assertEqual(j["verdict"], "HOLD")
        self.assertTrue(any("INVALID_NODE_STATE" in x
                            for x in j["substantive_blockers"]))


class TestJudgeProcedural(WhitelistBase):
    def ready_board(self):
        b = self.board()
        b.add(high_node("h"))
        b.add(Node("down", "下流"), depends_on=["h"])
        b.fence("h", "FLASH_UNCONFIRMED", "issue/42")
        b.confirm_estimate("h", pointer="evidence/checked-h", actor="human")
        return b

    def test_procedure_missing_separated_from_substance(self):
        b = self.ready_board()
        j = b.judge_unfence("h")  # 提案なし
        self.assertTrue(j["substantive_ready"])
        self.assertFalse(j["procedural_ready"])
        self.assertFalse(j["removable"])
        self.assertEqual(j["substantive_blockers"], [])
        # R003 (ST10): checked / reason / pointer / actor の4件
        self.assertEqual(len(j["procedural_blockers"]), 4)

    def test_checked_duplicates_and_mismatch_block(self):
        b = self.ready_board()
        for checked in (["down", "down"], ["down", "ghost"], [],
                        None, "down"):
            j = self.judge(b, "h", checked)
            self.assertEqual(j["verdict"], "HOLD", msg=str(checked))
            self.assertTrue(j["substantive_ready"], msg=str(checked))

    def test_reason_vocabulary_and_pointer_freshness(self):
        b = self.ready_board()
        j = self.judge(b, "h", ["down"], reason_code="WHATEVER")
        self.assertTrue(any("UNKNOWN_UNFENCE_REASON" in x
                            for x in j["procedural_blockers"]))
        j = self.judge(b, "h", ["down"],
                       resolution_pointer="issue/42")
        self.assertTrue(any("ISSUE_POINTER" in x
                            for x in j["procedural_blockers"]))
        # 旧根拠の指し先の使い回しは対処の証拠にならない
        j = self.judge(b, "h", ["down"],
                       resolution_pointer="evidence/receipt-001")
        self.assertTrue(any("STALE_EVIDENCE" in x
                            for x in j["procedural_blockers"]))

    def test_unfence_uses_whitelist_and_records_judge(self):
        b = self.ready_board()
        with self.assertRaises(ValueError) as cm:
            b.unfence("h", ["down"], reason_code="WHATEVER",
                      resolution_pointer="evidence/fix-1", actor="human")
        self.assertIn("UNKNOWN_UNFENCE_REASON", str(cm.exception))
        self.assertTrue(b.is_fenced("h"))
        rec = b.unfence("h", ["down"], reason_code="CONFIRMED",
                        resolution_pointer="evidence/fix-1", actor="human")
        self.assertEqual(rec["whitelist_judge"]["verdict"], "PASS")
        self.assertEqual(
            rec["whitelist_judge"]["abstract_state"]["checked_status"],
            "exact")
        with open(self.ledger, encoding="utf-8") as f:
            events = [json.loads(l)["event"] for l in f if l.strip()]
        self.assertEqual(events, ["fence", "unfence"])


class TestVersionBumpReport(WhitelistBase):
    def mixed_board(self):
        """外せる札1 / 実質済み手続き欠け1 / 対処未了1 の盤面。"""
        b = self.board()
        b.add(high_node("ready"))
        b.add(high_node("proc"))
        b.add(high_node("flashy"))  # flash未確定
        b.fence("ready", "FLASH_UNCONFIRMED", "issue/r")
        b.fence("proc", "FLASH_UNCONFIRMED", "issue/p")
        b.fence("flashy", "FLASH_UNCONFIRMED", "issue/f")
        b.confirm_estimate("ready", pointer="evidence/c-r", actor="human")
        b.confirm_estimate("proc", pointer="evidence/c-p", actor="human")
        return b

    def test_bulk_report_reconciles_and_splits(self):
        b = self.mixed_board()
        proposals = {"ready": self.proposal([]),
                     "ghost": self.proposal([])}
        rep = b.version_bump_unfence_report("0.6.0", proposals)
        u = rep["unfence"]
        self.assertEqual(u["fence_count"], 3)
        self.assertEqual(u["removable"], ["ready"])
        self.assertEqual(sorted(u["blocked"]), ["flashy", "proc"])
        self.assertEqual(u["substantive_ready_procedure_missing"],
                         ["proc"])
        self.assertEqual(u["substantively_blocked"], ["flashy"])
        self.assertTrue(u["reconciled"])
        self.assertEqual(u["unknown_proposals"], ["ghost"])
        # 版上げゲート: flash は全て囲い済みなので PASS
        self.assertEqual(rep["version_bump_gate"]["verdict"], "PASS")
        self.assertEqual(
            rep["whitelist_state_space"]["admitted_combinations"], 44)
        # レポートは状態を変えない
        self.assertEqual(b.version, "0.5.3")
        self.assertEqual(len(b.fences), 3)
        # 外せない理由が札ごとに列挙されている
        by_id = {j["node_id"]: j for j in u["judges"]}
        self.assertTrue(any("FLASH_UNCONFIRMED" in x
                            for x in by_id["flashy"]["blockers"]))
        self.assertTrue(by_id["proc"]["procedural_blockers"])
        self.assertEqual(by_id["ready"]["blockers"], [])

    def test_bulk_report_zero_fences(self):
        b = self.board()
        b.add(Node("x", "件名", severity="none", cvss_estimate=0.0))
        rep = b.version_bump_unfence_report("0.6.0")
        self.assertEqual(rep["unfence"]["fence_count"], 0)
        self.assertEqual(rep["unfence"]["removable"], [])
        self.assertTrue(rep["unfence"]["reconciled"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
