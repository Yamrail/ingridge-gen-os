#!/usr/bin/env python3
"""ねいろ>>795 対応テスト。

1. 未掲載内訳分離: capacity_dropped (容量で落とした分、表示順の
   問題) と not_yet_dug (まだ掘ってない範囲、確認未完了) を分ける。
2. 緊急地震速報式の概算格: flash (速報) は帯域跨ぎ即時表示、
   confirmed (確定) は指し先付き明示遷移のみ。速報が外れた訂正は
   引き下げ手続きを通し、速報で動いた理由を台帳に残す。
"""
import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
from board import Board, Node

BASIS = dict(basis_code="KEY_COMPROMISE", assigner="tester",
             evidence_pointer="evidence/receipt-001")


def high_node(nid="h", cvss=8.9, **kw):
    d = dict(severity="high", cvss_estimate=cvss, summary="概要", **BASIS)
    d.update(kw)
    return Node(nid, "件名", **d)


class TestUnlistedSplit(unittest.TestCase):
    def sample(self):
        b = Board()
        b.add(Node("crit", "Critical件名", severity="critical",
                   cvss_estimate=9.5, **BASIS))
        for i in range(3):
            b.add(high_node(f"high{i}", cvss=8.5 - i * 0.5))
        for i in range(2):
            b.add(Node(f"med{i}", "Medium件名", severity="medium",
                       cvss_estimate=5.0))
        b.add(Node("low0", "Low件名", severity="low"))
        b.add(Node("unclass0", "分類待ち件名"))          # 掘ったが未分類
        b.add(Node("undug0", "未掘範囲の札", dug=False))  # まだ掘ってない
        return b

    def test_capacity_and_not_yet_dug_separated(self):
        v = self.sample().severity_view(high_summary_limit=1)
        u = v["unlisted"]
        # 容量落ち: high overflow 2 + medium 2 + low 1 = 5
        self.assertEqual(u["capacity_dropped"], 5)
        self.assertEqual(u["capacity_dropped_breakdown"],
                         {"high_overflow": 2, "medium": 2,
                          "low": 1, "none": 0})
        # 未掘: 未分類2 (未掘札1 + 分類待ち1)
        self.assertEqual(u["not_yet_dug"], 2)
        self.assertEqual(u["not_yet_dug_breakdown"],
                         {"undug_scope": 1,
                          "awaiting_classification": 1})
        self.assertEqual(u["capacity_dropped"] + u["not_yet_dug"],
                         u["total"])
        listed = len(v["critical_full"]) + len(v["high_summary"])
        self.assertEqual(listed + u["total"], 9)

    def test_no_capacity_limit_still_splits(self):
        u = self.sample().severity_view()["unlisted"]
        self.assertEqual(u["capacity_dropped"], 3)  # medium2+low1
        self.assertEqual(u["not_yet_dug"], 2)

    def test_split_present_even_when_zero(self):
        b = Board()
        b.add(Node("c", "件名", severity="critical", cvss_estimate=9.8,
                   **BASIS))
        u = b.severity_view()["unlisted"]
        self.assertEqual((u["total"], u["capacity_dropped"],
                          u["not_yet_dug"]), (0, 0, 0))
        text = b.render_severity_text()
        self.assertIn("容量落ち(capacity_dropped)=0", text)
        self.assertIn("未掘(not_yet_dug)=0", text)
        html = b.render_html()
        self.assertIn("容量落ち(capacity_dropped) 0件", html)
        self.assertIn("未掘(not_yet_dug) 0件", html)

    def test_undug_scope_cannot_carry_severity(self):
        for kw in (dict(severity="medium"),
                   dict(severity="medium", cvss_estimate=5.0),
                   dict(estimate_grade="flash")):
            with self.assertRaises(ValueError, msg=str(kw)):
                Board().add(Node("x", "未掘札", dug=False, **kw))
        with self.assertRaises(ValueError):
            Board().add(Node("x", "札", dug="no"))

    def test_undug_placeholder_can_be_dug_and_classified(self):
        b = Board()
        b.add(Node("undug0", "未掘範囲の札", dug=False))
        self.assertEqual(b.severity_view()["unlisted"]["not_yet_dug"], 1)
        # 掘り終えて分類: dug=True と深刻度を同時に渡す
        b.change_severity("undug0", "medium", cvss_estimate=5.0,
                          dug=True)
        u = b.severity_view()["unlisted"]
        self.assertEqual(u["not_yet_dug"], 0)
        self.assertEqual(u["capacity_dropped"], 1)  # medium集約側へ
        # dugを渡さず深刻度だけ付けるのは未掘札のままでは拒否
        b.add(Node("undug1", "未掘札2", dug=False))
        with self.assertRaises(ValueError):
            b.change_severity("undug1", "medium", cvss_estimate=5.0)

    def test_undigging_classified_node_needs_procedure(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ledger = os.path.join(tmp.name, "severity.jsonl")
        b = Board(severity_ledger_path=ledger)
        b.add(Node("m", "件名", severity="medium", cvss_estimate=5.0))
        # 分類済みを見てない範囲へ隠す操作は理由なしでは通らない
        with self.assertRaises(ValueError):
            b.change_severity("m", "", cvss_estimate=None, dug=False)
        self.assertEqual(b.nodes["m"].severity, "medium")
        b.change_severity("m", "", cvss_estimate=None, dug=False,
                          reason_code="SCOPE_REOPENED",
                          pointer="evidence/reopen-1", actor="human")
        self.assertEqual(b.severity_view()["unlisted"]["not_yet_dug"], 1)

    def test_text_html_show_split(self):
        b = self.sample()
        text = b.render_severity_text(high_summary_limit=1)
        self.assertIn("容量落ち(capacity_dropped)=5", text)
        self.assertIn("未掘(not_yet_dug)=2", text)
        self.assertIn("undug_scope=1", text)
        html = b.render_html(high_summary_limit=1)
        self.assertIn("容量落ち(capacity_dropped) 5件", html)
        self.assertIn("未掘(not_yet_dug) 2件", html)


class TestEstimateGrade(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ledger = os.path.join(self.tmp.name, "severity.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def ledger_records(self):
        if not os.path.exists(self.ledger):
            return []
        with open(self.ledger, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]

    def test_estimate_defaults_to_flash(self):
        b = Board()
        b.add(high_node())
        self.assertEqual(b.nodes["h"].estimate_grade, "flash")
        v = b.severity_view()
        self.assertEqual(v["high_summary"][0]["estimate_grade"], "flash")
        self.assertEqual(v["estimate_grade_counts"],
                         {"flash": 1, "confirmed": 0})
        self.assertIn("CVSS概算(速報)=8.9", b.render_severity_text())
        self.assertIn("8.9 (速報)", b.render_html())

    def test_unknown_grade_and_grade_without_cvss_rejected(self):
        with self.assertRaises(ValueError):
            Board().add(high_node(estimate_grade="final"))
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", severity="low",
                             estimate_grade="flash"))

    def test_direct_confirmed_requires_basis(self):
        # 自己申告の確定は塞ぐ: 根拠欄なし confirmed は拒否
        with self.assertRaises(ValueError):
            Board().add(Node("m", "件名", severity="medium",
                             cvss_estimate=5.0,
                             estimate_grade="confirmed"))
        b = Board()
        b.add(Node("m", "件名", severity="medium", cvss_estimate=5.0,
                   estimate_grade="confirmed", **BASIS))
        self.assertEqual(b.severity_view()["estimate_grade_counts"],
                         {"flash": 0, "confirmed": 1})

    def test_flash_band_cross_immediate_and_recorded(self):
        b = Board()  # 台帳ファイル未設定でも警報は止めない
        b.add(high_node(cvss=8.9))
        rec = b.change_severity("h", "critical", cvss_estimate=9.1,
                                acted_reason="KEY_COMPROMISE_SUSPECTED")
        self.assertEqual(rec["event"], "flash_band_cross")
        self.assertEqual(rec["direction"], "raise")
        self.assertEqual(rec["acted_reason"], "KEY_COMPROMISE_SUSPECTED")
        # 速報のまま Critical 全数表示に即時入る (確定判定の顔はしない)
        v = b.severity_view()
        self.assertEqual([n["id"] for n in v["critical_full"]], ["h"])
        self.assertEqual(v["critical_full"][0]["estimate_grade"], "flash")
        self.assertIn("CVSS概算(速報)=9.1", b.render_severity_text())
        self.assertEqual(b.severity_records[-1]["event"],
                         "flash_band_cross")

    def test_confirm_same_value_needs_pointer(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node(cvss=8.9))
        with self.assertRaises(ValueError):
            b.confirm_estimate("h")  # 指し先なし確定は拒否
        self.assertEqual(b.nodes["h"].estimate_grade, "flash")
        rec = b.confirm_estimate("h", pointer="evidence/checked-1",
                                 actor="human")
        self.assertEqual(rec["event"], "flash_confirmed")
        self.assertEqual(rec["estimate_grade_from"], "flash")
        self.assertEqual(rec["estimate_grade_to"], "confirmed")
        self.assertEqual(b.nodes["h"].estimate_grade, "confirmed")
        self.assertIn("CVSS概算(確定)=8.9", b.render_severity_text())
        # ST15: initial_severity + flash_confirmed
        self.assertEqual(len(self.ledger_records()), 2)
        # 二重確定は拒否
        with self.assertRaises(ValueError):
            b.confirm_estimate("h", pointer="evidence/checked-2",
                               actor="human")

    def test_flash_correction_down_needs_downgrade_procedure(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node(cvss=8.9))
        b.change_severity("h", "critical", cvss_estimate=9.1,
                          acted_reason="KEY_COMPROMISE_SUSPECTED")
        # 速報が外れた: 確定値 8.7 (High) への訂正は理由なしでは通らない
        with self.assertRaises(ValueError):
            b.confirm_estimate("h", "high", cvss_estimate=8.7,
                               pointer="evidence/recheck-1")
        self.assertEqual(b.nodes["h"].severity, "critical")
        self.assertEqual(b.nodes["h"].estimate_grade, "flash")
        rec = b.confirm_estimate(
            "h", "high", cvss_estimate=8.7,
            reason_code="FLASH_OVERESTIMATED",
            pointer="evidence/recheck-1", actor="human")
        self.assertEqual(rec["event"], "flash_correction")
        self.assertEqual(rec["direction"], "downgrade")
        self.assertEqual(rec["from"],
                         {"severity": "critical", "cvss_estimate": 9.1,
                          "evidence_pointer": "evidence/receipt-001"})
        self.assertEqual(rec["to"],
                         {"severity": "high", "cvss_estimate": 8.7,
                          "evidence_pointer": "evidence/recheck-1"})
        # 速報で動いた理由が訂正レコードに引き継がれる
        self.assertEqual(rec["flash_acted_reason"],
                         "KEY_COMPROMISE_SUSPECTED")
        self.assertEqual(b.nodes["h"].estimate_grade, "confirmed")
        recs = self.ledger_records()
        self.assertEqual([r["event"] for r in recs],
                         ["initial_severity", "flash_band_cross",
                          "flash_correction"])

    def test_flash_correction_without_ledger_rejected(self):
        b = Board()  # 跡が残らない訂正は拒否 (速報表示自体は残る)
        b.add(Node("c", "件名", severity="critical", cvss_estimate=9.1,
                   summary="概要", **BASIS))
        with self.assertRaises(ValueError):
            b.confirm_estimate("c", "high", cvss_estimate=8.7,
                               reason_code="FLASH_OVERESTIMATED",
                               pointer="evidence/recheck-1")
        self.assertEqual(b.nodes["c"].severity, "critical")
        self.assertEqual(b.nodes["c"].estimate_grade, "flash")

    def test_confirmed_to_flash_reopen_needs_procedure(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node(cvss=8.2, estimate_grade="confirmed"))
        with self.assertRaises(ValueError):
            b.change_severity("h", "high", estimate_grade="flash")
        self.assertEqual(b.nodes["h"].estimate_grade, "confirmed")
        rec = b.change_severity("h", "high", estimate_grade="flash",
                                reason_code="NEW_EVIDENCE_UNSETTLED",
                                pointer="evidence/new-1", actor="human")
        self.assertEqual(rec["event"], "estimate_reopened")
        self.assertEqual(b.nodes["h"].estimate_grade, "flash")

    def test_confirm_upward_is_confirmation_not_correction(self):
        b = Board()
        b.add(high_node(cvss=7.5))
        rec = b.confirm_estimate("h", cvss_estimate=8.0,
                                 pointer="evidence/checked-1",
                                 actor="human")
        self.assertEqual(rec["event"], "flash_confirmed")
        self.assertEqual(rec["direction"], "raise")
        self.assertEqual(b.nodes["h"].cvss_estimate, 8.0)

    def test_cvss_removal_clears_grade(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(Node("m", "件名", severity="medium", cvss_estimate=5.5))
        b.change_severity("m", "medium", cvss_estimate=None,
                          reason_code="WITHDRAWN",
                          pointer="evidence/withdraw-1", actor="human")
        self.assertEqual(b.nodes["m"].estimate_grade, "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
