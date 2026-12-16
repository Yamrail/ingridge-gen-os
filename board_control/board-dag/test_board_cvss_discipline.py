#!/usr/bin/env python3
"""CVSS assignment discipline A + asymmetry tests.

A: High以上は根拠欄 (basis_code・付与者・指し先) 必須、欠けたら拒否。
非対称性: 引き上げは即時・無条件。引き下げ (ランク低下 /
cvss低下 / cvss削除) は理由コード+新しい指し先+JSONL台帳必須、
欠けたら拒否してノード不変。"""
import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
from board import Board, Node

BASIS = dict(basis_code="KEY_COMPROMISE", assigner="tester",
             evidence_pointer="evidence/receipt-001")


def high_node(nid="h", cvss=8.2, **kw):
    d = dict(severity="high", cvss_estimate=cvss, summary="概要", **BASIS)
    d.update(kw)
    return Node(nid, "件名", **d)


class TestBasisFieldsRequired(unittest.TestCase):
    def test_high_missing_each_basis_field_rejected(self):
        for field_name in ("basis_code", "assigner", "evidence_pointer"):
            kw = dict(BASIS)
            kw[field_name] = ""
            with self.assertRaises(ValueError, msg=field_name):
                Board().add(Node("x", "件名", severity="high",
                                 cvss_estimate=7.5, summary="概要", **kw))

    def test_critical_missing_basis_rejected(self):
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", severity="critical",
                             cvss_estimate=9.1, summary="概要"))
        # 空白だけの付与者も欠落として拒否
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", severity="critical",
                             cvss_estimate=9.1, summary="概要",
                             basis_code="OTHER", assigner="  ",
                             evidence_pointer="evidence/x"))

    def test_unknown_basis_code_rejected(self):
        with self.assertRaises(ValueError):
            Board().add(high_node(basis_code="SCARY"))
        # Medium以下でも未知のbasis_codeは語彙ドリフトとして拒否
        with self.assertRaises(ValueError):
            Board().add(Node("m", "件名", severity="medium",
                             basis_code="SCARY"))

    def test_medium_and_below_basis_optional(self):
        Board().add(Node("m", "件名", severity="medium",
                         cvss_estimate=5.0))
        Board().add(Node("l", "件名", severity="low"))

    def test_basis_fields_carried_to_view_text_html(self):
        b = Board()
        b.add(Node("c", "Critical件名", severity="critical",
                   cvss_estimate=9.1, summary="概要", detail="詳細",
                   **BASIS))
        b.add(high_node())
        v = b.severity_view()
        for item in v["critical_full"] + v["high_summary"]:
            self.assertEqual(item["basis_code"], "KEY_COMPROMISE")
            self.assertEqual(item["assigner"], "tester")
            self.assertEqual(item["evidence_pointer"],
                             "evidence/receipt-001")
        self.assertIn("KEY_COMPROMISE", b.render_severity_text())
        self.assertIn("evidence/receipt-001", b.render_html())


class TestAsymmetry(unittest.TestCase):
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

    def test_raise_unconditional_no_reason_no_ledger(self):
        b = Board()  # 台帳未設定でも引き上げは通る
        b.add(Node("n", "件名", severity="low", cvss_estimate=2.0))
        rec = b.change_severity("n", "medium", cvss_estimate=5.0)
        self.assertEqual(rec["direction"], "raise")
        self.assertEqual(b.nodes["n"].severity, "medium")

    def test_raise_into_high_still_needs_basis(self):
        b = Board()
        b.add(Node("n", "件名", severity="medium", cvss_estimate=6.9))
        with self.assertRaises(ValueError):
            b.change_severity("n", "high", cvss_estimate=8.0,
                              summary="概要")
        self.assertEqual(b.nodes["n"].severity, "medium")  # 不変
        rec = b.change_severity("n", "high", cvss_estimate=8.0,
                                summary="概要", **BASIS)
        self.assertEqual(rec["direction"], "raise")
        self.assertEqual(b.nodes["n"].severity, "high")

    def test_raise_cvss_within_band_unconditional(self):
        b = Board()
        b.add(high_node(cvss=7.1))
        rec = b.change_severity("h", "high", cvss_estimate=8.9)
        self.assertEqual(rec["direction"], "raise")
        self.assertEqual(b.nodes["h"].cvss_estimate, 8.9)

    def test_downgrade_without_reason_rejected_unchanged(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node())
        with self.assertRaises(ValueError):
            b.change_severity("h", "medium", cvss_estimate=6.9,
                              downgrade_pointer="evidence/recheck-1",
                              actor="human")
        self.assertEqual(b.nodes["h"].severity, "high")
        # ST15: 初期投入の initial_severity のみ記録され、拒否された引き下げは記録されない
        self.assertEqual([r["event"] for r in self.ledger_records()],
                         ["initial_severity"])

    def test_downgrade_without_fresh_pointer_rejected(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node())  # 既存evidence_pointerは代替にならない
        with self.assertRaises(ValueError):
            b.change_severity("h", "medium", cvss_estimate=6.9,
                              reason_code="REASSESSED")
        self.assertEqual(b.nodes["h"].severity, "high")

    def test_downgrade_without_ledger_rejected(self):
        b = Board()  # 跡が残らない引き下げは拒否
        b.add(high_node())
        with self.assertRaises(ValueError):
            b.change_severity("h", "medium", cvss_estimate=6.9,
                              reason_code="REASSESSED",
                              downgrade_pointer="evidence/recheck-1")
        self.assertEqual(b.nodes["h"].severity, "high")

    def test_downgrade_with_reason_pointer_ledger_recorded(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node())
        rec = b.change_severity("h", "medium", cvss_estimate=6.9,
                                reason_code="REASSESSED",
                                downgrade_pointer="evidence/recheck-1",
                                actor="human")
        self.assertEqual(rec["direction"], "downgrade")
        self.assertEqual(b.nodes["h"].severity, "medium")
        recs = self.ledger_records()
        # ST15: initial_severity + severity_change
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["event"], "initial_severity")
        self.assertEqual(recs[1]["node"], "h")
        self.assertEqual(recs[1]["from"],
                         {"severity": "high", "cvss_estimate": 8.2,
                          "evidence_pointer": "evidence/receipt-001"})
        self.assertEqual(recs[1]["to"],
                         {"severity": "medium", "cvss_estimate": 6.9,
                          "evidence_pointer": "evidence/recheck-1"})
        self.assertEqual(recs[1]["reason_code"], "REASSESSED")
        self.assertEqual(recs[1]["pointer"], "evidence/recheck-1")
        self.assertEqual(recs[1]["actor"], "human")

    def test_cvss_decrease_within_band_is_downgrade(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node(cvss=8.9))
        with self.assertRaises(ValueError):
            b.change_severity("h", "high", cvss_estimate=7.0)
        self.assertEqual(b.nodes["h"].cvss_estimate, 8.9)
        b.change_severity("h", "high", cvss_estimate=7.0,
                          reason_code="REASSESSED",
                          downgrade_pointer="evidence/recheck-2",
                          actor="human")
        self.assertEqual(b.nodes["h"].cvss_estimate, 7.0)

    def test_cvss_removal_is_downgrade(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(Node("m", "件名", severity="medium", cvss_estimate=5.5))
        with self.assertRaises(ValueError):
            b.change_severity("m", "medium", cvss_estimate=None)
        self.assertEqual(b.nodes["m"].cvss_estimate, 5.5)

    def test_downgrade_to_unclassified_needs_procedure(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node())
        with self.assertRaises(ValueError):
            b.change_severity("h", "", cvss_estimate=None)
        b.change_severity("h", "", cvss_estimate=None,
                          reason_code="WITHDRAWN",
                          downgrade_pointer="evidence/withdraw-1",
                          actor="human")
        self.assertEqual(b.nodes["h"].severity, "")
        self.assertEqual(
            b.severity_view()["unlisted"]["by_severity"]["unclassified"], 1)

    def test_raise_recorded_when_ledger_configured(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(Node("n", "件名", severity="low", cvss_estimate=2.0))
        b.change_severity("n", "medium", cvss_estimate=5.0)
        recs = self.ledger_records()
        # ST15: initial_severity + raise
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[1]["direction"], "raise")
        self.assertEqual(recs[1]["reason_code"], "")

    def test_same_level_basis_update_allowed(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node())
        rec = b.change_severity("h", "high",
                                evidence_pointer="evidence/receipt-002")
        self.assertEqual(rec["direction"], "same")
        self.assertEqual(b.nodes["h"].evidence_pointer,
                         "evidence/receipt-002")

    def test_readd_same_id_cannot_bypass_downgrade(self):
        b = Board(severity_ledger_path=self.ledger)
        b.add(high_node())
        with self.assertRaises(ValueError):
            b.add(Node("h", "件名", severity="medium",
                       cvss_estimate=6.9))
        self.assertEqual(b.nodes["h"].severity, "high")
        self.assertEqual([r["event"] for r in self.ledger_records()],
                         ["initial_severity"])

    def test_unknown_node_rejected(self):
        with self.assertRaises(ValueError):
            Board().change_severity("nope", "high")


if __name__ == "__main__":
    unittest.main(verbosity=2)
