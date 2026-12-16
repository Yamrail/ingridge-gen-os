#!/usr/bin/env python3
"""Severity display layer tests: Critical全数 / High概要 /
Medium以下件数 / CVSS概算必須(High以上) / 未掲載の置き場所."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(__file__))
from board import Board, Node


BASIS = dict(basis_code="OTHER", assigner="test",
             evidence_pointer="test_board_severity.py#sample")


def sample_board():
    b = Board()
    for i in range(3):
        b.add(Node(f"crit{i}", f"Critical件名{i}", severity="critical",
                   cvss_estimate=9.0 + i * 0.4, summary=f"crit概要{i}",
                   detail=f"crit詳細{i}", **BASIS))
    for i in range(4):
        b.add(Node(f"high{i}", f"High件名{i}", severity="high",
                   cvss_estimate=8.5 - i * 0.4, summary=f"high概要{i}",
                   detail=f"high詳細は出さない{i}", **BASIS))
    for i in range(5):
        b.add(Node(f"med{i}", f"Medium件名{i}", severity="medium",
                   cvss_estimate=5.0))
    for i in range(2):
        b.add(Node(f"low{i}", f"Low件名{i}", severity="low"))
    b.add(Node("none0", "None件名", severity="none", cvss_estimate=0.0))
    b.add(Node("unclass0", "未分類件名"))  # severity未分類
    return b


class TestSeverityView(unittest.TestCase):
    def test_critical_all_shown_full(self):
        v = sample_board().severity_view()
        self.assertEqual(len(v["critical_full"]), 3)
        self.assertEqual({n["id"] for n in v["critical_full"]},
                         {"crit0", "crit1", "crit2"})
        self.assertTrue(all(n["detail"] for n in v["critical_full"]))
        self.assertTrue(all(n["cvss_estimate"] >= 9.0
                            for n in v["critical_full"]))

    def test_critical_never_truncated_by_capacity(self):
        v = sample_board().severity_view(high_summary_limit=0)
        self.assertEqual(len(v["critical_full"]), 3)
        self.assertEqual(len(v["high_summary"]), 0)
        self.assertEqual(v["unlisted"]["by_severity"]["high_overflow"], 4)
        self.assertEqual(v["unlisted"]["high_overflow_max_cvss_estimate"], 8.5)

    def test_high_summary_only_no_detail(self):
        v = sample_board().severity_view()
        self.assertEqual(len(v["high_summary"]), 4)
        for n in v["high_summary"]:
            self.assertNotIn("detail", n)
            self.assertTrue(n["summary"])
            self.assertTrue(7.0 <= n["cvss_estimate"] <= 8.9)
        text = sample_board().render_severity_text()
        self.assertNotIn("high詳細は出さない", text)

    def test_high_overflow_goes_to_unlisted(self):
        v = sample_board().severity_view(high_summary_limit=2)
        self.assertEqual(len(v["high_summary"]), 2)
        # CVSS概算の高い順に残る
        self.assertEqual([n["id"] for n in v["high_summary"]],
                         ["high0", "high1"])
        self.assertEqual(v["unlisted"]["by_severity"]["high_overflow"], 2)
        self.assertEqual(v["unlisted"]["high_overflow_max_cvss_estimate"], 7.7)

    def test_medium_and_below_counts_only(self):
        b = sample_board()
        v = b.severity_view()
        self.assertEqual(v["medium_and_below_counts"],
                         {"medium": 5, "low": 2, "none": 1})
        text = b.render_severity_text()
        for title in ("Medium件名0", "Low件名0", "None件名"):
            self.assertNotIn(title, text)

    def test_unlisted_box_counts_everything_not_listed(self):
        v = sample_board().severity_view()
        # medium5 + low2 + none1 + 未分類1 = 9 (high overflow 0)
        self.assertEqual(v["unlisted"]["total"], 9)
        self.assertEqual(v["unlisted"]["by_severity"]["unclassified"], 1)
        listed = len(v["critical_full"]) + len(v["high_summary"])
        self.assertEqual(listed + v["unlisted"]["total"], 16)

    def test_unlisted_box_present_even_when_zero(self):
        b = Board()
        b.add(Node("c", "件名", severity="critical", cvss_estimate=9.8,
                   **BASIS))
        self.assertEqual(b.severity_view()["unlisted"]["total"], 0)
        self.assertIn("[未掲載 0件]", b.render_severity_text())
        self.assertIn("未掲載 0件", b.render_html())

    def test_sorted_by_cvss_desc(self):
        v = sample_board().severity_view()
        scores = [n["cvss_estimate"] for n in v["critical_full"]]
        self.assertEqual(scores, sorted(scores, reverse=True))


class TestSeverityValidation(unittest.TestCase):
    def test_high_and_critical_require_cvss(self):
        for sev in ("critical", "high"):
            with self.assertRaises(ValueError):
                Board().add(Node("x", "件名", severity=sev,
                                 summary="概要", **BASIS))

    def test_high_requires_summary(self):
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", severity="high",
                             cvss_estimate=7.5, **BASIS))

    def test_cvss_band_mismatch_rejected(self):
        cases = [("critical", 8.9), ("high", 9.0), ("high", 6.9),
                 ("medium", 7.0), ("low", 4.0), ("none", 0.1)]
        for sev, score in cases:
            with self.assertRaises(ValueError, msg=f"{sev}/{score}"):
                Board().add(Node("x", "件名", severity=sev,
                                 cvss_estimate=score, summary="概要",
                                 **BASIS))

    def test_cvss_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", severity="critical",
                             cvss_estimate=10.1, **BASIS))

    def test_unknown_severity_rejected(self):
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", severity="urgent"))

    def test_cvss_without_severity_rejected(self):
        with self.assertRaises(ValueError):
            Board().add(Node("x", "件名", cvss_estimate=5.0))

    def test_medium_cvss_optional_but_band_checked(self):
        Board().add(Node("x", "件名", severity="medium"))  # 任意
        Board().add(Node("y", "件名", severity="medium",
                         cvss_estimate=6.9))


class TestRenderHtml(unittest.TestCase):
    def test_html_severity_face_rules(self):
        html = sample_board().render_html()
        self.assertIn("Critical 全数 3件", html)
        self.assertIn("crit詳細0", html)          # Criticalは詳細まで
        self.assertIn("high概要0", html)           # Highは概要
        self.assertNotIn("high詳細は出さない", html)
        self.assertIn("medium=5", html)            # Medium以下は件数
        self.assertNotIn("Medium件名0", html)
        self.assertIn("未掲載 9件", html)           # 未掲載の置き場所
        self.assertIn("CVSS概算", html)

    def test_html_shelf_and_frontier_obey_severity_rule(self):
        b = Board()
        b.add(Node("u_med", "Medium未決件名", "undecided", "undecided",
                   severity="medium", cvss_estimate=5.0))
        b.add(Node("u_crit", "Critical未決件名", "undecided", "undecided",
                   severity="critical", cvss_estimate=9.5, **BASIS))
        html = b.render_html()
        self.assertIn("Critical未決件名", html)
        self.assertNotIn("Medium未決件名", html)
        self.assertIn("Medium以下未決 1件", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
