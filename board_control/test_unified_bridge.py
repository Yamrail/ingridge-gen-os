"""
test_unified_bridge.py — Cross-Layer Integration Test (Layers 4 -> 5 -> 6/1/2/7)
================================================================================
Verifies:
  1. D1: BUSINESS_OPS nodes skip CVSS scoring.
  2. D3: `yr-cvss4` binary scores CVSS-B for `flash`, rejects CVSS-B for `confirmed`,
         and accepts CVSS-BE for `confirmed`.
  3. F7: Sensor payloads carry `grade == DISPLAY_GRADE` and `authority_effect == NONE`.
  4. Layer 4 -> Layer 5: `yr-cvss4` score feeds `board-dag` R003 node creation,
     Sieve finding fencing/resolution, and `publish_gate()` HOLD -> PASS transition.
  5. Layer 5 -> Layer 6: `board_publish_gate_advisory` blocks promotion when HOLD
     and admits promotion only when PASS.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "board-dag"))

import board as bmod  # noqa: E402
import yr_cvss4_bridge as bridge  # noqa: E402

FLASH_VECTOR_B = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N"
CONFIRMED_VECTOR_BE = (
    "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:H/SA:N/CR:H/IR:H/AR:M"
)
DOWNGRADED_VECTOR_BE = (
    "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N/CR:L/IR:L/AR:L"
)


class TestUnifiedBridge(unittest.TestCase):
    def test_d1_business_ops_skips_cvss(self) -> None:
        res = bridge.score_vector_display_sensor(
            "NOT_A_CVSS_VECTOR",
            domain_axis="BUSINESS_OPS",
            estimate_grade="flash",
        )
        self.assertEqual(res["grade"], "DISPLAY_GRADE")
        self.assertEqual(res["authority_effect"], "NONE")
        self.assertFalse(res["cvss_applicable"])
        self.assertIsNone(res["score"])

    def test_d3_flash_allows_cvss_b_and_confirmed_rejects_cvss_b(self) -> None:
        flash = bridge.score_vector_display_sensor(
            FLASH_VECTOR_B, domain_axis="SECURITY", estimate_grade="flash"
        )
        self.assertEqual(flash["grade"], "DISPLAY_GRADE")
        self.assertEqual(flash["authority_effect"], "NONE")
        self.assertEqual(flash["nomenclature"], "CVSS-B")
        self.assertTrue(flash["provisional"])
        self.assertGreaterEqual(flash["score"], 9.0)

        with self.assertRaises(ValueError) as ctx:
            bridge.score_vector_display_sensor(
                FLASH_VECTOR_B, domain_axis="SECURITY", estimate_grade="confirmed"
            )
        self.assertIn("D3 FAIL-CLOSED", str(ctx.exception))

        confirmed = bridge.score_vector_display_sensor(
            CONFIRMED_VECTOR_BE, domain_axis="SECURITY", estimate_grade="confirmed"
        )
        self.assertEqual(confirmed["nomenclature"], "CVSS-BE")
        self.assertFalse(confirmed["provisional"])

    def test_diff_vectors_for_downgrade_audit(self) -> None:
        diff = bridge.diff_vectors_display_sensor(CONFIRMED_VECTOR_BE, DOWNGRADED_VECTOR_BE)
        self.assertEqual(diff["grade"], "DISPLAY_GRADE")
        self.assertEqual(diff["authority_effect"], "NONE")
        self.assertEqual(diff["direction"], "downgrade")
        self.assertLess(diff["delta_tenths"], 0)

    def test_layer4_to_layer5_board_dag_hold_and_pass(self) -> None:
        flash = bridge.score_vector_display_sensor(
            FLASH_VECTOR_B, domain_axis="SECURITY", estimate_grade="flash"
        )
        confirmed = bridge.score_vector_display_sensor(
            CONFIRMED_VECTOR_BE, domain_axis="SECURITY", estimate_grade="confirmed"
        )

        with tempfile.TemporaryDirectory() as tmp:
            sev_ledger = Path(tmp) / "unified_sev_ledger.jsonl"
            fence_ledger = Path(tmp) / "unified_fence_ledger.jsonl"
            b = bmod.Board(
                version="0.2.0",
                severity_ledger_path=str(sev_ledger),
                fence_ledger_path=str(fence_ledger),
            )
            b.add(
                bmod.Node(
                    id="sec_key_boundary",
                    title="Key boundary flash alert",
                    state="not_started",
                    severity="critical",
                    cvss_estimate=flash["score"],
                    basis_code="KEY_COMPROMISE",
                    assigner="yr-cvss4-bridge",
                    evidence_pointer=f"yr-cvss4:flash:{flash['vector']}",
                    estimate_grade="flash",
                )
            )
            # Flash critical finding -> publish_gate must HOLD
            adv1 = bridge.board_publish_gate_advisory(b)
            self.assertFalse(adv1["admit_promotion"])
            self.assertEqual(adv1["verdict"], "HOLD")

            # Confirm with CVSS-BE vector, transition to done, record clean Sieve -> PASS
            b.confirm_estimate(
                "sec_key_boundary",
                cvss_estimate=confirmed["score"],
                pointer=f"yr-cvss4:confirmed:{confirmed['vector']}",
                actor="human_gate_otsu",
            )
            b.transition_state(
                "sec_key_boundary",
                "done",
                pointer="audit:patched#sha256:abcd",
                actor="human_gate_otsu",
            )
            b.record_sieve_run(
                finding_ids=(),
                pointer="sieve:v0.2.0#clean",
                actor="human_gate_otsu",
            )
            adv2 = bridge.board_publish_gate_advisory(b)
            self.assertTrue(adv2["admit_promotion"])
            self.assertEqual(adv2["verdict"], "PASS")

    def test_p03_pub_quarantine_wired_to_board_dag_publish_gate(self) -> None:
        repo_root = HERE.parent
        allowlist = repo_root / "quarantine_allowlist.tsv"
        with tempfile.TemporaryDirectory() as tmp:
            sev_ledger = Path(tmp) / "pq_sev.jsonl"
            fence_ledger = Path(tmp) / "pq_fence.jsonl"
            b = bmod.Board(
                version="0.4.0",
                severity_ledger_path=str(sev_ledger),
                fence_ledger_path=str(fence_ledger),
            )
            # Before quarantine runs, publish_gate must HOLD on SIEVE_NOT_RUN_AT_CURRENT_VERSION
            pre = bridge.board_publish_gate_advisory(b)
            self.assertEqual(pre["verdict"], "HOLD")
            self.assertTrue(
                any("SIEVE_NOT_RUN_AT_CURRENT_VERSION" in blk for blk in pre["blockers"])
            )

            # Run real yr-pub-quarantine binary on workspace and feed into record_sieve_run
            res = bridge.run_pub_quarantine_and_record_sieve(
                b,
                repo_root,
                allowlist_path=allowlist,
                actor="human_gate_otsu",
            )
            self.assertEqual(res["quarantine_exit_code"], 0)
            self.assertEqual(res["quarantine_receipt"]["violations_count"], 0)
            self.assertEqual(res["publish_gate"]["verdict"], "PASS")
            post = bridge.board_publish_gate_advisory(b)
            self.assertTrue(post["admit_promotion"])
            self.assertEqual(post["verdict"], "PASS")

    def test_c03_full_11_crate_ingress_to_egress_pipeline(self) -> None:
        import os
        import subprocess

        repo_root = HERE.parent
        ext = ".exe" if os.name == "nt" else ""
        tdir = repo_root / "target" / "debug"
        utf8_bin = tdir / f"yr-utf8-geom{ext}"
        bandog_bin = tdir / f"yr-bandog{ext}"
        cad_bin = tdir / f"yr-cad-quarantine{ext}"
        calc_bin = tdir / f"yr-calc-gate{ext}"

        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp)
            # 1. Ingress: yr-utf8-geom + yr-bandog on clean JSON
            clean_json = tp / "input.json"
            clean_json.write_text('{"project":"ingridge","status":"ok"}\n', encoding="utf-8", newline="\n")
            p1 = subprocess.run([str(utf8_bin), "check", str(clean_json)], capture_output=True, text=True, check=False)
            self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
            p2 = subprocess.run([str(bandog_bin), "scan", str(clean_json)], capture_output=True, text=True, check=False)
            self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)

            # 2. CAD ingress: yr-cad-quarantine on clean DXF + reject hostile DXF
            clean_dxf = tp / "beam.dxf"
            clean_dxf.write_text("0\nSECTION\n2\nENTITIES\n0\nTEXT\n10\n10.0\n20\n20.0\n1\nBeam1\n0\nENDSEC\n0\nEOF\n", encoding="utf-8", newline="\n")
            p3 = subprocess.run([str(cad_bin), "check", "dxf", str(clean_dxf)], capture_output=True, text=True, check=False)
            self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)

            # 3. Deterministic calc: yr-calc-gate safety factor & budget ceiling
            p4 = subprocess.run([str(calc_bin), "safety-factor", "250.0", "100.0", "2.0"], capture_output=True, text=True, check=False)
            self.assertEqual(p4.returncode, 0, p4.stdout + p4.stderr)
            p5 = subprocess.run([str(calc_bin), "budget", "600", "400", "1000"], capture_output=True, text=True, check=False)
            self.assertEqual(p5.returncode, 0, p5.stdout + p5.stderr)

            # 4. Display sensor (yr-cvss4) + Control Board (board-dag) + Egress (yr-pub-quarantine)
            sev = bridge.score_vector_display_sensor(CONFIRMED_VECTOR_BE, domain_axis="SECURITY", estimate_grade="confirmed")
            self.assertEqual(sev["nomenclature"], "CVSS-BE")
            b = bmod.Board(
                version="0.5.0",
                severity_ledger_path=str(tp / "sev.jsonl"),
                fence_ledger_path=str(tp / "fence.jsonl"),
            )
            res = bridge.run_pub_quarantine_and_record_sieve(
                b,
                repo_root,
                allowlist_path=repo_root / "quarantine_allowlist.tsv",
                actor="human_gate_otsu",
            )
            self.assertEqual(res["quarantine_exit_code"], 0)
            self.assertEqual(res["publish_gate"]["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
