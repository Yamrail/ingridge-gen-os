"""
yr_cvss4_bridge.py — Deterministic Display-Sensor Bridge (Layer 4 -> Layer 5)
=============================================================================
Connects the zero-dependency Rust `yr-cvss4` binary to `board-dag` R003.

Architectural Invariants:
  - F7 (Display vs Execution Separation): Output is strictly DISPLAY_GRADE
    with `authority_effect: NONE`. Never auto-authorizes execution or unfencing.
  - D1 (Domain Axis Separation): Only `domain_axis == "SECURITY"` invokes
    `yr-cvss4`. `BUSINESS_OPS` nodes skip CVSS scoring deterministically.
  - D3 (Flash vs Confirmed Policy):
      * `flash`     -> permits `CVSS-B`, `CVSS-BT`, `CVSS-BE`, `CVSS-BTE`
      * `confirmed` -> REQUIRES `CVSS-BE` or `CVSS-BTE` (environmental metrics
                       present); fails closed with ValueError otherwise.
  - F3 (Fail-Closed Process Verification): `yr-cvss4` must exit 0 and return
    valid structured JSON containing `vector`, `score`, `score_tenths`,
    `severity`, and `nomenclature`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

ALLOWED_DOMAIN_AXES = ("SECURITY", "BUSINESS_OPS")
CONFIRMED_REQUIRED_NOMENCLATURES = ("CVSS-BE", "CVSS-BTE")


def resolve_yr_cvss4_binary(explicit_path: Optional[str] = None) -> Path:
    """Locate the workspace-built yr-cvss4 binary (no external PATH fallback)."""
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return p
        raise FileNotFoundError(f"yr-cvss4 binary not found at explicit path: {p}")

    repo_root = Path(__file__).resolve().parent.parent
    exe_name = "yr-cvss4.exe" if os.name == "nt" else "yr-cvss4"
    candidates = [
        repo_root / "target" / "debug" / exe_name,
        repo_root / "target" / "release" / exe_name,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        f"yr-cvss4 binary not built in workspace target/ (checked: {[str(c) for c in candidates]})"
    )


def score_vector_display_sensor(
    vector: str,
    *,
    domain_axis: str = "SECURITY",
    estimate_grade: str = "flash",
    yr_cvss4_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Invoke `yr-cvss4 score <vector>` and validate D1/D3/F3/F7 invariants.
    Returns a DISPLAY_GRADE sensor payload (`authority_effect: NONE`).
    """
    if domain_axis not in ALLOWED_DOMAIN_AXES:
        raise ValueError(f"invalid domain_axis: {domain_axis!r} (allowed: {ALLOWED_DOMAIN_AXES})")

    if domain_axis == "BUSINESS_OPS":
        return {
            "grade": "DISPLAY_GRADE",
            "authority_effect": "NONE",
            "domain_axis": "BUSINESS_OPS",
            "cvss_applicable": False,
            "score": None,
            "severity": None,
            "nomenclature": None,
            "vector": None,
        }

    if estimate_grade not in ("flash", "confirmed"):
        raise ValueError(f"invalid estimate_grade: {estimate_grade!r}")

    bin_path = resolve_yr_cvss4_binary(yr_cvss4_bin)
    proc = subprocess.run(
        [str(bin_path), "score", vector],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            f"yr-cvss4 rejected vector (exit {proc.returncode}): {proc.stderr.strip()}"
        )

    data = json.loads(proc.stdout)
    for req_key in ("vector", "score", "score_tenths", "severity", "nomenclature"):
        if req_key not in data:
            raise ValueError(f"yr-cvss4 output missing required key: {req_key}")

    nomenclature = str(data["nomenclature"])
    if estimate_grade == "confirmed" and nomenclature not in CONFIRMED_REQUIRED_NOMENCLATURES:
        raise ValueError(
            f"D3 FAIL-CLOSED: confirmed estimate requires {CONFIRMED_REQUIRED_NOMENCLATURES}, "
            f"got {nomenclature!r} for vector {vector!r}"
        )

    return {
        "grade": "DISPLAY_GRADE",
        "authority_effect": "NONE",
        "domain_axis": "SECURITY",
        "cvss_applicable": True,
        "estimate_grade": estimate_grade,
        "provisional": (estimate_grade == "flash"),
        "vector": data["vector"],
        "score": float(data["score"]),
        "score_tenths": int(data["score_tenths"]),
        "severity": str(data["severity"]),
        "nomenclature": nomenclature,
        "macrovector": data.get("macrovector"),
    }


def diff_vectors_display_sensor(
    old_vector: str,
    new_vector: str,
    *,
    yr_cvss4_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """Invoke `yr-cvss4 diff <old> <new>` for board-dag downgrade audit trails."""
    bin_path = resolve_yr_cvss4_binary(yr_cvss4_bin)
    proc = subprocess.run(
        [str(bin_path), "diff", old_vector, new_vector],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            f"yr-cvss4 diff rejected input (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    data = json.loads(proc.stdout)
    data["grade"] = "DISPLAY_GRADE"
    data["authority_effect"] = "NONE"
    return data


def resolve_yr_pub_quarantine_binary(explicit_path: Optional[str] = None) -> Path:
    """Locate the workspace-built yr-pub-quarantine binary (no external PATH fallback)."""
    if explicit_path:
        p = Path(explicit_path)
        if p.is_file():
            return p
        raise FileNotFoundError(f"yr-pub-quarantine binary not found at explicit path: {p}")

    repo_root = Path(__file__).resolve().parent.parent
    exe_name = "yr-pub-quarantine.exe" if os.name == "nt" else "yr-pub-quarantine"
    candidates = [
        repo_root / "target" / "debug" / exe_name,
        repo_root / "target" / "release" / exe_name,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        f"yr-pub-quarantine binary not built in workspace target/ (checked: {[str(c) for c in candidates]})"
    )


def run_pub_quarantine_and_record_sieve(
    board: Any,
    scan_root: Path,
    *,
    allowlist_path: Optional[Path] = None,
    actor: str = "yr-pub-quarantine-bridge",
    quarantine_bin: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Execute `yr-pub-quarantine scan <scan_root>` and record its receipt into
    board-dag R003 via `record_sieve_run(...)`. Fail-closed on exit != 0.
    """
    import hashlib

    bin_path = resolve_yr_pub_quarantine_binary(quarantine_bin)
    cmd = [str(bin_path), "scan", str(scan_root)]
    if allowlist_path is not None:
        cmd.extend(["--allowlist", str(allowlist_path)])
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode not in (0, 10):
        raise RuntimeError(
            f"yr-pub-quarantine INCONCLUSIVE (exit {proc.returncode}): {proc.stderr.strip()}"
        )
    receipt = json.loads(proc.stdout)
    receipt_sha = hashlib.sha256(proc.stdout.encode("utf-8")).hexdigest()
    pointer = f"yr-pub-quarantine:{receipt.get('verdict', 'UNKNOWN')}#sha256:{receipt_sha}"

    finding_ids = []
    if proc.returncode != 0 or int(receipt.get("violations_count", 0)) > 0:
        for idx, v in enumerate(receipt.get("violations", [])):
            fid = f"pq_violation_{idx}_{v.get('rule_id', 'UNKNOWN')}"
            finding_ids.append(fid)

    sieve_rec = board.record_sieve_run(
        finding_ids=tuple(finding_ids),
        pointer=pointer,
        actor=actor,
    )
    return {
        "quarantine_exit_code": proc.returncode,
        "quarantine_receipt": receipt,
        "quarantine_receipt_sha256": receipt_sha,
        "sieve_record": sieve_rec,
        "publish_gate": sieve_rec["publish_gate"],
    }


def board_publish_gate_advisory(board: Any) -> Dict[str, Any]:
    """
    Query board-dag R003 publish_gate() and format a deterministic handoff
    advisory for yr-gen-supervisor (Layer 5 -> Layer 6).
    """
    pg = board.publish_gate()
    verdict_str = str(pg.get("verdict", "HOLD"))
    admitted = verdict_str == "PASS"
    return {
        "layer": "5_control_board",
        "admit_promotion": admitted,
        "verdict": verdict_str,
        "blockers": list(pg.get("blockers", [])),
    }


if __name__ == "__main__":
    if len(sys.argv) >= 2:
        res = score_vector_display_sensor(sys.argv[1])
        print(json.dumps(res, ensure_ascii=False, indent=2))
