"""Mutation tests for yr-calc-gate (M-01..M-05)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "M-01_non_finite_bypass",
        "src/lib.rs",
        "if !v.is_finite() {",
        "if false && !v.is_finite() {",
    ),
    (
        "M-02_unit_mismatch_bypass",
        "src/lib.rs",
        "if allowable.unit != actual.unit {",
        "if false && allowable.unit != actual.unit {",
    ),
    (
        "M-03_sf_min_boundary_bypass",
        "src/lib.rs",
        "if sf < min {",
        "if false && sf < min {",
    ),
    (
        "M-04_budget_ceiling_tighten_or_weaken",
        "src/lib.rs",
        "if new_total > ceiling_micro_usd {",
        "if new_total >= ceiling_micro_usd {",
    ),
    (
        "M-05_prob_range_bypass",
        "src/lib.rs",
        "if !(0.0..=1.0).contains(&v) {",
        "if false && !(0.0..=1.0).contains(&v) {",
    ),
]


def run_cargo_test(cwd: Path) -> int:
    return subprocess.run(
        ["cargo", "test", "--offline"],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    ).returncode


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "crate"
        shutil.copytree(CRATE_ROOT, base, ignore=shutil.ignore_patterns("target", "__pycache__", "*.pyc"))
        if run_cargo_test(base) != 0:
            print("control (no mutation): FAIL")
            return 1
        print("control (no mutation): cargo test exit 0 (PASS)")
        for mid, rel, old, new in MUTANTS:
            mdir = Path(tmp) / mid
            shutil.copytree(base, mdir)
            t = mdir / rel
            src = t.read_text(encoding="utf-8")
            assert old in src, f"anchor missing for {mid}"
            t.write_text(src.replace(old, new, 1), encoding="utf-8", newline="\n")
            rc = run_cargo_test(mdir)
            if rc == 0:
                print(f"{mid}: SURVIVED")
                return 1
            print(f"{mid}: cargo test exit {rc} (KILLED)")
        print(f"MUTATION CHECK OK: control passes, {len(MUTANTS)}/{len(MUTANTS)} killed")
        return 0


if __name__ == "__main__":
    sys.exit(main())
