"""Mutation tests for yr-utf8-geom (M-01..M-05)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "M-01_surrogate_check_removed",
        "src/lib.rs",
        "if b0 == 0xED && b1 >= 0xA0 {",
        "if false && b0 == 0xED && b1 >= 0xA0 {",
    ),
    (
        "M-02_overlong3_check_removed",
        "src/lib.rs",
        "if b0 == 0xE0 && b1 < 0xA0 {",
        "if false && b0 == 0xE0 && b1 < 0xA0 {",
    ),
    (
        "M-03_nul_check_removed",
        "src/lib.rs",
        "if b == 0x00 {",
        "if false && b == 0x00 {",
    ),
    (
        "M-04_crlf_check_removed",
        "src/lib.rs",
        "if b == b'\\r' {",
        "if false && b == b'\\r' {",
    ),
    (
        "M-05_bidi_check_removed",
        "src/lib.rs",
        "if is_bidi_control(cp) {",
        "if false && is_bidi_control(cp) {",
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
