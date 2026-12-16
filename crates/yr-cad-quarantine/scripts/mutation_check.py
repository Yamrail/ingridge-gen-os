"""Mutation tests for yr-cad-quarantine (M-01..M-05)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "M-01_prompt_injection_bypass",
        "src/lib.rs",
        "if lower.contains(pat) {",
        "if false && lower.contains(pat) {",
    ),
    (
        "M-02_dxf_non_finite_bypass",
        "src/lib.rs",
        "else if (10..=59).contains(&code) && !is_finite_dxf_real(val) {",
        "else if false && (10..=59).contains(&code) && !is_finite_dxf_real(val) {",
    ),
    (
        "M-03_dxf_missing_eof_bypass",
        "src/lib.rs",
        "if !saw_eof {",
        "if false && !saw_eof {",
    ),
    (
        "M-04_p21_header_magic_bypass",
        "src/lib.rs",
        "if !trimmed.starts_with(\"ISO-10303-21;\") {",
        "if false && !trimmed.starts_with(\"ISO-10303-21;\") {",
    ),
    (
        "M-05_jww_version_bypass",
        "src/lib.rs",
        "if ver != 700 {",
        "if false && ver != 700 {",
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
