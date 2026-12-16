"""Mutation tests for yr-bandog (M-01..M-05)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "M-01_duplicate_json_key_bypass",
        "src/lib.rs",
        "if !keys.insert(k) {",
        "if false && !keys.insert(k) {",
    ),
    (
        "M-02_zip_traversal_bypass",
        "src/lib.rs",
        "|| name.contains(\"..\")",
        "|| false",
    ),
    (
        "M-03_zip_symlink_bypass",
        "src/lib.rs",
        "if unix_mode == 0o120000 {",
        "if false && unix_mode == 0o120000 {",
    ),
    (
        "M-04_zip_bomb_ratio_bypass",
        "src/lib.rs",
        "if comp_u64 > 0 && uncomp_u64 / comp_u64 > MAX_ZIP_RATIO {",
        "if false && comp_u64 > 0 && uncomp_u64 / comp_u64 > MAX_ZIP_RATIO {",
    ),
    (
        "M-05_xxe_bypass",
        "src/lib.rs",
        "if lower.contains(\"<!doctype\") || lower.contains(\"<!entity\") {",
        "if false && lower.contains(\"<!doctype\") {",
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
