"""Mutation tests for yr-pub-quarantine (M-01..M-05)."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CRATE_ROOT = Path(__file__).resolve().parent.parent

MUTANTS = [
    (
        "M-01_token_detect_bypass",
        "src/rules.rs",
        "if let Some(m) = detect_vcs_cloud_token(line) {",
        "if let Some(m) = Option::<String>::None { let _ = detect_vcs_cloud_token(line);",
    ),
    (
        "M-02_win_path_bypass",
        "src/rules.rs",
        "if let Some(m) = detect_win_local_path(line) {",
        "if let Some(m) = Option::<String>::None { let _ = detect_win_local_path(line);",
    ),
    (
        "M-03_crlf_detect_bypass",
        "src/rules.rs",
        "if raw.windows(2).any(|w| w == b\"\\r\\n\") {",
        "if false && raw.windows(2).any(|w| w == b\"\\r\\n\") {",
    ),
    (
        "M-04_license_gpl_bypass",
        "src/rules.rs",
        "if lower.contains(\"gpl\") {",
        "if false && lower.contains(\"gpl\") {",
    ),
    (
        "M-05_allowlist_hash_pin_bypass",
        "src/lib.rs",
        "&& a.file_sha256 == file_sha256",
        "&& (!a.file_sha256.is_empty() || !file_sha256.is_empty())",
    ),
]


def run_cargo_test(cwd: Path) -> int:
    proc = subprocess.run(
        ["cargo", "test", "--offline"],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp) / "crate"
        shutil.copytree(
            CRATE_ROOT,
            base,
            ignore=shutil.ignore_patterns("target", "__pycache__", "*.pyc"),
        )
        ctrl = run_cargo_test(base)
        if ctrl != 0:
            print(f"control (no mutation): cargo test exit {ctrl} (FAIL)")
            return 1
        print("control (no mutation): cargo test exit 0 (PASS)")

        survived = []
        for mid, rel, old, new in MUTANTS:
            m_dir = Path(tmp) / mid
            shutil.copytree(base, m_dir)
            target = m_dir / rel
            src = target.read_text(encoding="utf-8")
            if old not in src:
                print(f"{mid}: anchor not found in {rel}")
                return 2
            target.write_text(src.replace(old, new, 1), encoding="utf-8", newline="\n")
            rc = run_cargo_test(m_dir)
            if rc == 0:
                print(f"{mid}: cargo test exit 0 (SURVIVED)")
                survived.append(mid)
            else:
                print(f"{mid}: cargo test exit {rc} (KILLED)")

        if survived:
            print(f"MUTATION CHECK FAILED: survived={survived}")
            return 1
        print(f"MUTATION CHECK OK: control passes, {len(MUTANTS)}/{len(MUTANTS)} killed")
        return 0


if __name__ == "__main__":
    sys.exit(main())
