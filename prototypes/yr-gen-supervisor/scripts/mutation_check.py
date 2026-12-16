#!/usr/bin/env python3
"""Mutation test harness for yr-gen-supervisor (control + M-01..M-05, isolated copies)."""
import os
import shutil
import subprocess
import sys
import tempfile

CRATE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MUTANTS = [
    (
        "M-01_ro_check_bypass",
        "src/store.rs",
        "if !meta.permissions().readonly() {",
        "if false && !meta.permissions().readonly() {",
    ),
    (
        "M-02_env_gate_bypass",
        "src/supervisor.rs",
        "if gate_code != 0 || verdict != \"ALLOW\" || !boot_eligible {",
        "if false && (gate_code != 0 || verdict != \"ALLOW\" || !boot_eligible) {",
    ),
    (
        "M-03_oracle_bypass",
        "src/supervisor.rs",
        "if !body.contains(must_contain) {",
        "if false && !body.contains(must_contain) {",
    ),
    (
        "M-04_bc_d02_forbid_bypass",
        "src/supervisor.rs",
        "if worker_stdout.contains(forbid) {",
        "if false && worker_stdout.contains(forbid) {",
    ),
    (
        "M-05_ledger_tamper_bypass",
        "src/ledger.rs",
        "if computed != stored_sha {",
        "if false && computed != stored_sha {",
    ),
]


def run_tests(cwd):
    p = subprocess.run(
        ["cargo", "test", "--offline"],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return p.returncode


def main():
    # Control run
    ctrl = run_tests(CRATE_DIR)
    print(f"control (no mutation): cargo test exit {ctrl} ({'PASS' if ctrl == 0 else 'FAIL'})")
    if ctrl != 0:
        sys.exit(1)

    killed = 0
    for mid, rel_file, old, new in MUTANTS:
        tmp = tempfile.mkdtemp(prefix=f"yr_sup_{mid}_")
        try:
            # Copy yr-env-gate binary location relative structure: prototypes/yr-env-gate & prototypes/yr-gen-supervisor
            proto = os.path.join(tmp, "prototypes")
            dst_sup = os.path.join(proto, "yr-gen-supervisor")
            dst_gate = os.path.join(proto, "yr-env-gate", "target", "debug")
            shutil.copytree(
                CRATE_DIR,
                dst_sup,
                ignore=shutil.ignore_patterns("target", "__pycache__"),
            )
            os.makedirs(dst_gate, exist_ok=True)
            src_gate_bin = os.path.join(
                os.path.dirname(CRATE_DIR),
                "yr-env-gate",
                "target",
                "debug",
                "yr-env-gate.exe" if os.name == "nt" else "yr-env-gate",
            )
            shutil.copy2(src_gate_bin, dst_gate)

            fp = os.path.join(dst_sup, rel_file)
            txt = open(fp, "r", encoding="utf-8").read()
            if txt.count(old) != 1:
                print(f"{mid}: PATCH_ERROR (occurrences={txt.count(old)})")
                sys.exit(2)
            with open(fp, "w", encoding="utf-8", newline="\n") as f:
                f.write(txt.replace(old, new, 1))

            rc = run_tests(dst_sup)
            status = "KILLED" if rc != 0 else "SURVIVED"
            print(f"{mid}: cargo test exit {rc} ({status})")
            if rc != 0:
                killed += 1
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    if killed == len(MUTANTS):
        print(f"MUTATION CHECK OK: control passes, {killed}/{len(MUTANTS)} killed")
        sys.exit(0)
    else:
        print(f"MUTATION CHECK FAILED: only {killed}/{len(MUTANTS)} killed")
        sys.exit(1)


if __name__ == "__main__":
    main()
