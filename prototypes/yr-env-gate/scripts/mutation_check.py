#!/usr/bin/env python3
"""Mutation check for yr-env-gate (M-01..M-05).

Copies the crate to a temp dir, applies one mutation at a time, and
requires the test suite to FAIL (mutant killed). A control run without
mutation must pass. Exit 0 only if control passes and all mutants die.
"""
import os
import shutil
import subprocess
import sys
import tempfile

CRATE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CARGO = os.path.expanduser("~/.cargo/bin/cargo")
if not os.path.exists(CARGO):
    CARGO = "cargo"

MUTATIONS = [
    (
        "M-01 digest comparison inverted",
        "src/gate.rs",
        "    actual == expected",
        "    actual != expected",
    ),
    (
        "M-02 temperature==0.0 check relaxed",
        "src/manifest.rs",
        "    if dp.temperature != 0.0 {",
        "    if dp.temperature < -1.0 {",
    ),
    (
        "M-03 prefix_cache==false check removed",
        "src/manifest.rs",
        "    if dp.prefix_cache {",
        "    if false && dp.prefix_cache {",
    ),
    (
        "M-04 missing artifact falls back to ALLOW",
        "src/gate.rs",
        """        Err(FileHashError::NotFound) => fails.push(FailedCheck::new(
            "CHK-02",
            "ARTIFACT_NOT_FOUND",
            format!("{label} {}: file not found", spec.path),
            EXIT_ARTIFACT,
        )),""",
        "        Err(FileHashError::NotFound) => {},",
    ),
    (
        "M-05 missing-snapshot requirement removed (ALLOW fall-through)",
        "src/gate.rs",
        "    if input.snapshot_text.is_none() && !input.manifest_only {",
        "    if false && input.snapshot_text.is_none() && !input.manifest_only {",
    ),
]


def run_suite(workdir):
    proc = subprocess.run(
        [CARGO, "test", "--offline", "--quiet"],
        cwd=workdir,
        capture_output=True,
        text=True,
    )
    return proc.returncode


def fresh_copy(parent, name):
    dst = os.path.join(parent, name)
    shutil.copytree(
        CRATE,
        dst,
        ignore=shutil.ignore_patterns("target"),
    )
    return dst


def main():
    failures = []
    with tempfile.TemporaryDirectory(prefix="yr-env-gate-mutation-") as tmp:
        control = fresh_copy(tmp, "control")
        code = run_suite(control)
        print(f"control (no mutation): cargo test exit {code} "
              f"({'PASS as required' if code == 0 else 'FAIL - suite broken'})")
        if code != 0:
            failures.append("control")

        for i, (label, rel, old, new) in enumerate(MUTATIONS):
            work = fresh_copy(tmp, f"mutant{i}")
            path = os.path.join(work, rel)
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            if text.count(old) != 1:
                print(f"{label}: MUTATION ANCHOR NOT UNIQUE/FOUND in {rel} "
                      f"(count={text.count(old)})")
                failures.append(label)
                continue
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text.replace(old, new))
            code = run_suite(work)
            killed = code != 0
            print(f"{label}: cargo test exit {code} "
                  f"({'KILLED' if killed else 'SURVIVED'})")
            if not killed:
                failures.append(label)

    if failures:
        print("MUTATION CHECK FAILED:", ", ".join(failures))
        return 1
    print("MUTATION CHECK OK: control passes, M-01..M-05 all killed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
