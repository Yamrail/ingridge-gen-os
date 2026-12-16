#!/usr/bin/env python3
"""Zero-dependency Python bridge for `yr-cvss4` CLI (UTF-8 fixed, board-dag adapter)."""
import json
import os
import subprocess
from pathlib import Path


class Cvss4BridgeError(ValueError):
    """Raised when `yr-cvss4` rejects a vector or fails to execute."""


def default_binary_path() -> str:
    root = Path(__file__).resolve().parent.parent
    exe = "yr-cvss4.exe" if os.name == "nt" else "yr-cvss4"
    for profile in ("release", "debug"):
        cand = root / "target" / profile / exe
        if cand.exists():
            return str(cand)
    return exe


def _run_cli(args: list[str], binary: str | None = None, stdin_text: str | None = None) -> tuple[int, str, str]:
    bin_path = binary or default_binary_path()
    r = subprocess.run(
        [bin_path, *args],
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
    )
    return r.returncode, r.stdout, r.stderr


def score_vector(vector: str, binary: str | None = None) -> dict:
    rc, out, err = _run_cli(["score", vector], binary=binary)
    if rc != 0:
        raise Cvss4BridgeError(err.strip() or f"yr-cvss4 exited with {rc}")
    return json.loads(out)


def diff_vectors(old_vector: str, new_vector: str, binary: str | None = None) -> dict:
    rc, out, err = _run_cli(["diff", old_vector, new_vector], binary=binary)
    if rc != 0:
        raise Cvss4BridgeError(err.strip() or f"yr-cvss4 exited with {rc}")
    return json.loads(out)


def batch_score(vectors: list[str], binary: str | None = None) -> list[dict]:
    payload = "\n".join(vectors) + ("\n" if vectors else "")
    rc, out, err = _run_cli(["batch-jsonl"], binary=binary, stdin_text=payload)
    if rc != 0:
        raise Cvss4BridgeError(err.strip() or f"yr-cvss4 batch-jsonl exited with {rc}")
    return [json.loads(line) for line in out.splitlines() if line.strip()]
