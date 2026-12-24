#!/usr/bin/env python3
"""Independent Human-Ratified Statement Invariant Enforcer (Preflight & Postflight).
Zero external dependencies. Fail-Closed (Exit 0 = PASS, Exit 10 = FAIL_CLOSED_HOLD).
"""
import hashlib
import json
import re
import sys
from pathlib import Path

REQUIRED_FIELDS = {
    "statement_id", "statement_version", "statement_type", "authority",
    "approval_evidence_ref", "canonical_source_ref", "canonical_source_revision",
    "canonical_sha256", "language", "scope", "applicable_artifacts",
    "required_presence", "duplicate_policy", "mutation_authority",
    "revocation_authority", "verification_policy", "failure_action", "canonical_text",
}


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def verify_registry_and_anchor(registry_path: Path, trust_anchor_path: Path, expected_enforcer_sha: str | None = None):
    violations = []
    if not trust_anchor_path.is_file():
        return None, ["TRUST_ANCHOR_MISSING"]
    if not registry_path.is_file():
        return None, ["REGISTRY_MISSING"]
    anchor = json.loads(trust_anchor_path.read_text(encoding="utf-8"))
    reg_bytes = registry_path.read_bytes()
    actual_reg_sha = sha256_bytes(reg_bytes)
    if actual_reg_sha != anchor.get("expected_registry_sha256"):
        return None, [f"REGISTRY_TRUST_ANCHOR_MISMATCH:actual={actual_reg_sha}:expected={anchor.get('expected_registry_sha256')}"]
    if expected_enforcer_sha is not None:
        self_sha = sha256_bytes(Path(__file__).read_bytes())
        if self_sha != expected_enforcer_sha:
            return None, [f"VERIFIER_TAMPER_DETECTED:actual={self_sha}:expected={expected_enforcer_sha}"]
    reg = json.loads(reg_bytes.decode("utf-8"))
    if reg.get("registry_revision") != anchor.get("registry_revision"):
        violations.append("STALE_REGISTRY_REVISION")
    if reg.get("governance", {}).get("work_order_override_allowed") is not False:
        violations.append("WORK_ORDER_OVERRIDE_FORBIDDEN")
    if reg.get("governance", {}).get("self_authorization_allowed") is not False:
        violations.append("SELF_AUTHORIZATION_FORBIDDEN")
    for s in reg.get("statements", []):
        missing = REQUIRED_FIELDS - set(s.keys())
        if missing:
            violations.append(f"MISSING_SCHEMA_FIELDS:{s.get('statement_id')}:{sorted(missing)}")
            continue
        if s["authority"] != "HUMAN_RATIFIED" or s["mutation_authority"] != "HUMAN_ONLY" or s["revocation_authority"] != "HUMAN_ONLY":
            violations.append(f"UNAUTHORIZED_STATEMENT_AUTHORITY:{s['statement_id']}")
        calc = sha256_bytes(s["canonical_text"].encode("utf-8"))
        if calc != s["canonical_sha256"]:
            violations.append(f"CANONICAL_SHA256_MISMATCH:{s['statement_id']}")
    return reg, violations


def evaluate_artifact(
    repo_root: Path,
    artifact_rel: str,
    scope: str,
    reg: dict,
    mode: str = "postflight",
    allowed_extra_scopes: list[str] | None = None,
):
    allowed_extra = set(allowed_extra_scopes or [])
    target = repo_root / artifact_rel
    if not target.is_file():
        return {"verdict": "FAIL_CLOSED_HOLD", "violations": [f"ARTIFACT_MISSING:{artifact_rel}"], "missing_items": []}
    txt = target.read_text(encoding="utf-8")
    violations = []
    missing_items = []
    stmt_status = []

    applicable = [s for s in reg["statements"] if s["scope"] == scope and artifact_rel in s["applicable_artifacts"]]
    if not applicable:
        return {"verdict": "FAIL_CLOSED_HOLD", "violations": [f"NO_REGISTERED_STATEMENTS_FOR_SCOPE:{scope}"], "missing_items": []}

    for s in applicable:
        exact_cnt = txt.count(s["canonical_text"])
        stmt_status.append({
            "statement_id": s["statement_id"],
            "language": s["language"],
            "scope": s["scope"],
            "exact_occurrences": exact_cnt,
            "canonical_sha256": s["canonical_sha256"],
        })
        if exact_cnt == 0:
            missing_items.append(s["statement_id"])
            violations.append(f"MISSING_OR_MODIFIED_RATIFIED_STATEMENT:{s['statement_id']}")
        elif exact_cnt > 1:
            violations.append(f"DUPLICATE_SAME_SCOPE_STATEMENT:{s['statement_id']}:count={exact_cnt}")

    # Detect unregistered / unauthorized cross-scope Respect & Scope declarations
    for s in reg["statements"]:
        if s["scope"] != scope and s["scope"] not in allowed_extra:
            if s["canonical_text"] in txt or s["canonical_text"].splitlines()[0] in txt:
                violations.append(f"UNAUTHORIZED_CROSS_SCOPE_STATEMENT:{s['statement_id']}:scope={s['scope']}")

    # Detect multiple Respect & Scope headings unless explicitly authorized via distinct registered scope
    en_headings = len(re.findall(r"(?i)Respect\s*&\s*Scope\s+Notice", txt))
    ja_headings = len(re.findall(r"尊重と適用範囲の宣言", txt))
    max_allowed = 1 + len(allowed_extra)
    if en_headings > max_allowed:
        violations.append(f"DUPLICATE_EN_RESPECT_SECTION:count={en_headings}:max={max_allowed}")
    if ja_headings > max_allowed:
        violations.append(f"DUPLICATE_JA_RESPECT_SECTION:count={ja_headings}:max={max_allowed}")

    # Check forbidden unsupported endorsement claims
    for pat in reg.get("forbidden_endorsement_patterns", []):
        if pat.lower() in txt.lower():
            violations.append(f"UNSUPPORTED_ENDORSEMENT_CLAIM:{pat}")

    # Check required license & third-party attribution references
    for ref in reg.get("required_license_references", []):
        ref_file = repo_root / ref["file"]
        if not ref_file.is_file():
            violations.append(f"REFERENCED_LICENSE_FILE_MISSING:{ref['file']}")
        if ref["required_token"] not in txt:
            missing_items.append(f"LICENSE_REF:{ref['file']}")
            if mode == "postflight":
                violations.append(f"MISSING_LICENSE_REFERENCE:{ref['file']}")

    verdict = "PASS" if not violations else "FAIL_CLOSED_HOLD"
    return {
        "mode": mode,
        "artifact": artifact_rel,
        "scope": scope,
        "verdict": verdict,
        "violations": violations,
        "missing_items": missing_items,
        "statements": stmt_status,
    }


def main():
    if len(sys.argv) < 6:
        print("usage: yr_statement_enforcer.py <preflight|postflight> <repo_root> <artifact_rel> <scope> <registry_path> <trust_anchor_path>", file=sys.stderr)
        sys.exit(10)
    mode, repo_root, artifact_rel, scope, reg_p, anc_p = sys.argv[1:7]
    reg, reg_v = verify_registry_and_anchor(Path(reg_p), Path(anc_p))
    if reg is None or reg_v:
        print(json.dumps({"mode": mode, "verdict": "FAIL_CLOSED_HOLD", "violations": reg_v}, indent=2))
        sys.exit(10)
    res = evaluate_artifact(Path(repo_root), artifact_rel, scope, reg, mode=mode)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    sys.exit(0 if res["verdict"] == "PASS" else 10)


if __name__ == "__main__":
    main()
