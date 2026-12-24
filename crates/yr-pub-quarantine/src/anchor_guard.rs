//! R012 Track 2: Zero-dependency Preflight Anchor Guard (GR_01..GR_06, Exit 0 / 21..26).
//! Hardened against duplicate JSON keys (ADV_V15) and leading-zero numbers (C06).

use crate::json_mini::{contains_nul_char, escape_json_str, parse_json_no_nul, JsonVal};
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorGuardVerdict {
    pub status: String,
    pub failed_gate: Option<String>,
    pub exit_code: i32,
    pub reason: String,
    pub checked_hashes: BTreeMap<String, String>,
}

impl AnchorGuardVerdict {
    pub fn fail(gate: &str, exit_code: i32, reason: &str, checked: &BTreeMap<String, String>) -> Self {
        Self {
            status: "FAIL".to_string(),
            failed_gate: Some(gate.to_string()),
            exit_code,
            reason: reason.to_string(),
            checked_hashes: checked.clone(),
        }
    }

    pub fn pass(checked: BTreeMap<String, String>) -> Self {
        Self {
            status: "PASS".to_string(),
            failed_gate: None,
            exit_code: 0,
            reason: "All GR_01..GR_06 gates passed".to_string(),
            checked_hashes: checked,
        }
    }

    pub fn to_json_pretty(&self) -> String {
        let gate_json = match &self.failed_gate {
            Some(g) => escape_json_str(g),
            None => "null".to_string(),
        };
        let mut lines = Vec::new();
        for (k, v) in &self.checked_hashes {
            lines.push(format!("    {}: {}", escape_json_str(k), escape_json_str(v)));
        }
        let checked_block = if lines.is_empty() {
            "{}".to_string()
        } else {
            format!("{{\n{}\n  }}", lines.join(",\n"))
        };
        format!(
            "{{\n  \"status\": {},\n  \"failed_gate\": {},\n  \"exit_code\": {},\n  \"reason\": {},\n  \"checked_hashes\": {}\n}}",
            escape_json_str(&self.status),
            gate_json,
            self.exit_code,
            escape_json_str(&self.reason),
            checked_block
        )
    }
}

fn is_hex_len(s: &str, expected: usize) -> bool {
    s.len() == expected && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn scope_rank(s: &str) -> Option<u8> {
    match s {
        "VISUAL_ONLY" => Some(1),
        "DOCS" => Some(2),
        "DATA" => Some(3),
        "SECURITY" => Some(4),
        "FULL_RELEASE" => Some(5),
        _ => None,
    }
}

fn resolve_rel(raw: &str, base_dir: &Path) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() { p } else { base_dir.join(p) }
}

fn sha256_file_local(p: &Path) -> Result<String, String> {
    let bytes = fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?;
    Ok(sha256_hex(&bytes))
}

pub fn evaluate_anchor_manifest(
    manifest_val: &JsonVal,
    base_dir: &Path,
    remote_heads_mock: Option<&JsonVal>,
) -> AnchorGuardVerdict {
    let mut checked = BTreeMap::new();
    if contains_nul_char(manifest_val) {
        return AnchorGuardVerdict::fail("GR_01", 21, "Embedded NUL (\\u0000) forbidden in security-critical manifest (CE-STRESS-04)", &checked);
    }
    if let Some(rm) = remote_heads_mock {
        if contains_nul_char(rm) {
            return AnchorGuardVerdict::fail("GR_02", 22, "Embedded NUL (\\u0000) forbidden in remote heads manifest (CE-STRESS-04)", &checked);
        }
    }
    let Some(manifest) = manifest_val.as_obj() else {
        return AnchorGuardVerdict::fail("GR_01", 21, "Manifest root must be JSON object", &checked);
    };

    // GR_01 (Exit 21)
    let Some(repos) = manifest.get("target_repositories").and_then(JsonVal::as_arr).filter(|a| !a.is_empty()) else {
        return AnchorGuardVerdict::fail("GR_01", 21, "target_repositories is empty", &checked);
    };
    for r in repos {
        let Some(obj) = r.as_obj() else {
            return AnchorGuardVerdict::fail("GR_01", 21, "Invalid repository entry", &checked);
        };
        let rid = obj.get("repo_id").and_then(JsonVal::as_str).unwrap_or("<unknown>");
        let sha = obj.get("base_commit_sha").and_then(JsonVal::as_str).unwrap_or("");
        if !is_hex_len(sha, 40) {
            return AnchorGuardVerdict::fail("GR_01", 21, &format!("Invalid base_commit_sha for {rid}: {sha:?}"), &checked);
        }
    }

    // GR_02 (Exit 22)
    let Some(heads) = remote_heads_mock.and_then(JsonVal::as_obj) else {
        return AnchorGuardVerdict::fail("GR_02", 22, "Remote HEAD manifest required (--remote-heads-json)", &checked);
    };
    for r in repos {
        let Some(obj) = r.as_obj() else {
            return AnchorGuardVerdict::fail("GR_02", 22, "Invalid repository entry", &checked);
        };
        let rid = obj.get("repo_id").and_then(JsonVal::as_str).unwrap_or("");
        let expected = obj.get("base_commit_sha").and_then(JsonVal::as_str).unwrap_or("");
        let Some(actual_val) = heads.get(rid) else {
            return AnchorGuardVerdict::fail("GR_02", 22, &format!("Remote HEAD unavailable for {rid}"), &checked);
        };
        if actual_val.is_null() {
            return AnchorGuardVerdict::fail("GR_02", 22, &format!("Remote HEAD fetch failed (null) for {rid}"), &checked);
        }
        let Some(actual) = actual_val.as_str() else {
            return AnchorGuardVerdict::fail("GR_02", 22, &format!("Remote HEAD not string for {rid}"), &checked);
        };
        checked.insert(format!("remote_head:{rid}"), actual.to_string());
        if actual != expected {
            return AnchorGuardVerdict::fail("GR_02", 22, &format!("Remote HEAD drift for {rid}: expected={expected}, actual={actual}"), &checked);
        }
    }

    // GR_03 (Exit 23)
    let req_scope = manifest.get("required_scope").and_then(JsonVal::as_str).unwrap_or("FULL_RELEASE");
    let Some(rpath_s) = manifest.get("acceptance_receipt_path").and_then(JsonVal::as_str).filter(|s| !s.is_empty()) else {
        return AnchorGuardVerdict::fail("GR_03", 23, "Missing acceptance_receipt_path", &checked);
    };
    let exp_rsha = manifest.get("acceptance_receipt_sha256").and_then(JsonVal::as_str).unwrap_or("");
    let rpath = resolve_rel(rpath_s, base_dir);
    if !rpath.is_file() {
        return AnchorGuardVerdict::fail("GR_03", 23, &format!("Receipt not found: {}", rpath.display()), &checked);
    }
    let act_rsha = match sha256_file_local(&rpath) {
        Ok(h) => h,
        Err(e) => return AnchorGuardVerdict::fail("GR_03", 23, &e, &checked),
    };
    checked.insert("acceptance_receipt_sha256".to_string(), act_rsha.clone());
    if !is_hex_len(exp_rsha, 64) || act_rsha != exp_rsha {
        return AnchorGuardVerdict::fail("GR_03", 23, "Acceptance receipt SHA-256 mismatch", &checked);
    }
    let raw_rec = match fs::read_to_string(&rpath) {
        Ok(s) => s,
        Err(e) => return AnchorGuardVerdict::fail("GR_03", 23, &format!("Receipt read failed: {e}"), &checked),
    };
    let rec_val = match parse_json_no_nul(&raw_rec) {
        Ok(v) => v,
        Err(e) => return AnchorGuardVerdict::fail("GR_03", 23, &format!("Receipt JSON parse failed: {e}"), &checked),
    };
    let Some(receipt) = rec_val.as_obj() else {
        return AnchorGuardVerdict::fail("GR_03", 23, "Receipt root must be JSON object", &checked);
    };
    let rec_scope = receipt.get("scope").and_then(JsonVal::as_str).unwrap_or("");
    let (Some(rec_rank), Some(req_rank)) = (scope_rank(rec_scope), scope_rank(req_scope)) else {
        return AnchorGuardVerdict::fail("GR_03", 23, &format!("Invalid scope enum: receipt={rec_scope:?}, required={req_scope:?}"), &checked);
    };
    if rec_rank < req_rank {
        return AnchorGuardVerdict::fail("GR_03", 23, &format!("Insufficient scope: got {rec_scope}, required {req_scope}"), &checked);
    }

    // GR_04 (Exit 24)
    let Some(ppath_s) = manifest.get("invariant_pack_path").and_then(JsonVal::as_str).filter(|s| !s.is_empty()) else {
        return AnchorGuardVerdict::fail("GR_04", 24, "Missing invariant_pack_path", &checked);
    };
    let exp_psha = manifest.get("invariant_pack_sha256").and_then(JsonVal::as_str).unwrap_or("");
    let ppath = resolve_rel(ppath_s, base_dir);
    if !ppath.is_file() {
        return AnchorGuardVerdict::fail("GR_04", 24, &format!("Invariant pack missing: {}", ppath.display()), &checked);
    }
    let act_psha = match sha256_file_local(&ppath) {
        Ok(h) => h,
        Err(e) => return AnchorGuardVerdict::fail("GR_04", 24, &e, &checked),
    };
    checked.insert("invariant_pack_sha256".to_string(), act_psha.clone());
    if !is_hex_len(exp_psha, 64) || act_psha != exp_psha {
        return AnchorGuardVerdict::fail("GR_04", 24, "Invariant pack SHA-256 mismatch", &checked);
    }

    // GR_05 (Exit 25)
    let base_status = receipt.get("status").and_then(JsonVal::as_str).unwrap_or("");
    if base_status != "ACCEPTED" {
        return AnchorGuardVerdict::fail("GR_05", 25, &format!("Unaccepted stage chaining blocked: status={base_status:?}"), &checked);
    }

    // GR_06 (Exit 26)
    if let Some(assets) = manifest.get("canonical_assets").and_then(JsonVal::as_arr) {
        for a in assets {
            let Some(obj) = a.as_obj() else {
                return AnchorGuardVerdict::fail("GR_06", 26, "Invalid canonical_assets entry", &checked);
            };
            let raw_p = obj.get("path").and_then(JsonVal::as_str).unwrap_or("");
            let exp_a = obj.get("sha256").and_then(JsonVal::as_str).unwrap_or("");
            let apath = resolve_rel(raw_p, base_dir);
            if !apath.is_file() {
                return AnchorGuardVerdict::fail("GR_06", 26, &format!("Canonical asset missing: {raw_p}"), &checked);
            }
            let act_a = match sha256_file_local(&apath) {
                Ok(h) => h,
                Err(e) => return AnchorGuardVerdict::fail("GR_06", 26, &e, &checked),
            };
            checked.insert(format!("asset:{raw_p}"), act_a.clone());
            if !is_hex_len(exp_a, 64) || act_a != exp_a {
                return AnchorGuardVerdict::fail("GR_06", 26, &format!("Canonical asset SHA-256 mismatch: {raw_p}"), &checked);
            }
        }
    }

    AnchorGuardVerdict::pass(checked)
}
