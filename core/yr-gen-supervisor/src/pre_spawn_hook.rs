//! yr-gen-supervisor pre-spawn hook: GR_04 (Exit 24) and GR_06 (Exit 26).
//! Zero external crates; reuses crate::sha256::sha256_file_hex.

use crate::sha256::sha256_file_hex;
use std::path::Path;

pub const EXIT_GR04_INVARIANT_PACK: i32 = 24;
pub const EXIT_GR06_CANONICAL_ASSET: i32 = 26;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookFailure {
    pub gate: &'static str,
    pub exit_code: i32,
    pub reason: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// GR_04: Verify unified invariant pack existence & SHA-256 before worker spawn.
pub fn verify_gr04_invariant_pack(pack_path: &Path, expected_sha256: &str) -> Result<String, HookFailure> {
    if !pack_path.is_file() {
        return Err(HookFailure {
            gate: "GR_04",
            exit_code: EXIT_GR04_INVARIANT_PACK,
            reason: format!("Invariant pack missing: {}", pack_path.display()),
        });
    }
    let actual = sha256_file_hex(pack_path).map_err(|e| HookFailure {
        gate: "GR_04",
        exit_code: EXIT_GR04_INVARIANT_PACK,
        reason: format!("Invariant pack read error: {e}"),
    })?;
    if !is_hex64(expected_sha256) || actual != expected_sha256 {
        return Err(HookFailure {
            gate: "GR_04",
            exit_code: EXIT_GR04_INVARIANT_PACK,
            reason: "Invariant pack SHA-256 mismatch".to_string(),
        });
    }
    Ok(actual)
}

/// GR_06: Verify canonical assets exist and match pinned SHA-256 before worker spawn.
pub fn verify_gr06_canonical_assets(assets: &[(&Path, &str)]) -> Result<Vec<String>, HookFailure> {
    let mut verified = Vec::with_capacity(assets.len());
    for &(path, exp) in assets {
        if !path.is_file() {
            return Err(HookFailure {
                gate: "GR_06",
                exit_code: EXIT_GR06_CANONICAL_ASSET,
                reason: format!("Canonical asset missing: {}", path.display()),
            });
        }
        let actual = sha256_file_hex(path).map_err(|e| HookFailure {
            gate: "GR_06",
            exit_code: EXIT_GR06_CANONICAL_ASSET,
            reason: format!("Canonical asset read error: {e}"),
        })?;
        if !is_hex64(exp) || actual != exp {
            return Err(HookFailure {
                gate: "GR_06",
                exit_code: EXIT_GR06_CANONICAL_ASSET,
                reason: format!("Canonical asset SHA-256 mismatch: {}", path.display()),
            });
        }
        verified.push(actual);
    }
    Ok(verified)
}
