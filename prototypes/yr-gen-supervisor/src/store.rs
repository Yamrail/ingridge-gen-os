//! Layer 1: Immutable Generation Bundle store & atomic current/previous pointer switching.

use crate::sha256::sha256_file_hex;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const SUMS_FILE: &str = "GENERATION_SHA256SUMS.txt";

pub fn is_valid_gen_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn generation_dir(root: &Path, gen_id: &str) -> io::Result<PathBuf> {
    if !is_valid_gen_id(gen_id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid generation_id: {gen_id}"),
        ));
    }
    Ok(root.join("generations").join(gen_id))
}

fn collect_files_recursive(base: &Path, cur: &Path, out: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_files_recursive(base, &p, out)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(base)
                .map_err(io::Error::other)?
                .to_string_lossy()
                .replace('\\', "/");
            if rel != SUMS_FILE {
                out.push(rel);
            }
        }
    }
    Ok(())
}

/// Seal a generation bundle: verify required layout, write `GENERATION_SHA256SUMS.txt`,
/// and mark all files Read-Only at the OS level.
pub fn seal_generation(root: &Path, gen_id: &str) -> io::Result<String> {
    let gdir = generation_dir(root, gen_id)?;
    for req in ["env_manifest.yaml", "artifacts", "oracles", "rules"] {
        if !gdir.join(req).exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("generation {gen_id} missing required entry: {req}"),
            ));
        }
    }
    let mut rels = Vec::new();
    collect_files_recursive(&gdir, &gdir, &mut rels)?;
    rels.sort();

    let mut lines = String::new();
    for rel in &rels {
        let digest = sha256_file_hex(&gdir.join(rel))?;
        lines.push_str(&digest);
        lines.push_str("  ");
        lines.push_str(rel);
        lines.push('\n');
    }
    let sums_path = gdir.join(SUMS_FILE);
    if sums_path.exists() {
        set_readonly(&sums_path, false)?;
    }
    fs::write(&sums_path, lines.as_bytes())?;

    // Set Read-Only on every file in the generation bundle (immutability guard).
    for rel in &rels {
        set_readonly(&gdir.join(rel), true)?;
    }
    set_readonly(&sums_path, true)?;
    sha256_file_hex(&sums_path)
}

/// Verify a sealed generation bundle: required layout, 100% SHA-256 match, and Read-Only state.
pub fn verify_generation(root: &Path, gen_id: &str) -> Result<usize, String> {
    let gdir = generation_dir(root, gen_id).map_err(|e| e.to_string())?;
    let sums_path = gdir.join(SUMS_FILE);
    if !sums_path.is_file() {
        return Err(format!("missing {SUMS_FILE} in generation {gen_id}"));
    }
    let content = fs::read_to_string(&sums_path).map_err(|e| e.to_string())?;
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, "  ");
        let hex = parts
            .next()
            .ok_or_else(|| "malformed GENERATION_SHA256SUMS line".to_string())?;
        let rel = parts
            .next()
            .ok_or_else(|| "malformed GENERATION_SHA256SUMS path".to_string())?
            .trim();
        if expected.insert(rel.to_string(), hex.to_string()).is_some() {
            return Err(format!("duplicate entry in {SUMS_FILE}: {rel}"));
        }
    }
    if expected.is_empty() {
        return Err(format!("empty {SUMS_FILE} in generation {gen_id}"));
    }

    // Verify no extra/unsealed files exist inside the generation directory.
    let mut actual_rels = Vec::new();
    collect_files_recursive(&gdir, &gdir, &mut actual_rels).map_err(|e| e.to_string())?;
    actual_rels.sort();
    let expected_keys: Vec<String> = expected.keys().cloned().collect();
    if actual_rels != expected_keys {
        return Err(format!(
            "generation {gen_id} file set drift: expected {} files, found {}",
            expected_keys.len(),
            actual_rels.len()
        ));
    }

    for (rel, exp_hex) in &expected {
        let fp = gdir.join(rel);
        let meta = fs::metadata(&fp).map_err(|e| e.to_string())?;
        if !meta.permissions().readonly() {
            return Err(format!("generation {gen_id} file not read-only: {rel}"));
        }
        let got = sha256_file_hex(&fp).map_err(|e| e.to_string())?;
        if got != *exp_hex {
            return Err(format!(
                "generation {gen_id} hash mismatch on {rel}: expected {exp_hex}, got {got}"
            ));
        }
    }
    Ok(expected.len())
}

pub fn set_readonly(path: &Path, ro: bool) -> io::Result<()> {
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_readonly(ro);
    fs::set_permissions(path, perms)
}

fn pointer_dir(root: &Path) -> PathBuf {
    root.join("pointers")
}

pub fn read_current(root: &Path) -> Option<String> {
    let s = fs::read_to_string(pointer_dir(root).join("current")).ok()?;
    let trimmed = s.trim();
    if is_valid_gen_id(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub fn read_previous(root: &Path) -> Option<String> {
    let s = fs::read_to_string(pointer_dir(root).join("previous")).ok()?;
    let trimmed = s.trim();
    if is_valid_gen_id(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Atomic pointer file write (write `.tmp` + flush + rename/replace).
fn atomic_write_pointer(dir: &Path, name: &str, value: &str) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("{name}.tmp"));
    let target = dir.join(name);
    fs::write(&tmp, format!("{value}\n"))?;
    #[cfg(windows)]
    {
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
    }
    fs::rename(&tmp, &target)
}

/// Atomically activate `new_gen_id` as `current`, preserving prior `current` in `previous`.
pub fn atomic_activate(root: &Path, new_gen_id: &str) -> Result<Option<String>, String> {
    verify_generation(root, new_gen_id)?;
    let prev = read_current(root);
    let pdir = pointer_dir(root);
    if let Some(ref p) = prev {
        if p != new_gen_id {
            atomic_write_pointer(&pdir, "previous", p).map_err(|e| e.to_string())?;
        }
    }
    atomic_write_pointer(&pdir, "current", new_gen_id).map_err(|e| e.to_string())?;
    Ok(prev)
}

/// Atomically roll back `current` to the stored `previous` verified generation.
pub fn atomic_rollback(root: &Path) -> Result<(String, String), String> {
    let failed = read_current(root).ok_or_else(|| "no active current generation".to_string())?;
    let prev = read_previous(root)
        .ok_or_else(|| "no previous generation available for rollback".to_string())?;
    if failed == prev {
        return Err("previous generation equals current generation".to_string());
    }
    verify_generation(root, &prev)?;
    let pdir = pointer_dir(root);
    atomic_write_pointer(&pdir, "current", &prev).map_err(|e| e.to_string())?;
    Ok((failed, prev))
}
