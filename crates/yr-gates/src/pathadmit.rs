//! FIX-04: bounded local path admission (portable_io equivalent).
//! Not an OS sandbox; it rejects lexical escapes, links, and non-regular files.

use crate::verdict::Verdict;
use std::fs;
use std::io::Read;
use std::path::Path;

const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];

/// Windows aliasing patterns: trailing dot/space, reserved device stems (with or without
/// extension), and 8.3 short names (`~` followed by a digit). Applied on every platform.
pub fn component_aliasing(c: &str) -> bool {
    if c.ends_with('.') || c.ends_with(' ') {
        return true;
    }
    let stem = c.split('.').next().unwrap_or("").trim_end_matches(' ').to_ascii_uppercase();
    let numbered = |p: &str| {
        stem.strip_prefix(p)
            .is_some_and(|d| d.len() == 1 && d.as_bytes().first().is_some_and(|b| (b'1'..=b'9').contains(b)))
    };
    if RESERVED.contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        return true;
    }
    let b = c.as_bytes();
    b.windows(2).any(|w| w[0] == b'~' && w[1].is_ascii_digit())
}

/// R011_P3_01 (RCA_X03): Universal invisible/spoofing Unicode characters (BiDi, ZWSP, WJ, BOM).
fn is_unicode_spoof(c: char) -> bool {
    matches!(
        c as u32,
        0x061C | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060 | 0x2066..=0x2069 | 0xFEFF
    )
}

/// Lexical check of a relative POSIX-style name. Returns its components.
pub fn checked_relative(name: &str) -> Result<Vec<&str>, Verdict> {
    if name.is_empty() || name.contains('\\') || name.contains(':') || name.chars().any(char::is_control) {
        return Err(Verdict::deny("HOLD_PATH_SYNTAX"));
    }
    if name.chars().any(is_unicode_spoof) {
        return Err(Verdict::deny("HOLD_PATH_UNICODE_SPOOF"));
    }
    let parts: Vec<&str> = name.split('/').collect();
    if parts.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
        return Err(Verdict::deny("HOLD_PATH_TRAVERSAL"));
    }
    if parts.iter().any(|p| component_aliasing(p)) {
        return Err(Verdict::deny("HOLD_PATH_WINDOWS_ALIAS"));
    }
    Ok(parts)
}

/// PATCH-1: refuse UNC / NT-device / URL-style / drive-relative roots, then walk every ancestor
/// of the root with `symlink_metadata` and refuse links / reparse points before any canonicalize.
pub fn reject_network_or_device_root(root: &str) -> Result<(), Verdict> {
    let b = root.as_bytes();
    let drive_relative = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && !matches!(b.get(2), Some(b'/' | b'\\'));
    if root.is_empty()
        || root.chars().any(char::is_control)
        || root.starts_with("\\\\")
        || root.starts_with("//")
        || root.contains("://")
        || drive_relative
    {
        return Err(Verdict::sandbox("HOLD_ROOT_NETWORK_DEVICE_OR_DRIVE_RELATIVE"));
    }
    for anc in Path::new(root).ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(anc).map_err(|_| Verdict::deny("HOLD_INPUT_NOT_FOUND"))?;
        if is_link(&meta) {
            return Err(Verdict::sandbox("HOLD_ROOT_ANCESTOR_LINK"));
        }
    }
    Ok(())
}

pub fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x400 != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(unix)]
fn multi_linked(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() != 1
}

/// Windows limitation (RT-MED-02): hardlink counts need Win32 `GetFileInformationByHandle`
/// (FFI) or an unstable std API, so hardlinks are NOT detected here. Isolate the workspace instead.
#[cfg(not(unix))]
fn multi_linked(_meta: &fs::Metadata) -> bool {
    false
}

/// Read a regular file below `root`, rejecting links, escapes and oversize files.
pub fn safe_read(root: &Path, relative: &str, max_bytes: u64) -> Result<Vec<u8>, Verdict> {
    let comps = checked_relative(relative)?;
    reject_network_or_device_root(&root.to_string_lossy())?;
    let root_meta =
        fs::symlink_metadata(root).map_err(|_| Verdict::deny("HOLD_INPUT_NOT_FOUND"))?;
    if is_link(&root_meta) {
        return Err(Verdict::deny("HOLD_ROOT_LINK"));
    }
    if !root_meta.is_dir() {
        return Err(Verdict::deny("HOLD_ROOT_NOT_DIR"));
    }
    let mut p = root.to_path_buf();
    let mut last = root_meta;
    for c in &comps {
        p.push(c);
        last = fs::symlink_metadata(&p).map_err(|_| Verdict::deny("HOLD_INPUT_NOT_FOUND"))?;
        if is_link(&last) {
            return Err(Verdict::deny("HOLD_PATH_LINK_OR_REPARSE"));
        }
    }
    if !last.is_file() || multi_linked(&last) {
        return Err(Verdict::deny("HOLD_NONREGULAR_OR_HARDLINK"));
    }
    if last.len() > max_bytes {
        return Err(Verdict::deny("HOLD_FILE_SIZE_LIMIT"));
    }
    let canon_root =
        fs::canonicalize(root).map_err(|_| Verdict::deny("HOLD_INPUT_NOT_FOUND"))?;
    let canon_p = fs::canonicalize(&p).map_err(|_| Verdict::deny("HOLD_INPUT_NOT_FOUND"))?;
    if !canon_p.starts_with(&canon_root) {
        return Err(Verdict::deny("HOLD_PATH_ESCAPE"));
    }
    let file = fs::File::open(&p).map_err(|_| Verdict::deny("HOLD_OPEN_FAILED"))?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| Verdict::deny("HOLD_READ_FAILED"))?;
    if u64::try_from(buf.len()).map_or(true, |n| n > max_bytes) {
        return Err(Verdict::deny("HOLD_FILE_CHANGED_OR_LIMIT"));
    }
    Ok(buf)
}

#[cfg(test)]
mod r011_p3_01_pathadmit_regression_tests {
    use super::*;

    #[test]
    fn r011_p6_05_rejects_bidi_rlo_and_zwsp_preserves_japanese_path() {
        let e1 = checked_relative("docs/report\u{202E}fdp.exe").expect_err("BiDi RLO must be denied");
        assert_eq!(e1.code, "HOLD_PATH_UNICODE_SPOOF");

        let e2 = checked_relative("docs/file\u{200B}.dxf").expect_err("ZWSP must be denied");
        assert_eq!(e2.code, "HOLD_PATH_UNICODE_SPOOF");

        let e3 = checked_relative("\u{FEFF}docs/spec.dxf").expect_err("BOM must be denied");
        assert_eq!(e3.code, "HOLD_PATH_UNICODE_SPOOF");

        // Positive control: benign Japanese relative path must pass
        let ok = checked_relative("図面/仕様書_v1.dxf").expect("benign Japanese path must pass");
        assert_eq!(ok, vec!["図面", "仕様書_v1.dxf"]);
    }
}
