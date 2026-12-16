//! Regression tests for FIX-01..FIX-04 (execution-reproduced defects).

use std::fs;
use std::path::{Path, PathBuf};
use yr_gates::canon::{canonical_text_sha256, normalize_crlf};
use yr_gates::eea::{check_changed_paths, fixture_matches};
use yr_gates::hazard::{classify, tripwire, HazardLevel, Val};
use yr_gates::pathadmit::{checked_relative, safe_read};
use yr_gates::sha256::sha256_hex;

type T = Result<(), String>;

fn kv(pairs: &[(&str, Val)]) -> Vec<(String, Val)> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.clone())).collect()
}

fn ingress(overrides: &[(&str, Val)]) -> Vec<(String, Val)> {
    let mut base: Vec<(String, Val)> = [
        "reads_untrusted_input",
        "network_egress",
        "filesystem_write",
        "credential_access",
        "process_exec",
        "physical_actuation",
    ]
    .iter()
    .map(|k| (k.to_string(), Val::Bool(false)))
    .collect();
    for (k, v) in overrides {
        for slot in base.iter_mut() {
            if slot.0 == *k {
                slot.1 = v.clone();
            }
        }
    }
    base
}

fn incident(overrides: &[(&str, Val)]) -> Vec<(String, Val)> {
    let mut base: Vec<(String, Val)> = [
        "service_outage",
        "data_breach",
        "injury",
        "fatality",
        "environmental_release",
    ]
    .iter()
    .map(|k| (k.to_string(), Val::Bool(false)))
    .collect();
    for (k, v) in overrides {
        for slot in base.iter_mut() {
            if slot.0 == *k {
                slot.1 = v.clone();
            }
        }
    }
    base
}

// ---------- sha256 known answers ----------
#[test]
fn sha256_known_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

// ---------- FIX-01 ----------
#[test]
fn fix01_all_false_is_h0_pass() {
    let c = classify(&ingress(&[]));
    assert_eq!(c.level, HazardLevel::H0);
    assert!(c.verdict.is_pass());
    assert!(tripwire(&incident(&[])).is_pass());
}

#[test]
fn fix01_typo_key_is_exit_11_not_h0() {
    let mut input = ingress(&[]);
    input.retain(|(k, _)| k != "network_egress");
    input.push(("network_egres".to_string(), Val::Bool(true)));
    let c = classify(&input);
    assert_eq!(c.verdict.exit, 11);
    assert_eq!(c.verdict.code, "UNKNOWN_KEY");
    assert_eq!(c.level, HazardLevel::H3);

    let mut inc = incident(&[]);
    inc.push(("fatalty".to_string(), Val::Bool(true)));
    assert_eq!(tripwire(&inc).exit, 11);
}

#[test]
fn fix01_string_true_is_exit_12_not_no_trip() {
    let c = classify(&ingress(&[("process_exec", Val::Str("true".to_string()))]));
    assert_eq!(c.verdict.exit, 12);
    assert_eq!(c.level, HazardLevel::H3);
    assert_eq!(
        tripwire(&incident(&[("injury", Val::Str("true".to_string()))])).exit,
        12
    );
    assert_eq!(tripwire(&incident(&[("injury", Val::Int(1))])).exit, 12);
    assert_eq!(tripwire(&incident(&[("injury", Val::Null)])).exit, 12);
}

#[test]
fn fix01_missing_and_duplicate_keys_fail_closed() {
    let mut input = ingress(&[]);
    input.pop();
    assert_eq!(classify(&input).verdict.code, "MISSING_KEY");
    let mut dup = ingress(&[]);
    dup.push(("network_egress".to_string(), Val::Bool(false)));
    assert_eq!(classify(&dup).verdict.code, "DUPLICATE_KEY");
    assert_eq!(classify(&kv(&[])).verdict.exit, 11);
}

#[test]
fn fix01_real_true_still_classifies_and_trips() {
    let c = classify(&ingress(&[("credential_access", Val::Bool(true))]));
    assert_eq!(c.level, HazardLevel::H3);
    assert!(c.verdict.is_pass());
    let t = tripwire(&incident(&[("data_breach", Val::Bool(true))]));
    assert_eq!(t.exit, 10);
    assert_eq!(t.code, "TRIPWIRE_TRIPPED");
}

// ---------- FIX-02 ----------
#[test]
fn fix02_empty_changed_paths_is_exit_11() {
    let v = check_changed_paths(&[], &["src"]);
    assert_eq!(v.exit, 11);
    assert_eq!(v.code, "FAIL_CLOSED_EMPTY_CHANGED_PATHS");
}

#[test]
fn fix02_nonempty_inside_allowed_passes_and_outside_fails() {
    assert!(check_changed_paths(&["src/a.rs", "src/b/c.rs"], &["src"]).is_pass());
    assert_eq!(check_changed_paths(&["srcx/a.rs"], &["src"]).code, "PATH_NOT_ALLOWED");
    assert_eq!(check_changed_paths(&["docs/a.md"], &["src"]).exit, 11);
    assert_eq!(check_changed_paths(&["src/../etc"], &["src"]).code, "HOLD_PATH_TRAVERSAL");
    assert_eq!(check_changed_paths(&["src/a"], &[]).exit, 11);
}

// ---------- FIX-03 ----------
#[test]
fn fix03_crlf_and_lf_share_one_digest() {
    let lf = b"line1\nline2\nline3\n";
    let crlf = b"line1\r\nline2\r\nline3\r\n";
    assert_eq!(canonical_text_sha256(lf), canonical_text_sha256(crlf));
    assert_ne!(sha256_hex(lf), sha256_hex(crlf));
    let expected = sha256_hex(lf);
    assert!(fixture_matches(crlf, &expected).is_pass());
    assert!(fixture_matches(lf, &expected).is_pass());
}

#[test]
fn fix03_only_crlf_pairs_are_normalised() {
    assert_eq!(normalize_crlf(b"a\r\nb"), b"a\nb".to_vec());
    assert_eq!(normalize_crlf(b"a\rb"), b"a\rb".to_vec());
    assert_eq!(normalize_crlf(b"a\r\r\nb"), b"a\r\nb".to_vec());
    assert_eq!(normalize_crlf(b"a\r"), b"a\r".to_vec());
}

#[test]
fn fix03_real_content_change_still_mismatches() {
    let expected = sha256_hex(b"alpha\nbeta\n");
    assert_eq!(fixture_matches(b"alpha\r\nGAMMA\r\n", &expected).code, "HASH_MISMATCH");
    assert_eq!(fixture_matches(b"x", "zz").exit, 12);
}

// ---------- FIX-04 ----------
fn tmp(name: &str) -> Result<PathBuf, String> {
    let p = std::env::temp_dir().join(format!("yr_gates_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).map_err(|e| e.to_string())?;
    Ok(p)
}

fn try_symlink(target: &Path, link: &Path, dir: bool) -> bool {
    #[cfg(unix)]
    {
        let _ = dir;
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        if dir {
            std::os::windows::fs::symlink_dir(target, link).is_ok()
        } else {
            std::os::windows::fs::symlink_file(target, link).is_ok()
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (target, link, dir);
        false
    }
}

#[test]
fn fix04_lexical_traversal_and_syntax() {
    for bad in ["../x", "a/../b", "./a", "a//b", "/abs", "a/", ".."] {
        assert_eq!(checked_relative(bad).err().map(|v| v.code), Some("HOLD_PATH_TRAVERSAL"), "{bad}");
    }
    for bad in ["", "a\\b", "C:x", "a:b", "a\0b"] {
        assert_eq!(checked_relative(bad).err().map(|v| v.code), Some("HOLD_PATH_SYNTAX"), "{bad:?}");
    }
    assert_eq!(checked_relative("a/b/c.txt"), Ok(vec!["a", "b", "c.txt"]));
}

#[test]
fn fix04_nul_byte_rejected_before_fs_access() -> T {
    let root = tmp("nul")?;
    let r = safe_read(&root, "a\0b", 1024);
    let _ = fs::remove_dir_all(&root);
    assert_eq!(r.err().map(|v| v.exit), Some(11));
    Ok(())
}

#[test]
fn fix04_regular_read_ok_and_traversal_denied() -> T {
    let root = tmp("reg")?;
    fs::create_dir_all(root.join("d")).map_err(|e| e.to_string())?;
    fs::write(root.join("d").join("f.txt"), b"hello").map_err(|e| e.to_string())?;
    fs::write(root.join("outside.txt"), b"x").map_err(|e| e.to_string())?;
    let ok = safe_read(&root, "d/f.txt", 1024);
    let esc = safe_read(&root.join("d"), "../outside.txt", 1024);
    let _ = fs::remove_dir_all(&root);
    assert_eq!(ok, Ok(b"hello".to_vec()));
    assert_eq!(esc.err().map(|v| v.code), Some("HOLD_PATH_TRAVERSAL"));
    Ok(())
}

#[test]
fn fix04_non_regular_and_oversize_and_missing() -> T {
    let root = tmp("nonreg")?;
    fs::create_dir_all(root.join("dir")).map_err(|e| e.to_string())?;
    fs::write(root.join("big.bin"), vec![7u8; 64]).map_err(|e| e.to_string())?;
    let dir = safe_read(&root, "dir", 1024);
    let big = safe_read(&root, "big.bin", 16);
    let missing = safe_read(&root, "nope.txt", 16);
    let not_dir_root = safe_read(&root.join("big.bin"), "x", 16);
    let _ = fs::remove_dir_all(&root);
    assert_eq!(dir.err().map(|v| v.code), Some("HOLD_NONREGULAR_OR_HARDLINK"));
    assert_eq!(big.err().map(|v| v.code), Some("HOLD_FILE_SIZE_LIMIT"));
    assert_eq!(missing.err().map(|v| v.code), Some("HOLD_INPUT_NOT_FOUND"));
    assert_eq!(not_dir_root.err().map(|v| v.code), Some("HOLD_ROOT_NOT_DIR"));
    Ok(())
}

#[test]
fn fix04_symlink_escape_denied_when_creatable() -> T {
    let root = tmp("link")?;
    let outside = tmp("link_outside")?;
    fs::write(outside.join("secret.txt"), b"secret").map_err(|e| e.to_string())?;
    fs::create_dir_all(root.join("in")).map_err(|e| e.to_string())?;
    let file_link = try_symlink(&outside.join("secret.txt"), &root.join("in").join("l.txt"), false);
    let dir_link = try_symlink(&outside, &root.join("dl"), true);
    let r1 = if file_link { Some(safe_read(&root, "in/l.txt", 1024)) } else { None };
    let r2 = if dir_link { Some(safe_read(&root, "dl/secret.txt", 1024)) } else { None };
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
    if let Some(r) = r1 {
        assert_eq!(r.err().map(|v| v.code), Some("HOLD_PATH_LINK_OR_REPARSE"));
    }
    if let Some(r) = r2 {
        assert_eq!(r.err().map(|v| v.code), Some("HOLD_PATH_LINK_OR_REPARSE"));
    }
    // If the OS refused to create links (no privilege) the lexical/other tests still cover admission.
    Ok(())
}
