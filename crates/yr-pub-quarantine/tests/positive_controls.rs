use std::fs;
use std::path::{Path, PathBuf};
use yr_pub_quarantine::sha256::sha256_hex;
use yr_pub_quarantine::{render_json, scan_tree, AllowlistEntry, EXIT_PASS, EXIT_REJECT};

fn fresh_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("yr_pq_test_{name}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn seed_valid_apache_root(dir: &Path) {
    fs::write(
        dir.join("LICENSE"),
        "Apache License\nVersion 2.0, January 2004\n",
    )
    .unwrap();
    fs::write(dir.join("NOTICE"), "Copyright 2026 Takehiro Otsu / YamRail\n").unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nlicense = \"Apache-2.0\"\n",
    )
    .unwrap();
}

#[test]
fn positive_control_clean_tree_passes() {
    let dir = fresh_dir("clean");
    seed_valid_apache_root(&dir);
    fs::write(dir.join("ok.json"), "{\"ok\":true}\n").unwrap();
    let r = scan_tree(&dir, &[], true).unwrap();
    assert_eq!(r.exit_code, EXIT_PASS);
    assert!(r.violations.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn positive_control_token_and_key_rejected_without_raw_echo() {
    let dir = fresh_dir("tokens");
    seed_valid_apache_root(&dir);
    let fake_gh = format!("{}{}", concat!("gh", "p_"), "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
    let fake_key = format!("{}RSA {}", concat!("-----", "BEGIN "), concat!("PRIVATE ", "KEY-----"));
    let body = format!("token = \"{fake_gh}\"\n{fake_key}\n");
    fs::write(dir.join("leak.txt"), &body).unwrap();

    let r = scan_tree(&dir, &[], true).unwrap();
    assert_eq!(r.exit_code, EXIT_REJECT);
    assert!(r.violations.iter().any(|v| v.rule_id == "PQ02_VCS_CLOUD_TOKEN"));
    assert!(r.violations.iter().any(|v| v.rule_id == "PQ01_PRIVATE_KEY"));
    let rendered = render_json(&r);
    assert!(!rendered.contains(&fake_gh), "raw token must never appear in report");
    assert!(!rendered.contains(&fake_key), "raw key header must never appear in report");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn positive_control_local_paths_single_and_double_escaped_rejected() {
    let dir = fresh_dir("paths");
    seed_valid_apache_root(&dir);
    let win_single = format!("C:{0}Users{0}alice{0}proj", "\\");
    let win_double = format!("C:{0}{0}Users{0}{0}bob{0}{0}proj", "\\");
    let unix_home = format!("{0}home{0}carol{0}src", "/");
    fs::write(
        dir.join("paths.txt"),
        format!("{win_single}\n{win_double}\n{unix_home}\n"),
    )
    .unwrap();

    let r = scan_tree(&dir, &[], true).unwrap();
    assert_eq!(r.exit_code, EXIT_REJECT);
    let win_hits = r
        .violations
        .iter()
        .filter(|v| v.rule_id == "PQ06_WIN_LOCAL_PATH")
        .count();
    let unix_hits = r
        .violations
        .iter()
        .filter(|v| v.rule_id == "PQ07_UNIX_LOCAL_PATH")
        .count();
    assert_eq!(win_hits, 2);
    assert_eq!(unix_hits, 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn positive_control_crlf_and_bad_json_rejected() {
    let dir = fresh_dir("crlf_json");
    seed_valid_apache_root(&dir);
    fs::write(dir.join("win.txt"), "hello\r\nworld\r\n").unwrap();
    fs::write(dir.join("broken.json"), "{not valid json}\n").unwrap();
    let r = scan_tree(&dir, &[], true).unwrap();
    assert_eq!(r.exit_code, EXIT_REJECT);
    assert!(r.violations.iter().any(|v| v.rule_id == "PQ09_CRLF_LINE_ENDING"));
    assert!(r.violations.iter().any(|v| v.rule_id == "PQ10_JSON_SYNTAX"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn positive_control_unapproved_gpl_license_rejected() {
    let dir = fresh_dir("gpl");
    seed_valid_apache_root(&dir);
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"bad\"\nversion = \"0.1.0\"\nlicense = \"Apache-2.0 OR GPL-3.0\"\n",
    )
    .unwrap();
    let r = scan_tree(&dir, &[], true).unwrap();
    assert_eq!(r.exit_code, EXIT_REJECT);
    assert!(r.violations.iter().any(|v| v.rule_id == "PQ11_LICENSE_POLICY"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn allowlist_is_hash_pinned_and_fails_closed_on_drift() {
    let dir = fresh_dir("allowlist");
    seed_valid_apache_root(&dir);
    let synth = format!("{0}home{0}u{0}test.txt\n", "/");
    let fpath = dir.join("golden.jsonl");
    fs::write(&fpath, format!("{{\"p\":\"{}\"}}\n", synth.trim())).unwrap();
    let raw = fs::read(&fpath).unwrap();
    let sha = sha256_hex(&raw);

    let al = vec![AllowlistEntry {
        file: "golden.jsonl".to_string(),
        line: 1,
        rule_id: "PQ07_UNIX_LOCAL_PATH".to_string(),
        file_sha256: sha,
        reason: "synthetic golden fixture".to_string(),
    }];
    let r1 = scan_tree(&dir, &al, true).unwrap();
    assert_eq!(r1.exit_code, EXIT_PASS);
    assert_eq!(r1.allowlisted_count, 1);

    // Mutate file -> hash drifts -> allowlist must fail closed!
    fs::write(&fpath, format!("{{\"p\":\"{}\",\"x\":1}}\n", synth.trim())).unwrap();
    let r2 = scan_tree(&dir, &al, true).unwrap();
    assert_eq!(r2.exit_code, EXIT_REJECT);
    assert_eq!(r2.allowlisted_count, 0);
    let _ = fs::remove_dir_all(&dir);
}
