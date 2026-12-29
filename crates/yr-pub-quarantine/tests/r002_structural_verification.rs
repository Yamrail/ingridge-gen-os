#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use yr_pub_quarantine::check_symlink_boundaries;
use yr_pub_quarantine::rules::scan_rust_source_inclusions;

#[cfg(unix)]
fn make_temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pq11_r002_{tag}_{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("core/sup/src")).unwrap();
    fs::create_dir_all(dir.join("crates/app/src")).unwrap();
    fs::write(dir.join("core/sup/src/secret.rs"), "pub fn s() {}\n").unwrap();
    fs::write(dir.join("crates/app/src/util.rs"), "pub fn u() {}\n").unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn layer1_symlink_ce_r002_fs_001_to_006_and_positive() {
    let root = make_temp_root("symlinks");
    let outside = root.parent().unwrap().join(format!(
        "pq11_outside_{}",
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::write(&outside, "external").unwrap();

    // CE-R002-FS-001: Apache -> AGPL (absolute)
    symlink(
        root.join("core/sup/src/secret.rs"),
        root.join("crates/app/src/link_abs_core.rs"),
    )
    .unwrap();
    // CE-R002-FS-002: AGPL -> Apache
    symlink(
        root.join("crates/app/src/util.rs"),
        root.join("core/sup/src/link_to_crates.rs"),
    )
    .unwrap();
    // CE-R002-FS-003: Relative traversal crossing Apache -> AGPL
    symlink(
        "../../../core/sup/src/secret.rs",
        root.join("crates/app/src/link_rel_core.rs"),
    )
    .unwrap();
    // CE-R002-FS-004: Repo escape
    symlink(&outside, root.join("crates/app/src/link_escape.rs")).unwrap();
    // CE-R002-FS-005: Symlink cycle
    symlink("cycle_b.rs", root.join("crates/app/src/cycle_a.rs")).unwrap();
    symlink("cycle_a.rs", root.join("crates/app/src/cycle_b.rs")).unwrap();
    // CE-R002-FS-006: Dangling symlink
    symlink("does_not_exist.rs", root.join("crates/app/src/dangling.rs")).unwrap();
    // Positive control: intra-zone symlink (must NOT flag)
    symlink("util.rs", root.join("crates/app/src/same_zone_ok.rs")).unwrap();

    let findings = check_symlink_boundaries(&root).expect("symlink check runs");
    let files: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();

    assert!(files.contains(&"crates/app/src/link_abs_core.rs"), "FS-001 missed: {files:?}");
    assert!(files.contains(&"core/sup/src/link_to_crates.rs"), "FS-002 missed: {files:?}");
    assert!(files.contains(&"crates/app/src/link_rel_core.rs"), "FS-003 missed: {files:?}");
    assert!(files.contains(&"crates/app/src/link_escape.rs"), "FS-004 missed: {files:?}");
    assert!(files.contains(&"crates/app/src/cycle_a.rs"), "FS-005a missed: {files:?}");
    assert!(files.contains(&"crates/app/src/cycle_b.rs"), "FS-005b missed: {files:?}");
    assert!(files.contains(&"crates/app/src/dangling.rs"), "FS-006 missed: {files:?}");
    assert!(!files.contains(&"crates/app/src/same_zone_ok.rs"), "positive control false positive: {files:?}");
    assert_eq!(findings.len(), 7, "expected exact 7 symlink findings, got {files:?}");

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_file(&outside);
}

#[test]
fn layer3_rust_comment_and_string_false_positive_immunity() {
    let benign = r##"
// include!("../../core/sup/src/secret.rs");
/*
 * #[path = "../../core/sup/src/secret.rs"]
 * /* nested comment */ include_str!("../../core/sup/src/secret.rs");
 */
pub fn doc() -> &'static str {
    "example only: include!(\"../../core/sup/src/secret.rs\")"
}
pub fn local_ok() -> &'static str {
    include_str!("local_fixture.txt")
}
pub fn raw_str() -> &'static str {
    r#"#[path = "../../core/sup/src/secret.rs"]"#
}
"##;
    let hits = scan_rust_source_inclusions("crates/app/src/lib.rs", benign);
    assert!(hits.is_empty(), "expected 0 false positives, got {hits:?}");
}

#[test]
fn layer3_rust_multiline_dynamic_and_build_rs_detection() {
    let multiline = r#"
include!(
    "../../../core/sup/src/secret.rs"
);
#[path =
    "../../../core/sup/src/mod.rs"
]
mod sneaky;
include!(concat!(env!("OUT_DIR"), "/generated.rs"));
"#;
    let hits = scan_rust_source_inclusions("crates/app/src/lib.rs", multiline);
    assert_eq!(hits.len(), 3, "expected 3 hits (multiline include, multiline path, dynamic OUT_DIR), got {hits:?}");

    let build_src = r#"
fn main() {
    // comment referencing core/ must be ignored
    let p = "../../../core/sup/src/lib.rs";
    println!("cargo:rerun-if-changed={p}");
}
"#;
    let b_hits = scan_rust_source_inclusions("crates/app/build.rs", build_src);
    assert_eq!(b_hits.len(), 1, "expected 1 build.rs hit, got {b_hits:?}");
}
