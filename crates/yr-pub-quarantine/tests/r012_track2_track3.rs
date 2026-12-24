use yr_pub_quarantine::json_mini::parse_json;
use yr_pub_quarantine::rules::check_cargo_license;

#[test]
fn t01_c06_rejects_leading_zero_number() {
    assert!(parse_json(r#"{"n": 01}"#).is_err());
    assert!(parse_json(r#"{"n": -01}"#).is_err());
    assert!(parse_json(r#"{"n": 0}"#).is_ok());
    assert!(parse_json(r#"{"n": 0.5}"#).is_ok());
    assert!(parse_json(r#"{"n": -0.25}"#).is_ok());
}

#[test]
fn t02_adv_v15_rejects_duplicate_keys() {
    assert!(parse_json(r#"{"status": "STAGED", "status": "ACCEPTED"}"#).is_err());
}

#[test]
fn t03_pq11_option2_per_directory_and_zero_cross_link() {
    // core/ allows AGPL-3.0-only, forbids cross-link to crates/
    let core_ok = "[package]\nname = \"yr-core\"\nlicense = \"AGPL-3.0-only\"\n";
    assert!(check_cargo_license("core/yr-core/Cargo.toml", core_ok).is_empty());

    let core_cross = "[package]\nname = \"yr-core\"\nlicense = \"AGPL-3.0-only\"\n[dependencies]\nyr-gates = { path = \"../../crates/yr-gates\" }\n";
    assert!(!check_cargo_license("core/yr-core/Cargo.toml", core_cross).is_empty());

    // crates/ requires Apache-2.0, forbids AGPL and forbids cross-link to core/
    let crate_ok = "[package]\nname = \"yr-moot-dag\"\nlicense.workspace = true\n";
    assert!(check_cargo_license("crates/yr-moot-dag/Cargo.toml", crate_ok).is_empty());

    let crate_agpl = "[package]\nname = \"yr-bad\"\nlicense = \"AGPL-3.0-only\"\n";
    assert!(!check_cargo_license("crates/yr-bad/Cargo.toml", crate_agpl).is_empty());

    let crate_cross = "[package]\nname = \"yr-bad\"\nlicense = \"Apache-2.0\"\n[dependencies]\nyr-core = { path = \"../../core/yr-core\" }\n";
    assert!(!check_cargo_license("crates/yr-bad/Cargo.toml", crate_cross).is_empty());
}
