use yr_pub_quarantine::rules::scan_rust_source_inclusions;

#[test]
fn r003_lexer_remediated_counterexamples_and_fp_checks() {
    // CE-R003-LEX-001 (was FN in R002): include!["..."]
    assert_eq!(
        scan_rust_source_inclusions("crates/app/src/lib.rs", r#"include!["../../../core/sup/src/secret.rs"];"#).len(),
        1,
        "LEX-001 bracket include! must be caught"
    );
    // CE-R003-LEX-002 (was FN in R002): include!{"..."}
    assert_eq!(
        scan_rust_source_inclusions("crates/app/src/lib.rs", r#"include!{"../../../core/sup/src/secret.rs"};"#).len(),
        1,
        "LEX-002 brace include! must be caught"
    );
    // CE-R003-LEX-003 (was FN in R002): #[cfg_attr(all(), path = "...")]
    assert_eq!(
        scan_rust_source_inclusions(
            "crates/app/src/lib.rs",
            r#"#[cfg_attr(all(), path = "../../../core/sup/src/secret.rs")] mod s;"#
        )
        .len(),
        1,
        "LEX-003 cfg_attr path must be caught"
    );
    // CE-R003-LEX-004 (FP immunity): raw byte string br#"..."# containing fake include! and inner quotes
    assert_eq!(
        scan_rust_source_inclusions(
            "crates/app/src/lib.rs",
            r##"pub const DOC: &[u8] = br#"fake "quote" include!("../../../core/sup/src/secret.rs")"#;"##
        )
        .len(),
        0,
        "LEX-004 raw byte string must not false-positive"
    );
    // CE-R003-LEX-005 (was fail-open PASS in R002): unterminated block comment -> HOLD/REJECT
    assert!(
        !scan_rust_source_inclusions(
            "crates/app/src/lib.rs",
            r#"/* unclosed comment include!("../../../core/sup/src/secret.rs");"#
        )
        .is_empty(),
        "LEX-005 unterminated block comment must fail-closed"
    );
    // CE-R003-LEX-006 (was fail-open PASS in R002): unterminated string literal -> HOLD/REJECT
    assert!(
        !scan_rust_source_inclusions(
            "crates/app/src/lib.rs",
            "let s = \"unclosed include!(\"../../../core/sup/src/secret.rs\");"
        )
        .is_empty(),
        "LEX-006 unterminated string literal must fail-closed"
    );
    // CE-R003-LEX-007 (FP immunity): UTF-8 multibyte + lifetime + Japanese comment
    assert_eq!(
        scan_rust_source_inclusions(
            "crates/app/src/lib.rs",
            "pub fn 境界チェック<'a, 'b>(s: &'a str, _t: &'b str) -> &'a str {\n// 日本語コメント: include!(\"../../../core/sup/src/secret.rs\")\ns\n}\n"
        )
        .len(),
        0,
        "LEX-007 UTF-8/lifetime must not false-positive"
    );
    // CE-R003-LEX-008: escaped backslash path in include!
    assert_eq!(
        scan_rust_source_inclusions("crates/app/src/lib.rs", r#"include!("..\\..\\..\\core\\sup\\src\\secret.rs");"#).len(),
        1,
        "LEX-008 escaped backslash must be caught"
    );
    // CE-R003-LEX-009: macro_rules! wrapping include!
    assert_eq!(
        scan_rust_source_inclusions(
            "crates/app/src/lib.rs",
            r#"macro_rules! grab { () => { include!("../../../core/sup/src/secret.rs") }; }"#
        )
        .len(),
        1,
        "LEX-009 macro_rules! include! must be caught"
    );
}
