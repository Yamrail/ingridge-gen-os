use yr_gen_supervisor::supervisor::{extract_json_bool, extract_json_str};

#[test]
fn b01_strict_rfc8259_cases() {
    assert_eq!(extract_json_str(r#"{"verdict":"PASS\"FAKE"}"#, "verdict").as_deref(), Some("PASS\"FAKE"));
    assert_eq!(extract_json_str(r#"{"verdict":"C:\\tmp\\ok"}"#, "verdict").as_deref(), Some("C:\\tmp\\ok"));
    assert_eq!(extract_json_str(r#"{"nested":{"verdict":"ALLOW"},"verdict":"HOLD"}"#, "verdict").as_deref(), Some("HOLD"));
    assert_eq!(extract_json_str(r#"{"verdict":"ALLOW","verdict":"HOLD"}"#, "verdict"), None);
    assert_eq!(extract_json_str(r#"{"other":"HOLD"}"#, "verdict"), None);
    assert_eq!(extract_json_str(r#"{"verdict":123}"#, "verdict"), None);
    assert_eq!(extract_json_str(r#"{"verdict": "HOLD"}"#, "verdict").as_deref(), Some("HOLD"));
    assert_eq!(extract_json_str(r#"{"verdict":"\u0048OLD"}"#, "verdict").as_deref(), Some("HOLD"));
    assert_eq!(extract_json_str(r#"{"verdict":"ALLOW", "broken": "#, "verdict"), None);
    assert_eq!(extract_json_bool(r#"{"nested":{"boot_eligible":true},"boot_eligible":false}"#, "boot_eligible"), Some(false));
    assert_eq!(extract_json_bool(r#"{"boot_eligible":true, "broken":"#, "boot_eligible"), None);
}
