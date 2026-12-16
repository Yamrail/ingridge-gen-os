use yr_utf8_geom::{
    precheck_geometry_text, validate_utf8_auto, validate_utf8_scalar, Utf8GeomError,
};

#[test]
fn avx2_and_scalar_parity_on_valid_and_invalid_corpus() {
    let cases: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"0123456789abcdef0123456789abcdef0123456789abcdef".to_vec(),
        "日本語ジオメトリ入力テスト: 0123456789abcdef0123456789abcdef\n".as_bytes().to_vec(),
        // Overlong 2-byte (0xC0 0xAF)
        [&b"A".repeat(40)[..], &[0xC0, 0xAF]].concat(),
        // Overlong 3-byte (0xE0 0x80 0xAF)
        [&b"B".repeat(35)[..], &[0xE0, 0x80, 0xAF]].concat(),
        // UTF-16 surrogate U+D800 (0xED 0xA0 0x80)
        [&b"C".repeat(64)[..], &[0xED, 0xA0, 0x80]].concat(),
        // Overlong 4-byte (0xF0 0x80 0x80 0x80)
        vec![0xF0, 0x80, 0x80, 0x80],
        // Above U+10FFFF (0xF4 0x90 0x80 0x80)
        vec![0xF4, 0x90, 0x80, 0x80],
        // Truncated 3-byte at end
        [&b"D".repeat(33)[..], &[0xE3, 0x81]].concat(),
        // Valid 4-byte emoji after 64 ASCII bytes
        [&b"E".repeat(64)[..], "🦀\n".as_bytes()].concat(),
    ];
    for c in &cases {
        assert_eq!(validate_utf8_auto(c), validate_utf8_scalar(c));
    }
    // Explicit negative assertions so mutants removing surrogate/overlong checks are killed
    assert!(validate_utf8_auto(&[0xC0, 0xAF]).is_err());
    assert!(validate_utf8_auto(&[0xE0, 0x80, 0xAF]).is_err());
    assert!(validate_utf8_auto(&[0xED, 0xA0, 0x80]).is_err());
    assert!(validate_utf8_auto(&[0xF0, 0x80, 0x80, 0x80]).is_err());
    assert!(validate_utf8_auto(&[0xF4, 0x90, 0x80, 0x80]).is_err());
}

#[test]
fn geometry_precheck_rejects_nul_crlf_ctrl_and_bidi() {
    assert!(precheck_geometry_text(b"LINE\n\t1.0 2.0\n").is_ok());
    assert!(matches!(
        precheck_geometry_text(b"abc\x00def"),
        Err(Utf8GeomError::NulByte { offset: 3 })
    ));
    assert!(matches!(
        precheck_geometry_text(b"abc\r\ndef"),
        Err(Utf8GeomError::CrlfLineEnding { offset: 3 })
    ));
    assert!(matches!(
        precheck_geometry_text(b"abc\x07def"),
        Err(Utf8GeomError::ControlChar { offset: 3, byte: 7 })
    ));
    let bidi = "safe\u{202E}evil\n".as_bytes();
    assert!(matches!(
        precheck_geometry_text(bidi),
        Err(Utf8GeomError::BidiControl { codepoint: 0x202E, .. })
    ));
}
