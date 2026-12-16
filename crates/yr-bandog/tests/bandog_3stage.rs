use yr_bandog::{quarantine_bytes, EXIT_ACCEPT, EXIT_REJECT};

fn build_synthetic_zip(entry_name: &str, comp: u32, uncomp: u32, ext_attr: u32) -> Vec<u8> {
    let mut out = Vec::new();
    // Minimal Local File Header (PK\x03\x04)
    out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
    out.extend_from_slice(&[0u8; 26]);
    let cd_off = out.len() as u32;
    // Central Directory Header (PK\x01\x02)
    out.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
    out.extend_from_slice(&[0u8; 16]); // up to offset 20
    out.extend_from_slice(&comp.to_le_bytes()); // 20..24
    out.extend_from_slice(&uncomp.to_le_bytes()); // 24..28
    out.extend_from_slice(&(entry_name.len() as u16).to_le_bytes()); // 28..30
    out.extend_from_slice(&0u16.to_le_bytes()); // extra len 30..32
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len 32..34
    out.extend_from_slice(&[0u8; 4]); // disk + int attr 34..38
    out.extend_from_slice(&ext_attr.to_le_bytes()); // ext attr 38..42
    out.extend_from_slice(&0u32.to_le_bytes()); // local header offset 42..46
    out.extend_from_slice(entry_name.as_bytes());
    let cd_size = (out.len() as u32) - cd_off;
    // EOCD (PK\x05\x06)
    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06]);
    out.extend_from_slice(&[0u8; 8]); // disk + counts
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn stage1_and_stage2_accept_clean_and_reject_hostile() {
    let ok = quarantine_bytes("ok.json", br#"{"a":1,"b":"hello"}"#);
    assert_eq!(ok.exit_code, EXIT_ACCEPT);

    let dup = quarantine_bytes("dup.json", br#"{"a":1,"a":2}"#);
    assert_eq!(dup.exit_code, EXIT_REJECT);
    assert_eq!(dup.reason, "STAGE2_JSON_DUPLICATE_KEY");

    let bidi = quarantine_bytes("bidi.txt", "ok\u{202E}bad".as_bytes());
    assert_eq!(bidi.exit_code, EXIT_REJECT);
    assert_eq!(bidi.reason, "STAGE2_BIDI_CONTROL");

    let xxe = quarantine_bytes("doc.xml", b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>");
    assert_eq!(xxe.exit_code, EXIT_REJECT);
    assert_eq!(xxe.reason, "STAGE3_XXE_OR_DOCTYPE");
}

#[test]
fn stage3_zip_blocks_bomb_traversal_symlink_and_macro() {
    let clean_zip = build_synthetic_zip("safe/report.txt", 100, 200, 0o100644 << 16);
    assert_eq!(quarantine_bytes("ok.zip", &clean_zip).exit_code, EXIT_ACCEPT);

    let bomb = build_synthetic_zip("bomb.bin", 100, 50_000, 0o100644 << 16);
    let r_bomb = quarantine_bytes("bomb.zip", &bomb);
    assert_eq!(r_bomb.exit_code, EXIT_REJECT);
    assert_eq!(r_bomb.reason, "STAGE3_ZIP_BOMB_RATIO");

    let trav = build_synthetic_zip("../evil.txt", 10, 10, 0o100644 << 16);
    assert_eq!(quarantine_bytes("t.zip", &trav).reason, "STAGE3_ZIP_PATH_TRAVERSAL");

    let sym = build_synthetic_zip("link.txt", 10, 10, 0o120777 << 16);
    assert_eq!(quarantine_bytes("s.zip", &sym).reason, "STAGE3_ZIP_SYMLINK");

    let mac = build_synthetic_zip("word/vbaProject.bin", 10, 10, 0o100644 << 16);
    assert_eq!(quarantine_bytes("m.docx", &mac).reason, "STAGE3_ZIP_MACRO_ACTIVE_CONTENT");
}
