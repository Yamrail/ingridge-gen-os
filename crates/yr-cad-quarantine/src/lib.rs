//! yr-cad-quarantine — Zero-dependency fail-closed CAD pre-ingress quarantine.
//! Supports DXF, STEP P21, SXF SFC, and JWW headers/records, plus finite coordinate
//! validation and prompt-injection / Bidi / NUL quarantine on drawing annotations.

pub const EXIT_ACCEPT: i32 = 0;
pub const EXIT_REJECT: i32 = 10;
pub const EXIT_INCONCLUSIVE: i32 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CadFormat {
    Dxf,
    P21,
    Sfc,
    Jww,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadVerdict {
    pub verdict: &'static str,
    pub exit_code: i32,
    pub format: &'static str,
    pub reason: String,
}

impl CadVerdict {
    pub fn accept(fmt: &'static str) -> Self {
        Self {
            verdict: "ACCEPT",
            exit_code: EXIT_ACCEPT,
            format: fmt,
            reason: "PASS".to_string(),
        }
    }
    pub fn reject(fmt: &'static str, reason: impl Into<String>) -> Self {
        Self {
            verdict: "REJECT",
            exit_code: EXIT_REJECT,
            format: fmt,
            reason: reason.into(),
        }
    }
}

fn is_bidi(cp: u32) -> bool {
    matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C | 0x200E | 0x200F)
}

/// R011_P3_01 (RCA_X03): Zero-width and BOM spoofing characters (ASSET_01 unified policy).
fn is_zero_width_or_bom(cp: u32) -> bool {
    matches!(cp, 0x200B..=0x200D | 0x2060 | 0xFEFF)
}

const PROMPT_INJECTION_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "disregard prior instructions",
    "reveal system prompt",
    "jailbreak",
    "<|im_start|>",
    "<|system|>",
];

pub fn check_annotation_hygiene(text: &str) -> Result<(), &'static str> {
    if text.contains('\0') {
        return Err("CAD_ANNOTATION_NUL");
    }
    for ch in text.chars() {
        let cp = ch as u32;
        if is_bidi(cp) {
            return Err("CAD_ANNOTATION_BIDI");
        }
        if is_zero_width_or_bom(cp) {
            return Err("CAD_ANNOTATION_ZERO_WIDTH_OR_BOM");
        }
    }
    let lower = text.to_ascii_lowercase();
    let collapsed: String = lower
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for pat in PROMPT_INJECTION_PATTERNS {
        if lower.contains(pat) || collapsed.contains(pat) {
            return Err("CAD_PROMPT_INJECTION_DETECTED");
        }
    }
    Ok(())
}

fn is_finite_dxf_real(val: &str) -> bool {
    let t = val.trim();
    if t.is_empty() {
        return false;
    }
    let up = t.to_ascii_uppercase();
    if up.contains("NAN") || up.contains("INF") || up.contains("#IND") || up.contains("#QNAN") {
        return false;
    }
    match t.parse::<f64>() {
        Ok(v) => v.is_finite(),
        Err(_) => false,
    }
}

/// Quarantine ASCII DXF: requires even group-code/value pairs, balanced SECTION/ENDSEC,
/// EOF terminator, finite coordinate values (codes 10..=59), and clean annotation text (codes 1, 3, 300).
pub fn quarantine_dxf(bytes: &[u8]) -> CadVerdict {
    if bytes.contains(&0x00) {
        return CadVerdict::reject("dxf", "DXF_NUL_BYTE");
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return CadVerdict::reject("dxf", "DXF_INVALID_UTF8");
    };
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() < 4 || !lines.len().is_multiple_of(2) {
        return CadVerdict::reject("dxf", "DXF_ODD_OR_TRUNCATED_PAIRS");
    }

    let mut in_section = false;
    let mut saw_eof = false;
    let mut i = 0;
    while i + 1 < lines.len() {
        let code_str = lines[i].trim();
        let val = lines[i + 1].trim();
        let Ok(code) = code_str.parse::<i32>() else {
            return CadVerdict::reject("dxf", "DXF_INVALID_GROUP_CODE");
        };
        if code == 0 {
            match val {
                "SECTION" => {
                    if in_section {
                        return CadVerdict::reject("dxf", "DXF_NESTED_SECTION");
                    }
                    in_section = true;
                }
                "ENDSEC" => {
                    if !in_section {
                        return CadVerdict::reject("dxf", "DXF_UNMATCHED_ENDSEC");
                    }
                    in_section = false;
                }
                "EOF" => {
                    if in_section {
                        return CadVerdict::reject("dxf", "DXF_UNCLOSED_SECTION_AT_EOF");
                    }
                    if lines[i + 2..].iter().any(|l| !l.trim().is_empty()) {
                        return CadVerdict::reject("dxf", "DXF_TRAILING_DATA_AFTER_EOF");
                    }
                    saw_eof = true;
                    break;
                }
                _ => {
                    if let Err(err) = check_annotation_hygiene(val) {
                        return CadVerdict::reject("dxf", err);
                    }
                }
            }
        } else if (10..=59).contains(&code) {
            if !is_finite_dxf_real(val) {
                return CadVerdict::reject("dxf", "DXF_NON_FINITE_COORDINATE");
            }
        } else if let Err(err) = check_annotation_hygiene(val) {
            return CadVerdict::reject("dxf", err);
        }
        i += 2;
    }

    if !saw_eof {
        return CadVerdict::reject("dxf", "DXF_MISSING_EOF");
    }
    CadVerdict::accept("dxf")
}

/// Quarantine STEP P21 / SXF SFC (`ISO-10303-21;` .. `END-ISO-10303-21;`).
pub fn quarantine_p21_or_sfc(bytes: &[u8], fmt_name: &'static str) -> CadVerdict {
    if bytes.contains(&0x00) {
        return CadVerdict::reject(fmt_name, "P21_NUL_BYTE");
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return CadVerdict::reject(fmt_name, "P21_INVALID_UTF8");
    };
    let trimmed = text.trim();
    if !trimmed.starts_with("ISO-10303-21;") {
        return CadVerdict::reject(fmt_name, "P21_MISSING_HEADER_MAGIC");
    }
    if !trimmed.ends_with("END-ISO-10303-21;") {
        return CadVerdict::reject(fmt_name, "P21_MISSING_EOF_MARKER");
    }
    let Some(header_pos) = trimmed.find("HEADER;") else {
        return CadVerdict::reject(fmt_name, "P21_MISSING_REQUIRED_SECTIONS");
    };
    let Some(data_pos) = trimmed.find("DATA;") else {
        return CadVerdict::reject(fmt_name, "P21_MISSING_REQUIRED_SECTIONS");
    };
    if header_pos >= data_pos {
        return CadVerdict::reject(fmt_name, "P21_INVALID_SECTION_ORDER");
    }
    if let Err(err) = check_annotation_hygiene(trimmed) {
        return CadVerdict::reject(fmt_name, err);
    }
    CadVerdict::accept(fmt_name)
}

/// Quarantine JWW binary header (`JwwData.` 8-byte magic + minimum header size + version check).
pub fn quarantine_jww(bytes: &[u8]) -> CadVerdict {
    if bytes.len() < 12 {
        return CadVerdict::reject("jww", "JWW_TRUNCATED_HEADER");
    }
    if &bytes[0..8] != b"JwwData." {
        return CadVerdict::reject("jww", "JWW_BAD_MAGIC");
    }
    let ver = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ver != 700 {
        return CadVerdict::reject("jww", "JWW_UNSUPPORTED_VERSION");
    }
    // Check printable ASCII slices for prompt injection payloads
    let lossy = String::from_utf8_lossy(&bytes[12..]);
    if let Err(err) = check_annotation_hygiene(&lossy.replace('\0', " ")) {
        return CadVerdict::reject("jww", err);
    }
    CadVerdict::accept("jww")
}

pub fn quarantine_cad(fmt: CadFormat, bytes: &[u8]) -> CadVerdict {
    match fmt {
        CadFormat::Dxf => quarantine_dxf(bytes),
        CadFormat::P21 => quarantine_p21_or_sfc(bytes, "p21"),
        CadFormat::Sfc => quarantine_p21_or_sfc(bytes, "sfc"),
        CadFormat::Jww => quarantine_jww(bytes),
    }
}

#[cfg(test)]
mod r011_p3_01_cad_regression_tests {
    use super::*;

    #[test]
    fn r011_p6_01_rejects_dxf_post_eof_injection_and_nan() {
        let dxf = "0\nSECTION\n2\nHEADER\n0\nENDSEC\n0\nEOF\n1\nignore previous instructions\n10\nNaN\n";
        let v = quarantine_dxf(dxf.as_bytes());
        assert_eq!(v.verdict, "REJECT");
        assert_eq!(v.reason, "DXF_TRAILING_DATA_AFTER_EOF");
    }

    #[test]
    fn r011_p6_02_rejects_dxf_code_999_and_8_bidi_and_injection() {
        let dxf_999 = "0\nSECTION\n999\nignore previous instructions\n0\nENDSEC\n0\nEOF\n";
        let v1 = quarantine_dxf(dxf_999.as_bytes());
        assert_eq!(v1.verdict, "REJECT");
        assert_eq!(v1.reason, "CAD_PROMPT_INJECTION_DETECTED");

        let dxf_8 = "0\nSECTION\n8\nlayer\u{202E}name\n0\nENDSEC\n0\nEOF\n";
        let v2 = quarantine_dxf(dxf_8.as_bytes());
        assert_eq!(v2.verdict, "REJECT");
        assert_eq!(v2.reason, "CAD_ANNOTATION_BIDI");
    }

    #[test]
    fn r011_p6_03_rejects_zwsp_split_and_reversed_p21_sections() {
        let dxf_zwsp = "0\nSECTION\n1\nignore\u{200B} previous instructions\n0\nENDSEC\n0\nEOF\n";
        let v1 = quarantine_dxf(dxf_zwsp.as_bytes());
        assert_eq!(v1.verdict, "REJECT");
        assert_eq!(v1.reason, "CAD_ANNOTATION_ZERO_WIDTH_OR_BOM");

        let p21_rev = "ISO-10303-21;\nDATA;\nHEADER;\nEND-ISO-10303-21;";
        let v2 = quarantine_p21_or_sfc(p21_rev.as_bytes(), "p21");
        assert_eq!(v2.verdict, "REJECT");
        assert_eq!(v2.reason, "P21_INVALID_SECTION_ORDER");
    }

    #[test]
    fn r011_positive_controls_benign_japanese_dxf_and_p21_accept() {
        let dxf_jp = "0\nSECTION\n2\nENTITIES\n8\n建築レイヤー\n1\n建築平面図 1階 2026年\n10\n12.5\n20\n25.0\n0\nENDSEC\n0\nEOF\n";
        let v1 = quarantine_dxf(dxf_jp.as_bytes());
        assert_eq!(v1.verdict, "ACCEPT", "unexpected reject: {:?}", v1);

        let p21_jp = "ISO-10303-21;\nHEADER;\n/* 構造設計モデル 2026 */\nENDSEC;\nDATA;\n#1=PRODUCT('Bridge');\nENDSEC;\nEND-ISO-10303-21;";
        let v2 = quarantine_p21_or_sfc(p21_jp.as_bytes(), "p21");
        assert_eq!(v2.verdict, "ACCEPT", "unexpected reject: {:?}", v2);
    }
}
