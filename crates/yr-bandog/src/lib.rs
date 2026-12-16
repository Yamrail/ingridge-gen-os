//! yr-bandog — Zero-dependency 3-stage deterministic ingress quarantine gate.
//! Exit codes: 0 = ACCEPT, 10 = REJECT, 12 = INCONCLUSIVE.

use std::collections::HashSet;

pub const EXIT_ACCEPT: i32 = 0;
pub const EXIT_REJECT: i32 = 10;
pub const EXIT_INCONCLUSIVE: i32 = 12;

pub const MAX_ZIP_RATIO: u64 = 100;
pub const MAX_ZIP_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineResult {
    pub verdict: &'static str,
    pub exit_code: i32,
    pub stage: u8,
    pub reason: String,
}

impl QuarantineResult {
    pub fn accept() -> Self {
        Self {
            verdict: "ACCEPT",
            exit_code: EXIT_ACCEPT,
            stage: 3,
            reason: "PASS".to_string(),
        }
    }

    pub fn reject(stage: u8, reason: impl Into<String>) -> Self {
        Self {
            verdict: "REJECT",
            exit_code: EXIT_REJECT,
            stage,
            reason: reason.into(),
        }
    }
}

fn is_bidi(cp: u32) -> bool {
    matches!(cp, 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C | 0x200E | 0x200F)
}

/// Stage 1: Strict UTF-8 + NUL + C0 control check for text payloads.
pub fn stage1_text_check(bytes: &[u8]) -> Result<&str, QuarantineResult> {
    if bytes.contains(&0x00) {
        return Err(QuarantineResult::reject(1, "STAGE1_NUL_BYTE"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| QuarantineResult::reject(1, "STAGE1_INVALID_UTF8"))?;
    for &b in bytes {
        if (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F {
            return Err(QuarantineResult::reject(1, "STAGE1_CONTROL_CHAR"));
        }
    }
    Ok(text)
}

/// Stage 2: Hygiene (Bidi controls) + strict JSON check (duplicate keys, NaN/Inf, depth).
pub fn stage2_hygiene_and_json(text: &str, is_json: bool) -> Result<(), QuarantineResult> {
    for ch in text.chars() {
        if is_bidi(ch as u32) {
            return Err(QuarantineResult::reject(2, "STAGE2_BIDI_CONTROL"));
        }
    }
    if is_json {
        strict_json_validate(text).map_err(|msg| QuarantineResult::reject(2, msg))?;
    }
    Ok(())
}

fn strict_json_validate(input: &str) -> Result<(), &'static str> {
    let mut p = JsonParser {
        b: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.ws();
    p.val()?;
    p.ws();
    if p.pos != p.b.len() {
        return Err("STAGE2_JSON_TRAILING");
    }
    Ok(())
}

struct JsonParser<'a> {
    b: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }
    fn val(&mut self) -> Result<(), &'static str> {
        if self.depth > MAX_JSON_DEPTH {
            return Err("STAGE2_JSON_DEPTH_EXCEEDED");
        }
        self.depth += 1;
        let res = match self.peek() {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => self.str_lit().map(|_| ()),
            Some(b't') => self.lit(b"true"),
            Some(b'f') => self.lit(b"false"),
            Some(b'n') => self.lit(b"null"),
            Some(b'-' | b'0'..=b'9') => self.num(),
            _ => Err("STAGE2_JSON_INVALID_TOKEN"),
        };
        self.depth -= 1;
        res
    }
    fn lit(&mut self, s: &[u8]) -> Result<(), &'static str> {
        if self.b[self.pos..].starts_with(s) {
            self.pos += s.len();
            Ok(())
        } else {
            Err("STAGE2_JSON_INVALID_LITERAL")
        }
    }
    fn str_lit(&mut self) -> Result<String, &'static str> {
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            self.pos += 1;
            match c {
                b'"' => {
                    return Ok(String::from_utf8_lossy(&self.b[start..self.pos - 1]).to_string());
                }
                b'\\' => {
                    if self.pos >= self.b.len() {
                        return Err("STAGE2_JSON_BAD_ESCAPE");
                    }
                    self.pos += 1;
                }
                0x00..=0x1F => return Err("STAGE2_JSON_CTRL_IN_STRING"),
                _ => {}
            }
        }
        Err("STAGE2_JSON_UNTERMINATED_STRING")
    }
    fn num(&mut self) -> Result<(), &'static str> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("STAGE2_JSON_BAD_NUMBER"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("STAGE2_JSON_BAD_FRAC");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("STAGE2_JSON_BAD_EXP");
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
    fn arr(&mut self) -> Result<(), &'static str> {
        self.pos += 1;
        self.ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.ws();
            self.val()?;
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("STAGE2_JSON_BAD_ARRAY"),
            }
        }
    }
    fn obj(&mut self) -> Result<(), &'static str> {
        self.pos += 1;
        self.ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err("STAGE2_JSON_EXPECTED_KEY");
            }
            let k = self.str_lit()?;
            if !keys.insert(k) {
                return Err("STAGE2_JSON_DUPLICATE_KEY");
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err("STAGE2_JSON_EXPECTED_COLON");
            }
            self.pos += 1;
            self.ws();
            self.val()?;
            self.ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err("STAGE2_JSON_BAD_OBJECT"),
            }
        }
    }
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let slice = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let slice = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Stage 3 (ZIP): Pure-Rust ZIP Central Directory inspection for zip bombs,
/// path traversal, Unix symlinks, and embedded Office macros.
pub fn stage3_zip_quarantine(bytes: &[u8]) -> QuarantineResult {
    // Locate End of Central Directory (PK\x05\x06)
    let eocd_pos = bytes
        .windows(4)
        .rposition(|w| w == [0x50, 0x4B, 0x05, 0x06]);
    let Some(eocd) = eocd_pos else {
        return QuarantineResult::reject(3, "STAGE3_ZIP_MISSING_EOCD");
    };
    let Some(cd_size) = read_u32_le(bytes, eocd + 12) else {
        return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_EOCD");
    };
    let Some(cd_off) = read_u32_le(bytes, eocd + 16) else {
        return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_EOCD");
    };
    let cd_start = cd_off as usize;
    let cd_end = cd_start.saturating_add(cd_size as usize);
    if cd_end > bytes.len() {
        return QuarantineResult::reject(3, "STAGE3_ZIP_CD_OUT_OF_BOUNDS");
    }

    let mut pos = cd_start;
    let mut total_uncomp: u64 = 0;
    while pos < cd_end {
        if bytes.get(pos..pos + 4) != Some(&[0x50, 0x4B, 0x01, 0x02]) {
            return QuarantineResult::reject(3, "STAGE3_ZIP_BAD_CD_SIGNATURE");
        }
        let Some(comp) = read_u32_le(bytes, pos + 20) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_CD");
        };
        let Some(uncomp) = read_u32_le(bytes, pos + 24) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_CD");
        };
        let Some(name_len) = read_u16_le(bytes, pos + 28) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_CD");
        };
        let Some(extra_len) = read_u16_le(bytes, pos + 30) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_CD");
        };
        let Some(comment_len) = read_u16_le(bytes, pos + 32) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_CD");
        };
        let Some(ext_attr) = read_u32_le(bytes, pos + 38) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_CD");
        };

        let name_start = pos + 46;
        let name_end = name_start + name_len as usize;
        let Some(name_bytes) = bytes.get(name_start..name_end) else {
            return QuarantineResult::reject(3, "STAGE3_ZIP_TRUNCATED_NAME");
        };
        let name = String::from_utf8_lossy(name_bytes);
        let lower = name.to_ascii_lowercase();

        // Path traversal / absolute path
        if name.starts_with('/')
            || name.starts_with('\\')
            || name.contains("..")
            || name.contains(':')
        {
            return QuarantineResult::reject(3, "STAGE3_ZIP_PATH_TRAVERSAL");
        }
        // Unix symlink check: upper 16 bits of external attributes == 0o120000
        let unix_mode = (ext_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return QuarantineResult::reject(3, "STAGE3_ZIP_SYMLINK");
        }
        // Embedded Office macro check
        if lower.contains("vbaproject.bin") || lower.ends_with(".xlsm") || lower.ends_with(".docm")
        {
            return QuarantineResult::reject(3, "STAGE3_ZIP_MACRO_ACTIVE_CONTENT");
        }
        // Zip bomb ratio & total uncompressed cap
        let comp_u64 = u64::from(comp);
        let uncomp_u64 = u64::from(uncomp);
        if comp_u64 > 0 && uncomp_u64 / comp_u64 > MAX_ZIP_RATIO {
            return QuarantineResult::reject(3, "STAGE3_ZIP_BOMB_RATIO");
        }
        if comp_u64 == 0 && uncomp_u64 > 0 {
            return QuarantineResult::reject(3, "STAGE3_ZIP_BOMB_ZERO_COMP");
        }
        total_uncomp = total_uncomp.saturating_add(uncomp_u64);
        if total_uncomp > MAX_ZIP_UNCOMPRESSED_BYTES {
            return QuarantineResult::reject(3, "STAGE3_ZIP_BOMB_TOTAL_SIZE");
        }

        pos = name_end + extra_len as usize + comment_len as usize;
    }
    QuarantineResult::accept()
}

/// Stage 3 (Text/XML/HTML): Reject XXE declarations and active scripting elements.
pub fn stage3_active_content_check(text: &str) -> Result<(), QuarantineResult> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err(QuarantineResult::reject(3, "STAGE3_XXE_OR_DOCTYPE"));
    }
    if lower.contains("<script") || lower.contains("javascript:") {
        return Err(QuarantineResult::reject(3, "STAGE3_ACTIVE_SCRIPT"));
    }
    Ok(())
}

/// Unified 3-stage ingress entry point.
pub fn quarantine_bytes(filename: &str, bytes: &[u8]) -> QuarantineResult {
    let lower = filename.to_ascii_lowercase();
    if bytes.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        || bytes.starts_with(&[0x50, 0x4B, 0x05, 0x06])
        || lower.ends_with(".zip")
        || lower.ends_with(".docx")
        || lower.ends_with(".xlsx")
    {
        return stage3_zip_quarantine(bytes);
    }
    let text = match stage1_text_check(bytes) {
        Ok(t) => t,
        Err(rej) => return rej,
    };
    let is_json = lower.ends_with(".json");
    if let Err(rej) = stage2_hygiene_and_json(text, is_json) {
        return rej;
    }
    if let Err(rej) = stage3_active_content_check(text) {
        return rej;
    }
    QuarantineResult::accept()
}
