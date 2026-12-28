//! Deterministic public-release quarantine rules (PQ01..PQ12).
//! All findings record ONLY (rule_id, line, match_sha256) — never raw secret text.

use crate::json_check::validate_json;
use crate::sha256::sha256_hex;

pub const RULE_COUNT: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHit {
    pub line: usize,
    pub rule_id: &'static str,
    pub match_sha256: String,
}

fn is_tok_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_path_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn find_token_prefix(line: &str, prefix: &str, min_tail: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let pbytes = prefix.as_bytes();
    let mut i = 0;
    while i + pbytes.len() <= bytes.len() {
        if &bytes[i..i + pbytes.len()] == pbytes {
            let prev_ok = i == 0 || !is_tok_char(bytes[i - 1]);
            if prev_ok {
                let mut end = i + pbytes.len();
                while end < bytes.len() && is_tok_char(bytes[end]) {
                    end += 1;
                }
                if end - (i + pbytes.len()) >= min_tail {
                    return Some(line[i..end].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

fn detect_private_key(line: &str) -> Option<String> {
    let begin = concat!("-----", "BEGIN ");
    let suffix = concat!("PRIVATE ", "KEY-----");
    if let Some(pos) = line.find(begin) {
        if let Some(end_rel) = line[pos..].find(suffix) {
            return Some(line[pos..pos + end_rel + suffix.len()].to_string());
        }
    }
    None
}

fn detect_vcs_cloud_token(line: &str) -> Option<String> {
    const PREFIXES: &[(&str, usize)] = &[
        (concat!("gh", "p_"), 20),
        (concat!("gh", "o_"), 20),
        (concat!("gh", "u_"), 20),
        (concat!("gh", "s_"), 20),
        (concat!("gh", "r_"), 20),
        (concat!("github_", "pat_"), 20),
        (concat!("AK", "IA"), 16),
        (concat!("AI", "za"), 30),
        (concat!("xox", "b-"), 12),
        (concat!("xox", "p-"), 12),
        (concat!("xox", "a-"), 12),
    ];
    for &(pfx, min_tail) in PREFIXES {
        if let Some(m) = find_token_prefix(line, pfx, min_tail) {
            return Some(m);
        }
    }
    None
}

fn detect_llm_api_key(line: &str) -> Option<String> {
    const PREFIXES: &[(&str, usize)] = &[
        (concat!("sk-", "proj-"), 16),
        (concat!("sk-", "ant-"), 16),
        (concat!("s", "k-"), 20),
    ];
    for &(pfx, min_tail) in PREFIXES {
        if let Some(m) = find_token_prefix(line, pfx, min_tail) {
            return Some(m);
        }
    }
    None
}

fn detect_bearer_or_jwt(line: &str) -> Option<String> {
    let bearer = concat!("Bea", "rer ");
    if let Some(pos) = line.find(bearer) {
        let rest = &line[pos + bearer.len()..];
        let tok: String = rest
            .bytes()
            .take_while(|&b| is_tok_char(b) || b == b'.')
            .map(char::from)
            .collect();
        if tok.len() >= 20 {
            return Some(format!("{bearer}{tok}"));
        }
    }
    let jwt_pfx = concat!("ey", "J");
    if let Some(pos) = line.find(jwt_pfx) {
        let rest = &line[pos..];
        let tok: String = rest
            .bytes()
            .take_while(|&b| is_tok_char(b) || b == b'.')
            .map(char::from)
            .collect();
        let parts: Vec<&str> = tok.split('.').collect();
        if parts.len() == 3 && parts[0].len() >= 10 && parts[1].len() >= 10 && parts[2].len() >= 10 {
            return Some(tok);
        }
    }
    None
}

fn detect_secret_literal(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    const KEYS: &[&str] = &[
        "host_secret",
        "api_secret",
        "client_secret",
        "private_token",
        "access_token",
        "api_key",
    ];
    for key in KEYS {
        if let Some(kpos) = lower.find(key) {
            let after = &line[kpos + key.len()..];
            if let Some(eq) = after.find('=') {
                let rhs = after[eq + 1..].trim_start();
                let lit = rhs.strip_prefix("b\"").or_else(|| rhs.strip_prefix('"'));
                if let Some(quoted) = lit {
                    if let Some(end_q) = quoted.find('"') {
                        let val = &quoted[..end_q];
                        if val.len() >= 12 {
                            return Some(format!("{key}=<len:{}>:{val}", val.len()));
                        }
                    }
                }
            }
        }
    }
    None
}

fn detect_win_local_path(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 9 < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && bytes[i + 1] == b':' {
            let rest = &line[i + 2..];
            let matched_sep = if rest.starts_with("\\\\Users\\\\") || rest.starts_with("\\\\users\\\\")
            {
                Some(9usize)
            } else if rest.starts_with("\\Users\\")
                || rest.starts_with("\\users\\")
                || rest.starts_with("/Users/")
                || rest.starts_with("/users/")
            {
                Some(7usize)
            } else {
                None
            };
            if let Some(skip) = matched_sep {
                let user_start = i + 2 + skip;
                let mut end = user_start;
                while end < bytes.len() && is_path_char(bytes[end]) {
                    end += 1;
                }
                if end > user_start {
                    return Some(line[i..end].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

fn detect_unix_local_path(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    const ROOTS: &[&str] = &["/home/", "/Users/"];
    for root in ROOTS {
        let mut search_from = 0;
        while let Some(rel) = line[search_from..].find(root) {
            let pos = search_from + rel;
            let prev_ok = pos == 0 || !is_path_char(bytes[pos - 1]);
            if prev_ok {
                let user_start = pos + root.len();
                let mut end = user_start;
                while end < bytes.len() && is_path_char(bytes[end]) {
                    end += 1;
                }
                if end > user_start && end < bytes.len() && bytes[end] == b'/' {
                    return Some(line[pos..end + 1].to_string());
                }
            }
            search_from = pos + root.len();
        }
    }
    None
}

fn detect_email(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    for (at_pos, &b) in bytes.iter().enumerate() {
        if b != b'@' {
            continue;
        }
        let mut start = at_pos;
        while start > 0
            && (bytes[start - 1].is_ascii_alphanumeric()
                || matches!(bytes[start - 1], b'.' | b'_' | b'%' | b'+' | b'-'))
        {
            start -= 1;
        }
        let mut end = at_pos + 1;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'.' | b'-'))
        {
            end += 1;
        }
        let local = &line[start..at_pos];
        let domain = &line[at_pos + 1..end];
        if !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
        {
            let tld = domain.rsplit('.').next().unwrap_or("");
            if tld.len() >= 2 && tld.bytes().all(|c| c.is_ascii_alphabetic()) {
                return Some(line[start..end].to_string());
            }
        }
    }
    None
}

fn detect_gpl_header(rel_path: &str, line: &str) -> Option<String> {
    if !(rel_path.ends_with(".rs") || rel_path.ends_with(".py")) {
        return None;
    }
    const MARKERS: &[&str] = &[
        concat!("GNU General ", "Public License"),
        concat!("GNU Affero ", "General Public License"),
        concat!("GNU Lesser ", "General Public License"),
    ];
    for m in MARKERS {
        if line.contains(m) {
            return Some((*m).to_string());
        }
    }
    None
}

pub fn scan_text_file(rel_path: &str, raw: &[u8]) -> Vec<RawHit> {
    let mut hits = Vec::new();
    // PQ09: CRLF detection
    if raw.windows(2).any(|w| w == b"\r\n") {
        hits.push(RawHit {
            line: 1,
            rule_id: "PQ09_CRLF_LINE_ENDING",
            match_sha256: sha256_hex(b"\r\n"),
        });
    }

    let Ok(text) = std::str::from_utf8(raw) else {
        return hits;
    };

    // PQ10: JSON / JSONL syntax validation
    if rel_path.ends_with(".json") {
        if let Err(err) = validate_json(text) {
            hits.push(RawHit {
                line: 1,
                rule_id: "PQ10_JSON_SYNTAX",
                match_sha256: sha256_hex(err.as_bytes()),
            });
        }
    } else if rel_path.ends_with(".jsonl") {
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Err(err) = validate_json(trimmed) {
                hits.push(RawHit {
                    line: idx + 1,
                    rule_id: "PQ10_JSON_SYNTAX",
                    match_sha256: sha256_hex(err.as_bytes()),
                });
            }
        }
    }

    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        if let Some(m) = detect_private_key(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ01_PRIVATE_KEY",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_vcs_cloud_token(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ02_VCS_CLOUD_TOKEN",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_llm_api_key(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ03_LLM_API_KEY",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_bearer_or_jwt(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ04_BEARER_JWT",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_secret_literal(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ05_SECRET_LITERAL",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_win_local_path(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ06_WIN_LOCAL_PATH",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_unix_local_path(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ07_UNIX_LOCAL_PATH",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_email(line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ08_EMAIL_ADDRESS",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        if let Some(m) = detect_gpl_header(rel_path, line) {
            hits.push(RawHit {
                line: ln,
                rule_id: "PQ12_UNAPPROVED_GPL_HEADER",
                match_sha256: sha256_hex(m.as_bytes()),
            });
        }
        // R002 Layer 3: comment/string-aware Rust inclusion scan runs once per file below.
    }
    if rel_path.ends_with(".rs") {
        hits.extend(scan_rust_source_inclusions(rel_path, text));
    }
    hits
}

// --- R002 Layer 3: Comment- & String-Literal-Aware Rust Source Inclusion Scanner ---

#[derive(Debug, Clone, PartialEq, Eq)]
struct RustCodeSpan {
    line: usize,
    text: String,
    is_string: bool,
}

/// Tokenizes Rust source into code vs string-literal segments while stripping `//` and
/// nested `/* ... */` comments (preserving exact 1-based line numbers).
fn lex_rust_segments(src: &str) -> (Vec<RustCodeSpan>, Option<(usize, &'static str)>) {
    let mut unterm: Option<(usize, &'static str)> = None;
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut out = Vec::new();
    let mut cur_code = String::new();
    let mut cur_code_line = 1usize;

    let flush_code = |buf: &mut String, ln: usize, dst: &mut Vec<RustCodeSpan>| {
        if !buf.is_empty() {
            dst.push(RustCodeSpan {
                line: ln,
                text: std::mem::take(buf),
                is_string: false,
            });
        }
    };

    while i < len {
        let b = bytes[i];
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            flush_code(&mut cur_code, cur_code_line, &mut out);
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            flush_code(&mut cur_code, cur_code_line, &mut out);
            let start_ln = line;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                    i += 1;
                } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 && unterm.is_none() {
                unterm = Some((start_ln, "unterminated-block-comment"));
            }
            continue;
        }
        // Raw string / raw byte string literal: r"...", r#"..."#, br"...", br#"..."#
        let is_raw_start = (b == b'r'
            && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')))
            || (b == b'b'
                && i + 1 < len
                && bytes[i + 1] == b'r'
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_')));
        if is_raw_start {
            let mut j = if b == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                flush_code(&mut cur_code, cur_code_line, &mut out);
                let start_ln = line;
                j += 1;
                let content_start = j;
                let mut found_end = false;
                while j < len {
                    if bytes[j] == b'\n' {
                        line += 1;
                    }
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < len && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            let val = String::from_utf8_lossy(&bytes[content_start..j]).into_owned();
                            out.push(RustCodeSpan { line: start_ln, text: val, is_string: true });
                            i = j + 1 + hashes;
                            found_end = true;
                            break;
                        }
                    }
                    j += 1;
                }
                if !found_end {
                    if unterm.is_none() {
                        unterm = Some((start_ln, "unterminated-raw-string"));
                    }
                    let val = String::from_utf8_lossy(&bytes[content_start..]).into_owned();
                    out.push(RustCodeSpan { line: start_ln, text: val, is_string: true });
                    i = len;
                }
                continue;
            }
        }
        // Normal string literal
        if b == b'"' {
            flush_code(&mut cur_code, cur_code_line, &mut out);
            let start_ln = line;
            i += 1;
            let mut val = String::new();
            let mut closed = false;
            while i < len {
                let c = bytes[i];
                if c == b'\\' && i + 1 < len {
                    if bytes[i + 1] == b'\n' {
                        line += 1;
                    }
                    val.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                if c == b'\n' {
                    line += 1;
                }
                if c == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                val.push(c as char);
                i += 1;
            }
            if !closed && unterm.is_none() {
                unterm = Some((start_ln, "unterminated-string-literal"));
            }
            out.push(RustCodeSpan { line: start_ln, text: val, is_string: true });
            continue;
        }
        // Char literal (avoid '"' confusing string scanner)
        if b == b'\'' && i + 1 < len {
            let start_ch = i;
            if bytes[i + 1] == b'\\' && i + 3 < len && bytes[i + 3] == b'\'' {
                i += 4;
                cur_code.push_str(&String::from_utf8_lossy(&bytes[start_ch..i]));
                continue;
            } else if i + 2 < len && bytes[i + 2] == b'\'' {
                i += 3;
                cur_code.push_str(&String::from_utf8_lossy(&bytes[start_ch..i]));
                continue;
            }
        }
        if cur_code.is_empty() {
            cur_code_line = line;
        }
        if b == b'\n' {
            line += 1;
        }
        cur_code.push(b as char);
        i += 1;
    }
    flush_code(&mut cur_code, cur_code_line, &mut out);
    (out, unterm)
}

fn literal_crosses_zone(lit: &str, in_core: bool) -> bool {
    let norm = lit.replace('\\', "/");
    if in_core {
        norm.contains("crates/") || norm.contains("prototypes/")
    } else {
        norm.contains("core/")
    }
}

/// Scans a Rust file for cross-boundary `include!`, `include_str!`, `include_bytes!`,
/// `#[path = "..."]`, dynamic `concat!`/`OUT_DIR` inclusions, and `build.rs` cross-zone strings.
/// Ignores comments and plain non-inclusion string literals (no false positives).
pub fn scan_rust_source_inclusions(rel_path: &str, text: &str) -> Vec<RawHit> {
    let mut hits = Vec::new();
    let in_core = rel_path.starts_with("core/");
    let in_non_core = rel_path.starts_with("crates/") || rel_path.starts_with("prototypes/");
    if !in_core && !in_non_core {
        return hits;
    }
    let is_build_rs = rel_path == "build.rs" || rel_path.ends_with("/build.rs");
    let (segs, unterm) = lex_rust_segments(text);
    if let Some((ln, kind)) = unterm {
        hits.push(RawHit {
            line: ln,
            rule_id: "PQ11_LICENSE_POLICY",
            match_sha256: sha256_hex(format!("rust-lexer-hold:{rel_path}:{kind}").as_bytes()),
        });
    }

    // 1. Check build.rs string literals for opposite-zone references
    if is_build_rs {
        for seg in &segs {
            if seg.is_string && literal_crosses_zone(&seg.text, in_core) {
                hits.push(RawHit {
                    line: seg.line,
                    rule_id: "PQ11_LICENSE_POLICY",
                    match_sha256: sha256_hex(
                        format!("cross-boundary-build-rs:{rel_path}:{}", seg.text).as_bytes(),
                    ),
                });
            }
        }
    }

    // 2. Scan code segments for macro calls (`include!`, `include_str!`, `include_bytes!`)
    //    and attributes (`#[path = "..."]`), collecting string args across multi-line balanced delimiters.
    let macro_names = ["include_str", "include_bytes", "include"];
    for idx in 0..segs.len() {
        if segs[idx].is_string {
            continue;
        }
        let code = &segs[idx].text;

        // 2a. include! / include_str! / include_bytes!
        for name in macro_names {
            let mut search_from = 0usize;
            while let Some(pos) = code[search_from..].find(name) {
                let abs_pos = search_from + pos;
                let before_ok = abs_pos == 0
                    || !code.as_bytes()[abs_pos - 1].is_ascii_alphanumeric()
                        && code.as_bytes()[abs_pos - 1] != b'_';
                let after = &code[abs_pos + name.len()..];
                let after_trim = after.trim_start();
                if before_ok && after_trim.starts_with('!') {
                    let after_bang = after_trim[1..].trim_start();
                    let delim_pair = match after_bang.chars().next() {
                        Some('(') => Some(('(', ')')),
                        Some('[') => Some(('[', ']')),
                        Some('{') => Some(('{', '}')),
                        _ => None,
                    };
                    if let Some((open_d, close_d)) = delim_pair {
                        // Collect balanced (), [], or {} across subsequent segments (including strings)
                        let call_line = segs[idx].line
                            + code[..abs_pos].bytes().filter(|&b| b == b'\n').count();
                        let offset_in_seg = code.len() - after_bang.len() + 1;
                        let mut depth = 1i32;
                        let mut saw_dynamic = false;
                        let mut cross_lit: Option<String> = None;

                        // Scan remainder of current segment
                        for ch in code[offset_in_seg..].chars() {
                            if ch == open_d {
                                depth += 1;
                            } else if ch == close_d {
                                depth -= 1;
                                if depth == 0 {
                                    break;
                                }
                            }
                        }
                        if code[offset_in_seg..].contains("concat!")
                            || code[offset_in_seg..].contains("env!")
                        {
                            saw_dynamic = true;
                        }
                        let mut k = idx + 1;
                        while k < segs.len() && depth > 0 {
                            if segs[k].is_string {
                                if literal_crosses_zone(&segs[k].text, in_core) {
                                    cross_lit = Some(segs[k].text.clone());
                                }
                                if segs[k].text == "OUT_DIR" {
                                    saw_dynamic = true;
                                }
                            } else {
                                if segs[k].text.contains("concat!") || segs[k].text.contains("env!") {
                                    saw_dynamic = true;
                                }
                                for ch in segs[k].text.chars() {
                                    if ch == open_d {
                                        depth += 1;
                                    } else if ch == close_d {
                                        depth -= 1;
                                        if depth == 0 {
                                            break;
                                        }
                                    }
                                }
                            }
                            k += 1;
                        }
                        if let Some(lit) = cross_lit {
                            hits.push(RawHit {
                                line: call_line,
                                rule_id: "PQ11_LICENSE_POLICY",
                                match_sha256: sha256_hex(
                                    format!("cross-boundary-include:{rel_path}:{name}!:{lit}").as_bytes(),
                                ),
                            });
                        } else if saw_dynamic {
                            hits.push(RawHit {
                                line: call_line,
                                rule_id: "PQ11_LICENSE_POLICY",
                                match_sha256: sha256_hex(
                                    format!("dynamic-include-unverifiable:{rel_path}:{name}!").as_bytes(),
                                ),
                            });
                        }
                    }
                }
                search_from = abs_pos + name.len();
            }
        }

        // 2b. #[path = "..."] (multi-line tolerant)
        let mut hash_from = 0usize;
        while let Some(pos) = code[hash_from..].find('#') {
            let abs_pos = hash_from + pos;
            let after_hash = code[abs_pos + 1..].trim_start();
            if after_hash.starts_with('[') {
                let inner = after_hash[1..].trim_start();
                let has_path_eq = if let Some(after_path) = inner.strip_prefix("path") {
                    after_path.trim_start().starts_with('=')
                } else if inner.starts_with("cfg_attr") {
                    inner.contains("path") && inner.contains('=')
                } else {
                    false
                };
                if has_path_eq {
                    if true {
                        let attr_line = segs[idx].line
                            + code[..abs_pos].bytes().filter(|&b| b == b'\n').count();
                        let mut k = idx + 1;
                        while k < segs.len() {
                            if segs[k].is_string {
                                if literal_crosses_zone(&segs[k].text, in_core) {
                                    hits.push(RawHit {
                                        line: attr_line,
                                        rule_id: "PQ11_LICENSE_POLICY",
                                        match_sha256: sha256_hex(
                                            format!("cross-boundary-path-attr:{rel_path}:{}", segs[k].text).as_bytes(),
                                        ),
                                    });
                                }
                                break;
                            } else if segs[k].text.contains(']') {
                                break;
                            }
                            k += 1;
                        }
                    }
                }
            }
            hash_from = abs_pos + 1;
        }
    }
    hits
}

// --- CE-STRESS-07: Structural SPDX Expression Parser (zero substring authorization) ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpdxExpr {
    Atom(String),
    And(Box<SpdxExpr>, Box<SpdxExpr>),
    Or(Box<SpdxExpr>, Box<SpdxExpr>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SpdxTok {
    LParen,
    RParen,
    And,
    Or,
    Ident(String),
}

fn tokenize_spdx(expr: &str) -> Result<Vec<SpdxTok>, String> {
    let mut toks = Vec::new();
    let bytes = expr.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            toks.push(SpdxTok::LParen);
            i += 1;
        } else if b == b')' {
            toks.push(SpdxTok::RParen);
            i += 1;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'+' | b'_') {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || matches!(bytes[i], b'-' | b'.' | b'+' | b'_'))
            {
                i += 1;
            }
            let word = &expr[start..i];
            match word {
                "AND" => toks.push(SpdxTok::And),
                "OR" => toks.push(SpdxTok::Or),
                _ => toks.push(SpdxTok::Ident(word.to_string())),
            }
        } else {
            return Err(format!("invalid SPDX character at byte {i}"));
        }
    }
    if toks.is_empty() {
        return Err("empty SPDX expression".to_string());
    }
    Ok(toks)
}

struct SpdxParser {
    toks: Vec<SpdxTok>,
    pos: usize,
}

impl SpdxParser {
    fn parse_or(&mut self) -> Result<SpdxExpr, String> {
        let mut left = self.parse_and()?;
        while self.pos < self.toks.len() && self.toks[self.pos] == SpdxTok::Or {
            self.pos += 1;
            let right = self.parse_and()?;
            left = SpdxExpr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<SpdxExpr, String> {
        let mut left = self.parse_atom()?;
        while self.pos < self.toks.len() && self.toks[self.pos] == SpdxTok::And {
            self.pos += 1;
            let right = self.parse_atom()?;
            left = SpdxExpr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_atom(&mut self) -> Result<SpdxExpr, String> {
        if self.pos >= self.toks.len() {
            return Err("unexpected end of SPDX expression".to_string());
        }
        match self.toks[self.pos].clone() {
            SpdxTok::LParen => {
                self.pos += 1;
                let inner = self.parse_or()?;
                if self.pos >= self.toks.len() || self.toks[self.pos] != SpdxTok::RParen {
                    return Err("unclosed '(' in SPDX expression".to_string());
                }
                self.pos += 1;
                Ok(inner)
            }
            SpdxTok::Ident(id) => {
                self.pos += 1;
                Ok(SpdxExpr::Atom(id))
            }
            other => Err(format!("unexpected SPDX token: {:?}", other)),
        }
    }
}

pub fn parse_spdx_expr(expr: &str) -> Result<SpdxExpr, String> {
    let toks = tokenize_spdx(expr)?;
    let mut p = SpdxParser { toks, pos: 0 };
    let ast = p.parse_or()?;
    if p.pos != p.toks.len() {
        return Err("trailing tokens in SPDX expression".to_string());
    }
    Ok(ast)
}

/// Evaluates whether an SPDX AST satisfies the policy for `core/` or non-core (`crates/`).
/// - `core/`: EVERY alternative in an `OR` must be an approved core license (`AGPL-3.0-only`
///   or `LicenseRef-YamRail-Commercial`), rejecting downgrades like `Apache-2.0 OR AGPL-3.0-only`.
///   An `AND` requires every term to be in the approved core set.
/// - non-core (`crates/`, root, `prototypes/`): ONLY exact `Apache-2.0` (no GPL/AGPL/LGPL,
///   no case mismatch, no unapproved compound expressions).
pub fn spdx_allowed_for_zone(ast: &SpdxExpr, is_core: bool) -> bool {
    match ast {
        SpdxExpr::Atom(id) => {
            if is_core {
                id == "AGPL-3.0-only" || id == "LicenseRef-YamRail-Commercial"
            } else {
                id == "Apache-2.0"
            }
        }
        SpdxExpr::Or(l, r) => spdx_allowed_for_zone(l, is_core) && spdx_allowed_for_zone(r, is_core),
        SpdxExpr::And(l, r) => spdx_allowed_for_zone(l, is_core) && spdx_allowed_for_zone(r, is_core),
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
            in_quotes = !in_quotes;
        } else if bytes[i] == b'#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn extract_quoted_val(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        Some(t[1..t.len() - 1].to_string())
    } else {
        None
    }
}

pub fn check_cargo_license(rel_path: &str, text: &str) -> Vec<RawHit> {
    let mut hits = Vec::new();
    if !rel_path.ends_with("Cargo.toml") {
        return hits;
    }
    let is_core = rel_path.starts_with("core/");
    let is_crates = rel_path.starts_with("crates/") || rel_path.starts_with("prototypes/");
    let mut section = String::new();
    let mut found_valid_license = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = strip_toml_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_string();
            continue;
        }

        // Direct single-file Option 2 cross-link check (supplemented by workspace transitive graph in scan_tree)
        if is_core && trimmed.contains("path") && trimmed.contains("crates/") {
            hits.push(RawHit {
                line: idx + 1,
                rule_id: "PQ11_LICENSE_POLICY",
                match_sha256: sha256_hex(format!("cross-link-core-to-crates:{trimmed}").as_bytes()),
            });
        }
        if is_crates && trimmed.contains("path") && trimmed.contains("core/") {
            hits.push(RawHit {
                line: idx + 1,
                rule_id: "PQ11_LICENSE_POLICY",
                match_sha256: sha256_hex(format!("cross-link-crates-to-core:{trimmed}").as_bytes()),
            });
        }

        let in_pkg = section == "package" || section == "workspace.package";
        if !in_pkg {
            continue;
        }
        if let Some((k_raw, v_raw)) = trimmed.split_once('=') {
            let key = k_raw.trim();
            let val = v_raw.trim();
            if key == "license.workspace" {
                if val == "true" && !is_core && section == "package" {
                    found_valid_license = true;
                } else {
                    hits.push(RawHit {
                        line: idx + 1,
                        rule_id: "PQ11_LICENSE_POLICY",
                        match_sha256: sha256_hex(trimmed.as_bytes()),
                    });
                }
            } else if key == "license" {
                match extract_quoted_val(val).and_then(|s| parse_spdx_expr(&s).ok()) {
                    Some(ast) if spdx_allowed_for_zone(&ast, is_core) => {
                        found_valid_license = true;
                    }
                    _ => {
                        hits.push(RawHit {
                            line: idx + 1,
                            rule_id: "PQ11_LICENSE_POLICY",
                            match_sha256: sha256_hex(trimmed.as_bytes()),
                        });
                    }
                }
            } else if key == "license-file" {
                // license-file alone does not satisfy SPDX policy without explicit allowed license
                hits.push(RawHit {
                    line: idx + 1,
                    rule_id: "PQ11_LICENSE_POLICY",
                    match_sha256: sha256_hex(format!("license-file-unverified:{trimmed}").as_bytes()),
                });
            }
        }
    }
    if !found_valid_license {
        hits.push(RawHit {
            line: 1,
            rule_id: "PQ11_LICENSE_POLICY",
            match_sha256: sha256_hex(format!("missing-allowed-license:{rel_path}").as_bytes()),
        });
    }
    hits
}

// --- CE-STRESS-06: Workspace-wide Transitive Cargo Path Dependency Graph ---

fn normalize_rel_dir(base_dir: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !base_dir.is_empty() && base_dir != "." {
        for p in base_dir.split('/') {
            if !p.is_empty() && p != "." {
                parts.push(p);
            }
        }
    }
    let rel_norm = rel.replace('\\', "/");
    for p in rel_norm.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            seg => parts.push(seg),
        }
    }
    parts.join("/")
}

fn manifest_dir(rel_path: &str) -> String {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir.to_string(),
        None => String::new(),
    }
}

fn extract_inline_str_field(table: &str, field: &str) -> Option<String> {
    let mut search = table;
    while let Some(pos) = search.find(field) {
        let after = &search[pos + field.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix('=') {
            let rest = rest.trim_start();
            if let Some(q) = rest.strip_prefix('"') {
                if let Some(end) = q.find('"') {
                    return Some(q[..end].to_string());
                }
            }
        }
        search = &search[pos + field.len()..];
    }
    None
}

fn is_dep_section(section: &str) -> bool {
    section == "dependencies"
        || section.starts_with("dependencies.")
        || section == "dev-dependencies"
        || section.starts_with("dev-dependencies.")
        || section == "build-dependencies"
        || section.starts_with("build-dependencies.")
        || section == "workspace.dependencies"
        || section.starts_with("workspace.dependencies.")
        || section == "replace"
        || section.starts_with("patch.")
        || (section.starts_with("target.")
            && (section.contains(".dependencies")
                || section.contains(".dev-dependencies")
                || section.contains(".build-dependencies")))
}

/// Checks all Cargo.toml manifests in a workspace for direct, 2-hop, or multi-hop transitive
/// path dependencies crossing `core/` <-> `crates/`, including renamed deps, target-specific
/// deps, optional deps, workspace-inherited deps, and unresolved path dependencies (fail-closed).
pub fn check_workspace_transitive_cross_links(manifests: &[(String, String)]) -> Vec<(String, usize, &'static str, String)> {
    use std::collections::{BTreeMap, BTreeSet, VecDeque};

    let mut known_dirs: BTreeSet<String> = BTreeSet::new();
    let mut workspace_dep_paths: BTreeMap<String, String> = BTreeMap::new();
    // dir -> Vec<(line_no, target_dir_or_unresolved, is_unresolved)>
    let mut raw_edges: BTreeMap<String, Vec<(usize, String, bool)>> = BTreeMap::new();
    let mut dir_to_manifest: BTreeMap<String, String> = BTreeMap::new();

    for (rel_path, text) in manifests {
        let dir = manifest_dir(rel_path);
        known_dirs.insert(dir.clone());
        dir_to_manifest.insert(dir.clone(), rel_path.clone());
        // Collect [workspace.dependencies] paths from root or any workspace manifest
        let mut section = String::new();
        for raw_line in text.lines() {
            let trimmed = strip_toml_comment(raw_line).trim();
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                section = trimmed[1..trimmed.len() - 1].trim().to_string();
                continue;
            }
            if section == "workspace.dependencies" {
                if let Some((k_raw, v_raw)) = trimmed.split_once('=') {
                    let dep_name = k_raw.trim().to_string();
                    if let Some(p) = extract_inline_str_field(v_raw, "path") {
                        let target_dir = normalize_rel_dir(&dir, &p);
                        workspace_dep_paths.insert(dep_name, target_dir);
                    }
                }
            }
        }
    }

    let mut violations: Vec<(String, usize, &'static str, String)> = Vec::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (rel_path, text) in manifests {
        let dir = manifest_dir(rel_path);
        let mut section = String::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let trimmed = strip_toml_comment(raw_line).trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                section = trimmed[1..trimmed.len() - 1].trim().to_string();
                continue;
            }
            if !is_dep_section(&section) || section == "workspace.dependencies" {
                continue;
            }
            if let Some((k_raw, v_raw)) = trimmed.split_once('=') {
                let dep_key = k_raw.trim();
                let mut resolved_target: Option<String> = None;
                if dep_key == "path" {
                    if let Some(p) = extract_quoted_val(v_raw.trim()) {
                        resolved_target = Some(normalize_rel_dir(&dir, &p));
                    }
                } else if let Some(p) = extract_inline_str_field(v_raw, "path") {
                    resolved_target = Some(normalize_rel_dir(&dir, &p));
                } else if v_raw.contains("workspace") && v_raw.contains("true") {
                    let pkg_name = extract_inline_str_field(v_raw, "package")
                        .unwrap_or_else(|| dep_key.to_string());
                    if let Some(wp) = workspace_dep_paths.get(&pkg_name) {
                        resolved_target = Some(wp.clone());
                    }
                }
                if dep_key == "git" || extract_inline_str_field(v_raw, "git").is_some() {
                    violations.push((
                        rel_path.clone(),
                        idx + 1,
                        "PQ11_LICENSE_POLICY",
                        sha256_hex(format!("git-dep-unverified-boundary:{dir}:{trimmed}").as_bytes()),
                    ));
                }
                if let Some(target_dir) = resolved_target {
                    if (section == "replace" || section.starts_with("patch."))
                        && (target_dir == "core" || target_dir.starts_with("core/"))
                    {
                        violations.push((
                            rel_path.clone(),
                            idx + 1,
                            "PQ11_LICENSE_POLICY",
                            sha256_hex(format!("patch-or-replace-to-core:{dir}->{target_dir}").as_bytes()),
                        ));
                    }
                    let unresolved = !known_dirs.contains(&target_dir);
                    raw_edges.entry(dir.clone()).or_default().push((idx + 1, target_dir.clone(), unresolved));
                    if unresolved {
                        violations.push((
                            rel_path.clone(),
                            idx + 1,
                            "PQ11_LICENSE_POLICY",
                            sha256_hex(format!("unresolved-path-dep:{dir}->{target_dir}").as_bytes()),
                        ));
                    } else {
                        adj.entry(dir.clone()).or_default().push(target_dir);
                    }
                }
            }
        }
    }

    let zone_of = |d: &str| -> u8 {
        if d == "core" || d.starts_with("core/") {
            1 // core
        } else if d == "crates" || d.starts_with("crates/") || d == "prototypes" || d.starts_with("prototypes/") {
            2 // crates & prototypes (Apache-2.0)
        } else {
            0 // neutral/bridge
        }
    };

    // Cycle-safe BFS from every core/ and crates/ crate to detect transitive cross-boundary reachability
    for start_dir in &known_dirs {
        let start_zone = zone_of(start_dir);
        if start_zone == 0 {
            continue;
        }
        let forbidden_zone = if start_zone == 1 { 2 } else { 1 };
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut q: VecDeque<String> = VecDeque::new();
        visited.insert(start_dir.clone());
        q.push_back(start_dir.clone());
        while let Some(cur) = q.pop_front() {
            if let Some(nbrs) = adj.get(&cur) {
                for nxt in nbrs {
                    if zone_of(nxt) == forbidden_zone {
                        let manifest = dir_to_manifest.get(start_dir).cloned().unwrap_or_else(|| start_dir.clone());
                        violations.push((
                            manifest,
                            1,
                            "PQ11_LICENSE_POLICY",
                            sha256_hex(format!("transitive-cross-link:{start_dir}->{nxt}").as_bytes()),
                        ));
                    }
                    if visited.insert(nxt.clone()) {
                        q.push_back(nxt.clone());
                    }
                }
            }
        }
    }

    violations
}
