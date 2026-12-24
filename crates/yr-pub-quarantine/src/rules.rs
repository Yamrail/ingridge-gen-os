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
    }
    hits
}

pub fn check_cargo_license(rel_path: &str, text: &str) -> Vec<RawHit> {
    let mut hits = Vec::new();
    if !rel_path.ends_with("Cargo.toml") {
        return hits;
    }
    let is_core = rel_path.starts_with("core/");
    let is_crates = rel_path.starts_with("crates/");
    let mut found_valid_license = false;
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        // Option 2 STRICT_ZERO_CROSS_LINK: forbid path dependencies crossing core/ <-> crates/
        if is_core && trimmed.contains("path =") && trimmed.contains("crates/") {
            hits.push(RawHit {
                line: idx + 1,
                rule_id: "PQ11_LICENSE_POLICY",
                match_sha256: sha256_hex(format!("cross-link-core-to-crates:{trimmed}").as_bytes()),
            });
        }
        if is_crates && trimmed.contains("path =") && trimmed.contains("core/") {
            hits.push(RawHit {
                line: idx + 1,
                rule_id: "PQ11_LICENSE_POLICY",
                match_sha256: sha256_hex(format!("cross-link-crates-to-core:{trimmed}").as_bytes()),
            });
        }
        if trimmed.starts_with("license") {
            let lower = trimmed.to_ascii_lowercase();
            if is_core {
                if trimmed.contains("AGPL-3.0-only") || trimmed.contains("LicenseRef-YamRail-Commercial") {
                    found_valid_license = true;
                } else {
                    hits.push(RawHit {
                        line: idx + 1,
                        rule_id: "PQ11_LICENSE_POLICY",
                        match_sha256: sha256_hex(trimmed.as_bytes()),
                    });
                }
            } else {
                if lower.contains("gpl") {
                    hits.push(RawHit {
                        line: idx + 1,
                        rule_id: "PQ11_LICENSE_POLICY",
                        match_sha256: sha256_hex(trimmed.as_bytes()),
                    });
                }
                if trimmed.contains("Apache-2.0") || trimmed.contains("license.workspace = true") {
                    found_valid_license = true;
                }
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
