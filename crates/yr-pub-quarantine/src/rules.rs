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
    let is_crates = rel_path.starts_with("crates/");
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
        || section == "dev-dependencies"
        || section == "build-dependencies"
        || section == "workspace.dependencies"
        || (section.starts_with("target.")
            && (section.ends_with(".dependencies")
                || section.ends_with(".dev-dependencies")
                || section.ends_with(".build-dependencies")))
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
                if let Some(p) = extract_inline_str_field(v_raw, "path") {
                    resolved_target = Some(normalize_rel_dir(&dir, &p));
                } else if v_raw.contains("workspace") && v_raw.contains("true") {
                    let pkg_name = extract_inline_str_field(v_raw, "package")
                        .unwrap_or_else(|| dep_key.to_string());
                    if let Some(wp) = workspace_dep_paths.get(&pkg_name) {
                        resolved_target = Some(wp.clone());
                    }
                }
                if let Some(target_dir) = resolved_target {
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
        } else if d == "crates" || d.starts_with("crates/") {
            2 // crates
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
