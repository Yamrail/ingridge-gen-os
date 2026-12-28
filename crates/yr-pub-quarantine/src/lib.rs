//! yr-pub-quarantine — Zero-dependency deterministic public-release quarantine gate.
//! Exit codes aligned with yr-gates: 0 = PASS, 10 = REJECT/HOLD, 12 = INCONCLUSIVE.

pub mod json_check;
pub mod rules;
pub mod anchor_guard;
pub mod json_mini;
pub mod sha256;

use rules::{check_cargo_license, check_workspace_transitive_cross_links, scan_text_file, RULE_COUNT};
use sha256::sha256_hex;
use std::fs;
use std::path::Path;

pub const EXIT_PASS: i32 = 0;
pub const EXIT_REJECT: i32 = 10;
pub const EXIT_INCONCLUSIVE: i32 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistEntry {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub file_sha256: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
    pub match_sha256: String,
}

#[derive(Debug, Clone)]
pub struct QuarantineReport {
    pub verdict: &'static str,
    pub exit_code: i32,
    pub rule_count: usize,
    pub files_scanned: usize,
    pub allowlisted_count: usize,
    pub violations: Vec<Finding>,
}

pub fn load_allowlist(path: &Path) -> Result<Vec<AllowlistEntry>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read allowlist: {e}"))?;
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = t.split('\t').collect();
        if cols.len() < 5 {
            return Err(format!("allowlist line {} malformed (need 5 TSV columns)", idx + 1));
        }
        let line_no: usize = cols[1]
            .parse()
            .map_err(|_| format!("allowlist line {} invalid line number", idx + 1))?;
        entries.push(AllowlistEntry {
            file: cols[0].to_string(),
            line: line_no,
            rule_id: cols[2].to_string(),
            file_sha256: cols[3].to_string(),
            reason: cols[4].to_string(),
        });
    }
    Ok(entries)
}

fn is_allowlisted(
    allowlist: &[AllowlistEntry],
    rel_path: &str,
    line: usize,
    rule_id: &str,
    file_sha256: &str,
) -> bool {
    allowlist.iter().any(|a| {
        a.file == rel_path
            && a.rule_id == rule_id
            && a.file_sha256 == file_sha256
            && (a.line == 0 || a.line == line)
    })
}

fn collect_files(cur: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| format!("read_dir {}: {e}", cur.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("dir entry: {e}"))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "__pycache__" | "_oracle" | "node_modules"
        ) {
            continue;
        }
        let path = entry.path();
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type {}: {e}", path.display()))?;
        if ft.is_dir() {
            collect_files(&path, out)?;
        } else if ft.is_file() {
            out.push(path);
        }
    }
    Ok(())
}


fn path_zone(rel: &str) -> u8 {
    if rel == "core" || rel.starts_with("core/") {
        1 // AGPL-3.0-only zone
    } else if rel == "crates"
        || rel.starts_with("crates/")
        || rel == "prototypes"
        || rel.starts_with("prototypes/")
    {
        2 // Apache-2.0 zone
    } else {
        0 // neutral/root
    }
}

fn walk_symlinks(
    root_canon: &Path,
    logical_root: &Path,
    cur: &Path,
    out: &mut Vec<Finding>,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| format!("read_dir {}: {e}", cur.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("dir entry: {e}"))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "__pycache__" | "_oracle" | "node_modules"
        ) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("symlink_metadata {}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(logical_root)
            .map_err(|e| format!("strip_prefix: {e}"))?
            .to_string_lossy()
            .replace('\\', "/");
        if meta.file_type().is_symlink() {
            match fs::canonicalize(&path) {
                Err(e) => {
                    out.push(Finding {
                        file: rel.clone(),
                        line: 1,
                        rule_id: "PQ11_LICENSE_POLICY".to_string(),
                        match_sha256: sha256_hex(
                            format!("symlink-unresolvable-or-cycle:{rel}:{:?}", e.kind()).as_bytes(),
                        ),
                    });
                }
                Ok(target_canon) => {
                    if !target_canon.starts_with(root_canon) {
                        out.push(Finding {
                            file: rel.clone(),
                            line: 1,
                            rule_id: "PQ11_LICENSE_POLICY".to_string(),
                            match_sha256: sha256_hex(
                                format!("symlink-repo-escape:{rel}").as_bytes(),
                            ),
                        });
                    } else {
                        let target_rel = target_canon
                            .strip_prefix(root_canon)
                            .unwrap_or(&target_canon)
                            .to_string_lossy()
                            .replace('\\', "/");
                        let z_src = path_zone(&rel);
                        let z_dst = path_zone(&target_rel);
                        if (z_src == 1 && z_dst == 2) || (z_src == 2 && z_dst == 1) {
                            out.push(Finding {
                                file: rel.clone(),
                                line: 1,
                                rule_id: "PQ11_LICENSE_POLICY".to_string(),
                                match_sha256: sha256_hex(
                                    format!("symlink-cross-boundary:{rel}->{target_rel}").as_bytes(),
                                ),
                            });
                        }
                    }
                }
            }
        } else if meta.file_type().is_dir() {
            walk_symlinks(root_canon, logical_root, &path, out)?;
        }
    }
    Ok(())
}

/// R002 Layer 1: Walks the tree without following directory symlinks and reports any
/// cross-boundary symlink, repo-escaping symlink, dangling symlink, or symlink cycle (fail-closed).
pub fn check_symlink_boundaries(root: &Path) -> Result<Vec<Finding>, String> {
    let root_canon = fs::canonicalize(root)
        .map_err(|e| format!("canonicalize root {}: {e}", root.display()))?;
    let mut findings = Vec::new();
    walk_symlinks(&root_canon, root, root, &mut findings)?;
    Ok(findings)
}

pub fn scan_tree(
    root: &Path,
    allowlist: &[AllowlistEntry],
    check_workspace_license: bool,
) -> Result<QuarantineReport, String> {
    if !root.is_dir() {
        return Err(format!("scan root is not a directory: {}", root.display()));
    }
    let mut violations = Vec::new();
    let mut allowlisted_count = 0usize;

    if check_workspace_license {
        let lic_path = root.join("LICENSE");
        let lic_ok = fs::read_to_string(&lic_path)
            .map(|s| s.contains("Apache License") && s.contains("Version 2.0"))
            .unwrap_or(false);
        if !lic_ok {
            violations.push(Finding {
                file: "LICENSE".to_string(),
                line: 1,
                rule_id: "PQ11_LICENSE_POLICY".to_string(),
                match_sha256: sha256_hex(b"missing-or-non-apache-LICENSE"),
            });
        }
        let notice_path = root.join("NOTICE");
        let notice_ok = fs::read_to_string(&notice_path)
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !notice_ok {
            violations.push(Finding {
                file: "NOTICE".to_string(),
                line: 1,
                rule_id: "PQ11_LICENSE_POLICY".to_string(),
                match_sha256: sha256_hex(b"missing-NOTICE"),
            });
        }
    }

    if check_workspace_license {
        violations.extend(check_symlink_boundaries(root)?);
    }

    let mut files = Vec::new();
    collect_files(root, &mut files)?;

    let mut cargo_manifests: Vec<(String, String)> = Vec::new();

    for path in &files {
        let rel = path
            .strip_prefix(root)
            .map_err(|e| format!("strip_prefix: {e}"))?
            .to_string_lossy()
            .replace('\\', "/");
        let raw = fs::read(path).map_err(|e| format!("read {rel}: {e}"))?;
        if raw.contains(&0) {
            continue;
        }
        let file_sha = sha256_hex(&raw);
        let mut raw_hits = scan_text_file(&rel, &raw);
        if check_workspace_license && rel.ends_with("Cargo.toml") {
            if let Ok(text) = std::str::from_utf8(&raw) {
                raw_hits.extend(check_cargo_license(&rel, text));
                cargo_manifests.push((rel.clone(), text.to_string()));
            }
        }
        for hit in raw_hits {
            if is_allowlisted(allowlist, &rel, hit.line, hit.rule_id, &file_sha) {
                allowlisted_count += 1;
            } else {
                violations.push(Finding {
                    file: rel.clone(),
                    line: hit.line,
                    rule_id: hit.rule_id.to_string(),
                    match_sha256: hit.match_sha256,
                });
            }
        }
    }

    if check_workspace_license && !cargo_manifests.is_empty() {
        for (rel, line, rule_id, match_sha256) in check_workspace_transitive_cross_links(&cargo_manifests) {
            violations.push(Finding {
                file: rel,
                line,
                rule_id: rule_id.to_string(),
                match_sha256,
            });
        }
    }

    let (verdict, exit_code) = if violations.is_empty() {
        ("PASS", EXIT_PASS)
    } else {
        ("REJECT", EXIT_REJECT)
    };
    Ok(QuarantineReport {
        verdict,
        exit_code,
        rule_count: RULE_COUNT,
        files_scanned: files.len(),
        allowlisted_count,
        violations,
    })
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn render_json(report: &QuarantineReport) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"tool\": \"yr-pub-quarantine\",\n");
    out.push_str("  \"authority_effect\": \"NONE\",\n");
    out.push_str(&format!("  \"verdict\": \"{}\",\n", report.verdict));
    out.push_str(&format!("  \"exit_code\": {},\n", report.exit_code));
    out.push_str(&format!("  \"rule_count\": {},\n", report.rule_count));
    out.push_str(&format!("  \"files_scanned\": {},\n", report.files_scanned));
    out.push_str(&format!(
        "  \"allowlisted_count\": {},\n",
        report.allowlisted_count
    ));
    out.push_str(&format!(
        "  \"violations_count\": {},\n",
        report.violations.len()
    ));
    out.push_str("  \"violations\": [");
    for (i, v) in report.violations.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "\n    {{\"file\":\"{}\",\"line\":{},\"rule_id\":\"{}\",\"match_sha256\":\"{}\"}}",
            json_escape(&v.file),
            v.line,
            json_escape(&v.rule_id),
            json_escape(&v.match_sha256)
        ));
    }
    if !report.violations.is_empty() {
        out.push('\n');
        out.push_str("  ");
    }
    out.push_str("]\n}\n");
    out
}
