#![forbid(unsafe_code)]

//! F09 & A7: Strict structural schema migration v0.1.0 -> v0.2.0.
//! Rebuilds output from parsed fields (no replacen), rejects colliding keys after
//! trim/case-fold/fullwidth normalization, enforces allowlist, requires non-empty id.

use std::collections::BTreeMap;

const ALLOWED_KEYS: [&str; 4] = ["v", "id", "auth", "ev"];

fn normalize_key_for_collision(k: &str) -> String {
    k.trim()
        .chars()
        .map(|c| {
            let cp = c as u32;
            // Fold fullwidth ASCII U+FF01..=U+FF5E to ASCII U+0021..=U+007E
            if (0xFF01..=0xFF5E).contains(&cp) {
                char::from_u32(cp - 0xFEE0).unwrap_or(c)
            } else if cp == 0x3000 {
                ' '
            } else {
                c
            }
        })
        .collect::<String>()
        .trim()
        .to_ascii_lowercase()
}

pub fn migrate_v01_to_v02(line: &str) -> Result<String, String> {
    if line.is_empty() || line.ends_with('|') || line.starts_with('|') {
        return Err("FAIL: empty or trailing pipe".into());
    }

    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    let mut norm_seen: BTreeMap<String, String> = BTreeMap::new();

    for part in line.split('|') {
        if part.is_empty() {
            return Err("FAIL: empty field segment".into());
        }
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| "FAIL: malformed field".to_string())?;
        let norm_k = normalize_key_for_collision(k);

        // F09: Reject keys that differ from their normalized form (whitespace/case/fullwidth)
        if k != norm_k {
            return Err(format!("FAIL: non-canonical key '{}'", k));
        }
        // F09: Enforce strict field allowlist (blocks 'authority=ALLOW', etc.)
        if !ALLOWED_KEYS.contains(&norm_k.as_str()) {
            return Err(format!("FAIL: disallowed key '{}'", norm_k));
        }
        // F09: Reject duplicate keys after normalization
        if norm_seen.insert(norm_k.clone(), k.to_string()).is_some() {
            return Err(format!("FAIL: duplicate key '{}'", norm_k));
        }
        // Reject quoted or edge-whitespace auth/v/id values
        if v != v.trim()
            || v.starts_with('"')
            || v.ends_with('"')
            || v.starts_with('\'')
            || v.ends_with('\'')
        {
            return Err(format!("FAIL: non-canonical value for '{}'", norm_k));
        }
        fields.insert(norm_k, v.to_string());
    }

    if fields.get("v").map(String::as_str) != Some("0.1.0") {
        return Err("UNKNOWN: unconvertible schema version".into());
    }
    match fields.get("id").map(String::as_str) {
        Some(id) if !id.is_empty() => {}
        _ => return Err("FAIL: missing or empty id field".into()),
    }
    if fields.get("auth").map(String::as_str) != Some("NONE") {
        return Err("HOLD: auth field is not exactly NONE".into());
    }

    // F09: Rebuild output strictly from parsed fields (never string replacen)
    let mut out = format!("v=0.2.0|id={}|auth=NONE", fields["id"]);
    if let Some(ev) = fields.get("ev") {
        out.push_str("|ev=");
        out.push_str(ev);
    }
    out.push_str("|v02_extra=UNKNOWN");
    Ok(out)
}
