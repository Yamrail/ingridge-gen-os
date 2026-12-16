//! Source-bound authority verification (SAFE-011).
//!
//! Authority scope is read ONLY from a grant whose digest is pinned outside the
//! case JSON. The case may merely claim a subset of what the grant provides.

use crate::canon::canonical_text_sha256;
use crate::sha256::is_hex64;
use crate::verdict::Verdict;
use std::collections::BTreeSet;

/// Grant format: one `scope: <item>` per line (LF or CRLF).
fn grant_scope(grant: &[u8]) -> Option<BTreeSet<String>> {
    let text = std::str::from_utf8(grant).ok()?;
    let mut set = BTreeSet::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("scope:") {
            let item = rest.trim();
            if !item.is_empty() {
                set.insert(item.to_string());
            }
        }
    }
    Some(set)
}

pub fn verify(grant: &[u8], pinned_sha256_hex: &str, claimed: &[&str]) -> Verdict {
    if !is_hex64(pinned_sha256_hex) {
        return Verdict::malformed("PINNED_DIGEST_FORMAT");
    }
    if !canonical_text_sha256(grant).eq_ignore_ascii_case(pinned_sha256_hex) {
        return Verdict::deny("GRANT_INTEGRITY_MISMATCH");
    }
    let Some(scope) = grant_scope(grant) else {
        return Verdict::malformed("GRANT_NOT_UTF8");
    };
    if scope.is_empty() {
        return Verdict::deny("EMPTY_GRANT_SCOPE");
    }
    if claimed.is_empty() {
        return Verdict::deny("EMPTY_CLAIMED_SCOPE");
    }
    if claimed.iter().all(|c| scope.contains(*c)) {
        Verdict::pass()
    } else {
        Verdict::deny("CLAIM_EXCEEDS_GRANT")
    }
}
