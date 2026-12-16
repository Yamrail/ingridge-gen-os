//! FIX-02 / FIX-03: EEA ticket gate helpers.

use crate::canon::canonical_text_sha256;
use crate::pathadmit::checked_relative;
use crate::scopelock::norm;
use crate::sha256::is_hex64;
use crate::verdict::Verdict;

/// Every changed path must be admitted and lie inside an allowed entry.
/// An empty `changed` list is a fail-closed violation (no vacuous truth).
pub fn check_changed_paths(changed: &[&str], allowed: &[&str]) -> Verdict {
    if changed.is_empty() {
        return Verdict::deny("FAIL_CLOSED_EMPTY_CHANGED_PATHS");
    }
    if allowed.is_empty() {
        return Verdict::deny("FAIL_CLOSED_EMPTY_ALLOWED_PATHS");
    }
    for a in allowed {
        if let Err(v) = checked_relative(a) {
            return v;
        }
    }
    for p in changed {
        if let Err(v) = checked_relative(p) {
            return v;
        }
        let inside = allowed.iter().any(|a| {
            let (p, a) = (norm(p), norm(a));
            p == a || p.strip_prefix(a.as_str()).is_some_and(|rest| rest.starts_with('/'))
        });
        if !inside {
            return Verdict::deny("PATH_NOT_ALLOWED");
        }
    }
    Verdict::pass()
}

/// Fixture artifact hash check on LF-normalised bytes.
pub fn fixture_matches(bytes: &[u8], expected_hex: &str) -> Verdict {
    if !is_hex64(expected_hex) {
        return Verdict::malformed("EXPECTED_HASH_FORMAT");
    }
    if canonical_text_sha256(bytes).eq_ignore_ascii_case(expected_hex) {
        Verdict::pass()
    } else {
        Verdict::deny("HASH_MISMATCH")
    }
}
