//! FIX-03: canonical text hashing. CRLF and LF checkouts must yield one digest.

use crate::sha256::sha256_hex;

/// Replace every `\r\n` pair with `\n` (single pass). A lone `\r` is kept.
pub fn normalize_crlf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut iter = data.iter().peekable();
    while let Some(&b) = iter.next() {
        if b == b'\r' && iter.peek().is_some_and(|n| **n == b'\n') {
            continue;
        }
        out.push(b);
    }
    out
}

/// Digest of the LF-normalised bytes (text artifacts only).
pub fn canonical_text_sha256(data: &[u8]) -> String {
    sha256_hex(&normalize_crlf(data))
}
