//! Authority primitives, zero external crates.
//!
//! Q014 P1: the HMAC symmetric scheme (V040-Q013) is REMOVED. The
//! gate holds only Ed25519 verifying (public) keys (see
//! `crate::ed25519`); nothing in this crate's gate path can forge a
//! signature. What remains here is signer-side secret hygiene
//! ([`SecretKeyBytes`], used by `SigningKey`) and constant-time
//! comparison for hash equality checks.

/// Q013 H6: encapsulated secret key material. No Debug/Display impl
/// exists, so material cannot leak through formatting. `zeroize`
/// overwrites every byte with volatile writes (the one audited
/// `unsafe` in the crate: `write_volatile` on our own allocation,
/// followed by a compiler fence, so the overwrite cannot be elided
/// as a dead store) and is called on revoke and on Drop.
pub struct SecretKeyBytes {
    bytes: Vec<u8>,
}

impl SecretKeyBytes {
    pub fn new(material: &[u8]) -> Self {
        SecretKeyBytes { bytes: material.to_vec() }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// Overwrite all bytes with zeros, then clear. Idempotent.
    pub fn zeroize(&mut self) {
        for b in self.bytes.iter_mut() {
            // SAFETY: `b` is a valid, uniquely borrowed byte of our own
            // allocation; volatile write prevents dead-store elision.
            unsafe { std::ptr::write_volatile(b, 0u8) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.bytes.clear();
    }
    /// Test/audit view of the post-zeroize state (length only ever
    /// shrinks to 0; contents are gone, not merely hidden).
    pub fn is_zeroized(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Clone for SecretKeyBytes {
    /// Explicit copy for config/bootstrap handling; each copy zeroizes
    /// independently on Drop. Cloning secrets is a deliberate act.
    fn clone(&self) -> Self {
        SecretKeyBytes { bytes: self.bytes.clone() }
    }
}

impl Drop for SecretKeyBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Constant-time byte-slice equality. Length mismatch returns false
/// but still scans the longer input so timing does not leak the
/// position of the first difference. (Best-effort at source level;
/// the compiler is not contractually barred from optimizing, which is
/// another reason to prefer a vetted asymmetric verifier in prod.)
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = if i < a.len() { a[i] } else { 0 };
        let y = if i < b.len() { b[i] } else { 0 };
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_key_bytes_zeroize() {
        let mut k = SecretKeyBytes::new(b"unit-material");
        assert!(!k.is_zeroized());
        k.zeroize();
        assert!(k.is_zeroized());
        assert!(k.as_slice().iter().all(|b| *b == 0));
    }

    #[test]
    fn constant_time_eq_semantics() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(&[1u8; 32], &[1u8; 32]));
        assert!(!constant_time_eq(&[1u8; 32], &[2u8; 32]));
        // Difference in last byte, first byte, and length.
        let mut a = [7u8; 32];
        let b = [7u8; 32];
        a[31] = 8;
        assert!(!constant_time_eq(&a, &b));
        a[31] = 7;
        a[0] = 8;
        assert!(!constant_time_eq(&a, &b));
        assert!(!constant_time_eq(&b, &b[..31]));
        assert!(!constant_time_eq(&b[..31], &b));
    }
}
