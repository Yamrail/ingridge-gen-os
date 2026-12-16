//! Ed25519 (RFC 8032) strict verification + signing, std-only
//! (Q014 P1). The gate holds ONLY 32-byte verifying (public) keys;
//! no signing key material exists in `FactoryGate`, its config, or
//! its persistent store. Signing lives signer-side in [`SigningKey`]
//! (seed zeroized on Drop via `SecretKeyBytes`).
//!
//! Strictness (beyond plain RFC 8032 equation checking):
//! - non-canonical scalar `S >= L` rejected;
//! - small-order public key `A` and signature point `R`
//!   (order 1/2/4/8, i.e. `[8]P == identity`) rejected;
//! - non-canonical point encodings (`y >= p`, negative zero)
//!   rejected at decompression;
//! - cofactorless equation `[S]B == R + [k]A` only: signatures that
//!   verify merely under the cofactored equation are rejected.
//!
//! Honest limits: scalar multiplication is variable-time
//! double-and-add. Verification inputs are public, so this is not a
//! gate-side leak; signer-side use is test/CLI helper grade, not a
//! hardened HSM substitute. Field arithmetic is radix-2^64 schoolbook
//! with `2^255 == 19 (mod p)` folding; correctness is pinned by the
//! RFC 8032 test vectors and malleability tests (Q014 Sieve 1).

use crate::authority::SecretKeyBytes;
use crate::sha256::sha256;
use crate::sha512::sha512;

// ---------------------------------------------------------------------------
// Field arithmetic mod p = 2^255 - 19, radix 2^64, always normalized < p.
// ---------------------------------------------------------------------------

const P: [u64; 4] = [
    0xffffffffffffffed,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];
/// Group order L = 2^252 + 27742317777372353535851937790883648493.
const L: [u64; 4] = [
    0x5812631a5cf5d3ed,
    0x14def9dea2f79cd6,
    0x0000000000000000,
    0x1000000000000000,
];
/// d = -121665/121666 mod p.
const D: [u64; 4] = [
    0x75eb4dca135978a3,
    0x00700a4d4141d8ab,
    0x8cc740797779e898,
    0x52036cee2b6ffe73,
];
/// 2d mod p.
const D2: [u64; 4] = [
    0xebd69b9426b2f159,
    0xe0149a8283b156,
    0x198e80f2eef3d130,
    0x2406d9dc56dffce7,
];
/// sqrt(-1) mod p = 2^((p-1)/4).
const I: [u64; 4] = [
    0xc4ee1b274a0ea0b0,
    0x2f431806ad2fe478,
    0x2b4d00993dfbd7a7,
    0x2b8324804fc1df0b,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fe([u64; 4]);

fn cmp_limbs(a: &[u64; 4], b: &[u64; 4]) -> core::cmp::Ordering {
    for i in (0..4).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    core::cmp::Ordering::Equal
}

impl Fe {
    fn zero() -> Self {
        Fe([0; 4])
    }
    fn one() -> Self {
        Fe([1, 0, 0, 0])
    }
    fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }
    fn is_odd(&self) -> bool {
        self.0[0] & 1 == 1
    }
    fn add(&self, other: &Fe) -> Fe {
        let mut out = [0u64; 4];
        let mut carry: u128 = 0;
        for i in 0..4 {
            let v = self.0[i] as u128 + other.0[i] as u128 + carry;
            out[i] = v as u64;
            carry = v >> 64;
        }
        // Sum < 2p < 2^256, so carry is 0; conditional subtract p.
        if cmp_limbs(&out, &P) != core::cmp::Ordering::Less {
            out = sub_limbs(&out, &P);
        }
        Fe(out)
    }
    fn sub(&self, other: &Fe) -> Fe {
        if cmp_limbs(&self.0, &other.0) == core::cmp::Ordering::Less {
            Fe(sub_limbs(&add_limbs(&self.0, &P), &other.0))
        } else {
            Fe(sub_limbs(&self.0, &other.0))
        }
    }
    fn neg(&self) -> Fe {
        if self.is_zero() {
            *self
        } else {
            Fe(sub_limbs(&P, &self.0))
        }
    }
    fn mul(&self, other: &Fe) -> Fe {
        // Row-wise schoolbook with immediate carry (column sums of
        // four u128 products would overflow u128).
        let mut limbs = [0u64; 8];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let v = limbs[i + j] as u128
                    + self.0[i] as u128 * other.0[j] as u128
                    + carry;
                limbs[i + j] = v as u64;
                carry = v >> 64;
            }
            let mut k = i + 4;
            while carry != 0 {
                let v = limbs[k] as u128 + carry;
                limbs[k] = v as u64;
                carry = v >> 64;
                k += 1;
            }
        }
        reduce512(&limbs)
    }
    fn sqr(&self) -> Fe {
        self.mul(self)
    }
    fn pow(&self, exp: &[u64; 4]) -> Fe {
        let mut result = Fe::one();
        let mut base = *self;
        for i in 0..256 {
            if (exp[i / 64] >> (i % 64)) & 1 == 1 {
                result = result.mul(&base);
            }
            base = base.sqr();
        }
        result
    }
    fn inv(&self) -> Fe {
        // p - 2
        let mut e = P;
        e[0] -= 2;
        self.pow(&e)
    }
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }
    /// Canonical decode: rejects y >= p (sign bit masked by caller
    /// handling: bit 255 is the x sign, not part of y).
    fn from_bytes_masked(bytes: &[u8; 32]) -> Option<Fe> {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            limbs[i] = u64::from_le_bytes(b);
        }
        limbs[3] &= 0x7fffffffffffffff;
        if cmp_limbs(&limbs, &P) != core::cmp::Ordering::Less {
            return None;
        }
        Some(Fe(limbs))
    }
}

fn add_limbs(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = a[i] as u128 + b[i] as u128 + carry;
        out[i] = v as u64;
        carry = v >> 64;
    }
    out
}

fn sub_limbs(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut out = [0u64; 4];
    let mut borrow: i128 = 0;
    for i in 0..4 {
        let v = a[i] as i128 - b[i] as i128 - borrow;
        if v < 0 {
            out[i] = (v + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            out[i] = v as u64;
            borrow = 0;
        }
    }
    out
}

/// Reduce a 512-bit value mod p. 2^256 == 38, then 2^255 == 19.
fn reduce512(t: &[u64; 8]) -> Fe {
    // r = lo + 38 * hi  (< 2^260)
    let mut r = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..4 {
        let v = t[i] as u128 + 38u128 * t[i + 4] as u128 + carry;
        r[i] = v as u64;
        carry = v >> 64;
    }
    r[4] = carry as u64;
    // Fold bits >= 255: hi = r >> 255 (< 2^5), lo = r & (2^255 - 1).
    let hi = (r[4] << 1) | (r[3] >> 63);
    r[3] &= 0x7fffffffffffffff;
    r[4] = 0;
    // r += hi * 19  (hi*19 < 2^10, one conditional subtract suffices:
    // result < 2^255 + 2^10, p = 2^255 - 19).
    let mut carry: u128 = hi as u128 * 19;
    for limb in r.iter_mut().take(4) {
        let v = *limb as u128 + carry;
        *limb = v as u64;
        carry = v >> 64;
    }
    let mut out = [r[0], r[1], r[2], r[3]];
    if cmp_limbs(&out, &P) != core::cmp::Ordering::Less {
        out = sub_limbs(&out, &P);
    }
    Fe(out)
}

// ---------------------------------------------------------------------------
// Extended twisted-Edwards point (a = -1).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Self {
        Point {
            x: Fe::zero(),
            y: Fe::one(),
            z: Fe::one(),
            t: Fe::zero(),
        }
    }
    fn base() -> Self {
        let x = Fe([
            0xc9562d608f25d51a,
            0x692cc7609525a7b2,
            0xc0a4e231fdd6dc5c,
            0x216936d3cd6e53fe,
        ]);
        let y = Fe([
            0x6666666666666658,
            0x6666666666666666,
            0x6666666666666666,
            0x6666666666666666,
        ]);
        Point {
            x,
            y,
            z: Fe::one(),
            t: x.mul(&y),
        }
    }
    fn add(&self, other: &Point) -> Point {
        let a = self.y.sub(&self.x).mul(&other.y.sub(&other.x));
        let b = self.y.add(&self.x).mul(&other.y.add(&other.x));
        let c = Fe(D2).mul(&self.t).mul(&other.t);
        let d = self.z.mul(&other.z);
        let d = d.add(&d);
        let e = b.sub(&a);
        let f = d.sub(&c);
        let g = d.add(&c);
        let h = b.add(&a);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }
    fn double(&self) -> Point {
        let a = self.x.sqr();
        let b = self.y.sqr();
        let c0 = self.z.sqr();
        let c = c0.add(&c0);
        let d = a.neg();
        let e = self
            .x
            .add(&self.y)
            .sqr()
            .sub(&a)
            .sub(&b);
        let g = d.add(&b);
        let f = g.sub(&c);
        let h = d.sub(&b);
        Point {
            x: e.mul(&f),
            y: g.mul(&h),
            z: f.mul(&g),
            t: e.mul(&h),
        }
    }
    /// Variable-time double-and-add over a 32-byte LE scalar.
    fn scalar_mul(&self, scalar: &[u8; 32]) -> Point {
        let mut result = Point::identity();
        let mut base = *self;
        for i in 0..256 {
            if (scalar[i / 8] >> (i % 8)) & 1 == 1 {
                result = result.add(&base);
            }
            base = base.double();
        }
        result
    }
    fn equals(&self, other: &Point) -> bool {
        self.x.mul(&other.z) == other.x.mul(&self.z)
            && self.y.mul(&other.z) == other.y.mul(&self.z)
    }
    fn is_identity(&self) -> bool {
        self.equals(&Point::identity())
    }
    /// Small-order test: [8]P == identity covers orders 1/2/4/8.
    fn is_small_order(&self) -> bool {
        self.double().double().double().is_identity()
    }
    fn compress(&self) -> [u8; 32] {
        let zinv = self.z.inv();
        let x = self.x.mul(&zinv);
        let y = self.y.mul(&zinv);
        let mut out = y.to_bytes();
        if x.is_odd() {
            out[31] |= 0x80;
        }
        out
    }
    /// Strict decompression: canonical y (< p), curve equation must
    /// hold, negative zero (x = 0 with sign bit 1) rejected.
    fn decompress(bytes: &[u8; 32]) -> Option<Point> {
        let sign = bytes[31] >> 7 == 1;
        let y = Fe::from_bytes_masked(bytes)?;
        let y2 = y.sqr();
        let u = y2.sub(&Fe::one());
        let v = Fe(D).mul(&y2).add(&Fe::one());
        // x = sqrt(u/v) via (u v^3) (u v^7)^((p-5)/8)
        let v3 = v.sqr().mul(&v);
        let v7 = v3.sqr().mul(&v);
        let mut exp = P;
        // (p - 5) / 8
        exp[0] = exp[0].wrapping_sub(5);
        let mut carry = 0u64;
        for i in (0..4).rev() {
            let cur = exp[i];
            exp[i] = (cur >> 3) | (carry << 61);
            carry = cur & 0x7;
        }
        let mut x = u.mul(&v3).mul(&u.mul(&v7).pow(&exp));
        let vx2 = v.mul(&x.sqr());
        if vx2 == u {
            // ok
        } else if vx2 == u.neg() {
            x = x.mul(&Fe(I));
        } else {
            return None;
        }
        if x.is_zero() && sign {
            return None;
        }
        if x.is_odd() != sign {
            x = x.neg();
        }
        Some(Point {
            x,
            y,
            z: Fe::one(),
            t: x.mul(&y),
        })
    }
}

// ---------------------------------------------------------------------------
// Scalars mod L.
// ---------------------------------------------------------------------------

fn scalar_from_bytes(bytes: &[u8; 32]) -> [u64; 4] {
    let mut limbs = [0u64; 4];
    for i in 0..4 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
        limbs[i] = u64::from_le_bytes(b);
    }
    limbs
}

fn scalar_to_bytes(limbs: &[u64; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    out
}

/// Reduce a 64-byte LE integer mod L (bit-serial; inputs are hashes).
fn reduce_mod_l(bytes: &[u8; 64]) -> [u64; 4] {
    let mut r = [0u64; 4];
    for i in (0..512).rev() {
        // r = 2r + bit
        let mut carry = ((bytes[i / 8] >> (i % 8)) & 1) as u64;
        for limb in r.iter_mut() {
            let new_carry = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = new_carry;
        }
        if cmp_limbs(&r, &L) != core::cmp::Ordering::Less {
            r = sub_limbs(&r, &L);
        }
    }
    r
}

fn mul_mod_l(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let mut limbs = [0u64; 8];
    for i in 0..4 {
        let mut carry: u128 = 0;
        for j in 0..4 {
            let v = limbs[i + j] as u128 + a[i] as u128 * b[j] as u128 + carry;
            limbs[i + j] = v as u64;
            carry = v >> 64;
        }
        let mut k = i + 4;
        while carry != 0 {
            let v = limbs[k] as u128 + carry;
            limbs[k] = v as u64;
            carry = v >> 64;
            k += 1;
        }
    }
    let mut bytes = [0u8; 64];
    for i in 0..8 {
        bytes[i * 8..i * 8 + 8].copy_from_slice(&limbs[i].to_le_bytes());
    }
    reduce_mod_l(&bytes)
}

fn add_mod_l(a: &[u64; 4], b: &[u64; 4]) -> [u64; 4] {
    let s = add_limbs(a, b);
    if cmp_limbs(&s, &L) != core::cmp::Ordering::Less {
        sub_limbs(&s, &L)
    } else {
        s
    }
}

// ---------------------------------------------------------------------------
// Public API: signer side (secret) and verifier side (public only).
// ---------------------------------------------------------------------------

/// Signer-side secret seed. Zeroized on Drop; no Debug/Display.
/// The gate never constructs or stores this type (Q014 P1).
pub struct SigningKey {
    seed: SecretKeyBytes,
}

impl SigningKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        SigningKey {
            seed: SecretKeyBytes::new(&seed),
        }
    }
    /// Derive a seed from arbitrary material (test/CLI migration
    /// helper). Production signers should use `from_seed` with a
    /// real 32-byte secret seed from a CSPRNG/HSM.
    pub fn from_seed_material(material: &[u8]) -> Self {
        let mut buf = Vec::with_capacity(material.len() + 32);
        buf.extend_from_slice(b"factory-ed25519-seed-v52");
        buf.extend_from_slice(&(material.len() as u64).to_be_bytes());
        buf.extend_from_slice(material);
        SigningKey::from_seed(sha256(&buf))
    }
    fn expanded(&self) -> ([u8; 32], [u8; 32]) {
        let h = sha512(self.seed.as_slice());
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 63;
        a[31] |= 64;
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&h[32..]);
        (a, prefix)
    }
    pub fn verifying_key(&self) -> [u8; 32] {
        let (a, _) = self.expanded();
        Point::base().scalar_mul(&a).compress()
    }
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        let (a, prefix) = self.expanded();
        let public = Point::base().scalar_mul(&a).compress();
        let mut buf = Vec::with_capacity(32 + message.len());
        buf.extend_from_slice(&prefix);
        buf.extend_from_slice(message);
        let r = reduce_mod_l(&sha512(&buf));
        let r_point = Point::base().scalar_mul(&scalar_to_bytes(&r));
        let r_enc = r_point.compress();
        let k = hash_to_scalar(&r_enc, &public, message);
        let s = add_mod_l(&r, &mul_mod_l(&k, &scalar_from_bytes(&a)));
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r_enc);
        sig[32..].copy_from_slice(&scalar_to_bytes(&s));
        sig
    }
}

/// Public key corresponding to signer material (registration side).
pub fn public_key_from_seed_material(material: &[u8]) -> [u8; 32] {
    SigningKey::from_seed_material(material).verifying_key()
}

fn hash_to_scalar(r_enc: &[u8; 32], public: &[u8; 32], message: &[u8]) -> [u64; 4] {
    let mut buf = Vec::with_capacity(64 + message.len());
    buf.extend_from_slice(r_enc);
    buf.extend_from_slice(public);
    buf.extend_from_slice(message);
    reduce_mod_l(&sha512(&buf))
}

/// Strict registration-time public-key validation: canonical
/// encoding, on-curve, not small-order.
pub fn validate_verifying_key(public: &[u8; 32]) -> bool {
    match Point::decompress(public) {
        Some(p) => !p.is_small_order(),
        None => false,
    }
}

/// Strict Ed25519 verification (see module docs). Public inputs
/// only; the gate can hold nothing forgeable.
pub fn verify_strict(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let mut r_enc = [0u8; 32];
    r_enc.copy_from_slice(&signature[..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&signature[32..]);
    let s = scalar_from_bytes(&s_bytes);
    if cmp_limbs(&s, &L) != core::cmp::Ordering::Less {
        return false; // non-canonical S >= L
    }
    let Some(a_point) = Point::decompress(public) else {
        return false;
    };
    if a_point.is_small_order() {
        return false;
    }
    let Some(r_point) = Point::decompress(&r_enc) else {
        return false;
    };
    if r_point.is_small_order() {
        return false;
    }
    let k = hash_to_scalar(&r_enc, public, message);
    let lhs = Point::base().scalar_mul(&s_bytes);
    let rhs = r_point.add(&a_point.scalar_mul(&scalar_to_bytes(&k)));
    lhs.equals(&rhs)
}

/// Asymmetric verifier boundary replacing the HMAC `MacVerifier`
/// (Q014 P1): gate code asks only "does this public key verify this
/// signature over these canonical bytes?".
pub trait AsymmetricVerifier {
    fn verify(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Ed25519Verifier;

impl AsymmetricVerifier for Ed25519Verifier {
    fn verify(&self, public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        verify_strict(public_key, message, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::hex;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc8032_vectors() {
        // RFC 8032 section 7.1: secret -> public derivation for
        // TEST 1/2/3 (pins SHA-512, clamping, base point,
        // compression), plus TEST 1 byte-exact signature.
        let cases: [(&str, &str); 3] = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            ),
        ];
        for (secret, public) in cases {
            let seed: [u8; 32] = unhex(secret).try_into().unwrap();
            let key = SigningKey::from_seed(seed);
            assert_eq!(hex(&key.verifying_key()), public);
        }
        let seed: [u8; 32] = unhex(cases[0].0).try_into().unwrap();
        let key = SigningKey::from_seed(seed);
        let sig = key.sign(b"");
        assert_eq!(
            hex(&sig),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        assert!(verify_strict(&key.verifying_key(), b"", &sig));
        assert!(!verify_strict(&key.verifying_key(), b"x", &sig));
    }

    #[test]
    fn strict_rejections() {
        let key = SigningKey::from_seed_material(b"strict-test");
        let public = key.verifying_key();
        let sig = key.sign(b"message");
        assert!(verify_strict(&public, b"message", &sig));
        // S + L malleability.
        let mut bad = sig;
        let s = scalar_from_bytes(&sig[32..].try_into().unwrap());
        let s_plus_l = add_limbs(&s, &L);
        bad[32..].copy_from_slice(&scalar_to_bytes(&s_plus_l));
        assert!(!verify_strict(&public, b"message", &bad));
        // Small-order public key (identity encoding y=1).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(!validate_verifying_key(&identity));
        assert!(!verify_strict(&identity, b"message", &sig));
        // Non-canonical y >= p (y = p encoding, sign 0).
        let mut y_eq_p = [0xffu8; 32];
        y_eq_p[0] = 0xed;
        y_eq_p[31] = 0x7f;
        assert!(!validate_verifying_key(&y_eq_p));
    }
}
