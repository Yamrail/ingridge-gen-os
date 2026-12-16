//! yr-utf8-geom — Zero-dependency strict UTF-8 and geometry ingress precheck.
//! Provides portable scalar validation and x86_64 AVX2 ASCII/UTF-8 fast path,
//! verified for 100% parity.

pub const EXIT_ACCEPT: i32 = 0;
pub const EXIT_REJECT: i32 = 10;
pub const EXIT_INCONCLUSIVE: i32 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Utf8GeomError {
    InvalidUtf8 { offset: usize, detail: &'static str },
    NulByte { offset: usize },
    ControlChar { offset: usize, byte: u8 },
    CrlfLineEnding { offset: usize },
    BidiControl { offset: usize, codepoint: u32 },
}

/// Scalar reference strict UTF-8 validator (RFC 3629: rejects overlong, surrogates, > U+10FFFF).
pub fn validate_utf8_scalar(bytes: &[u8]) -> Result<(), Utf8GeomError> {
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            i += 1;
            continue;
        }
        if (0xC2..=0xDF).contains(&b0) {
            if i + 1 >= bytes.len() {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "truncated 2-byte sequence",
                });
            }
            let b1 = bytes[i + 1];
            if (b1 & 0xC0) != 0x80 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i + 1,
                    detail: "invalid continuation byte",
                });
            }
            i += 2;
        } else if (0xE0..=0xEF).contains(&b0) {
            if i + 2 >= bytes.len() {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "truncated 3-byte sequence",
                });
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i + 1,
                    detail: "invalid 3-byte continuation",
                });
            }
            if b0 == 0xE0 && b1 < 0xA0 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "overlong 3-byte encoding",
                });
            }
            if b0 == 0xED && b1 >= 0xA0 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "UTF-16 surrogate code point",
                });
            }
            i += 3;
        } else if (0xF0..=0xF4).contains(&b0) {
            if i + 3 >= bytes.len() {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "truncated 4-byte sequence",
                });
            }
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let b3 = bytes[i + 3];
            if (b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i + 1,
                    detail: "invalid 4-byte continuation",
                });
            }
            if b0 == 0xF0 && b1 < 0x90 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "overlong 4-byte encoding",
                });
            }
            if b0 == 0xF4 && b1 >= 0x90 {
                return Err(Utf8GeomError::InvalidUtf8 {
                    offset: i,
                    detail: "code point above U+10FFFF",
                });
            }
            i += 4;
        } else {
            return Err(Utf8GeomError::InvalidUtf8 {
                offset: i,
                detail: "invalid lead or overlong byte",
            });
        }
    }
    Ok(())
}

/// x86_64 AVX2 fast-path UTF-8 validator: skips pure-ASCII 32-byte blocks via `_mm256_movemask_epi8`
/// and delegates non-ASCII regions to the exact scalar state machine.
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
unsafe fn validate_utf8_avx2_inner(bytes: &[u8]) -> Result<(), Utf8GeomError> {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    let mut i = 0usize;
    while i + 32 <= bytes.len() {
        let chunk = _mm256_loadu_si256(bytes.as_ptr().add(i).cast::<__m256i>());
        let mask = _mm256_movemask_epi8(chunk);
        if mask == 0 {
            i += 32;
            continue;
        }
        // Non-ASCII byte present in this 32-byte block; validate remainder from i with exact scalar rules
        // so error offset matches scalar byte-for-byte.
        return validate_utf8_scalar(&bytes[i..]).map_err(|e| match e {
            Utf8GeomError::InvalidUtf8 { offset, detail } => Utf8GeomError::InvalidUtf8 {
                offset: i + offset,
                detail,
            },
            other => other,
        });
    }
    validate_utf8_scalar(&bytes[i..]).map_err(|e| match e {
        Utf8GeomError::InvalidUtf8 { offset, detail } => Utf8GeomError::InvalidUtf8 {
            offset: i + offset,
            detail,
        },
        other => other,
    })
}

/// Public UTF-8 validator using AVX2 fast path when available on x86/x86_64, else scalar.
pub fn validate_utf8_auto(bytes: &[u8]) -> Result<(), Utf8GeomError> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime feature detection confirmed AVX2 support.
            return unsafe { validate_utf8_avx2_inner(bytes) };
        }
    }
    validate_utf8_scalar(bytes)
}

pub fn is_bidi_control(cp: u32) -> bool {
    matches!(
        cp,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x061C | 0x200E | 0x200F
    )
}

/// Full geometry/ingress text precheck:
/// 1. Strict UTF-8 (AVX2 auto-dispatched)
/// 2. No NUL byte (`0x00`)
/// 3. No CRLF (`\r\n`) or stray CR (`\r`)
/// 4. No C0 control chars except `\t` (0x09) and `\n` (0x0A), and no DEL (0x7F)
/// 5. No Unicode Bidi override/isolate controls
pub fn precheck_geometry_text(bytes: &[u8]) -> Result<(), Utf8GeomError> {
    validate_utf8_auto(bytes)?;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == 0x00 {
            return Err(Utf8GeomError::NulByte { offset: idx });
        }
        if b == b'\r' {
            return Err(Utf8GeomError::CrlfLineEnding { offset: idx });
        }
        if (b < 0x20 && b != b'\t' && b != b'\n') || b == 0x7F {
            return Err(Utf8GeomError::ControlChar {
                offset: idx,
                byte: b,
            });
        }
    }
    // SAFETY: validate_utf8_auto already verified valid UTF-8.
    let s = std::str::from_utf8(bytes).map_err(|_| Utf8GeomError::InvalidUtf8 {
        offset: 0,
        detail: "utf8 recheck failed",
    })?;
    for (byte_idx, ch) in s.char_indices() {
        let cp = ch as u32;
        if is_bidi_control(cp) {
            return Err(Utf8GeomError::BidiControl {
                offset: byte_idx,
                codepoint: cp,
            });
        }
    }
    Ok(())
}
