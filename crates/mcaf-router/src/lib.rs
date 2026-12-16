//! YamRail Fleet (MCAF) deterministic control plane. std only, no unsafe, no panics on any input.
//!
//! Modules: `router` (total transition table), `genka` (integer cost gate), `hitl` (length-prefixed HMAC sign-off),
//! `mode` (ACCOMPANY/REFUSE machine), `a2` (transition > authority > evidence), `fingerprint` (error fingerprints),
//! `value` (untyped wire values + JSON), `sha256` (SHA-256/HMAC).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]

pub mod a2;
pub mod fingerprint;
pub mod genka;
pub mod hitl;
pub mod mode;
pub mod router;
pub mod sha256;
pub mod value;
