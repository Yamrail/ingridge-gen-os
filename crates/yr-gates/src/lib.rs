//! yr-gates: deterministic, fail-closed gates. Zero dependencies, zero FFI.
//!
//! Exit-code contract (shared by every gate):
//! * 0  pass
//! * 10 well-formed input, gate decision is "block / tripped"
//! * 11 fail-closed policy violation (unknown key, empty set, out of scope, expired ...)
//! * 12 malformed input type / format / non-finite number
//! * 13 scope or sandbox breach (unified CLI)
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

pub mod authority;
pub mod box_sandbox;
pub mod canon;
pub mod eea;
pub mod expiry;
pub mod gate;
pub mod hazard;
pub mod json;
pub mod math_bounds;
pub mod pathadmit;
pub mod profile;
pub mod registry;
pub mod retry;
pub mod risk;
pub mod safety_dag;
pub mod scopelock;
pub mod sha256;
pub mod syntax_sets;
pub mod verdict;

pub use verdict::Verdict;
