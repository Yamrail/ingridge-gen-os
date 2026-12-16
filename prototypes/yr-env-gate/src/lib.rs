//! yr-env-gate — deterministic fail-closed environment manifest gate.
//!
//! Implements BC-P01 (artifact digest pinning) and BC-P03 (deterministic
//! decode profile) from YAMRAIL-MCAF-BOUNDARY-STATIC-INVARIANCE-R001 as a
//! zero-dependency Rust library + CLI. The gate verifies static identity
//! (artifact identity and function identity) before startup and stops
//! fail-closed on any mismatch. It does not claim output identity (that
//! needs the T02 determinism measurement) or semantic non-degradation.

pub mod gate;
pub mod json;
pub mod manifest;
pub mod sha256;
pub mod value;
pub mod yaml;

pub use gate::{evaluate, evaluate_files, GateInput, GateReport};
pub use manifest::FailedCheck;
