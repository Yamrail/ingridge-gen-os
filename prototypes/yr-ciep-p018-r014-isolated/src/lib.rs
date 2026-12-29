#![forbid(unsafe_code)]

//! YR CIEP P018 — Zero-dependency Rust core index & verification harness
//! + R014 Isolated Remediation Extensions (v2_ext, transition_validator, authority_governor).
//! Governance state: HOLD / HUMAN_REVIEW_REQUIRED / canonical=false.

pub mod adapters;
pub mod authority_governor;
pub mod canonical;
pub mod hash;
pub mod index;
pub mod live_oracle;
pub mod migrate;
pub mod schema;
pub mod spec_validity_gate;
pub mod transition_validator;
pub mod v2_ext;
