#![forbid(unsafe_code)]

//! YR CIEP P018 — Zero-dependency Rust core index & verification harness.
//! Governance state: HOLD / HUMAN_REVIEW_REQUIRED / canonical=false / authority_effect=NONE.

pub mod adapters;
pub mod canonical;
pub mod hash;
pub mod index;
pub mod migrate;
pub mod schema;
