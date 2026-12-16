//! N-02 / BC-D03: Generation & Environment Manifest Audit Digest Chain Binding.
//!
//! Binds every OS generation lifecycle event (`GEN_ACTIVATE`, `GEN_BOOT_ALLOW`,
//! `GEN_BOOT_HOLD`, `GEN_ROLLBACK`, `GEN_EXEC_VERDICT`) together with its
//! `generation_id`, `previous_generation_id`, `environment_manifest_sha256`
//! (from `yr-env-gate` N-01), `boot_eligible` flag, and `isolation_profile`
//! directly into the `FactoryGate` hash-chained ledger.

use crate::sha256::sha256;

/// OS-level isolation profile enforced for the generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationProfile {
    LinuxNs,
    WindowsAclJob,
}

impl IsolationProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxNs => "linux_ns",
            Self::WindowsAclJob => "windows_acl_job",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "linux_ns" => Some(Self::LinuxNs),
            "windows_acl_job" => Some(Self::WindowsAclJob),
            _ => None,
        }
    }
}

/// Lifecycle event type for a generation ledger entry (N-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationEventType {
    GenActivate,
    GenBootAllow,
    GenBootHold,
    GenRollback,
    GenExecVerdict,
}

impl GenerationEventType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenActivate => "GEN_ACTIVATE",
            Self::GenBootAllow => "GEN_BOOT_ALLOW",
            Self::GenBootHold => "GEN_BOOT_HOLD",
            Self::GenRollback => "GEN_ROLLBACK",
            Self::GenExecVerdict => "GEN_EXEC_VERDICT",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "GEN_ACTIVATE" => Some(Self::GenActivate),
            "GEN_BOOT_ALLOW" => Some(Self::GenBootAllow),
            "GEN_BOOT_HOLD" => Some(Self::GenBootHold),
            "GEN_ROLLBACK" => Some(Self::GenRollback),
            "GEN_EXEC_VERDICT" => Some(Self::GenExecVerdict),
            _ => None,
        }
    }
}

/// Required N-02 metadata bound into a `LedgerEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerationBinding {
    pub generation_id: String,
    pub previous_generation_id: Option<String>,
    pub environment_manifest_sha256: String,
    pub boot_eligible: bool,
    pub isolation_profile: IsolationProfile,
    pub event_type: GenerationEventType,
}

/// Fail-closed validation errors for `GenerationBinding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationError {
    InvalidGenerationId,
    InvalidPreviousGenerationId,
    InvalidManifestSha256,
    BootNotEligibleForExecution,
    BootEligibleOnHold,
    RollbackRequiresDistinctPrevious,
}

fn is_valid_gen_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn push_lp(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

impl GenerationBinding {
    /// Fail-closed invariant check before appending to the ledger.
    pub fn validate(&self) -> Result<(), GenerationError> {
        if !is_valid_gen_id(&self.generation_id) {
            return Err(GenerationError::InvalidGenerationId);
        }
        if let Some(prev) = &self.previous_generation_id {
            if !is_valid_gen_id(prev) {
                return Err(GenerationError::InvalidPreviousGenerationId);
            }
        }
        if !is_valid_sha256_hex(&self.environment_manifest_sha256) {
            return Err(GenerationError::InvalidManifestSha256);
        }
        match self.event_type {
            GenerationEventType::GenBootAllow | GenerationEventType::GenExecVerdict => {
                if !self.boot_eligible {
                    return Err(GenerationError::BootNotEligibleForExecution);
                }
            }
            GenerationEventType::GenBootHold => {
                if self.boot_eligible {
                    return Err(GenerationError::BootEligibleOnHold);
                }
            }
            GenerationEventType::GenRollback => {
                match &self.previous_generation_id {
                    Some(prev) if prev != &self.generation_id => {}
                    _ => return Err(GenerationError::RollbackRequiresDistinctPrevious),
                }
            }
            GenerationEventType::GenActivate => {}
        }
        Ok(())
    }

    /// Deterministic domain-separated SHA-256 digest of all 6 N-02 fields.
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"YR_N02_GEN_BINDING_V1");
        push_lp(&mut buf, &self.generation_id);
        match &self.previous_generation_id {
            Some(prev) => {
                buf.push(1);
                push_lp(&mut buf, prev);
            }
            None => buf.push(0),
        }
        push_lp(&mut buf, &self.environment_manifest_sha256);
        buf.push(u8::from(self.boot_eligible));
        push_lp(&mut buf, self.isolation_profile.as_str());
        push_lp(&mut buf, self.event_type.as_str());
        sha256(&buf)
    }
}
