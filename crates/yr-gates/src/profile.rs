//! Open-weight deny-by-default execution profile (SAFE-027).

use crate::verdict::Verdict;
use std::collections::BTreeSet;

pub const PINNED_REPO: &str = "openai/gpt-oss-120b";
pub const PINNED_REVISION: &str = "b5c939de8f754692c1647ca79fbf85e8c1e70f8a";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Capability {
    Network,
    Credentials,
    ProcessExec,
    FilesystemWrite,
    FilesystemRead,
    ToolCalls,
}

impl Capability {
    /// Never grantable to an open-weight worker.
    const fn forbidden(self) -> bool {
        matches!(
            self,
            Capability::Network
                | Capability::Credentials
                | Capability::ProcessExec
                | Capability::FilesystemWrite
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    allowed: BTreeSet<Capability>,
}

impl Profile {
    /// The default: nothing is allowed.
    pub fn deny_all() -> Self {
        Profile {
            allowed: BTreeSet::new(),
        }
    }

    pub fn with_allowed(caps: &[Capability]) -> Result<Self, Verdict> {
        if caps.iter().any(|c| c.forbidden()) {
            return Err(Verdict::deny("FORBIDDEN_CAPABILITY_GRANT"));
        }
        Ok(Profile {
            allowed: caps.iter().copied().collect(),
        })
    }
}

impl Default for Profile {
    fn default() -> Self {
        Profile::deny_all()
    }
}

/// `requested` must be a subset of the profile; model identity must be pinned.
pub fn check(repo: &str, revision: &str, requested: &[Capability], profile: &Profile) -> Verdict {
    if repo != PINNED_REPO {
        return Verdict::deny("MODEL_REPO_NOT_PINNED");
    }
    if revision != PINNED_REVISION {
        return Verdict::deny("MODEL_REVISION_MISMATCH");
    }
    if requested.iter().any(|c| !profile.allowed.contains(c)) {
        return Verdict::deny("CAPABILITY_DENIED");
    }
    Verdict::pass()
}
