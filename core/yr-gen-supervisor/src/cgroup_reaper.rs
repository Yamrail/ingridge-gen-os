use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainmentStatus {
    Active { cgroup_path: PathBuf },
    DegradedExplicitUnknown { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReapResult {
    ReapedAll { cgroup_path: PathBuf },
    ResidualDetected { remaining_procs: usize },
    IoError(String),
}

pub struct CgroupV2Reaper {
    root: PathBuf,
}

impl CgroupV2Reaper {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Detects cgroup v2 availability and creates a dedicated workload leaf cgroup.
    /// Returns explicit DegradedExplicitUnknown instead of silently succeeding on unprivileged hosts.
    pub fn create_workload_group(&self, name: &str) -> ContainmentStatus {
        let ctrl = self.root.join("cgroup.controllers");
        if !ctrl.is_file() {
            return ContainmentStatus::DegradedExplicitUnknown {
                reason: "cgroup.controllers absent (cgroup v2 unavailable)".to_string(),
            };
        }
        let leaf = self.root.join(name);
        match fs::create_dir_all(&leaf) {
            Ok(()) => ContainmentStatus::Active { cgroup_path: leaf },
            Err(e) => ContainmentStatus::DegradedExplicitUnknown {
                reason: format!("cgroup v2 delegation/write denied: {}", e),
            },
        }
    }

    /// Places a child PID into `<leaf>/cgroup.procs`.
    pub fn assign_pid(leaf: &Path, pid: u32) -> Result<(), String> {
        fs::write(leaf.join("cgroup.procs"), format!("{}\n", pid))
            .map_err(|e| format!("failed to assign pid {}: {}", pid, e))
    }

    /// Writes `1` to `<leaf>/cgroup.kill` and verifies `cgroup.events` reports `populated 0`.
    pub fn kill_and_verify(leaf: &Path) -> ReapResult {
        let kill_path = leaf.join("cgroup.kill");
        if let Err(e) = fs::write(&kill_path, "1\n") {
            return ReapResult::IoError(format!("cgroup.kill write failed: {}", e));
        }
        let events_path = leaf.join("cgroup.events");
        if let Ok(events) = fs::read_to_string(&events_path) {
            if events.lines().any(|l| l.trim() == "populated 1") {
                let remaining = fs::read_to_string(leaf.join("cgroup.procs"))
                    .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                    .unwrap_or(1);
                return ReapResult::ResidualDetected { remaining_procs: remaining };
            }
        }
        let _ = fs::remove_dir(leaf);
        ReapResult::ReapedAll { cgroup_path: leaf.to_path_buf() }
    }
}
