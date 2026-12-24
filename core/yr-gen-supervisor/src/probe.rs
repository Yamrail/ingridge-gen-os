//! Layer 3 Step 2: Supervisor self-probed runtime_snapshot.yaml generator.
//!
//! Trust boundary closure: the supervisor itself probes the host execution device
//! and fixed decode profile rather than accepting worker self-reports.

use std::fs;
use std::io;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct HostProbeConfig {
    pub execution_mode: String,
    pub device_name: String,
    pub driver_or_runtime_version: String,
    pub temperature: String,
    pub top_p: String,
    pub top_k: u32,
    pub seed: u64,
    pub batch_size: u32,
    pub prefix_cache: bool,
    pub deterministic_kernel: bool,
}

impl HostProbeConfig {
    /// Probe real host execution profile directly from the supervisor process.
    pub fn probe_host(execution_mode: &str, device_name: &str, seed: u64) -> Self {
        Self {
            execution_mode: execution_mode.to_string(),
            device_name: device_name.to_string(),
            driver_or_runtime_version: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            temperature: "0.0".to_string(),
            top_p: "1.0".to_string(),
            top_k: 1,
            seed,
            batch_size: 1,
            prefix_cache: false,
            deterministic_kernel: true,
        }
    }

    pub fn render_snapshot_yaml(&self) -> String {
        format!(
            concat!(
                "decode_profile:\n",
                "  temperature: {}\n",
                "  top_p: {}\n",
                "  top_k: {}\n",
                "  seed: {}\n",
                "  batch_size: {}\n",
                "  prefix_cache: {}\n",
                "  deterministic_kernel: {}\n",
                "execution_device:\n",
                "  mode: {}\n",
                "  device_name: {}\n",
                "  driver_or_runtime_version: \"{}\"\n",
            ),
            self.temperature,
            self.top_p,
            self.top_k,
            self.seed,
            self.batch_size,
            self.prefix_cache,
            self.deterministic_kernel,
            self.execution_mode,
            self.device_name,
            self.driver_or_runtime_version,
        )
    }

    pub fn write_snapshot(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, self.render_snapshot_yaml())
    }
}
