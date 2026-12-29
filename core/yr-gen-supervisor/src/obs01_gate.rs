use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, PathBuf};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

/// Mandatory kern_gate_bin (replaces legacy Option<PathBuf>, removing Fail-Open None path).
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub kern_gate_bin: PathBuf,
    pub expected_kern_gate_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Obs01Error {
    RelativePathRejected,
    ParentDirTraversalRejected,
    MissingBinary,
    SymlinkRejected,
    ReparsePointRejected,
    NotRegularFile,
    InsecurePermissions,
    NotExecutable,
    ReadFailed,
    IdentityDriftDetected,
    Sha256Mismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBinaryIdentity {
    pub path: PathBuf,
    pub sha256: String,
}

fn sha256_opened_file(file: &mut File) -> Result<String, Obs01Error> {
    let mut hasher = crate::sha256::Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|_| Obs01Error::ReadFailed)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    Ok(hex)
}

/// Validates `kern_gate_bin` fail-closed (CE-STRESS-05 remediated):
/// 1. Rejects relative paths, `ParentDir` (`..`), `CurDir` (`.`), and embedded NUL before FS access.
/// 2. Rejects symlinks, Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), and non-regular files (dirs, FIFOs).
/// 3. Opens a single file handle, verifies handle metadata matches lstat metadata (TOCTOU guard),
///    and computes SHA-256 directly from that opened descriptor.
///
/// Note: Path-based spawn still carries residual OS-level rename-race window on platforms
/// without `fexecve` (explicitly documented in `RC_KNOWN_LIMITATIONS.md`).
pub fn validate_kern_gate_bin(cfg: &SupervisorConfig) -> Result<VerifiedBinaryIdentity, Obs01Error> {
    if !cfg.kern_gate_bin.is_absolute() {
        return Err(Obs01Error::RelativePathRejected);
    }
    let raw_s = cfg.kern_gate_bin.to_string_lossy();
    if raw_s.contains('\0') {
        return Err(Obs01Error::ParentDirTraversalRejected);
    }
    if raw_s.split(['/', '\\']).any(|seg| seg == "." || seg == "..") {
        return Err(Obs01Error::ParentDirTraversalRejected);
    }
    for comp in cfg.kern_gate_bin.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                return Err(Obs01Error::ParentDirTraversalRejected);
            }
            _ => {}
        }
    }
    let meta = fs::symlink_metadata(&cfg.kern_gate_bin).map_err(|_| Obs01Error::MissingBinary)?;
    if meta.file_type().is_symlink() {
        return Err(Obs01Error::SymlinkRejected);
    }
    #[cfg(windows)]
    {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(Obs01Error::ReparsePointRejected);
        }
    }
    if !meta.file_type().is_file() {
        return Err(Obs01Error::NotRegularFile);
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode();
        if (mode & 0o002) != 0 {
            return Err(Obs01Error::InsecurePermissions);
        }
        if (mode & 0o111) == 0 {
            return Err(Obs01Error::NotExecutable);
        }
    }
    let mut file = File::open(&cfg.kern_gate_bin).map_err(|_| Obs01Error::ReadFailed)?;
    let opened_meta = file.metadata().map_err(|_| Obs01Error::ReadFailed)?;
    if !opened_meta.file_type().is_file() {
        return Err(Obs01Error::NotRegularFile);
    }
    #[cfg(unix)]
    {
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            return Err(Obs01Error::IdentityDriftDetected);
        }
    }
    #[cfg(windows)]
    {
        if opened_meta.file_size() != meta.file_size()
            || opened_meta.last_write_time() != meta.last_write_time()
        {
            return Err(Obs01Error::IdentityDriftDetected);
        }
    }
    let actual_sha = sha256_opened_file(&mut file)?;
    if let Some(exp) = &cfg.expected_kern_gate_sha256 {
        let canonical_exp = exp.len() == 64 && exp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !canonical_exp || actual_sha != *exp {
            return Err(Obs01Error::Sha256Mismatch {
                expected: exp.clone(),
                actual: actual_sha,
            });
        }
    }
    Ok(VerifiedBinaryIdentity {
        path: cfg.kern_gate_bin.clone(),
        sha256: actual_sha,
    })
}
