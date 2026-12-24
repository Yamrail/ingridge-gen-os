use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// Mandatory kern_gate_bin (replaces legacy Option<PathBuf>, removing Fail-Open None path).
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub kern_gate_bin: PathBuf,
    pub expected_kern_gate_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Obs01Error {
    RelativePathRejected,
    MissingBinary,
    SymlinkRejected,
    NotRegularFile,
    InsecurePermissions,
    NotExecutable,
    ReadFailed,
    Sha256Mismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBinaryIdentity {
    pub path: PathBuf,
    pub sha256: String,
}

pub fn validate_kern_gate_bin(cfg: &SupervisorConfig) -> Result<VerifiedBinaryIdentity, Obs01Error> {
    if !cfg.kern_gate_bin.is_absolute() {
        return Err(Obs01Error::RelativePathRejected);
    }
    let meta = fs::symlink_metadata(&cfg.kern_gate_bin).map_err(|_| Obs01Error::MissingBinary)?;
    if meta.file_type().is_symlink() {
        return Err(Obs01Error::SymlinkRejected);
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
    let actual_sha = crate::sha256::sha256_file_hex(&cfg.kern_gate_bin).map_err(|_| Obs01Error::ReadFailed)?;
    if let Some(exp) = &cfg.expected_kern_gate_sha256 {
        if !actual_sha.eq_ignore_ascii_case(exp) {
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
