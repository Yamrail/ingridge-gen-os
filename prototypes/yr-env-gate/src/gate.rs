//! Gate evaluation: CHK-01..CHK-04 in order, fail-closed throughout.
//!
//! Exit codes: 0 ALLOW / 10 schema / 11 artifact digest / 12 decode
//! profile / 13 device-or-env / 14 internal-or-IO. The verdict exit code
//! is the first failing check's code; all checks that can still run do
//! run, so `failed_checks` lists every failure found, not just the first.
//! Nothing falls back to ALLOW: a missing artifact file is exit 11, an
//! unreadable one is exit 14. A boot verdict requires a runtime
//! snapshot (MOD-01); `--manifest-only` is static verification only and
//! is never boot-eligible. Expected-digest mismatch is exit 11 (MOD-02).

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::parse_document;
use crate::manifest::{
    check_profile_values, validate_manifest, validate_snapshot, ArtifactSpec, FailedCheck,
    Manifest, EXIT_ALLOW, EXIT_ARTIFACT, EXIT_DECODE, EXIT_DEVICE, EXIT_INTERNAL, EXIT_SCHEMA,
};
use crate::sha256::{is_valid_sha256_hex, sha256_hex, to_hex, Sha256};
use crate::value::{canonical_json, json_string};

#[derive(Debug, Clone)]
pub struct GateReport {
    pub verdict: &'static str, // "ALLOW" | "HOLD"
    pub mode: &'static str, // "boot" | "manifest_only_not_for_boot"
    pub boot_eligible: bool,
    pub exit_code: u8,
    pub environment_manifest_sha256: Option<String>,
    pub manifest_id: Option<String>,
    pub failed_checks: Vec<FailedCheck>,
    pub checked_at_utc: String,
}

impl GateReport {
    fn from_fails_mode(
        manifest_id: Option<String>,
        environment_manifest_sha256: Option<String>,
        failed_checks: Vec<FailedCheck>,
        manifest_only: bool,
    ) -> Self {
        let exit_code = failed_checks
            .first()
            .map(|f| f.exit_code)
            .unwrap_or(EXIT_ALLOW);
        GateReport {
            verdict: if exit_code == EXIT_ALLOW {
                "ALLOW"
            } else {
                "HOLD"
            },
            mode: if manifest_only {
                "manifest_only_not_for_boot"
            } else {
                "boot"
            },
            boot_eligible: !manifest_only && exit_code == EXIT_ALLOW,
            exit_code,
            environment_manifest_sha256,
            manifest_id,
            failed_checks,
            checked_at_utc: now_utc_iso8601(),
        }
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        out.push_str(&format!("\"verdict\":{}", json_string(self.verdict)));
        out.push_str(&format!(",\"mode\":{}", json_string(self.mode)));
        out.push_str(&format!(",\"exit_code\":{}", self.exit_code));
        out.push_str(&format!(",\"boot_eligible\":{}", self.boot_eligible));
        out.push_str(",\"environment_manifest_sha256\":");
        match &self.environment_manifest_sha256 {
            Some(h) => out.push_str(&json_string(h)),
            None => out.push_str("null"),
        }
        out.push_str(",\"failed_checks\":[");
        for (i, f) in self.failed_checks.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"check_id\":{},\"reason_code\":{},\"detail\":{}}}",
                json_string(f.check_id),
                json_string(&f.reason_code),
                json_string(&f.detail)
            ));
        }
        out.push(']');
        out.push_str(&format!(
            ",\"checked_at_utc\":{}",
            json_string(&self.checked_at_utc)
        ));
        out.push_str(",\"ledger_ready_digest_record\":{");
        out.push_str("\"manifest_id\":");
        match &self.manifest_id {
            Some(id) => out.push_str(&json_string(id)),
            None => out.push_str("null"),
        }
        out.push_str(",\"environment_manifest_sha256\":");
        match &self.environment_manifest_sha256 {
            Some(h) => out.push_str(&json_string(h)),
            None => out.push_str("null"),
        }
        out.push_str(&format!(",\"verdict\":{}", json_string(self.verdict)));
        out.push_str(&format!(",\"boot_eligible\":{}", self.boot_eligible));
        out.push_str("}}");
        out
    }
}

pub struct GateInput<'a> {
    pub manifest_text: &'a str,
    /// Runtime snapshot text (YAML subset or JSON). Required for a boot
    /// verdict (MOD-01): absent snapshot is HOLD exit 10
    /// MISSING_RUNTIME_SNAPSHOT unless `manifest_only` is set.
    pub snapshot_text: Option<&'a str>,
    /// Static manifest-only check (explicit escape hatch). Verdict mode
    /// is `manifest_only_not_for_boot` and never boot-eligible.
    pub manifest_only: bool,
    /// Directory that relative artifact paths resolve against.
    pub base_dir: &'a Path,
    /// Optional expected `environment_manifest_sha256` to pin against.
    pub expected_manifest_sha256: Option<&'a str>,
}

pub fn evaluate(input: &GateInput) -> GateReport {
    let mut fails: Vec<FailedCheck> = Vec::new();

    // CHK-01: strict parse + schema + canonical digest.
    let manifest_value = match parse_document(input.manifest_text) {
        Ok(v) => v,
        Err(e) => {
            fails.push(FailedCheck::new(
                "CHK-01",
                "PARSE_ERROR",
                format!("manifest line {}: {}", e.line, e.message),
                EXIT_SCHEMA,
            ));
            return GateReport::from_fails_mode(None, None, fails, input.manifest_only);
        }
    };
    let (manifest, mut manifest_fails) = validate_manifest(&manifest_value);
    fails.append(&mut manifest_fails);
    let Some(manifest) = manifest else {
        return GateReport::from_fails_mode(None, None, fails, input.manifest_only);
    };
    let digest = sha256_hex(canonical_json(&manifest_value).as_bytes());
    if let Some(expected) = input.expected_manifest_sha256 {
        if !is_valid_sha256_hex(expected) {
            fails.push(FailedCheck::new(
                "CHK-01",
                "INVALID_EXPECTED_DIGEST_FORMAT",
                "expected manifest sha256 must be 64 lowercase hex characters",
                EXIT_SCHEMA,
            ));
        } else if !digest_matches(&digest, expected) {
            fails.push(FailedCheck::new(
                "CHK-01",
                "EXPECTED_MANIFEST_DIGEST_MISMATCH",
                format!("environment_manifest_sha256 {digest} != expected {expected}"),
                EXIT_ARTIFACT,
            ));
        }
    }

    // CHK-02: artifact file digests (streaming, binary as-is).
    for (label, spec) in [
        ("weights", &manifest.weights),
        ("tokenizer", &manifest.tokenizer),
        ("inference_binary", &manifest.inference_binary),
        ("prompt_template", &manifest.prompt_template),
    ] {
        check_artifact(label, spec, input.base_dir, &mut fails);
    }

    // MOD-01: boot verdict requires a runtime snapshot. Static
    // manifest-only verification is an explicit, non-boot mode.
    if input.snapshot_text.is_none() && !input.manifest_only {
        fails.push(FailedCheck::new(
            "CHK-03",
            "MISSING_RUNTIME_SNAPSHOT",
            "--snapshot is required for a boot verdict; use --manifest-only for static manifest verification (not for boot)",
            EXIT_SCHEMA,
        ));
    }
    if input.snapshot_text.is_some() && input.manifest_only {
        fails.push(FailedCheck::new(
            "CHK-03",
            "CONFLICTING_SNAPSHOT_AND_MANIFEST_ONLY",
            "--snapshot and --manifest-only are mutually exclusive",
            EXIT_SCHEMA,
        ));
    }

    // CHK-03 / CHK-04: runtime snapshot vs manifest.
    if let Some(snapshot_text) = input.snapshot_text {
        match parse_document(snapshot_text) {
            Ok(snapshot_value) => {
                let (snapshot, mut snapshot_fails) = validate_snapshot(&snapshot_value);
                fails.append(&mut snapshot_fails);
                if let Some(snapshot) = snapshot {
                    check_snapshot(&manifest, &snapshot, &mut fails);
                }
            }
            Err(e) => fails.push(FailedCheck::new(
                "CHK-03",
                "SNAPSHOT_PARSE_ERROR",
                format!("snapshot line {}: {}", e.line, e.message),
                EXIT_SCHEMA,
            )),
        }
    }

    GateReport::from_fails_mode(
        Some(manifest.manifest_id.clone()),
        Some(digest),
        fails,
        input.manifest_only,
    )
}

fn digest_matches(actual: &str, expected: &str) -> bool {
    actual == expected
}

fn check_artifact(
    label: &str,
    spec: &ArtifactSpec,
    base_dir: &Path,
    fails: &mut Vec<FailedCheck>,
) {
    let path = resolve_path(base_dir, &spec.path);
    match hash_file(&path) {
        Ok((actual, size)) => {
            if !digest_matches(&actual, &spec.sha256) {
                fails.push(FailedCheck::new(
                    "CHK-02",
                    "ARTIFACT_DIGEST_MISMATCH",
                    format!(
                        "{label} {}: sha256 {actual} != manifest {}",
                        spec.path, spec.sha256
                    ),
                    EXIT_ARTIFACT,
                ));
            }
            if let Some(expected_size) = spec.size_bytes {
                if size != expected_size {
                    fails.push(FailedCheck::new(
                        "CHK-02",
                        "ARTIFACT_SIZE_MISMATCH",
                        format!(
                            "{label} {}: size {size} != manifest {expected_size}",
                            spec.path
                        ),
                        EXIT_ARTIFACT,
                    ));
                }
            }
        }
        Err(FileHashError::NotFound) => fails.push(FailedCheck::new(
            "CHK-02",
            "ARTIFACT_NOT_FOUND",
            format!("{label} {}: file not found", spec.path),
            EXIT_ARTIFACT,
        )),
        Err(FileHashError::Io(message)) => fails.push(FailedCheck::new(
            "CHK-02",
            "ARTIFACT_IO_ERROR",
            format!("{label} {}: {message}", spec.path),
            EXIT_INTERNAL,
        )),
    }
}

enum FileHashError {
    NotFound,
    Io(String),
}

fn hash_file(path: &Path) -> Result<(String, u64), FileHashError> {
    let mut file = File::open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            FileHashError::NotFound
        } else {
            FileHashError::Io(e.to_string())
        }
    })?;
    let mut hasher = Sha256::new();
    let mut size: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| FileHashError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        size += n as u64;
    }
    Ok((to_hex(&hasher.finalize()), size))
}

fn resolve_path(base_dir: &Path, path: &str) -> PathBuf {
    let p = Path::new(path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

fn check_snapshot(
    manifest: &Manifest,
    snapshot: &crate::manifest::RuntimeSnapshot,
    fails: &mut Vec<FailedCheck>,
) {
    // CHK-03: absolute deterministic-profile rules on the live settings…
    check_profile_values(
        &snapshot.decode_profile,
        "snapshot.decode_profile",
        "CHK-03",
        fails,
    );
    // …and equality with the manifest where the manifest pins a value.
    let m = &manifest.decode_profile;
    let s = &snapshot.decode_profile;
    let mut mismatch = |field: &str, detail: String| {
        fails.push(FailedCheck::new(
            "CHK-03",
            "DECODE_PROFILE_MISMATCH",
            format!("snapshot.decode_profile.{field}: {detail}"),
            EXIT_DECODE,
        ));
    };
    if s.seed != m.seed {
        mismatch("seed", format!("{} != manifest {}", s.seed, m.seed));
    }
    if s.top_k != m.top_k {
        mismatch("top_k", format!("{} != manifest {}", s.top_k, m.top_k));
    }
    if s.temperature != m.temperature {
        mismatch(
            "temperature",
            format!("{} != manifest {}", s.temperature, m.temperature),
        );
    }
    if s.top_p != m.top_p {
        mismatch("top_p", format!("{} != manifest {}", s.top_p, m.top_p));
    }
    if s.batch_size != m.batch_size {
        mismatch(
            "batch_size",
            format!("{} != manifest {}", s.batch_size, m.batch_size),
        );
    }

    // CHK-04: device binding, exact string equality.
    let md = &manifest.execution_device;
    let sd = &snapshot.execution_device;
    for (field, actual, expected) in [
        ("mode", &sd.mode, &md.mode),
        ("device_name", &sd.device_name, &md.device_name),
        (
            "driver_or_runtime_version",
            &sd.driver_or_runtime_version,
            &md.driver_or_runtime_version,
        ),
    ] {
        if actual != expected {
            fails.push(FailedCheck::new(
                "CHK-04",
                "DEVICE_MISMATCH",
                format!(
                    "snapshot.execution_device.{field}: {actual:?} != manifest {expected:?}"
                ),
                EXIT_DEVICE,
            ));
        }
    }
}

/// File-based entry point used by the CLI. Unreadable manifest/snapshot
/// files are exit 14 (never ALLOW). Relative artifact paths resolve
/// against the manifest's directory unless `base_dir` overrides it.
pub fn evaluate_files(
    manifest_path: &Path,
    snapshot_path: Option<&Path>,
    base_dir: Option<&Path>,
    expected_manifest_sha256: Option<&str>,
    manifest_only: bool,
) -> GateReport {
    let manifest_text = match std::fs::read_to_string(manifest_path) {
        Ok(t) => t,
        Err(e) => {
            return GateReport::from_fails_mode(
                None,
                None,
                vec![FailedCheck::new(
                    "CHK-01",
                    "MANIFEST_IO_ERROR",
                    format!("{}: {e}", manifest_path.display()),
                    EXIT_INTERNAL,
                )],
                manifest_only,
            )
        }
    };
    let snapshot_text = match snapshot_path {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(t) => Some(t),
            Err(e) => {
                return GateReport::from_fails_mode(
                    None,
                    None,
                    vec![FailedCheck::new(
                        "CHK-03",
                        "SNAPSHOT_IO_ERROR",
                        format!("{}: {e}", p.display()),
                        EXIT_INTERNAL,
                    )],
                    manifest_only,
                )
            }
        },
        None => None,
    };
    let default_base = manifest_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let base = base_dir.unwrap_or(&default_base);
    evaluate(&GateInput {
        manifest_text: &manifest_text,
        snapshot_text: snapshot_text.as_deref(),
        manifest_only,
        base_dir: base,
        expected_manifest_sha256,
    })
}

fn now_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_date_known_values() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
    }
}
