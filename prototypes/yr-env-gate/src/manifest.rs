//! Environment manifest + runtime snapshot schema validation.
//!
//! Strictness contract (fail-closed):
//! - unknown fields are rejected at every nesting level
//!   (`deny_unknown_fields` semantics, hand-rolled for zero dependencies)
//! - missing fields, `null`, and empty strings are rejected
//! - SHA-256 strings must be exactly 64 lowercase hex characters
//! - wrong types are schema errors (exit 10); decode-profile *values*
//!   outside the deterministic profile are profile violations (exit 12),
//!   whether they appear in the manifest or in the runtime snapshot

use crate::sha256::is_valid_sha256_hex;
use crate::value::Value;

pub const EXIT_ALLOW: u8 = 0;
pub const EXIT_SCHEMA: u8 = 10;
pub const EXIT_ARTIFACT: u8 = 11;
pub const EXIT_DECODE: u8 = 12;
pub const EXIT_DEVICE: u8 = 13;
pub const EXIT_INTERNAL: u8 = 14;

#[derive(Debug, Clone)]
pub struct FailedCheck {
    pub check_id: &'static str,
    pub reason_code: String,
    pub detail: String,
    /// Internal: contributes to the verdict exit code (first failure wins).
    pub exit_code: u8,
}

impl FailedCheck {
    pub fn new(
        check_id: &'static str,
        reason_code: impl Into<String>,
        detail: impl Into<String>,
        exit_code: u8,
    ) -> Self {
        FailedCheck {
            check_id,
            reason_code: reason_code.into(),
            detail: detail.into(),
            exit_code,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ArtifactSpec {
    pub path: String,
    pub sha256: String,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct DecodeProfile {
    pub temperature: f64,
    pub top_p: f64,
    pub top_k: u64,
    pub seed: u64,
    pub batch_size: u64,
    pub prefix_cache: bool,
    pub deterministic_kernel: bool,
}

#[derive(Debug, Clone)]
pub struct ExecutionDevice {
    pub mode: String,
    pub device_name: String,
    pub driver_or_runtime_version: String,
}

#[derive(Debug, Clone)]
pub struct Manifest {
    pub manifest_version: String,
    pub manifest_id: String,
    pub weights: ArtifactSpec,
    pub tokenizer: ArtifactSpec,
    pub inference_binary: ArtifactSpec,
    pub inference_binary_name: String,
    pub inference_binary_version: String,
    pub prompt_template: ArtifactSpec,
    pub quantization_method: String,
    pub quantization_config_sha256: String,
    pub decode_profile: DecodeProfile,
    pub execution_device: ExecutionDevice,
}

#[derive(Debug, Clone)]
pub struct RuntimeSnapshot {
    pub decode_profile: DecodeProfile,
    pub execution_device: ExecutionDevice,
}

const DEVICE_MODES: [&str; 3] = ["CPU_ONLY", "DISCRETE_GPU", "IGPU"];

struct Validator {
    fails: Vec<FailedCheck>,
    check_id: &'static str,
}

impl Validator {
    fn schema_fail(&mut self, reason: &str, detail: String) {
        self.fails
            .push(FailedCheck::new(self.check_id, reason, detail, EXIT_SCHEMA));
    }

    /// Exact key set: unknown and missing keys are both schema errors.
    fn exact_keys(&mut self, value: &Value, expected: &[&str], path: &str) -> bool {
        let Some(map) = value.as_map() else {
            self.schema_fail(
                "TYPE_MISMATCH",
                format!("{path}: expected map, got {}", value.type_name()),
            );
            return false;
        };
        let mut ok = true;
        for (key, _) in map {
            if !expected.contains(&key.as_str()) {
                self.schema_fail("UNKNOWN_FIELD", format!("{path}.{key}: unknown field"));
                ok = false;
            }
        }
        for key in expected {
            if value.get(key).is_none() {
                self.schema_fail("MISSING_FIELD", format!("{path}.{key}: missing field"));
                ok = false;
            }
        }
        ok
    }

    fn req_string(&mut self, value: &Value, key: &str, path: &str) -> Option<String> {
        match value.get(key) {
            None => None, // already reported by exact_keys
            Some(Value::Null) => {
                self.schema_fail("NULL_NOT_ALLOWED", format!("{path}.{key}: null"));
                None
            }
            Some(v) => match v.as_str() {
                Some("") => {
                    self.schema_fail("EMPTY_STRING", format!("{path}.{key}: empty string"));
                    None
                }
                Some(s) => Some(s.to_string()),
                None => {
                    self.schema_fail(
                        "TYPE_MISMATCH",
                        format!("{path}.{key}: expected string, got {}", v.type_name()),
                    );
                    None
                }
            },
        }
    }

    fn req_sha256(&mut self, value: &Value, key: &str, path: &str) -> Option<String> {
        let s = self.req_string(value, key, path)?;
        if is_valid_sha256_hex(&s) {
            Some(s)
        } else {
            self.schema_fail(
                "INVALID_SHA256_FORMAT",
                format!("{path}.{key}: must be 64 lowercase hex characters"),
            );
            None
        }
    }

    fn req_u64(&mut self, value: &Value, key: &str, path: &str) -> Option<u64> {
        match value.get(key) {
            None => None,
            Some(Value::Null) => {
                self.schema_fail("NULL_NOT_ALLOWED", format!("{path}.{key}: null"));
                None
            }
            Some(v) => match v.as_u64() {
                Some(u) => Some(u),
                None => {
                    self.schema_fail(
                        "TYPE_MISMATCH",
                        format!(
                            "{path}.{key}: expected unsigned integer, got {}",
                            v.type_name()
                        ),
                    );
                    None
                }
            },
        }
    }

    fn req_bool(&mut self, value: &Value, key: &str, path: &str) -> Option<bool> {
        match value.get(key) {
            None => None,
            Some(Value::Null) => {
                self.schema_fail("NULL_NOT_ALLOWED", format!("{path}.{key}: null"));
                None
            }
            Some(v) => match v.as_bool() {
                Some(b) => Some(b),
                None => {
                    self.schema_fail(
                        "TYPE_MISMATCH",
                        format!("{path}.{key}: expected bool, got {}", v.type_name()),
                    );
                    None
                }
            },
        }
    }

    fn req_f64(&mut self, value: &Value, key: &str, path: &str) -> Option<f64> {
        match value.get(key) {
            None => None,
            Some(Value::Null) => {
                self.schema_fail("NULL_NOT_ALLOWED", format!("{path}.{key}: null"));
                None
            }
            Some(v) => match v.as_f64() {
                Some(f) if f.is_finite() => Some(f),
                _ => {
                    self.schema_fail(
                        "TYPE_MISMATCH",
                        format!("{path}.{key}: expected number, got {}", v.type_name()),
                    );
                    None
                }
            },
        }
    }

    fn artifact(
        &mut self,
        parent: &Value,
        key: &str,
        path: &str,
        with_size: bool,
        extra_keys: &[&str],
    ) -> Option<(ArtifactSpec, Vec<Option<String>>)> {
        let node = parent.get(key)?;
        let mut expected: Vec<&str> = vec!["path", "sha256"];
        if with_size {
            expected.push("size_bytes");
        }
        expected.extend_from_slice(extra_keys);
        self.exact_keys(node, &expected, path);
        let artifact_path = self.req_string(node, "path", path);
        let sha256 = self.req_sha256(node, "sha256", path);
        let size_bytes = if with_size {
            self.req_u64(node, "size_bytes", path).map(Some)
        } else {
            Some(None)
        };
        let extras: Vec<Option<String>> = extra_keys
            .iter()
            .map(|k| self.req_string(node, k, path))
            .collect();
        match (artifact_path, sha256, size_bytes) {
            (Some(p), Some(s), Some(size)) => Some((
                ArtifactSpec {
                    path: p,
                    sha256: s,
                    size_bytes: size,
                },
                extras,
            )),
            _ => None,
        }
    }

    fn decode_profile(&mut self, parent: &Value, path: &str) -> Option<DecodeProfile> {
        let node = parent.get("decode_profile")?;
        self.exact_keys(
            node,
            &[
                "temperature",
                "top_p",
                "top_k",
                "seed",
                "batch_size",
                "prefix_cache",
                "deterministic_kernel",
            ],
            path,
        );
        let temperature = self.req_f64(node, "temperature", path);
        let top_p = self.req_f64(node, "top_p", path);
        let top_k = self.req_u64(node, "top_k", path);
        let seed = self.req_u64(node, "seed", path);
        let batch_size = self.req_u64(node, "batch_size", path);
        let prefix_cache = self.req_bool(node, "prefix_cache", path);
        let deterministic_kernel = self.req_bool(node, "deterministic_kernel", path);
        match (
            temperature,
            top_p,
            top_k,
            seed,
            batch_size,
            prefix_cache,
            deterministic_kernel,
        ) {
            (Some(t), Some(p), Some(k), Some(seed), Some(b), Some(pc), Some(dk)) => {
                Some(DecodeProfile {
                    temperature: t,
                    top_p: p,
                    top_k: k,
                    seed,
                    batch_size: b,
                    prefix_cache: pc,
                    deterministic_kernel: dk,
                })
            }
            _ => None,
        }
    }

    fn execution_device(&mut self, parent: &Value, path: &str) -> Option<ExecutionDevice> {
        let node = parent.get("execution_device")?;
        self.exact_keys(
            node,
            &["mode", "device_name", "driver_or_runtime_version"],
            path,
        );
        let mode = self.req_string(node, "mode", path);
        if let Some(m) = &mode {
            if !DEVICE_MODES.contains(&m.as_str()) {
                self.schema_fail(
                    "INVALID_DEVICE_MODE",
                    format!("{path}.mode: must be one of {DEVICE_MODES:?}, got {m:?}"),
                );
                return None;
            }
        }
        let device_name = self.req_string(node, "device_name", path);
        let driver = self.req_string(node, "driver_or_runtime_version", path);
        match (mode, device_name, driver) {
            (Some(mode), Some(device_name), Some(driver_or_runtime_version)) => {
                Some(ExecutionDevice {
                    mode,
                    device_name,
                    driver_or_runtime_version,
                })
            }
            _ => None,
        }
    }
}

/// Deterministic-profile value rules (BC-P03). Applies identically to the
/// manifest's declared profile and to the runtime snapshot.
pub fn check_profile_values(
    dp: &DecodeProfile,
    source: &str,
    check_id: &'static str,
    fails: &mut Vec<FailedCheck>,
) {
    let mut fail = |reason: &str, detail: String| {
        fails.push(FailedCheck::new(check_id, reason, detail, EXIT_DECODE));
    };
    if dp.temperature != 0.0 {
        fail(
            "TEMPERATURE_NOT_ZERO",
            format!("{source}.temperature must be 0.0, got {}", dp.temperature),
        );
    }
    if dp.top_p != 1.0 {
        fail(
            "TOP_P_NOT_ONE",
            format!("{source}.top_p must be 1.0, got {}", dp.top_p),
        );
    }
    if dp.top_k > 1 {
        fail(
            "TOP_K_NOT_DETERMINISTIC",
            format!("{source}.top_k must be 0 (disabled) or 1, got {}", dp.top_k),
        );
    }
    if dp.batch_size != 1 {
        fail(
            "BATCH_SIZE_NOT_ONE",
            format!("{source}.batch_size must be 1, got {}", dp.batch_size),
        );
    }
    if dp.prefix_cache {
        fail(
            "PREFIX_CACHE_ENABLED",
            format!("{source}.prefix_cache must be false (BC-P02)"),
        );
    }
    if !dp.deterministic_kernel {
        fail(
            "DETERMINISTIC_KERNEL_DISABLED",
            format!("{source}.deterministic_kernel must be true"),
        );
    }
}

/// Validate a parsed manifest. Returns the typed manifest when the schema
/// is structurally sound (decode-profile value violations still produce a
/// manifest plus exit-12 failures, so later checks can run and the digest
/// can be issued); schema errors return `None`.
pub fn validate_manifest(value: &Value) -> (Option<Manifest>, Vec<FailedCheck>) {
    let mut v = Validator {
        fails: Vec::new(),
        check_id: "CHK-01",
    };
    v.exact_keys(
        value,
        &[
            "manifest_version",
            "manifest_id",
            "artifacts",
            "decode_profile",
            "execution_device",
        ],
        "manifest",
    );
    let manifest_version = v.req_string(value, "manifest_version", "manifest");
    let manifest_id = v.req_string(value, "manifest_id", "manifest");

    let mut weights = None;
    let mut tokenizer = None;
    let mut inference_binary = None;
    let mut binary_name = None;
    let mut binary_version = None;
    let mut prompt_template = None;
    let mut quantization_method = None;
    let mut quantization_config_sha256 = None;
    if let Some(artifacts) = value.get("artifacts") {
        v.exact_keys(
            artifacts,
            &[
                "weights",
                "tokenizer",
                "inference_binary",
                "prompt_template",
                "quantization_config",
            ],
            "manifest.artifacts",
        );
        weights = v
            .artifact(artifacts, "weights", "manifest.artifacts.weights", true, &[])
            .map(|(a, _)| a);
        tokenizer = v
            .artifact(
                artifacts,
                "tokenizer",
                "manifest.artifacts.tokenizer",
                false,
                &[],
            )
            .map(|(a, _)| a);
        if let Some((spec, extras)) = v.artifact(
            artifacts,
            "inference_binary",
            "manifest.artifacts.inference_binary",
            false,
            &["name", "version"],
        ) {
            inference_binary = Some(spec);
            binary_name = extras.first().cloned().flatten();
            binary_version = extras.get(1).cloned().flatten();
        }
        prompt_template = v
            .artifact(
                artifacts,
                "prompt_template",
                "manifest.artifacts.prompt_template",
                false,
                &[],
            )
            .map(|(a, _)| a);
        if let Some(q) = artifacts.get("quantization_config") {
            v.exact_keys(
                q,
                &["method", "config_sha256"],
                "manifest.artifacts.quantization_config",
            );
            quantization_method =
                v.req_string(q, "method", "manifest.artifacts.quantization_config");
            quantization_config_sha256 = v.req_sha256(
                q,
                "config_sha256",
                "manifest.artifacts.quantization_config",
            );
        }
    }

    let decode_profile = v.decode_profile(value, "manifest.decode_profile");
    let execution_device = v.execution_device(value, "manifest.execution_device");

    let schema_ok = v.fails.iter().all(|f| f.exit_code != EXIT_SCHEMA);
    let manifest = match (
        manifest_version,
        manifest_id,
        weights,
        tokenizer,
        inference_binary,
        binary_name,
        binary_version,
        prompt_template,
        quantization_method,
        quantization_config_sha256,
        decode_profile,
        execution_device,
    ) {
        (
            Some(manifest_version),
            Some(manifest_id),
            Some(weights),
            Some(tokenizer),
            Some(inference_binary),
            Some(inference_binary_name),
            Some(inference_binary_version),
            Some(prompt_template),
            Some(quantization_method),
            Some(quantization_config_sha256),
            Some(decode_profile),
            Some(execution_device),
        ) if schema_ok => Some(Manifest {
            manifest_version,
            manifest_id,
            weights,
            tokenizer,
            inference_binary,
            inference_binary_name,
            inference_binary_version,
            prompt_template,
            quantization_method,
            quantization_config_sha256,
            decode_profile,
            execution_device,
        }),
        _ => None,
    };

    if let Some(m) = &manifest {
        check_profile_values(
            &m.decode_profile,
            "manifest.decode_profile",
            "CHK-03",
            &mut v.fails,
        );
    }
    (manifest, v.fails)
}

/// Validate a parsed runtime snapshot (decode profile + device actually
/// in effect). Schema errors are exit 10; profile values are checked by
/// the gate under CHK-03.
pub fn validate_snapshot(value: &Value) -> (Option<RuntimeSnapshot>, Vec<FailedCheck>) {
    let mut v = Validator {
        fails: Vec::new(),
        check_id: "CHK-03",
    };
    v.exact_keys(
        value,
        &["decode_profile", "execution_device"],
        "snapshot",
    );
    let decode_profile = v.decode_profile(value, "snapshot.decode_profile");
    let execution_device = v.execution_device(value, "snapshot.execution_device");
    let schema_ok = v.fails.iter().all(|f| f.exit_code != EXIT_SCHEMA);
    let snapshot = match (decode_profile, execution_device) {
        (Some(decode_profile), Some(execution_device)) if schema_ok => Some(RuntimeSnapshot {
            decode_profile,
            execution_device,
        }),
        _ => None,
    };
    (snapshot, v.fails)
}
