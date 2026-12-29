//! Layer 3: yr-gen-supervisor boot sequence, BC-D01 oracle regression, BC-D02 invariant check,
//! and automatic atomic rollback controller.

use crate::isolation::{current_isolation_profile, run_isolated_worker, VolatileSandbox, WorkerExecSpec};
use crate::ledger::{append_ledger, EventType, LedgerEventInput};
use crate::probe::HostProbeConfig;
use crate::sha256::sha256_file_hex;
use crate::store::{atomic_rollback, generation_dir, read_current, read_previous, verify_generation};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct SupervisorConfig {
    pub root_dir: PathBuf,
    pub env_gate_bin: PathBuf,
    pub kern_gate_bin: Option<PathBuf>,
    pub kern_envelope_path: Option<PathBuf>,
    pub ledger_path: PathBuf,
    pub sandbox_base_dir: PathBuf,
    pub worker_program: PathBuf,
    pub worker_args: Vec<String>,
    pub probe_config: HostProbeConfig,
    pub memory_limit_bytes: usize,
}

/// Step-2 Live Enforcement Gate (CE-06): invokes yr_kern_gate out-of-process and fails closed
/// on any non-zero exit, parse failure, or workload_start_authorized != true.
pub fn enforce_step2_kern_gate(kern_gate_bin: &Path, envelope_json: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new(kern_gate_bin)
        .arg("--evaluate")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("STEP2_KERN_GATE_SPAWN_FAILED: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(envelope_json.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("STEP2_KERN_GATE_WAIT_FAILED: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let authorized = extract_json_bool(&stdout, "workload_start_authorized").unwrap_or(false);
    let decision = extract_json_str(&stdout, "decision").unwrap_or_else(|| "DENY_FAIL_CLOSED".to_string());
    if !out.status.success() || !authorized || decision != "ALLOW" {
        return Err(format!(
            "STEP2_KERN_GATE_DENY(exit={:?}, decision={decision}, authorized={authorized})",
            out.status.code()
        ));
    }
    Ok(())
}


/// R012 Track 1 (OBS-01): Enforces absolute path, symlink rejection, safe permissions,
/// and SHA-256 pinning on yr_kern_gate before invoking Step-2 enforcement.
pub fn enforce_step2_kern_gate_pinned(
    kern_gate_bin: &Path,
    expected_sha256: &str,
    envelope_json: &str,
) -> Result<(), String> {
    let obs_cfg = crate::obs01_gate::SupervisorConfig {
        kern_gate_bin: kern_gate_bin.to_path_buf(),
        expected_kern_gate_sha256: Some(expected_sha256.to_string()),
    };
    crate::obs01_gate::validate_kern_gate_bin(&obs_cfg)
        .map_err(|e| format!("R012_OBS01_REJECT: {e:?}"))?;
    enforce_step2_kern_gate(kern_gate_bin, envelope_json)
}

#[derive(Debug, Clone)]
pub struct BootOutcome {
    pub verdict: String,
    pub active_generation: String,
    pub rolled_back_to: Option<String>,
    pub environment_manifest_sha256: String,
    pub boot_eligible: bool,
    pub reason: String,
    pub worker_stdout: String,
}

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Number,
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> StrictJsonParser<'a> {
    const MAX_DEPTH: usize = 64;

    fn new(input: &'a str) -> Self {
        Self { bytes: input.as_bytes(), pos: 0, depth: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_root_object(input: &'a str) -> Result<BTreeMap<String, JsonVal>, String> {
        let mut p = Self::new(input);
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err("trailing characters after JSON document".to_string());
        }
        match val {
            JsonVal::Object(map) => Ok(map),
            _ => Err("root JSON value must be an object".to_string()),
        }
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek().ok_or_else(|| "unexpected EOF".to_string())? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => self.parse_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonVal::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            c => Err(format!("unexpected byte 0x{c:02x}")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid literal".to_string())
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        if self.depth > Self::MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in object".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err("expected ':' after object key".to_string());
            }
            let val = self.parse_value()?;
            if map.insert(key, val).is_some() {
                return Err("duplicate key rejected (fail-closed)".to_string());
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}' in object".to_string()),
            }
        }
        self.depth -= 1;
        Ok(JsonVal::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.depth += 1;
        if self.depth > Self::MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.pos += 1;
        let mut out = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Array(out));
        }
        loop {
            out.push(self.parse_value()?);
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err("expected ',' or ']' in array".to_string()),
            }
        }
        self.depth -= 1;
        Ok(JsonVal::Array(out))
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated unicode escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid UTF-8 in unicode escape".to_string())?;
        let v = u16::from_str_radix(s, 16).map_err(|_| "invalid hex in unicode escape".to_string())?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.next_byte() != Some(b'"') {
            return Err("expected opening quote".to_string());
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err("unescaped control character in string".to_string());
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.next_byte().ok_or_else(|| "truncated escape".to_string())?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes[self.pos..].starts_with(b"\\u") {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low surrogate".to_string());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                out.push(ch);
                            } else {
                                return Err("unpaired high surrogate".to_string());
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired low surrogate".to_string());
                        } else {
                            let ch = char::from_u32(code as u32)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("invalid escape sequence".to_string()),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in string".to_string())?;
                let ch = s.chars().next().ok_or_else(|| "unexpected EOF".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number".to_string()),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid fractional number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid exponent".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(JsonVal::Number)
    }
}

/// Strictly parse an RFC 8259 JSON object and extract a top-level string value by key.
/// Rejects malformed/truncated JSON, duplicate keys, nested shadowing, and type mismatches (B01 fix).
pub fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let obj = StrictJsonParser::parse_root_object(json).ok()?;
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

/// Strictly parse an RFC 8259 JSON object and extract a top-level boolean value by key (B01 fix).
pub fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let obj = StrictJsonParser::parse_root_object(json).ok()?;
    match obj.get(key) {
        Some(JsonVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// Strictly parse an RFC 8259 JSON object and extract a nested boolean value `parent.child`.
/// Rejects malformed JSON, duplicate keys, missing objects, and type mismatches (R020 D01/P10).
pub fn extract_nested_json_bool(json: &str, parent: &str, child: &str) -> Option<bool> {
    let obj = StrictJsonParser::parse_root_object(json).ok()?;
    match obj.get(parent) {
        Some(JsonVal::Object(inner)) => match inner.get(child) {
            Some(JsonVal::Bool(b)) => Some(*b),
            _ => None,
        },
        _ => None,
    }
}

/// Evaluates the typed `BOOT_ELIGIBILITY_TYPED_CONTRACT` fail-closed (R020 D01/P01-P14).
/// Requires exit_code == 0, top-level verdict == "ALLOW", top-level boot_eligible == true,
/// AND nested ledger_ready_digest_record.boot_eligible == true (no discrepancy, no default true).
pub fn evaluate_env_gate_boot_contract(gate_code: i32, gate_stdout: &str) -> (String, bool) {
    let verdict = extract_json_str(gate_stdout, "verdict").unwrap_or_else(|| "HOLD".to_string());
    let top_be = extract_json_bool(gate_stdout, "boot_eligible");
    let nested_be = extract_nested_json_bool(gate_stdout, "ledger_ready_digest_record", "boot_eligible");
    let boot_eligible = gate_code == 0
        && verdict == "ALLOW"
        && top_be == Some(true)
        && nested_be == Some(true);
    (verdict, boot_eligible)
}

/// BC-D01 fixed oracle regression: reads `oracles/oracle_cases.tsv` (lines: `expected_token\texpected_file`)
/// and verifies every oracle invariant against the generation bundle before worker launch.
fn run_bc_d01_oracle(gdir: &Path) -> Result<(), String> {
    let oracle_file = gdir.join("oracles").join("oracle_cases.tsv");
    if !oracle_file.is_file() {
        return Err("BC-D01 missing oracles/oracle_cases.tsv".to_string());
    }
    let content = fs::read_to_string(&oracle_file).map_err(|e| e.to_string())?;
    let mut checked = 0usize;
    for (idx, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let rel_file = parts
            .next()
            .ok_or_else(|| format!("BC-D01 malformed oracle line {}", idx + 1))?;
        let must_contain = parts
            .next()
            .ok_or_else(|| format!("BC-D01 malformed oracle token line {}", idx + 1))?;
        let target = gdir.join(rel_file);
        let body = fs::read_to_string(&target)
            .map_err(|e| format!("BC-D01 oracle target unreadable ({rel_file}): {e}"))?;
        if !body.contains(must_contain) {
            return Err(format!(
                "BC-D01 oracle regression failed on {rel_file}: missing {must_contain:?}"
            ));
        }
        checked += 1;
    }
    if checked == 0 {
        return Err("BC-D01 oracle_cases.tsv contained zero assertions".to_string());
    }
    Ok(())
}

/// BC-D02 runtime output invariant check against `rules/invariants.txt`.
fn check_bc_d02_invariants(gdir: &Path, worker_stdout: &str) -> Result<(), String> {
    let rules_file = gdir.join("rules").join("invariants.txt");
    if !rules_file.is_file() {
        return Err("BC-D02 missing rules/invariants.txt".to_string());
    }
    let content = fs::read_to_string(&rules_file).map_err(|e| e.to_string())?;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(req) = line.strip_prefix("MUST_CONTAIN:") {
            if !worker_stdout.contains(req) {
                return Err(format!("BC-D02 violation: output missing {req:?}"));
            }
        } else if let Some(forbid) = line.strip_prefix("MUST_NOT_CONTAIN:") {
            if worker_stdout.contains(forbid) {
                return Err(format!("BC-D02 violation: output contains forbidden {forbid:?}"));
            }
        }
    }
    Ok(())
}

/// Execute the full 5-step supervised boot sequence with automatic atomic rollback on failure.
pub fn supervised_boot(cfg: &SupervisorConfig) -> Result<BootOutcome, String> {
    let iso_profile = current_isolation_profile();
    let gen_id = read_current(&cfg.root_dir)
        .ok_or_else(|| "no active current generation pointer".to_string())?;
    let prev_gen = read_previous(&cfg.root_dir);
    let gdir = generation_dir(&cfg.root_dir, &gen_id).map_err(|e| e.to_string())?;
    let manifest_path = gdir.join("env_manifest.yaml");
    let fallback_env_sha = sha256_file_hex(&manifest_path)
        .unwrap_or_else(|_| "0000000000000000000000000000000000000000000000000000000000000000".into());

    // Step 1: Verify sealed generation bundle (RO + GENERATION_SHA256SUMS.txt).
    if let Err(err) = verify_generation(&cfg.root_dir, &gen_id) {
        return trigger_hold_and_rollback(
            cfg,
            &gen_id,
            prev_gen.as_deref(),
            &fallback_env_sha,
            iso_profile,
            &format!("STEP1_BUNDLE_VERIFY_FAILED: {err}"),
        );
    }

    // Step 2: Supervisor self-probes host & writes runtime_snapshot.yaml into clean temp dir.
    let probe_sandbox = VolatileSandbox::create(&cfg.sandbox_base_dir, &format!("probe_{gen_id}"))
        .map_err(|e| e.to_string())?;
    let snapshot_path = probe_sandbox.path().join("runtime_snapshot.yaml");
    cfg.probe_config
        .write_snapshot(&snapshot_path)
        .map_err(|e| e.to_string())?;

    // Step 3: Execute yr-env-gate (N-01) in strict boot mode (--snapshot mandatory).
    let gate_out = Command::new(&cfg.env_gate_bin)
        .arg("check")
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--snapshot")
        .arg(&snapshot_path)
        .arg("--base-dir")
        .arg(&gdir)
        .output()
        .map_err(|e| format!("failed to invoke yr-env-gate: {e}"))?;

    let gate_stdout = String::from_utf8_lossy(&gate_out.stdout).to_string();
    let gate_code = gate_out.status.code().unwrap_or(-1);
    let env_sha = extract_json_str(&gate_stdout, "environment_manifest_sha256")
        .unwrap_or_else(|| fallback_env_sha.clone());
    let (verdict, boot_eligible) = evaluate_env_gate_boot_contract(gate_code, &gate_stdout);

    if gate_code != 0 || verdict != "ALLOW" || !boot_eligible {
        return trigger_hold_and_rollback(
            cfg,
            &gen_id,
            prev_gen.as_deref(),
            &env_sha,
            iso_profile,
            &format!("STEP3_YR_ENV_GATE_HOLD(exit={gate_code}, verdict={verdict}, boot_eligible={boot_eligible})"),
        );
    }

    // Step 4: BC-D01 fixed oracle regression (supervisor-only; invisible to worker).
    if let Err(err) = run_bc_d01_oracle(&gdir) {
        return trigger_hold_and_rollback(
            cfg,
            &gen_id,
            prev_gen.as_deref(),
            &env_sha,
            iso_profile,
            &format!("STEP4_ORACLE_FAILED: {err}"),
        );
    }

    // Step 4b (CE-06): Step-2 Live OS<->Kern 5-Predicate Readiness Gate (fail-closed before worker spawn).
    if let Some(ref kg_bin) = cfg.kern_gate_bin {
        let env_path = match cfg.kern_envelope_path.as_ref() {
            Some(p) => p,
            None => {
                return trigger_hold_and_rollback(
                    cfg,
                    &gen_id,
                    prev_gen.as_deref(),
                    &env_sha,
                    iso_profile,
                    "STEP4B_KERN_ENVELOPE_MISSING_FAIL_CLOSED",
                );
            }
        };
        let env_json = match fs::read_to_string(env_path) {
            Ok(s) => s,
            Err(e) => {
                return trigger_hold_and_rollback(
                    cfg,
                    &gen_id,
                    prev_gen.as_deref(),
                    &env_sha,
                    iso_profile,
                    &format!("STEP4B_KERN_ENVELOPE_UNREADABLE: {e}"),
                );
            }
        };
        if let Err(err) = enforce_step2_kern_gate(kg_bin, &env_json) {
            return trigger_hold_and_rollback(
                cfg,
                &gen_id,
                prev_gen.as_deref(),
                &env_sha,
                iso_profile,
                &err,
            );
        }
    }

    // Record GEN_BOOT_ALLOW (boot_eligible=true).
    append_ledger(
        &cfg.ledger_path,
        &LedgerEventInput {
            generation_id: &gen_id,
            previous_generation_id: prev_gen.as_deref(),
            environment_manifest_sha256: &env_sha,
            boot_eligible: true,
            isolation_profile: iso_profile,
            event_type: EventType::GenBootAllow,
            detail: "yr-env-gate ALLOW + BC-D01 oracle PASS",
        },
    )?;

    // Step 5: Launch inference worker inside OS-enforced isolation + VOLATILE_RAM_SANDBOX.
    let worker_sandbox =
        VolatileSandbox::create(&cfg.sandbox_base_dir, &format!("worker_{gen_id}"))
            .map_err(|e| e.to_string())?;
    let artifacts_dir = gdir.join("artifacts");
    let oracles_dir = gdir.join("oracles");
    let ledger_dir = cfg
        .ledger_path
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let deny_write: [&Path; 3] = [ledger_dir, cfg.env_gate_bin.as_path(), gdir.as_path()];
    let deny_rw: [&Path; 1] = [oracles_dir.as_path()];

    let exec_spec = WorkerExecSpec {
        program: &cfg.worker_program,
        args: &cfg.worker_args,
        artifacts_dir: &artifacts_dir,
        sandbox_dir: worker_sandbox.path(),
        deny_write_paths: &deny_write,
        deny_read_write_paths: &deny_rw,
        memory_limit_bytes: cfg.memory_limit_bytes,
    };
    let worker_out = run_isolated_worker(&exec_spec).map_err(|e| e.to_string())?;
    drop(worker_sandbox); // Immediately wipe VOLATILE_RAM_SANDBOX.

    let worker_stdout = String::from_utf8_lossy(&worker_out.stdout).to_string();
    if !worker_out.status.success() {
        return trigger_hold_and_rollback(
            cfg,
            &gen_id,
            prev_gen.as_deref(),
            &env_sha,
            iso_profile,
            &format!(
                "STEP5_WORKER_FAILED(exit={})",
                worker_out.status.code().unwrap_or(-1)
            ),
        );
    }

    // BC-D02 output invariant check.
    if let Err(err) = check_bc_d02_invariants(&gdir, &worker_stdout) {
        return trigger_hold_and_rollback(
            cfg,
            &gen_id,
            prev_gen.as_deref(),
            &env_sha,
            iso_profile,
            &format!("STEP5_BC_D02_FAILED: {err}"),
        );
    }

    append_ledger(
        &cfg.ledger_path,
        &LedgerEventInput {
            generation_id: &gen_id,
            previous_generation_id: prev_gen.as_deref(),
            environment_manifest_sha256: &env_sha,
            boot_eligible: true,
            isolation_profile: iso_profile,
            event_type: EventType::GenExecVerdict,
            detail: "worker completed under OS isolation and passed BC-D02 invariants",
        },
    )?;

    Ok(BootOutcome {
        verdict: "ALLOW".to_string(),
        active_generation: gen_id,
        rolled_back_to: None,
        environment_manifest_sha256: env_sha,
        boot_eligible: true,
        reason: "BOOT_AND_EXEC_PASS".to_string(),
        worker_stdout,
    })
}

fn trigger_hold_and_rollback(
    cfg: &SupervisorConfig,
    failed_gen: &str,
    prev_gen: Option<&str>,
    failed_env_sha: &str,
    iso_profile: &str,
    reason: &str,
) -> Result<BootOutcome, String> {
    append_ledger(
        &cfg.ledger_path,
        &LedgerEventInput {
            generation_id: failed_gen,
            previous_generation_id: prev_gen,
            environment_manifest_sha256: failed_env_sha,
            boot_eligible: false,
            isolation_profile: iso_profile,
            event_type: EventType::GenBootHold,
            detail: reason,
        },
    )?;

    match atomic_rollback(&cfg.root_dir) {
        Ok((from_failed, restored_prev)) => {
            let prev_manifest = generation_dir(&cfg.root_dir, &restored_prev)
                .ok()
                .map(|d| d.join("env_manifest.yaml"));
            let prev_sha = prev_manifest
                .as_deref()
                .and_then(|p| sha256_file_hex(p).ok())
                .unwrap_or_else(|| failed_env_sha.to_string());
            let rb_detail = format!("atomic rollback {from_failed} -> {restored_prev}: {reason}");
            append_ledger(
                &cfg.ledger_path,
                &LedgerEventInput {
                    generation_id: &restored_prev,
                    previous_generation_id: Some(&from_failed),
                    environment_manifest_sha256: &prev_sha,
                    boot_eligible: true,
                    isolation_profile: iso_profile,
                    event_type: EventType::GenRollback,
                    detail: &rb_detail,
                },
            )?;
            Ok(BootOutcome {
                verdict: "ROLLBACK".to_string(),
                active_generation: restored_prev.clone(),
                rolled_back_to: Some(restored_prev),
                environment_manifest_sha256: prev_sha,
                boot_eligible: false,
                reason: reason.to_string(),
                worker_stdout: String::new(),
            })
        }
        Err(_) => Ok(BootOutcome {
            verdict: "HOLD".to_string(),
            active_generation: failed_gen.to_string(),
            rolled_back_to: None,
            environment_manifest_sha256: failed_env_sha.to_string(),
            boot_eligible: false,
            reason: reason.to_string(),
            worker_stdout: String::new(),
        }),
    }
}
