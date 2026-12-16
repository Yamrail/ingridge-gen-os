//! Layer 4 (N-02): Hash-chained durable JSONL audit ledger for generation lifecycle events.

use crate::sha256::{is_valid_sha256_hex, sha256_hex};
use crate::store::is_valid_gen_id;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    GenActivate,
    GenBootAllow,
    GenBootHold,
    GenRollback,
    GenExecVerdict,
}

impl EventType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GenActivate => "GEN_ACTIVATE",
            Self::GenBootAllow => "GEN_BOOT_ALLOW",
            Self::GenBootHold => "GEN_BOOT_HOLD",
            Self::GenRollback => "GEN_ROLLBACK",
            Self::GenExecVerdict => "GEN_EXEC_VERDICT",
        }
    }
}

#[derive(Debug, Clone)]
pub struct LedgerRecord {
    pub seq: u64,
    pub generation_id: String,
    pub previous_generation_id: Option<String>,
    pub environment_manifest_sha256: String,
    pub boot_eligible: bool,
    pub isolation_profile: String,
    pub event_type: EventType,
    pub detail: String,
    pub prev_sha256: String,
    pub entry_sha256: String,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub struct LedgerEventInput<'a> {
    pub generation_id: &'a str,
    pub previous_generation_id: Option<&'a str>,
    pub environment_manifest_sha256: &'a str,
    pub boot_eligible: bool,
    pub isolation_profile: &'a str,
    pub event_type: EventType,
    pub detail: &'a str,
}

fn canonical_payload(seq: u64, input: &LedgerEventInput<'_>, prev_sha256: &str) -> String {
    let prev_json = match input.previous_generation_id {
        Some(p) => json_escape(p),
        None => "null".to_string(),
    };
    format!(
        "{{\"seq\":{seq},\"generation_id\":{},\"previous_generation_id\":{prev_json},\"environment_manifest_sha256\":{},\"boot_eligible\":{},\"isolation_profile\":{},\"event_type\":{},\"detail\":{},\"prev_sha256\":{}}}",
        json_escape(input.generation_id),
        json_escape(input.environment_manifest_sha256),
        input.boot_eligible,
        json_escape(input.isolation_profile),
        json_escape(input.event_type.as_str()),
        json_escape(input.detail),
        json_escape(prev_sha256),
    )
}

pub fn validate_record_invariants(input: &LedgerEventInput<'_>) -> Result<(), String> {
    if !is_valid_gen_id(input.generation_id) {
        return Err(format!("invalid generation_id: {}", input.generation_id));
    }
    if let Some(p) = input.previous_generation_id {
        if !is_valid_gen_id(p) {
            return Err(format!("invalid previous_generation_id: {p}"));
        }
    }
    if !is_valid_sha256_hex(input.environment_manifest_sha256) {
        return Err(format!(
            "invalid environment_manifest_sha256: {}",
            input.environment_manifest_sha256
        ));
    }
    if input.isolation_profile != "linux_ns" && input.isolation_profile != "windows_acl_job" {
        return Err(format!(
            "invalid isolation_profile: {}",
            input.isolation_profile
        ));
    }
    match input.event_type {
        EventType::GenBootAllow | EventType::GenExecVerdict => {
            if !input.boot_eligible {
                return Err(format!(
                    "{} requires boot_eligible=true",
                    input.event_type.as_str()
                ));
            }
        }
        EventType::GenBootHold => {
            if input.boot_eligible {
                return Err("GEN_BOOT_HOLD forbids boot_eligible=true".to_string());
            }
        }
        EventType::GenRollback => match input.previous_generation_id {
            Some(p) if p != input.generation_id => {}
            _ => return Err("GEN_ROLLBACK requires distinct previous_generation_id".to_string()),
        },
        EventType::GenActivate => {}
    }
    Ok(())
}

pub fn append_ledger(
    ledger_path: &Path,
    input: &LedgerEventInput<'_>,
) -> Result<LedgerRecord, String> {
    validate_record_invariants(input)?;

    if let Some(parent) = ledger_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    let (seq, prev_sha) = if ledger_path.exists() {
        verify_ledger_file(ledger_path)?
    } else {
        (0u64, GENESIS_PREV.to_string())
    };

    let payload = canonical_payload(seq, input, &prev_sha);
    let entry_sha = sha256_hex(payload.as_bytes());
    let line = format!(
        "{},\"entry_sha256\":{}}}\n",
        &payload[..payload.len() - 1],
        json_escape(&entry_sha)
    );

    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger_path)
        .map_err(|e| format!("ledger open failed: {e}"))?;
    f.write_all(line.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("ledger write failed: {e}"))?;

    Ok(LedgerRecord {
        seq,
        generation_id: input.generation_id.to_string(),
        previous_generation_id: input.previous_generation_id.map(str::to_string),
        environment_manifest_sha256: input.environment_manifest_sha256.to_string(),
        boot_eligible: input.boot_eligible,
        isolation_profile: input.isolation_profile.to_string(),
        event_type: input.event_type,
        detail: input.detail.to_string(),
        prev_sha256: prev_sha,
        entry_sha256: entry_sha,
    })
}

/// Verify the entire hash-chained JSONL ledger from genesis; returns `(next_seq, head_sha256)`.
pub fn verify_ledger_file(ledger_path: &Path) -> Result<(u64, String), String> {
    let raw = fs::read_to_string(ledger_path).map_err(|e| e.to_string())?;
    let mut expected_prev = GENESIS_PREV.to_string();
    let mut seq = 0u64;
    for (idx, line) in raw.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let marker = ",\"entry_sha256\":\"";
        let pos = line
            .rfind(marker)
            .ok_or_else(|| format!("line {}: missing entry_sha256", idx + 1))?;
        let suffix = &line[pos + marker.len()..];
        if !suffix.ends_with("\"}") {
            return Err(format!("line {}: malformed entry_sha256 suffix", idx + 1));
        }
        let stored_sha = &suffix[..suffix.len() - 2];
        if !is_valid_sha256_hex(stored_sha) {
            return Err(format!("line {}: invalid entry_sha256 hex", idx + 1));
        }
        let payload = format!("{}}}", &line[..pos]);
        let prev_marker = format!("\"prev_sha256\":\"{expected_prev}\"");
        if !payload.contains(&prev_marker) {
            return Err(format!("line {}: prev_sha256 chain broken", idx + 1));
        }
        let seq_marker = format!("{{\"seq\":{seq},");
        if !payload.starts_with(&seq_marker) {
            return Err(format!("line {}: seq mismatch (expected {seq})", idx + 1));
        }
        let computed = sha256_hex(payload.as_bytes());
        if computed != stored_sha {
            return Err(format!(
                "line {}: entry_sha256 tampered (expected {computed}, stored {stored_sha})",
                idx + 1
            ));
        }
        expected_prev = stored_sha.to_string();
        seq += 1;
    }
    Ok((seq, expected_prev))
}

#[allow(dead_code)]
fn _unused_io_import(_: io::Error) {}
