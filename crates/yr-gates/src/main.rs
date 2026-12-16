//! Unified deterministic CLI: `yr-gates --gate <RULE_ID|ALL> [--input <path>]` (else stdin).
//! Emits one JSON verdict line; never echoes raw input or host paths.
//! Exit codes: 0 PASS, 10 ADVISORY, 11 FAIL_CLOSED_RULE, 12 FAIL_CLOSED_MALFORMED,
//! 13 FAIL_CLOSED_SCOPE_OR_SANDBOX.

use std::io::Read;
use std::process::ExitCode;
use yr_gates::gate::{self, HostCtx};
use yr_gates::json::{self, MAX_INPUT_BYTES};
use yr_gates::registry;

fn finish(rule_id: &str, exit: u8, code: &str) -> ExitCode {
    let reason = if rule_id == "NONE" {
        code.to_string()
    } else {
        format!("{code}:{rule_id}")
    };
    println!("{}", registry::render(rule_id, exit, &reason, None, None));
    ExitCode::from(exit)
}

fn read_limited<R: Read>(src: R) -> Result<String, &'static str> {
    let mut buf = Vec::new();
    src.take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "INPUT_READ_FAILED")?;
    if buf.len() > MAX_INPUT_BYTES {
        return Err("JSON_TOO_LARGE");
    }
    String::from_utf8(buf).map_err(|_| "INPUT_NOT_UTF8")
}

/// Trusted host context from CLI flags. Key material is never printed or echoed.
fn host_ctx(key_env: Option<String>, key_file: Option<String>, now: Option<String>) -> Result<HostCtx, &'static str> {
    let hmac_key = match (key_env, key_file) {
        (Some(_), Some(_)) => return Err("HMAC_KEY_SOURCE_AMBIGUOUS"),
        (Some(v), None) => Some(
            std::env::var(v)
                .map_err(|_| "HMAC_KEY_UNAVAILABLE")?
                .into_bytes(),
        ),
        (None, Some(p)) => {
            let f = std::fs::File::open(p).map_err(|_| "HMAC_KEY_UNAVAILABLE")?;
            let mut buf = Vec::new();
            f.take(4097).read_to_end(&mut buf).map_err(|_| "HMAC_KEY_UNAVAILABLE")?;
            if buf.len() > 4096 {
                return Err("HMAC_KEY_UNAVAILABLE");
            }
            while matches!(buf.last(), Some(b'\n' | b'\r')) {
                buf.pop();
            }
            Some(buf)
        }
        (None, None) => None,
    };
    let now_epoch = match now {
        None => None,
        Some(t) => {
            if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
                return Err("NOW_EPOCH_INVALID");
            }
            Some(t.parse::<i64>().map_err(|_| "NOW_EPOCH_INVALID")?)
        }
    };
    Ok(HostCtx { hmac_key, now_epoch })
}

fn main() -> ExitCode {
    let mut gate: Option<String> = None;
    let mut input: Option<String> = None;
    let mut list = false;
    let mut key_env: Option<String> = None;
    let mut key_file: Option<String> = None;
    let mut now: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--gate" => gate = args.next(),
            "--input" => input = args.next(),
            "--list-rules" => list = true,
            "--hmac-key-env" if key_env.is_none() => key_env = args.next(),
            "--hmac-key-file" if key_file.is_none() => key_file = args.next(),
            "--now-epoch" if now.is_none() => now = args.next(),
            _ => return finish("NONE", 12, "BAD_ARGUMENTS"),
        }
    }
    if list {
        for r in registry::all() {
            println!("{}", r.id);
        }
        return ExitCode::SUCCESS;
    }
    let Some(gate) = gate else {
        return finish("NONE", 12, "GATE_REQUIRED");
    };
    let rule = if gate == "ALL" {
        None
    } else {
        match registry::find(&gate) {
            Some(r) => Some(r),
            None => return finish("NONE", 12, "UNKNOWN_GATE"),
        }
    };
    let id = rule.as_ref().map_or("ALL", |r| r.id);
    let host = match host_ctx(key_env, key_file, now) {
        Ok(h) => h,
        Err(c) => return finish(id, 12, c),
    };
    gate::install_host(host);
    let text = match input {
        Some(p) => match std::fs::File::open(p) {
            Ok(f) => read_limited(f),
            Err(_) => Err("INPUT_OPEN_FAILED"),
        },
        None => read_limited(std::io::stdin()),
    };
    let text = match text {
        Ok(t) => t,
        Err(c) => return finish(id, 12, c),
    };
    let payload = match json::parse(&text) {
        Ok(p) => p,
        Err(e) => return finish(id, 12, e.code()),
    };
    let (exit, line) = match &rule {
        Some(r) => registry::run_rendered(r, &payload),
        None => registry::run_all(&payload),
    };
    println!("{line}");
    ExitCode::from(exit)
}
