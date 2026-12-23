//! Step 2 Minimal Vertical OS<->Kern Enforcement, Watchdog & Cryptographic Boundary
//! (INGRIDGE_OS_KERN_STEP2_IMPL_STRESS_R006).
//!
//! Zero external crates; std-only Rust.
//! Enforces:
//! - Strict RFC 8259 recursive-descent JSON parser (duplicate-key & truncation rejection).
//! - 5 independent readiness predicates (CONTROL_READY, TELEMETRY_READY, ENFORCEMENT_READY,
//!   POLICY_BOUND, WORKLOAD_START_AUTHORIZED). SHADOW_ONLY forces ENFORCEMENT_READY == false.
//! - Strict RFC 8032 Ed25519 + explicit domain separation tag (INGRIDGE_STEP2_POLICY_V1) +
//!   freshness/expiry window (<= 300s) + monotonic policy_epoch + zero dummy HMAC fallback.
//! - Unidirectional Zone 1 -> Zone 3 boundary check (zero direct writes/sockets to AtgreSQL/control plane).
//! - BoundedTelemetryQueue with atomic drop accounting & sticky OBSERVABILITY_DEGRADED latch.
//! - WatchdogState enforcing heartbeat deadline, monotonic epoch, and disconnect fail-closed.

use std::collections::BTreeMap;

use crate::ed25519::{validate_verifying_key, verify_strict};
use crate::sha256::sha256_hex;

pub const STEP2_DOMAIN_TAG: &str = "INGRIDGE_STEP2_POLICY_V1";
pub const MAX_POLICY_FRESHNESS_SECS: u64 = 300;
pub const R007_FORBIDDEN_DUMMY_KEY: &str = "ingridge-zone3-offline-hsm-test-key-r007";

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float,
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
    const MAX_BYTES: usize = 262_144;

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

    pub fn parse_root_object(input: &'a str) -> Result<BTreeMap<String, JsonVal>, String> {
        if input.len() > Self::MAX_BYTES {
            return Err("frame exceeds maximum allowed size".to_string());
        }
        if input.as_bytes().contains(&0) {
            return Err("NUL byte forbidden in JSON frame".to_string());
        }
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
                return Err("expected string key".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next_byte() != Some(b':') {
                return Err("expected ':'".to_string());
            }
            let val = self.parse_value()?;
            if map.insert(key, val).is_some() {
                return Err("duplicate key rejected (fail-closed)".to_string());
            }
            self.skip_ws();
            match self.next_byte() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err("expected ',' or '}'".to_string()),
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
                _ => return Err("expected ',' or ']'".to_string()),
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
        let start = self.pos;
        let mut is_float = false;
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
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid fractional number".to_string());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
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
        if is_float {
            Ok(JsonVal::Float)
        } else {
            let s = std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "invalid int UTF-8".to_string())?;
            let n = s.parse::<i64>().map_err(|_| "integer out of i64 range".to_string())?;
            Ok(JsonVal::Int(n))
        }
    }
}

pub fn parse_strict_json_object(input: &str) -> Result<BTreeMap<String, JsonVal>, String> {
    StrictJsonParser::parse_root_object(input)
}

pub fn extract_json_str_strict(input: &str, key: &str) -> Option<String> {
    let obj = parse_strict_json_object(input).ok()?;
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

/// Canonical Step-2 signing payload with explicit domain separation + freshness bounds.
pub fn canonical_policy_signing_message_v2(
    domain_tag: &str,
    policy_epoch: u64,
    policy_sha256: &str,
    transition_type: &str,
    parent_epoch: u64,
    issued_at_unix: u64,
    expires_at_unix: u64,
) -> String {
    format!(
        "{domain_tag}|{policy_epoch}|{policy_sha256}|{transition_type}|{parent_epoch}|{issued_at_unix}|{expires_at_unix}"
    )
}

/// Legacy Step-1 signature helper retained only for backwards-compatible callers.
pub fn canonical_policy_signing_message(
    policy_epoch: u64,
    policy_sha256: &str,
    transition_type: &str,
    parent_epoch: u64,
) -> String {
    format!("INGRIDGE_POLICY_V1|{policy_epoch}|{policy_sha256}|{transition_type}|{parent_epoch}")
}

fn decode_hex_fixed<const N: usize>(hex_str: &str) -> Option<[u8; N]> {
    if hex_str.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Unidirectional Zone 1 -> Zone 3 boundary check (CE-06 / BND-01).
/// Denies any direct write or socket egress from Zone 1 into Zone 3 / AtgreSQL / Control Plane.
pub fn check_zone1_egress_boundary(source_zone: &str, target_zone: &str, operation: &str) -> Result<(), String> {
    let src = source_zone.trim().to_ascii_lowercase();
    let dst = target_zone.trim().to_ascii_lowercase();
    let op = operation.trim().to_ascii_lowercase();
    if src == "zone1"
        && (dst.contains("zone3") || dst.contains("atgresql") || dst.contains("control_plane") || dst.contains("ledger"))
        && (op.contains("write") || op.contains("socket") || op.contains("connect") || op.contains("mutate"))
    {
        return Err(format!("ZONE1_TO_ZONE3_DIRECT_EGRESS_DENIED({src}->{dst}:{op})"));
    }
    Ok(())
}

/// Bounded telemetry queue with explicit drop accounting and sticky OBSERVABILITY_DEGRADED latch.
#[derive(Debug, Clone)]
pub struct BoundedTelemetryQueue {
    capacity: usize,
    len: usize,
    pub enqueued_total: u64,
    pub dropped_total: u64,
    pub observability_degraded_latch: bool,
}

impl BoundedTelemetryQueue {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            len: 0,
            enqueued_total: 0,
            dropped_total: 0,
            observability_degraded_latch: false,
        }
    }

    pub fn push(&mut self) -> bool {
        if self.len < self.capacity {
            self.len += 1;
            self.enqueued_total += 1;
            true
        } else {
            self.dropped_total += 1;
            self.observability_degraded_latch = true;
            false
        }
    }

    pub fn drain(&mut self, n: usize) -> usize {
        let taken = n.min(self.len);
        self.len -= taken;
        taken
    }

    pub fn current_len(&self) -> usize {
        self.len
    }
}

/// Watchdog state for CE-07 (monotonic policy epoch, heartbeat deadline, disconnect fail-closed).
#[derive(Debug, Clone)]
pub struct WatchdogState {
    pub active_epoch: u64,
    pub last_heartbeat_ms: u64,
    pub heartbeat_timeout_ms: u64,
    pub tripped_fail_closed: bool,
    pub trip_reason: Option<String>,
}

impl WatchdogState {
    pub fn new(initial_epoch: u64, now_ms: u64, heartbeat_timeout_ms: u64) -> Self {
        Self {
            active_epoch: initial_epoch,
            last_heartbeat_ms: now_ms,
            heartbeat_timeout_ms: heartbeat_timeout_ms.max(1),
            tripped_fail_closed: false,
            trip_reason: None,
        }
    }

    pub fn check_heartbeat_deadline(&mut self, now_ms: u64) -> Result<(), String> {
        if self.tripped_fail_closed {
            return Err(self.trip_reason.clone().unwrap_or_else(|| "WATCHDOG_ALREADY_TRIPPED".to_string()));
        }
        if now_ms.saturating_sub(self.last_heartbeat_ms) > self.heartbeat_timeout_ms {
            self.tripped_fail_closed = true;
            self.trip_reason = Some("HEARTBEAT_TIMEOUT_EXCEEDED".to_string());
            return Err("HEARTBEAT_TIMEOUT_EXCEEDED".to_string());
        }
        Ok(())
    }

    pub fn record_heartbeat(&mut self, now_ms: u64) -> Result<(), String> {
        self.check_heartbeat_deadline(now_ms)?;
        self.last_heartbeat_ms = now_ms;
        Ok(())
    }

    pub fn advance_epoch(&mut self, next_epoch: u64) -> Result<(), String> {
        if self.tripped_fail_closed {
            return Err("WATCHDOG_ALREADY_TRIPPED".to_string());
        }
        if next_epoch <= self.active_epoch {
            self.tripped_fail_closed = true;
            self.trip_reason = Some(format!("POLICY_EPOCH_ROLLBACK_REJECTED({}->{})", self.active_epoch, next_epoch));
            return Err(self.trip_reason.clone().unwrap());
        }
        self.active_epoch = next_epoch;
        Ok(())
    }

    pub fn trip_disconnect(&mut self, detail: &str) {
        self.tripped_fail_closed = true;
        self.trip_reason = Some(format!("DAEMON_DISCONNECT_FAIL_CLOSED:{detail}"));
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadinessEvaluation {
    pub control_ready: bool,
    pub telemetry_ready: bool,
    pub enforcement_ready: bool,
    pub policy_bound: bool,
    pub workload_start_authorized: bool,
    pub denial_reasons: Vec<String>,
}

fn get_str<'a>(obj: &'a BTreeMap<String, JsonVal>, k: &str) -> Option<&'a str> {
    match obj.get(k) {
        Some(JsonVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_bool(obj: &BTreeMap<String, JsonVal>, k: &str) -> Option<bool> {
    match obj.get(k) {
        Some(JsonVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn get_u64(obj: &BTreeMap<String, JsonVal>, k: &str) -> Option<u64> {
    match obj.get(k) {
        Some(JsonVal::Int(n)) if *n >= 0 => Some(*n as u64),
        _ => None,
    }
}

pub fn evaluate_gate_envelope(json_input: &str) -> ReadinessEvaluation {
    let obj = match parse_strict_json_object(json_input) {
        Ok(m) => m,
        Err(e) => {
            return ReadinessEvaluation {
                control_ready: false,
                telemetry_ready: false,
                enforcement_ready: false,
                policy_bound: false,
                workload_start_authorized: false,
                denial_reasons: vec![format!("PARSE_ERROR_FAIL_CLOSED:{e}")],
            };
        }
    };

    let mut reasons = Vec::new();

    // Explicitly reject any R007 dummy HMAC or HMAC fallback attempt (MUT-08 / CCF-INT-03)
    if obj.contains_key("hmac_sig")
        || obj.contains_key("hmac_key")
        || json_input.contains(R007_FORBIDDEN_DUMMY_KEY)
    {
        return ReadinessEvaluation {
            control_ready: false,
            telemetry_ready: false,
            enforcement_ready: false,
            policy_bound: false,
            workload_start_authorized: false,
            denial_reasons: vec!["FORBIDDEN_TEST_HMAC_OR_DUMMY_KEY_IN_PROD_BOUNDARY".to_string()],
        };
    }

    // Zone 1 -> Zone 3 unidirectional boundary guard (CE-06 / MUT-09)
    if let (Some(src), Some(dst), Some(op)) = (
        get_str(&obj, "source_zone"),
        get_str(&obj, "target_zone"),
        get_str(&obj, "operation"),
    ) {
        if let Err(zerr) = check_zone1_egress_boundary(src, dst, op) {
            reasons.push(zerr);
        }
    }
    let zone_boundary_ok = !reasons.iter().any(|r| r.starts_with("ZONE1_TO_ZONE3"));

    // 1. CONTROL_READY
    let os_healthy = get_bool(&obj, "os_healthy").unwrap_or(false);
    let ledger_intact = get_bool(&obj, "ledger_intact").unwrap_or(false);
    let os_state = get_str(&obj, "os_state").unwrap_or("HOLD");
    let control_ready = os_healthy && ledger_intact && os_state != "HOLD";
    if !control_ready {
        reasons.push("CONTROL_NOT_READY".to_string());
    }

    // 2. TELEMETRY_READY (CE-03)
    let telemetry_state = get_str(&obj, "telemetry_state").unwrap_or("DISCONNECTED");
    let heartbeat_fresh = get_bool(&obj, "telemetry_heartbeat_fresh").unwrap_or(false);
    let dropped_delta = get_u64(&obj, "ringbuf_dropped_delta").unwrap_or(u64::MAX);
    let degraded_latch = get_bool(&obj, "observability_degraded_latch").unwrap_or(true);
    let telemetry_ready =
        telemetry_state == "CONNECTED" && heartbeat_fresh && dropped_delta == 0 && !degraded_latch;
    if !telemetry_ready {
        reasons.push(format!("TELEMETRY_NOT_READY(state={telemetry_state})"));
    }

    // 3. ENFORCEMENT_READY (CE-01, CE-02, CE-08)
    let kern_status = get_str(&obj, "kern_status").unwrap_or("ABSENT");
    let verifier_ok = get_bool(&obj, "verifier_ok").unwrap_or(false);
    let kern_mode = get_str(&obj, "kern_mode").unwrap_or("SHADOW_ONLY");
    let enforcement_ready =
        kern_status == "ATTACHED" && verifier_ok && kern_mode == "ENFORCED_PINNED";
    if !enforcement_ready {
        reasons.push(format!(
            "ENFORCEMENT_NOT_READY(status={kern_status},verifier_ok={verifier_ok},mode={kern_mode})"
        ));
    }

    // 4. POLICY_BOUND (peer auth, SHA-256 integrity, domain separation, freshness window, monotonic epoch, Ed25519)
    let peer_authenticated = get_bool(&obj, "peer_authenticated").unwrap_or(false);
    let peer_role = get_str(&obj, "peer_role").unwrap_or("");
    let peer_ok =
        peer_authenticated && matches!(peer_role, "os_control_plane" | "kern_broker");
    if !peer_ok {
        reasons.push("PEER_AUTH_FAILED".to_string());
    }

    let policy_payload = get_str(&obj, "policy_payload").unwrap_or("");
    let policy_sha256 = get_str(&obj, "policy_sha256").unwrap_or("");
    let computed_sha = sha256_hex(policy_payload.as_bytes());
    let integrity_ok = !policy_sha256.is_empty() && computed_sha == policy_sha256;
    if !integrity_ok {
        reasons.push("POLICY_DIGEST_MISMATCH".to_string());
    }

    let domain_tag = get_str(&obj, "domain_tag").unwrap_or("");
    let domain_ok = domain_tag == STEP2_DOMAIN_TAG;
    if !domain_ok {
        reasons.push("DOMAIN_SEPARATION_TAG_INVALID".to_string());
    }

    let issued_at = get_u64(&obj, "issued_at_unix");
    let expires_at = get_u64(&obj, "expires_at_unix");
    let now_unix = get_u64(&obj, "now_unix");
    let window_ok = match (issued_at, expires_at, now_unix) {
        (Some(iss), Some(exp), Some(now)) => {
            iss <= now && now <= exp && exp.saturating_sub(iss) <= MAX_POLICY_FRESHNESS_SECS
        }
        _ => false,
    };
    if !window_ok {
        reasons.push("POLICY_FRESHNESS_WINDOW_EXPIRED_OR_INVALID".to_string());
    }

    let policy_epoch = get_u64(&obj, "policy_epoch");
    let parent_epoch = get_u64(&obj, "parent_epoch").unwrap_or(0);
    let high_water_mark = get_u64(&obj, "high_water_mark");
    let active_kern_epoch = get_u64(&obj, "active_kern_epoch");
    let transition_type = get_str(&obj, "transition_type").unwrap_or("NORMAL_ADVANCE");
    let human_recovery_approved = get_bool(&obj, "human_recovery_approved").unwrap_or(false);

    let freshness_ok = match (policy_epoch, high_water_mark) {
        (Some(ep), Some(hwm)) if ep > hwm => match transition_type {
            "NORMAL_ADVANCE" => true,
            "AUTHORIZED_RECOVERY" => human_recovery_approved,
            _ => false,
        },
        _ => false,
    };
    if !freshness_ok {
        reasons.push("STALE_OR_UNAUTHORIZED_POLICY_EPOCH".to_string());
    }

    let epoch_match_ok = match (policy_epoch, active_kern_epoch) {
        (Some(ep), Some(k_ep)) => ep == k_ep,
        _ => false,
    };
    if !epoch_match_ok {
        reasons.push("POLICY_EPOCH_MISMATCH_OS_VS_KERN".to_string());
    }

    let pub_hex = get_str(&obj, "verifying_key_hex").unwrap_or("");
    let sig_hex = get_str(&obj, "ed25519_sig_hex").unwrap_or("");
    let sig_ok = match (
        decode_hex_fixed::<32>(pub_hex),
        decode_hex_fixed::<64>(sig_hex),
        policy_epoch,
        issued_at,
        expires_at,
    ) {
        (Some(pk), Some(sig), Some(ep), Some(iss), Some(exp)) if validate_verifying_key(&pk) => {
            let msg = canonical_policy_signing_message_v2(
                domain_tag,
                ep,
                policy_sha256,
                transition_type,
                parent_epoch,
                iss,
                exp,
            );
            verify_strict(&pk, msg.as_bytes(), &sig)
        }
        _ => false,
    };
    if !sig_ok {
        reasons.push("ED25519_SIGNATURE_INVALID".to_string());
    }

    let policy_bound =
        peer_ok && integrity_ok && domain_ok && window_ok && freshness_ok && epoch_match_ok && sig_ok;

    // 5. WORKLOAD_START_AUTHORIZED
    let bounded_human_authorization =
        get_bool(&obj, "bounded_human_authorization").unwrap_or(false);
    if !bounded_human_authorization {
        reasons.push("MISSING_BOUNDED_HUMAN_AUTHORIZATION".to_string());
    }

    let workload_start_authorized = zone_boundary_ok
        && control_ready
        && telemetry_ready
        && enforcement_ready
        && policy_bound
        && bounded_human_authorization;

    ReadinessEvaluation {
        control_ready,
        telemetry_ready,
        enforcement_ready,
        policy_bound,
        workload_start_authorized,
        denial_reasons: reasons,
    }
}
