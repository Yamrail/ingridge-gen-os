//! MCAF v0.2 s3.9 sign-off verifier: CASE_DECISION, TWO_PERSON and SOLO_TWO_STEP. HMAC-SHA256, host-held keys, host clock only.
//! Every MAC part is length-prefixed; every binding is validated before any MAC is computed; approver ids are ASCII-folded.

use crate::sha256::{ct_eq, hex, hmac_sha256, sha256_hex};
use crate::value::Value;
use std::collections::{BTreeMap, HashMap, HashSet};

const MAX_FIELD: usize = 256;
pub const DEFAULT_TEST_HOST_SECRET: &[u8] = b"host-nonce-secret-0123456789abcdef";

fn is_bad_char(c: char) -> bool {
    let n = u32::from(c);
    n <= 0x1f || n == 0x7f || c == '|'
}

fn lp(parts: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(p.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(p.as_bytes());
    }
    out
}

fn mac(key: &[u8], parts: &[String]) -> String {
    hex(&hmac_sha256(key, &lp(parts)))
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text_ok(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    let n = s.chars().count();
    if n == 0 || n > MAX_FIELD || s.chars().any(is_bad_char) {
        None
    } else {
        Some(s)
    }
}

fn seq_ok(v: &Value) -> Option<u64> {
    let i = v.as_int()?;
    if (0..=1_000_000_000_000).contains(&i) {
        u64::try_from(i).ok()
    } else {
        None
    }
}

fn hex64_ok(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    if is_lower_hex(s, 64) {
        Some(s)
    } else {
        None
    }
}

/// ASCII approver id: padding spaces stripped, case folded; non-ASCII or control characters are invalid.
fn approver(v: &Value) -> Option<String> {
    let s = v.as_str()?;
    if !s.is_ascii() || s.chars().any(is_bad_char) {
        return None;
    }
    let n = s.trim_matches(' ').to_ascii_lowercase();
    if n.is_empty() || n.len() > 64 {
        None
    } else {
        Some(n)
    }
}

/// Mint a token. Minting is permissive on purpose; verification is where smuggled characters are refused. `None` if the key id is unknown.
pub fn mint(keys: &BTreeMap<String, Vec<u8>>, key_id: &str, scope: &str, issued: i64, expires: i64, bound: &[String]) -> Option<String> {
    let key = keys.get(key_id)?;
    let mut parts = vec!["YRTOK-V2".to_string(), scope.to_string(), key_id.to_string(), issued.to_string(), expires.to_string()];
    parts.extend(bound.iter().cloned());
    Some(format!("{key_id}|{scope}|{issued}|{expires}|{}", mac(key, &parts)))
}

/// Exposed for tests of the preimage encoding.
pub fn mac_hex(key: &[u8], parts: &[String]) -> String {
    mac(key, parts)
}

struct ParsedToken<'a> {
    key_id: &'a str,
    scope: &'a str,
    issued: i64,
    expires: i64,
    mac: &'a str,
}

fn parse_token(t: &str) -> Option<ParsedToken<'_>> {
    let parts: Vec<&str> = t.split('|').collect();
    if parts.len() != 5 {
        return None;
    }
    let key_id = parts[0];
    let key_ok = !key_id.is_empty() && key_id.len() <= 32 && key_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !key_ok || !matches!(parts[1], "CASE_DECISION" | "IRREVERSIBLE_OPERATION") {
        return None;
    }
    let num = |s: &str| -> Option<i64> {
        if (1..=12).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<i64>().ok()
        } else {
            None
        }
    };
    if !is_lower_hex(parts[4], 64) {
        return None;
    }
    Some(ParsedToken { key_id, scope: parts[1], issued: num(parts[2])?, expires: num(parts[3])?, mac: parts[4] })
}

/// Proof that a Verifier accepted a sign-off bound to (task, seq, to_sha256). Only this module can build one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    scope: String,
    mode: String,
    task: String,
    seq: u64,
    to_sha256: String,
}

impl Approval {
    fn issue(scope: &str, mode: &str, task: &str, seq: u64, to: &str) -> Approval {
        Approval { scope: scope.to_string(), mode: mode.to_string(), task: task.to_string(), seq, to_sha256: to.to_string() }
    }
    pub fn scope(&self) -> &str {
        &self.scope
    }
    pub fn mode(&self) -> &str {
        &self.mode
    }
    pub fn task(&self) -> &str {
        &self.task
    }
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn to_sha256(&self) -> &str {
        &self.to_sha256
    }
    pub fn binds(&self, task: &Value, seq: &Value, to_sha256: &Value) -> bool {
        task.as_str() == Some(self.task.as_str()) && seq.as_int() == Some(i128::from(self.seq)) && to_sha256.as_str() == Some(self.to_sha256.as_str())
    }
}

struct Step1 {
    key_id: String,
    t: i64,
    digest: String,
    nonce: String,
}

struct Fields {
    key_id: String,
    mac: String,
}

pub struct Verifier {
    keys: BTreeMap<String, Vec<u8>>,
    now: Box<dyn Fn() -> i64>,
    min_delay: i64,
    nsecret: Vec<u8>,
    used: HashSet<String>,
    step1: HashMap<(String, u64, String), Step1>,
}

pub type Verdict = (&'static str, &'static str);

impl Verifier {
    /// `Err` if any key is shorter than 16 bytes.
    pub fn new(keys: BTreeMap<String, Vec<u8>>, now: Box<dyn Fn() -> i64>, min_delay_s: i64, host_secret: &[u8]) -> Result<Verifier, &'static str> {
        if keys.values().any(|k| k.len() < 16) {
            return Err("key too short");
        }
        Ok(Verifier { keys, now, min_delay: min_delay_s, nsecret: host_secret.to_vec(), used: HashSet::new(), step1: HashMap::new() })
    }

    fn check(&self, token: &Value, want_scope: &str, bound: &[String]) -> Result<Fields, &'static str> {
        let t = token.as_str().ok_or("TOKEN_MALFORMED")?;
        let p = parse_token(t).ok_or("TOKEN_MALFORMED")?;
        if p.scope != want_scope {
            return Err("SCOPE_MISMATCH");
        }
        let key = self.keys.get(p.key_id).ok_or("UNKNOWN_KEY_ID")?;
        let mut parts = vec!["YRTOK-V2".to_string(), p.scope.to_string(), p.key_id.to_string(), p.issued.to_string(), p.expires.to_string()];
        parts.extend(bound.iter().cloned());
        if !ct_eq(mac(key, &parts).as_bytes(), p.mac.as_bytes()) {
            return Err("MAC_MISMATCH");
        }
        let now = (self.now)();
        if p.issued > now {
            return Err("TOKEN_FROM_FUTURE");
        }
        if p.expires <= now || p.expires <= p.issued {
            return Err("TOKEN_EXPIRED");
        }
        if self.used.contains(p.mac) {
            return Err("TOKEN_REPLAY");
        }
        Ok(Fields { key_id: p.key_id.to_string(), mac: p.mac.to_string() })
    }

    pub fn case_decision(&mut self, token: &Value, task: &Value, seq: &Value, to_sha256: &Value) -> Verdict {
        let (t, s, h) = match (text_ok(task), seq_ok(seq), hex64_ok(to_sha256)) {
            (Some(t), Some(s), Some(h)) => (t, s, h),
            _ => return ("HOLD", "BINDING_INVALID"),
        };
        match self.check(token, "CASE_DECISION", &[t.to_string(), s.to_string(), h.to_string()]) {
            Ok(f) => {
                self.used.insert(f.mac);
                ("APPROVED", "OK")
            }
            Err(why) => ("HOLD", why),
        }
    }

    pub fn approve_case(&mut self, token: &Value, task: &Value, seq: &Value, to_sha256: &Value) -> Option<Approval> {
        if self.case_decision(token, task, seq, to_sha256).0 != "APPROVED" {
            return None;
        }
        Some(Approval::issue("CASE_DECISION", "CASE_DECISION", task.as_str()?, seq_ok(seq)?, to_sha256.as_str()?))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn two_person(&mut self, tok_a: &Value, approver_a: &Value, tok_b: &Value, approver_b: &Value, task: &Value, seq: &Value, diff: &Value) -> Verdict {
        let (t, s, d) = match (text_ok(task), seq_ok(seq), hex64_ok(diff)) {
            (Some(t), Some(s), Some(d)) => (t, s, d),
            _ => return ("HOLD", "BINDING_INVALID"),
        };
        let (na, nb) = match (approver(approver_a), approver(approver_b)) {
            (Some(a), Some(b)) => (a, b),
            _ => return ("HOLD", "APPROVER_INVALID"),
        };
        if na == nb {
            return ("HOLD", "TWO_PERSON_NOT_DISTINCT");
        }
        let bound = [t.to_string(), s.to_string(), d.to_string()];
        let a = self.check(tok_a, "IRREVERSIBLE_OPERATION", &bound);
        let b = self.check(tok_b, "IRREVERSIBLE_OPERATION", &bound);
        let (fa, fb) = match (a, b) {
            (Ok(fa), Ok(fb)) => (fa, fb),
            (Err(wa), _) => return ("HOLD", wa),
            (_, Err(wb)) => return ("HOLD", wb),
        };
        if fa.key_id == fb.key_id || fa.mac == fb.mac {
            return ("HOLD", "TWO_PERSON_NOT_DISTINCT");
        }
        self.used.insert(fa.mac);
        self.used.insert(fb.mac);
        ("APPROVED", "OK")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn approve_two_person(&mut self, tok_a: &Value, approver_a: &Value, tok_b: &Value, approver_b: &Value, task: &Value, seq: &Value, diff: &Value) -> Option<Approval> {
        if self.two_person(tok_a, approver_a, tok_b, approver_b, task, seq, diff).0 != "APPROVED" {
            return None;
        }
        Some(Approval::issue("IRREVERSIBLE_OPERATION", "TWO_PERSON", task.as_str()?, seq_ok(seq)?, diff.as_str()?))
    }

    /// -> (verdict, reason, nonce). The nonce is revealed only after a valid step 1.
    pub fn solo_step1(&mut self, token: &Value, task: &Value, seq: &Value, diff: &Value, cost_summary: &Value) -> (&'static str, &'static str, Option<String>) {
        let (t, s, d, cs) = match (text_ok(task), seq_ok(seq), hex64_ok(diff), text_ok(cost_summary)) {
            (Some(t), Some(s), Some(d), Some(cs)) => (t, s, d, cs),
            _ => return ("HOLD", "BINDING_INVALID", None),
        };
        let f = match self.check(token, "IRREVERSIBLE_OPERATION", &[t.to_string(), s.to_string(), d.to_string(), cs.to_string()]) {
            Ok(f) => f,
            Err(why) => return ("HOLD", why, None),
        };
        self.used.insert(f.mac);
        let digest = match token.as_str() {
            Some(tok) => sha256_hex(tok.as_bytes()),
            None => return ("HOLD", "TOKEN_MALFORMED", None),
        };
        let nonce_full = hex(&hmac_sha256(&self.nsecret, &lp(&["NONCE".to_string(), t.to_string(), s.to_string(), d.to_string(), digest.clone()])));
        let nonce = nonce_full[..16].to_string();
        let now = (self.now)();
        self.step1.insert((t.to_string(), s, d.to_string()), Step1 { key_id: f.key_id, t: now, digest, nonce: nonce.clone() });
        ("STEP1_OK", "OK", Some(nonce))
    }

    pub fn solo_step2(&mut self, token: &Value, task: &Value, seq: &Value, diff: &Value, nonce_used: &Value) -> Verdict {
        let nonce_ok = nonce_used.as_str().filter(|n| is_lower_hex(n, 16));
        let (t, s, d, n) = match (text_ok(task), seq_ok(seq), hex64_ok(diff), nonce_ok) {
            (Some(t), Some(s), Some(d), Some(n)) => (t, s, d, n),
            _ => return ("HOLD", "BINDING_INVALID"),
        };
        let (s1_key, s1_digest, s1_nonce, s1_t) = match self.step1.get(&(t.to_string(), s, d.to_string())) {
            Some(x) => (x.key_id.clone(), x.digest.clone(), x.nonce.clone(), x.t),
            None => return ("HOLD", "SOLO_TWO_STEP_DENIED"),
        };
        if token.as_str().and_then(parse_token).map(|p| p.key_id == s1_key).unwrap_or(false) {
            return ("HOLD", "SOLO_KEY_REUSE");
        }
        let f = match self.check(token, "IRREVERSIBLE_OPERATION", &[t.to_string(), s.to_string(), d.to_string(), s1_digest, n.to_string()]) {
            Ok(f) => f,
            Err("TOKEN_REPLAY") => return ("HOLD", "TOKEN_REPLAY"),
            Err(_) => return ("HOLD", "SOLO_TWO_STEP_DENIED"),
        };
        if f.key_id == s1_key {
            return ("HOLD", "SOLO_KEY_REUSE");
        }
        if !ct_eq(n.as_bytes(), s1_nonce.as_bytes()) {
            return ("HOLD", "SOLO_TWO_STEP_DENIED");
        }
        if (self.now)().checked_sub(s1_t).map(|e| e < self.min_delay).unwrap_or(true) {
            return ("HOLD", "HOLD_SOLO_TOO_EARLY"); // not consumed: the token stays usable after the delay
        }
        self.used.insert(f.mac);
        ("APPROVED", "OK")
    }

    pub fn approve_solo(&mut self, token: &Value, task: &Value, seq: &Value, diff: &Value, nonce_used: &Value) -> Option<Approval> {
        if self.solo_step2(token, task, seq, diff, nonce_used).0 != "APPROVED" {
            return None;
        }
        Some(Approval::issue("IRREVERSIBLE_OPERATION", "SOLO_TWO_STEP", task.as_str()?, seq_ok(seq)?, diff.as_str()?))
    }
}
