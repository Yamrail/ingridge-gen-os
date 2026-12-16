//! MCAF v0.2 s3.7 GENKA: deterministic integer cost gate. u64 fields, u128 intermediates, every operation checked.
//! Inputs arrive as untyped `Value`s (they come from host config and provider responses); wrong types fail closed.

use crate::sha256::sha256_hex;
use crate::value::Value;

pub const BUDGET: &str = "HOLD_GENKA_BUDGET_EXCEEDED";
pub const PROMO: &str = "HOLD_GENKA_PROMOTION_DENIED";
pub const UNPINNED: &str = "HOLD_GENKA_RATE_UNPINNED";
pub const ARITH: &str = "HOLD_GENKA_ARITHMETIC_ERROR";
pub const CONTEXT: &str = "HOLD_GENKA_CONTEXT_LIMIT";
pub const OVERRUN: &str = "HOLD_GENKA_SETTLEMENT_OVERRUN";

#[derive(Debug, PartialEq, Eq)]
pub struct GenkaArith;

/// A u64 as the spec means it: an integer (never a bool/float/string) in 0..=u64::MAX.
pub fn as_u64(v: &Value) -> Result<u64, GenkaArith> {
    match v {
        Value::Int(i) => u64::try_from(*i).map_err(|_| GenkaArith),
        _ => Err(GenkaArith),
    }
}

fn u64_of(x: u128) -> Result<u64, GenkaArith> {
    u64::try_from(x).map_err(|_| GenkaArith)
}

/// ceil_div(tokens * rate, 1_000_000) with a u128 intermediate; the u64 result must fit.
pub fn cost_micro_usd(tokens: &Value, rate_per_mtok: &Value) -> Result<u64, GenkaArith> {
    let t = u128::from(as_u64(tokens)?);
    let r = u128::from(as_u64(rate_per_mtok)?);
    let prod = t.checked_mul(r).ok_or(GenkaArith)?;
    let v = prod.checked_add(999_999).ok_or(GenkaArith)? / 1_000_000;
    u64_of(v)
}

pub fn table_sha256(per_model: &Value) -> String {
    sha256_hex(per_model.canonical().as_bytes())
}

pub struct Genka {
    per_model: Value,
    pinned: String,
    floor: Value,
}

pub struct WorstCase {
    pub ok: bool,
    pub code: Option<&'static str>,
    pub wc: Option<u64>,
}

impl Genka {
    pub fn new(per_model: Value, pinned_sha256: &str, safety_floor: Value) -> Genka {
        Genka { per_model, pinned: pinned_sha256.to_string(), floor: safety_floor }
    }

    fn fail(code: &'static str) -> WorstCase {
        WorstCase { ok: false, code: Some(code), wc: None }
    }

    fn worst_case_inner(&self, model_id: &str, prompt_bytes: &Value, max_tokens: &Value) -> Result<WorstCase, GenkaArith> {
        let m = match self.per_model.get(model_id) {
            Some(m) if table_sha256(&self.per_model) == self.pinned => m,
            _ => return Ok(Self::fail(UNPINNED)),
        };
        let pb = as_u64(prompt_bytes)?;
        let mt = as_u64(max_tokens)?;
        if pb < 1 {
            return Err(GenkaArith); // a zero-length request has no bound: fail closed
        }
        let field = |k: &str| -> Result<&Value, GenkaArith> { m.get(k).ok_or(GenkaArith) };
        let over_cap = mt > as_u64(field("max_tokens_cap")?)?;
        if over_cap || u128::from(pb) + u128::from(mt) > u128::from(as_u64(field("ctx_tokens")?)?) {
            return Ok(Self::fail(CONTEXT));
        }
        let a = cost_micro_usd(prompt_bytes, field("in_micro_usd_per_mtok")?)?;
        let b = cost_micro_usd(max_tokens, field("out_micro_usd_per_mtok")?)?;
        let wc = u64_of(u128::from(a) + u128::from(b))?;
        Ok(WorstCase { ok: true, code: None, wc: Some(wc) })
    }

    pub fn worst_case(&self, model_id: &str, prompt_bytes: &Value, max_tokens: &Value) -> WorstCase {
        self.worst_case_inner(model_id, prompt_bytes, max_tokens).unwrap_or_else(|_| Self::fail(ARITH))
    }

    pub fn precheck(&self, host: &Value, model_id: &str, prompt_bytes: &Value, max_tokens: &Value) -> WorstCase {
        let w = self.worst_case(model_id, prompt_bytes, max_tokens);
        let wc = match (w.ok, w.wc) {
            (true, Some(wc)) => wc,
            _ => return WorstCase { ok: false, code: w.code, wc: None },
        };
        let run = || -> Result<bool, GenkaArith> {
            let task_rem = as_u64(host.get("task_remaining").ok_or(GenkaArith)?)?;
            let fleet_rem = as_u64(host.get("fleet_remaining").ok_or(GenkaArith)?)?;
            let floor = as_u64(&self.floor)?;
            let need = u64_of(u128::from(wc) + u128::from(floor))?;
            Ok(task_rem >= wc && fleet_rem >= need)
        };
        match run() {
            Ok(true) => WorstCase { ok: true, code: None, wc: Some(wc) },
            Ok(false) => WorstCase { ok: false, code: Some(BUDGET), wc: Some(wc) },
            Err(_) => Self::fail(ARITH),
        }
    }

    /// -> (actual, flags). Missing/non-integer usage settles at the reserve (fail closed); usage above the reserve is an overrun.
    pub fn settle(&self, reserved: &Value, usage: &Value, model_id: &str) -> (Value, Vec<&'static str>) {
        let missing = || (reserved.clone(), vec!["usage_missing"]);
        if as_u64(reserved).is_err() {
            // FALS-03: a reserve that is not a u64 integer (string, null, list, float/NaN, bool, negative) fails closed
            let calc = || -> Result<u64, GenkaArith> {
                let m = self.per_model.get(model_id).ok_or(GenkaArith)?;
                let (p, q) = match (usage.get("prompt_tokens"), usage.get("completion_tokens")) {
                    (Some(p @ Value::Int(_)), Some(q @ Value::Int(_))) if matches!(usage, Value::Map(_)) => (p, q),
                    _ => return Err(GenkaArith),
                };
                let a = cost_micro_usd(p, m.get("in_micro_usd_per_mtok").ok_or(GenkaArith)?)?;
                let b = cost_micro_usd(q, m.get("out_micro_usd_per_mtok").ok_or(GenkaArith)?)?;
                u64_of(u128::from(a) + u128::from(b))
            };
            return match calc() {
                Ok(a) => (Value::Int(i128::from(a)), vec![ARITH]),
                Err(_) => (reserved.clone(), vec![ARITH, "usage_missing"]),
            };
        }
        let m = match self.per_model.get(model_id) {
            Some(m) => m,
            None => return missing(),
        };
        let prompt = usage.get("prompt_tokens");
        let completion = usage.get("completion_tokens");
        let (p, q) = match (prompt, completion) {
            (Some(p @ Value::Int(_)), Some(q @ Value::Int(_))) if matches!(usage, Value::Map(_)) => (p, q),
            _ => return match as_u64(reserved) {
                Ok(r) => (Value::Int(i128::from(r)), vec!["usage_missing"]),
                Err(_) => missing(),
            },
        };
        let calc = || -> Result<u64, GenkaArith> {
            let a = cost_micro_usd(p, m.get("in_micro_usd_per_mtok").ok_or(GenkaArith)?)?;
            let b = cost_micro_usd(q, m.get("out_micro_usd_per_mtok").ok_or(GenkaArith)?)?;
            u64_of(u128::from(a) + u128::from(b))
        };
        let actual = match calc() {
            Ok(a) => a,
            Err(_) => return missing(),
        };
        let mut flags = Vec::new();
        // reference semantics: a bool reserve compares as 0/1; any other non-integer reserve cannot be overrun-checked
        let reserve = match reserved {
            Value::Int(r) => Some(*r),
            Value::Bool(b) => Some(i128::from(*b)),
            _ => None,
        };
        let over_float = matches!(reserved, Value::Float(f) if (actual as f64) > *f);
        if over_float || reserve.map(|r| i128::from(actual) > r).unwrap_or(false) {
            flags.push(OVERRUN);
        }
        (Value::Int(i128::from(actual)), flags)
    }
}
