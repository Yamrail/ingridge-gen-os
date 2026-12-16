//! Strict in-crate JSON parser: rejects duplicate keys, depth bombs, oversized input,
//! lone surrogates, raw control characters in strings, trailing garbage and non-finite numbers.

use std::collections::BTreeMap;

pub const MAX_INPUT_BYTES: usize = 1 << 20;
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    TooLarge,
    TooDeep,
    DuplicateKey,
    Syntax,
    NonFinite,
    NotSingleLine,
    IntOutOfRange,
    FloatUnderflow,
}

impl JsonError {
    pub const fn code(self) -> &'static str {
        match self {
            JsonError::TooLarge => "JSON_TOO_LARGE",
            JsonError::TooDeep => "JSON_TOO_DEEP",
            JsonError::DuplicateKey => "JSON_DUPLICATE_KEY",
            JsonError::Syntax => "JSON_SYNTAX",
            JsonError::NonFinite => "FAIL_CLOSED_NON_FINITE",
            JsonError::NotSingleLine => "JSON_NOT_SINGLE_LINE",
            JsonError::IntOutOfRange => "JSON_INT_OUT_OF_RANGE",
            JsonError::FloatUnderflow => "JSON_FLOAT_UNDERFLOW",
        }
    }
}

struct P<'a> {
    b: &'a [u8],
    i: usize,
}

/// Parse one single-line JSON document (an optional trailing newline is tolerated).
pub fn parse(text: &str) -> Result<Json, JsonError> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(JsonError::TooLarge);
    }
    let body = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if body.contains('\n') || body.contains('\r') {
        return Err(JsonError::NotSingleLine);
    }
    let mut p = P {
        b: body.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        return Err(JsonError::Syntax);
    }
    Ok(v)
}

impl P<'_> {
    fn ws(&mut self) {
        while matches!(self.b.get(self.i), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), JsonError> {
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            Ok(())
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn lit(&mut self, word: &str, v: Json) -> Result<Json, JsonError> {
        let w = word.as_bytes();
        if self.b.get(self.i..self.i + w.len()) == Some(w) {
            self.i += w.len();
            Ok(v)
        } else {
            Err(JsonError::Syntax)
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, JsonError> {
        if depth > MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        match self.b.get(self.i) {
            Some(b'n') => self.lit("null", Json::Null),
            Some(b't') => self.lit("true", Json::Bool(true)),
            Some(b'f') => self.lit("false", Json::Bool(false)),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(JsonError::Syntax),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.eat(b'[')?;
        let mut out = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Json::Arr(out));
        }
        loop {
            self.ws();
            out.push(self.value(depth + 1)?);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(out));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, JsonError> {
        self.eat(b'{')?;
        let mut out = BTreeMap::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Json::Obj(out));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            self.eat(b':')?;
            self.ws();
            let v = self.value(depth + 1)?;
            if out.insert(k, v).is_some() {
                return Err(JsonError::DuplicateKey);
            }
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(out));
                }
                _ => return Err(JsonError::Syntax),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, JsonError> {
        let s = self
            .b
            .get(self.i..self.i + 4)
            .ok_or(JsonError::Syntax)?;
        let mut v: u32 = 0;
        for &c in s {
            let d = char::from(c).to_digit(16).ok_or(JsonError::Syntax)?;
            v = v * 16 + d;
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.eat(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or(JsonError::Syntax)?;
            self.i += 1;
            match c {
                b'"' => break,
                0..=0x1f => return Err(JsonError::Syntax),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or(JsonError::Syntax)?;
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                self.eat(b'\\')?;
                                self.eat(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(JsonError::Syntax);
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(JsonError::Syntax);
                            } else {
                                hi
                            };
                            if cp < 0x20 && !matches!(cp, 9 | 10 | 13) {
                                return Err(JsonError::Syntax);
                            }
                            char::from_u32(cp).ok_or(JsonError::Syntax)?
                        }
                        _ => return Err(JsonError::Syntax),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                _ => out.push(c),
            }
        }
        String::from_utf8(out).map_err(|_| JsonError::Syntax)
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.b.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    fn number(&mut self) -> Result<Json, JsonError> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        match self.b.get(self.i) {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(JsonError::Syntax),
        }
        if self.b.get(self.i) == Some(&b'.') {
            self.i += 1;
            if self.digits() == 0 {
                return Err(JsonError::Syntax);
            }
        }
        if matches!(self.b.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                return Err(JsonError::Syntax);
            }
        }
        let s = std::str::from_utf8(self.b.get(start..self.i).ok_or(JsonError::Syntax)?)
            .map_err(|_| JsonError::Syntax)?;
        if !s.contains(['.', 'e', 'E']) && s != "-0" {
            // pure integer token: exact i64, never routed through f64
            return s.parse::<i64>().map(Json::Int).map_err(|_| JsonError::IntOutOfRange);
        }
        let v: f64 = s.parse().map_err(|_| JsonError::Syntax)?;
        if !v.is_finite() {
            return Err(JsonError::NonFinite);
        }
        let mantissa = s.split(['e', 'E']).next().unwrap_or("");
        if v == 0.0 && mantissa.bytes().any(|b| matches!(b, b'1'..=b'9')) {
            return Err(JsonError::FloatUnderflow);
        }
        Ok(Json::Float(v))
    }
}

impl Json {
    pub fn get(&self, k: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(k),
            _ => None,
        }
    }
}
