//! Strict YAML subset parser (block mappings + scalars only).
//!
//! Deliberately narrower than YAML 1.2: anything outside the subset —
//! anchors, tags, flow collections, block scalars, sequences, tabs,
//! duplicate keys, document markers — is a parse error, never a guess.
//! Fail-closed parsing is the point: a manifest the gate cannot read
//! exactly is a manifest the gate refuses.
//!
//! Accepted scalars: plain / single-quoted / double-quoted strings,
//! `true` / `false`, `null` / `~`, decimal integers, decimal floats.
//! CRLF and LF inputs parse identically; a leading BOM is stripped.

use crate::value::Value;

#[derive(Debug, Clone)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl ParseError {
    fn at(line: usize, message: impl Into<String>) -> Self {
        ParseError {
            line,
            message: message.into(),
        }
    }
}

struct Line {
    indent: usize,
    content: String,
    number: usize,
}

pub fn parse_yaml(text: &str) -> Result<Value, ParseError> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines: Vec<Line> = Vec::new();
    for (idx, raw) in text.split('\n').enumerate() {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let number = idx + 1;
        if raw.contains('\t') {
            return Err(ParseError::at(number, "tab character is not allowed"));
        }
        let stripped = strip_comment(raw);
        let content = stripped.trim_end();
        if content.trim().is_empty() {
            continue;
        }
        let indent = content.len() - content.trim_start_matches(' ').len();
        let body = content[indent..].to_string();
        if body == "---" || body == "..." {
            return Err(ParseError::at(number, "document markers are not allowed"));
        }
        lines.push(Line {
            indent,
            content: body,
            number,
        });
    }
    if lines.is_empty() {
        return Err(ParseError::at(1, "empty document"));
    }
    if lines[0].indent != 0 {
        return Err(ParseError::at(lines[0].number, "root mapping must start at column 0"));
    }
    let mut pos = 0usize;
    let value = parse_block(&lines, &mut pos, 0)?;
    if pos != lines.len() {
        return Err(ParseError::at(
            lines[pos].number,
            "unexpected trailing content / inconsistent indentation",
        ));
    }
    Ok(value)
}

/// Remove a trailing ` #comment` outside quotes.
fn strip_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => {
                if i == 0 || bytes[i - 1] != b'\\' {
                    in_double = !in_double;
                }
            }
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1] == b' ') => {
                return raw[..i].trim_end();
            }
            _ => {}
        }
        i += 1;
    }
    raw
}

fn parse_block(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Value, ParseError> {
    let mut entries: Vec<(String, Value)> = Vec::new();
    while *pos < lines.len() {
        let line = &lines[*pos];
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(ParseError::at(
                line.number,
                "inconsistent indentation (deeper than parent mapping)",
            ));
        }
        let (key, rest) = split_key(&line.content, line.number)?;
        if entries.iter().any(|(k, _)| *k == key) {
            return Err(ParseError::at(line.number, format!("duplicate key: {key}")));
        }
        *pos += 1;
        let value = if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > indent {
                parse_block(lines, pos, lines[*pos].indent)?
            } else {
                Value::Null
            }
        } else {
            parse_scalar(rest, line.number)?
        };
        entries.push((key, value));
    }
    Ok(Value::Map(entries))
}

fn split_key(content: &str, number: usize) -> Result<(String, &str), ParseError> {
    if content.starts_with("- ") || content == "-" {
        return Err(ParseError::at(number, "sequences are not allowed in this subset"));
    }
    let colon = content
        .find(':')
        .ok_or_else(|| ParseError::at(number, "expected 'key: value' mapping entry"))?;
    let key = &content[..colon];
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(ParseError::at(number, format!("invalid mapping key: {key:?}")));
    }
    let after = &content[colon + 1..];
    if after.is_empty() {
        return Ok((key.to_string(), ""));
    }
    if !after.starts_with(' ') {
        return Err(ParseError::at(
            number,
            "expected space after ':' in mapping entry",
        ));
    }
    Ok((key.to_string(), after.trim()))
}

fn parse_scalar(s: &str, number: usize) -> Result<Value, ParseError> {
    if let Some(inner) = s.strip_prefix('\'') {
        let inner = inner
            .strip_suffix('\'')
            .ok_or_else(|| ParseError::at(number, "unterminated single-quoted string"))?;
        return Ok(Value::Str(inner.replace("''", "'")));
    }
    if s.starts_with('"') {
        return parse_double_quoted(s, number).map(Value::Str);
    }
    match s {
        "true" => return Ok(Value::Bool(true)),
        "false" => return Ok(Value::Bool(false)),
        "null" | "~" | "Null" | "NULL" => return Ok(Value::Null),
        _ => {}
    }
    if let Some(v) = parse_integer(s) {
        return Ok(v);
    }
    if looks_like_number(s) {
        // Number-shaped but not a clean integer: must be a clean float.
        return match parse_float(s) {
            Some(f) => Ok(Value::Float(f)),
            None => Err(ParseError::at(number, format!("invalid number: {s:?}"))),
        };
    }
    if matches!(
        s.to_ascii_lowercase().as_str(),
        ".inf" | "-.inf" | "+.inf" | ".nan"
    ) || (s.starts_with('.') && s[1..].starts_with(|c: char| c.is_ascii_digit()))
    {
        return Err(ParseError::at(number, format!("invalid number: {s:?}")));
    }
    // Plain string: reject YAML indicators that would change meaning.
    let first = s.chars().next().unwrap_or(' ');
    if "!&*[]{},#|>@`%".contains(first) {
        return Err(ParseError::at(
            number,
            format!("unsupported YAML construct starting with {first:?}"),
        ));
    }
    if s.contains(": ") || s.ends_with(':') {
        return Err(ParseError::at(number, "plain scalar contains mapping syntax"));
    }
    Ok(Value::Str(s.to_string()))
}

fn parse_integer(s: &str) -> Option<Value> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None; // leading zeros are number-shaped garbage; handled by caller
    }
    if let Some(neg) = s.strip_prefix('-') {
        let mag: u64 = neg.parse().ok()?;
        if mag == (i64::MAX as u64) + 1 {
            return Some(Value::Int(i64::MIN));
        }
        i64::try_from(mag).ok().map(|v| Value::Int(-v))
    } else {
        s.parse::<u64>().ok().map(Value::UInt)
    }
}

fn looks_like_number(s: &str) -> bool {
    let body = s.strip_prefix('-').unwrap_or(s);
    body.chars().next().is_some_and(|c| c.is_ascii_digit())
        && body
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-' | b'_'))
}

fn parse_float(s: &str) -> Option<f64> {
    if s.contains('_') {
        return None;
    }
    // Require a '.' or exponent so plain integers never land here, and
    // reject things Rust accepts but YAML manifests should not carry.
    if !(s.contains('.') || s.contains('e') || s.contains('E')) {
        return None;
    }
    let f: f64 = s.parse().ok()?;
    if f.is_finite() {
        Some(f)
    } else {
        None
    }
}

fn parse_double_quoted(s: &str, number: usize) -> Result<String, ParseError> {
    let inner = s
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .ok_or_else(|| ParseError::at(number, "unterminated double-quoted string"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('0') => out.push('\0'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| ParseError::at(number, "invalid \\u escape"))?;
                out.push(
                    char::from_u32(code)
                        .ok_or_else(|| ParseError::at(number, "invalid \\u code point"))?,
                );
            }
            _ => return Err(ParseError::at(number, "unsupported escape in string")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_mapping() {
        let v = parse_yaml("a: 1\nb:\n  c: true\n  d: text\n").unwrap();
        assert_eq!(v.get("a"), Some(&Value::UInt(1)));
        assert_eq!(v.get("b").unwrap().get("c"), Some(&Value::Bool(true)));
        assert_eq!(
            v.get("b").unwrap().get("d"),
            Some(&Value::Str("text".into()))
        );
    }

    #[test]
    fn crlf_and_lf_parse_identically() {
        let lf = "a: 1\nb:\n  c: 0.0\n";
        let crlf = lf.replace('\n', "\r\n");
        assert_eq!(parse_yaml(lf).unwrap(), parse_yaml(&crlf).unwrap());
    }

    #[test]
    fn rejects_out_of_subset_constructs() {
        for bad in [
            "a: [1, 2]\n",
            "a: &anchor 1\n",
            "a:\n- item\n",
            "a: 1\na: 2\n",
            "a:\tb\n",
            "---\na: 1\n",
            "a: 0123\n",
            "a: .inf\n",
        ] {
            assert!(parse_yaml(bad).is_err(), "should reject: {bad:?}");
        }
    }
}
