//! MCAF v0.2 s3.5 error_fingerprint (F1..F14). Hand-written scanners that match the reference patterns exactly in ASCII mode:
//! `\b`, `\d`, `\s` and case folding are ASCII-only, so no regex engine (and no dependency) is needed.

use crate::sha256::sha256_hex;

type Chars<'a> = &'a [char];

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}')
}
fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}
fn is_slash(c: char) -> bool {
    c == '\\' || c == '/'
}
/// `[^\s"'<>|:]`
fn in_c(c: char) -> bool {
    !is_space(c) && !matches!(c, '"' | '\'' | '<' | '>' | '|' | ':')
}
fn at(s: Chars, i: usize) -> Option<char> {
    s.get(i).copied()
}
fn digit_at(s: Chars, i: usize) -> bool {
    at(s, i).map(|c| c.is_ascii_digit()).unwrap_or(false)
}
fn boundary_before(s: Chars, i: usize) -> bool {
    i == 0 || !is_word(s[i - 1])
}
fn boundary_after(s: Chars, i: usize) -> bool {
    at(s, i).map(|c| !is_word(c)).unwrap_or(true)
}
fn run(s: Chars, mut i: usize, pred: impl Fn(char) -> bool) -> usize {
    while at(s, i).map(&pred).unwrap_or(false) {
        i += 1;
    }
    i
}
fn lit_ci(s: Chars, i: usize, word: &str) -> bool {
    word.chars().enumerate().all(|(k, w)| at(s, i + k).map(|c| c.to_ascii_lowercase() == w).unwrap_or(false))
}

/// Replace every leftmost, non-overlapping match. `f(s, i)` returns `(end, replacement)`; matches are never empty.
fn replace_all(s: Chars, f: impl Fn(Chars, usize) -> Option<(usize, String)>) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match f(s, i) {
            Some((end, rep)) if end > i => {
                out.extend(rep.chars());
                i = end;
            }
            _ => {
                out.push(s[i]);
                i += 1;
            }
        }
    }
    out
}

/// F2: `\x1b\[[0-9;?]*[ -/]*[@-~]`
fn ansi(s: Chars, i: usize) -> Option<(usize, String)> {
    if at(s, i) != Some('\u{1b}') || at(s, i + 1) != Some('[') {
        return None;
    }
    let j = run(s, i + 2, |c| c.is_ascii_digit() || c == ';' || c == '?');
    let j = run(s, j, |c| (' '..='/').contains(&c));
    match at(s, j) {
        Some(c) if ('@'..='~').contains(&c) => Some((j + 1, String::new())),
        _ => None,
    }
}

/// F3: temp root + one run dir: `(?:[A-Za-z]:[\\/]|/)(?:[^\s"'<>|:]*[\\/])?(?:Temp|TEMP|tmp)[\\/][^\s"'<>|:\\/]+`
fn tmp(s: Chars, i: usize) -> Option<(usize, String)> {
    let j = if at(s, i).map(|c| c.is_ascii_alphabetic()).unwrap_or(false) && at(s, i + 1) == Some(':') && at(s, i + 2).map(is_slash).unwrap_or(false) {
        i + 3
    } else if at(s, i) == Some('/') {
        i + 1
    } else {
        return None;
    };
    let run_end = run(s, j, in_c);
    let mut k = run_end;
    loop {
        if k == j || (k > j && is_slash(s[k - 1])) {
            for name in ["Temp", "TEMP", "tmp"] {
                let n = name.chars().count();
                if name.chars().enumerate().all(|(m, w)| at(s, k + m) == Some(w)) && at(s, k + n).map(is_slash).unwrap_or(false) {
                    let e = run(s, k + n + 1, |c| in_c(c) && !is_slash(c));
                    if e > k + n + 1 {
                        return Some((e, "<TMPDIR>".to_string()));
                    }
                }
            }
        }
        if k == j {
            return None;
        }
        k -= 1;
    }
}

/// F4: absolute paths -> `<ABS>/` + last two segments.
fn abs(s: Chars, i: usize) -> Option<(usize, String)> {
    let c = at(s, i)?;
    let end = if c.is_ascii_alphabetic() && (i == 0 || !s[i - 1].is_ascii_alphanumeric()) && at(s, i + 1) == Some(':') && at(s, i + 2).map(is_slash).unwrap_or(false) {
        Some(run(s, i + 3, in_c))
    } else {
        None
    };
    let end = match end {
        Some(e) => e,
        None => {
            if c != '/' || (i > 0 && (s[i - 1].is_ascii_alphanumeric() || matches!(s[i - 1], '_' | '.' | '<' | '>' | '-'))) {
                return None;
            }
            let in_d = |ch: char| in_c(ch) && ch != '/';
            let mut j = i + 1;
            let mut continued = false;
            loop {
                let k = run(s, j, in_d);
                if k == j {
                    return None;
                }
                if at(s, k) == Some('/') && at(s, k + 1).map(in_d).unwrap_or(false) {
                    continued = true;
                    j = k + 1;
                } else {
                    if !continued {
                        return None;
                    }
                    break k;
                }
            }
        }
    };
    let text: String = s[i..end].iter().collect();
    let segs: Vec<&str> = text
        .split(['\\', '/'])
        .filter(|x| !x.is_empty())
        .filter(|x| !(x.len() == 2 && x.as_bytes()[0].is_ascii_alphabetic() && x.as_bytes()[1] == b':'))
        .collect();
    let tail = if segs.len() > 2 { &segs[segs.len() - 2..] } else { &segs[..] };
    Some((end, format!("<ABS>/{}", tail.join("/"))))
}

/// F6: `(\.[A-Za-z][A-Za-z0-9]*):\d+(?::\d+)?` -> `\1:<L>`
fn loc(s: Chars, i: usize) -> Option<(usize, String)> {
    if at(s, i) != Some('.') || !at(s, i + 1).map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
        return None;
    }
    let j = run(s, i + 2, |c| c.is_ascii_alphanumeric());
    if at(s, j) != Some(':') || !digit_at(s, j + 1) {
        return None;
    }
    let mut k = run(s, j + 1, |c| c.is_ascii_digit());
    if at(s, k) == Some(':') && digit_at(s, k + 1) {
        k = run(s, k + 1, |c| c.is_ascii_digit());
    }
    let ext: String = s[i..j].iter().collect();
    Some((k, format!("{ext}:<L>")))
}

/// `\bWORD\s+\d+` (case-insensitive), with an optional alternative suffix for `col(?:umn)?`.
fn word_num(s: Chars, i: usize, prefixes: &[&str], rep: &str) -> Option<(usize, String)> {
    if !boundary_before(s, i) {
        return None;
    }
    for p in prefixes {
        if lit_ci(s, i, p) {
            let j = i + p.chars().count();
            let k = run(s, j, is_space);
            if k > j && digit_at(s, k) {
                return Some((run(s, k, |c| c.is_ascii_digit()), rep.to_string()));
            }
        }
    }
    None
}

fn line_rule(s: Chars, i: usize) -> Option<(usize, String)> {
    word_num(s, i, &["line"], "line <L>")
}
fn col_rule(s: Chars, i: usize) -> Option<(usize, String)> {
    word_num(s, i, &["column", "col"], "col <C>")
}

fn digits_n(s: Chars, i: usize, n: usize) -> bool {
    (0..n).all(|k| digit_at(s, i + k))
}

/// F7: ISO timestamp.
fn iso(s: Chars, i: usize) -> Option<(usize, String)> {
    if !(digits_n(s, i, 4) && at(s, i + 4) == Some('-') && digits_n(s, i + 5, 2) && at(s, i + 7) == Some('-') && digits_n(s, i + 8, 2)) {
        return None;
    }
    if !matches!(at(s, i + 10), Some('T') | Some(' ')) || !(digits_n(s, i + 11, 2) && at(s, i + 13) == Some(':') && digits_n(s, i + 14, 2) && at(s, i + 16) == Some(':') && digits_n(s, i + 17, 2)) {
        return None;
    }
    let mut k = i + 19;
    if at(s, k) == Some('.') && digit_at(s, k + 1) {
        k = run(s, k + 1, |c| c.is_ascii_digit());
    }
    if at(s, k) == Some('Z') {
        k += 1;
    } else if matches!(at(s, k), Some('+') | Some('-')) && digits_n(s, k + 1, 2) {
        if at(s, k + 3) == Some(':') && digits_n(s, k + 4, 2) {
            k += 6;
        } else if digits_n(s, k + 3, 2) {
            k += 5;
        }
    }
    Some((k, "<TS>".to_string()))
}

/// `\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`
fn time(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) || !(digits_n(s, i, 2) && at(s, i + 2) == Some(':') && digits_n(s, i + 3, 2) && at(s, i + 5) == Some(':') && digits_n(s, i + 6, 2)) {
        return None;
    }
    let k = i + 8;
    if at(s, k) == Some('.') && digit_at(s, k + 1) {
        let e = run(s, k + 1, |c| c.is_ascii_digit());
        if boundary_after(s, e) {
            return Some((e, "<TIME>".to_string()));
        }
    }
    if boundary_after(s, k) {
        return Some((k, "<TIME>".to_string()));
    }
    None
}

fn uuid(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) {
        return None;
    }
    let mut k = i;
    for (n, group) in [8usize, 4, 4, 4, 12].iter().enumerate() {
        if n > 0 {
            if at(s, k) != Some('-') {
                return None;
            }
            k += 1;
        }
        if !(0..*group).all(|m| at(s, k + m).map(is_hex).unwrap_or(false)) {
            return None;
        }
        k += group;
    }
    if boundary_after(s, k) {
        Some((k, "<UUID>".to_string()))
    } else {
        None
    }
}

/// `\b(?:1\d{9}|1\d{12}|\d{15,19})\b`: a whole word that is all digits of an epoch-like length.
fn epoch(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) || !digit_at(s, i) {
        return None;
    }
    let e = run(s, i, is_word);
    let n = e - i;
    if !s[i..e].iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let starts1 = s[i] == '1';
    if (starts1 && (n == 10 || n == 13)) || (15..=19).contains(&n) {
        Some((e, "<EPOCH>".to_string()))
    } else {
        None
    }
}

const UNITS: [&str; 8] = ["ms", "us", "\u{b5}s", "ns", "s", "sec", "secs", "seconds"];

/// `\b\d+(?:\.\d+)?\s?(?:ms|us|µs|ns|s|sec|secs|seconds)\b`
fn dur(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) || !digit_at(s, i) {
        return None;
    }
    let k = run(s, i, |c| c.is_ascii_digit());
    let mut starts = Vec::new();
    if at(s, k) == Some('.') && digit_at(s, k + 1) {
        starts.push(run(s, k + 1, |c| c.is_ascii_digit()));
    }
    starts.push(k);
    for m in starts {
        let mut spaces = Vec::new();
        if at(s, m).map(is_space).unwrap_or(false) {
            spaces.push(m + 1);
        }
        spaces.push(m);
        for p in spaces {
            for u in UNITS {
                let n = u.chars().count();
                if u.chars().enumerate().all(|(q, w)| at(s, p + q) == Some(w)) && boundary_after(s, p + n) {
                    return Some((p + n, "<DUR>".to_string()));
                }
            }
        }
    }
    None
}

/// F11: `0x[0-9a-fA-F]+`
fn addr(s: Chars, i: usize) -> Option<(usize, String)> {
    if at(s, i) == Some('0') && at(s, i + 1) == Some('x') && at(s, i + 2).map(is_hex).unwrap_or(false) {
        Some((run(s, i + 2, is_hex), "<ADDR>".to_string()))
    } else {
        None
    }
}

/// `\b[0-9a-fA-F]{12,}\b`
fn hexrun(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) || !at(s, i).map(is_hex).unwrap_or(false) {
        return None;
    }
    let e = run(s, i, is_hex);
    if e - i >= 12 && boundary_after(s, e) {
        Some((e, "<HEX>".to_string()))
    } else {
        None
    }
}

/// `\bpid=\d+` -> `pid=<PID>`
fn pid(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) || !"pid=".chars().enumerate().all(|(k, w)| at(s, i + k) == Some(w)) || !digit_at(s, i + 4) {
        return None;
    }
    Some((run(s, i + 4, |c| c.is_ascii_digit()), "pid=<PID>".to_string()))
}

/// `\battempt\s+\d+/\d+` (case-insensitive) -> `attempt <N>/<M>`
fn attempt(s: Chars, i: usize) -> Option<(usize, String)> {
    if !boundary_before(s, i) || !lit_ci(s, i, "attempt") {
        return None;
    }
    let j = i + 7;
    let k = run(s, j, is_space);
    if k == j || !digit_at(s, k) {
        return None;
    }
    let m = run(s, k, |c| c.is_ascii_digit());
    if at(s, m) != Some('/') || !digit_at(s, m + 1) {
        return None;
    }
    Some((run(s, m + 1, |c| c.is_ascii_digit()), "attempt <N>/<M>".to_string()))
}

/// F1..F14.
pub fn normalize(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body).replace("\r\n", "\n").replace('\r', "\n");
    let mut s: Vec<char> = text.chars().collect();
    s = replace_all(&s, ansi);
    s = replace_all(&s, tmp);
    s = replace_all(&s, abs);
    s = s.into_iter().map(|c| if c == '\\' { '/' } else { c }).collect();
    s = replace_all(&s, loc);
    s = replace_all(&s, line_rule);
    s = replace_all(&s, col_rule);
    s = replace_all(&s, iso);
    s = replace_all(&s, time);
    s = replace_all(&s, uuid);
    s = replace_all(&s, epoch);
    s = replace_all(&s, dur);
    s = replace_all(&s, addr);
    s = replace_all(&s, hexrun);
    s = replace_all(&s, pid);
    s = replace_all(&s, attempt);
    let joined: String = s.into_iter().collect();
    let mut lines: Vec<String> = Vec::new();
    for ln in joined.split('\n') {
        let mut collapsed = String::new();
        let mut prev_blank = false;
        for c in ln.chars() {
            if c == ' ' || c == '\t' {
                if !prev_blank {
                    collapsed.push(' ');
                }
                prev_blank = true;
            } else {
                collapsed.push(c);
                prev_blank = false;
            }
        }
        let t = collapsed.trim();
        if !t.is_empty() {
            lines.push(t.to_string());
        }
    }
    lines.truncate(12);
    lines.join("\n")
}

/// SHA-256 of "FP1\n" + reason_code + "\n" + (rule_id or "NONE") + "\n" + normalized body.
pub fn fingerprint(reason_code: &str, rule_id: Option<&str>, body: &[u8]) -> String {
    let rule = match rule_id {
        Some(r) if !r.is_empty() => r,
        _ => "NONE",
    };
    sha256_hex(format!("FP1\n{reason_code}\n{rule}\n{}", normalize(body)).as_bytes())
}
