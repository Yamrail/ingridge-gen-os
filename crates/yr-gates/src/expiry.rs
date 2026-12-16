//! Authority-expiry gate (SAFE-016). Injected clock; missing or unparsable expiry fails closed.

use crate::verdict::Verdict;

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> Option<i64> {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap(y) { 29 } else { 28 }),
        _ => None,
    }
}

fn num(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Strict `YYYY-MM-DDTHH:MM:SSZ` to Unix seconds. Anything else is `None`.
pub fn parse_utc_epoch(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20
        || b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
        || b.get(19) != Some(&b'Z')
    {
        return None;
    }
    let y = num(s.get(0..4)?)?;
    let mo = num(s.get(5..7)?)?;
    let d = num(s.get(8..10)?)?;
    let h = num(s.get(11..13)?)?;
    let mi = num(s.get(14..16)?)?;
    let sec = num(s.get(17..19)?)?;
    if y < 1970 || d < 1 || d > days_in_month(y, mo)? || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let mut days: i64 = 0;
    for yy in 1970..y {
        days = days.checked_add(if is_leap(yy) { 366 } else { 365 })?;
    }
    for mm in 1..mo {
        days = days.checked_add(days_in_month(y, mm)?)?;
    }
    days = days.checked_add(d - 1)?;
    days.checked_mul(86_400)?
        .checked_add(h * 3600 + mi * 60 + sec)
}

/// Authority is valid only while `now < expiry`. `expiry` is `None` when absent.
pub fn check(now_epoch: i64, expiry: Option<&str>) -> Verdict {
    let Some(text) = expiry else {
        return Verdict::deny("MISSING_EXPIRY");
    };
    let Some(exp) = parse_utc_epoch(text) else {
        return Verdict::malformed("UNPARSABLE_EXPIRY");
    };
    if now_epoch >= exp {
        Verdict::deny("AUTHORITY_EXPIRED")
    } else {
        Verdict::pass()
    }
}
