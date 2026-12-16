//! Strict fail-closed CVSS v4.0 vector parser.

use core::fmt;

/// All 32 CVSS v4.0 metrics in canonical specification order.
pub const METRIC_NAMES: [&str; 32] = [
    // Base (0..11) - mandatory, no X allowed
    "AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
    // Threat (11)
    "E",
    // Environmental (12..26)
    "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI", "MVA", "MSC", "MSI", "MSA",
    // Supplemental (26..32)
    "S", "AU", "R", "V", "RE", "U",
];

/// Valid values per metric index (matches FIRSTdotorg/cvss-v4-calculator `metrics.js`).
pub fn valid_values(metric_idx: usize) -> &'static [&'static str] {
    match metric_idx {
        0 => &["N", "A", "L", "P"],                          // AV
        1 => &["L", "H"],                                    // AC
        2 => &["N", "P"],                                    // AT
        3 => &["N", "L", "H"],                               // PR
        4 => &["N", "P", "A"],                               // UI
        5..=10 => &["H", "L", "N"],                          // VC, VI, VA, SC, SI, SA
        11 => &["X", "A", "P", "U"],                         // E
        12..=14 => &["X", "H", "M", "L"],                    // CR, IR, AR
        15 => &["X", "N", "A", "L", "P"],                    // MAV
        16 => &["X", "L", "H"],                              // MAC
        17 => &["X", "N", "P"],                              // MAT
        18 => &["X", "N", "L", "H"],                         // MPR
        19 => &["X", "N", "P", "A"],                         // MUI
        20..=23 => &["X", "H", "L", "N"],                    // MVC, MVI, MVA, MSC
        24..=25 => &["X", "S", "H", "L", "N"],               // MSI, MSA
        26 => &["X", "N", "P"],                              // S
        27 => &["X", "N", "Y"],                              // AU
        28 => &["X", "A", "U", "I"],                         // R
        29 => &["X", "D", "C"],                              // V
        30 => &["X", "L", "M", "H"],                         // RE
        31 => &["X", "Clear", "Green", "Amber", "Red"],      // U
        _ => &[],
    }
}

pub fn metric_index(name: &str) -> Option<usize> {
    METRIC_NAMES.iter().position(|&m| m == name)
}

/// CVSS v4.0 Nomenclature classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nomenclature {
    CvssB,
    CvssBt,
    CvssBe,
    CvssBte,
}

impl Nomenclature {
    pub fn as_str(self) -> &'static str {
        match self {
            Nomenclature::CvssB => "CVSS-B",
            Nomenclature::CvssBt => "CVSS-BT",
            Nomenclature::CvssBe => "CVSS-BE",
            Nomenclature::CvssBte => "CVSS-BTE",
        }
    }
}

impl fmt::Display for Nomenclature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supplemental metrics (parsed & preserved, never affect numeric score or nomenclature).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SupplementalMetrics {
    pub safety: Option<&'static str>,
    pub automatable: Option<&'static str>,
    pub recovery: Option<&'static str>,
    pub value_density: Option<&'static str>,
    pub response_effort: Option<&'static str>,
    pub provider_urgency: Option<&'static str>,
}

/// Fail-closed parse error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    NonAsciiOrControl,
    LeadingOrTrailingWhitespace,
    InvalidPrefix,
    EmptyTokenOrTrailingSlash,
    MalformedPair(String),
    UnknownMetric(String),
    DuplicateMetric(String),
    OutOfOrderMetric { metric: String, prev: String },
    InvalidMetricValue { metric: String, value: String },
    MissingBaseMetric(&'static str),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::NonAsciiOrControl => {
                write!(f, "vector contains non-ASCII or control characters")
            }
            ParseError::LeadingOrTrailingWhitespace => {
                write!(f, "vector must not have leading or trailing whitespace")
            }
            ParseError::InvalidPrefix => {
                write!(f, "vector must start with exact prefix 'CVSS:4.0/'")
            }
            ParseError::EmptyTokenOrTrailingSlash => {
                write!(f, "vector contains empty metric segment or trailing '/'")
            }
            ParseError::MalformedPair(s) => write!(f, "malformed metric pair: {s:?}"),
            ParseError::UnknownMetric(m) => write!(f, "unknown CVSS v4.0 metric: {m:?}"),
            ParseError::DuplicateMetric(m) => write!(f, "duplicate metric: {m:?}"),
            ParseError::OutOfOrderMetric { metric, prev } => {
                write!(f, "metric {metric:?} out of canonical order after {prev:?}")
            }
            ParseError::InvalidMetricValue { metric, value } => {
                write!(f, "invalid value {value:?} for metric {metric:?}")
            }
            ParseError::MissingBaseMetric(m) => write!(f, "missing mandatory Base metric: {m}"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Parsed CVSS v4.0 vector.
/// Slots 0..32 store canonical static value strings; unset optional metrics are `"X"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cvss4Vector {
    values: [&'static str; 32],
    present: [bool; 32],
}

impl Cvss4Vector {
    /// Get raw metric value by canonical index (0..32). Unset optional metrics return `"X"`.
    pub fn raw(&self, idx: usize) -> &'static str {
        self.values[idx]
    }

    /// Get raw metric value by name.
    pub fn get(&self, name: &str) -> Option<&'static str> {
        metric_index(name).map(|i| self.values[i])
    }

    /// Compute Nomenclature (`CVSS-B`, `CVSS-BT`, `CVSS-BE`, `CVSS-BTE`).
    /// Optional metrics set to `"X"` are treated as not defined.
    /// Supplemental metrics (26..32) do NOT affect nomenclature.
    pub fn nomenclature(&self) -> Nomenclature {
        let has_threat = self.values[11] != "X";
        let has_env = self.values[12..26].iter().any(|&v| v != "X");
        match (has_threat, has_env) {
            (false, false) => Nomenclature::CvssB,
            (true, false) => Nomenclature::CvssBt,
            (false, true) => Nomenclature::CvssBe,
            (true, true) => Nomenclature::CvssBte,
        }
    }

    /// Return parsed non-`X` Supplemental metrics.
    pub fn supplemental(&self) -> SupplementalMetrics {
        let opt = |idx: usize| {
            let v = self.values[idx];
            if v == "X" { None } else { Some(v) }
        };
        SupplementalMetrics {
            safety: opt(26),
            automatable: opt(27),
            recovery: opt(28),
            value_density: opt(29),
            response_effort: opt(30),
            provider_urgency: opt(31),
        }
    }

    /// Canonical normalized vector string: `CVSS:4.0/` + Base 11 + non-`X` optional metrics in spec order.
    pub fn to_canonical_string(&self) -> String {
        let mut out = String::from("CVSS:4.0");
        for (idx, &name) in METRIC_NAMES.iter().enumerate() {
            let val = self.values[idx];
            if idx < 11 || val != "X" {
                out.push('/');
                out.push_str(name);
                out.push(':');
                out.push_str(val);
            }
        }
        out
    }
}

/// Strictly parse a CVSS v4.0 vector string (fail-closed).
pub fn parse_vector(input: &str) -> Result<Cvss4Vector, ParseError> {
    if !input.is_ascii() || input.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ParseError::NonAsciiOrControl);
    }
    if input.trim() != input {
        return Err(ParseError::LeadingOrTrailingWhitespace);
    }
    let rest = input
        .strip_prefix("CVSS:4.0/")
        .ok_or(ParseError::InvalidPrefix)?;
    if rest.is_empty() || rest.ends_with('/') {
        return Err(ParseError::EmptyTokenOrTrailingSlash);
    }

    let mut values = ["X"; 32];
    let mut present = [false; 32];
    let mut last_idx: Option<usize> = None;

    for token in rest.split('/') {
        if token.is_empty() {
            return Err(ParseError::EmptyTokenOrTrailingSlash);
        }
        let mut parts = token.split(':');
        let name = parts.next().unwrap_or("");
        let val = match parts.next() {
            Some(v) if parts.next().is_none() && !name.is_empty() && !v.is_empty() => v,
            _ => return Err(ParseError::MalformedPair(token.to_string())),
        };
        let idx = metric_index(name).ok_or_else(|| ParseError::UnknownMetric(name.to_string()))?;
        if present[idx] {
            return Err(ParseError::DuplicateMetric(name.to_string()));
        }
        if let Some(prev) = last_idx {
            if idx < prev {
                return Err(ParseError::OutOfOrderMetric {
                    metric: name.to_string(),
                    prev: METRIC_NAMES[prev].to_string(),
                });
            }
        }
        let allowed = valid_values(idx);
        let static_val = allowed
            .iter()
            .copied()
            .find(|&candidate| candidate == val)
            .ok_or_else(|| ParseError::InvalidMetricValue {
                metric: name.to_string(),
                value: val.to_string(),
            })?;

        values[idx] = static_val;
        present[idx] = true;
        last_idx = Some(idx);
    }

    for (idx, &name) in METRIC_NAMES[0..11].iter().enumerate() {
        if !present[idx] {
            return Err(ParseError::MissingBaseMetric(name));
        }
    }

    Ok(Cvss4Vector { values, present })
}
