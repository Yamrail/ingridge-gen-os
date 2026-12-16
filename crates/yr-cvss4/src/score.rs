//! Deterministic CVSS v4.0 scoring engine matching FIRSTdotorg/cvss-v4-calculator.

use core::fmt;

use crate::parser::{parse_vector, Cvss4Vector, Nomenclature, ParseError, SupplementalMetrics};
use crate::tables::{
    lookup_macrovector, max_severity_eq3eq6, MAX_SEVERITY_EQ1, MAX_SEVERITY_EQ2, MAX_SEVERITY_EQ4,
};

/// Qualitative CVSS v4.0 severity rating band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeverityBand {
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl SeverityBand {
    pub fn from_tenths(tenths: u8) -> Self {
        match tenths {
            0 => SeverityBand::None,
            1..=39 => SeverityBand::Low,
            40..=69 => SeverityBand::Medium,
            70..=89 => SeverityBand::High,
            _ => SeverityBand::Critical,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SeverityBand::None => "none",
            SeverityBand::Low => "low",
            SeverityBand::Medium => "medium",
            SeverityBand::High => "high",
            SeverityBand::Critical => "critical",
        }
    }
}

impl fmt::Display for SeverityBand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Complete deterministic CVSS v4.0 score output (FIRST.org compliant: includes vector + nomenclature).
#[derive(Debug, Clone, PartialEq)]
pub struct Cvss4Score {
    pub vector: String,
    pub score: f64,
    pub score_tenths: u8,
    pub severity: SeverityBand,
    pub nomenclature: Nomenclature,
    pub macrovector: String,
    pub supplemental: SupplementalMetrics,
}

/// Effective metric value `m(cvssSelected, metric)` per `cvss_score.js:260-290`.
fn effective(v: &Cvss4Vector, base_idx: usize) -> &'static str {
    match base_idx {
        // E: X -> A
        11 => {
            let s = v.raw(11);
            if s == "X" { "A" } else { s }
        }
        // CR, IR, AR: X -> H
        12..=14 => {
            let s = v.raw(base_idx);
            if s == "X" { "H" } else { s }
        }
        // Base 0..=10 overridden by Modified Environmental 15..=25 when != X
        0..=10 => {
            let modified = v.raw(base_idx + 15);
            if modified != "X" {
                modified
            } else {
                v.raw(base_idx)
            }
        }
        _ => v.raw(base_idx),
    }
}

/// Compute 6-digit MacroVector `[eq1, eq2, eq3, eq4, eq5, eq6]` per `cvss_score.js:292-379`.
pub fn compute_macrovector(v: &Cvss4Vector) -> [u8; 6] {
    let av = effective(v, 0);
    let ac = effective(v, 1);
    let at = effective(v, 2);
    let pr = effective(v, 3);
    let ui = effective(v, 4);
    let vc = effective(v, 5);
    let vi = effective(v, 6);
    let va = effective(v, 7);
    let sc = effective(v, 8);
    let si = effective(v, 9);
    let sa = effective(v, 10);
    let e = effective(v, 11);
    let cr = effective(v, 12);
    let ir = effective(v, 13);
    let ar = effective(v, 14);
    let msi = v.raw(24);
    let msa = v.raw(25);

    let eq1 = if av == "N" && pr == "N" && ui == "N" {
        0
    } else if (av == "N" || pr == "N" || ui == "N") && av != "P" {
        1
    } else {
        2
    };

    let eq2 = if ac == "L" && at == "N" { 0 } else { 1 };

    let eq3 = if vc == "H" && vi == "H" {
        0
    } else if vc == "H" || vi == "H" || va == "H" {
        1
    } else {
        2
    };

    let eq4 = if msi == "S" || msa == "S" {
        0
    } else if sc == "H" || si == "H" || sa == "H" {
        1
    } else {
        2
    };

    let eq5 = match e {
        "A" => 0,
        "P" => 1,
        _ => 2,
    };

    let eq6 = if (cr == "H" && vc == "H") || (ir == "H" && vi == "H") || (ar == "H" && va == "H") {
        0
    } else {
        1
    };

    [eq1, eq2, eq3, eq4, eq5, eq6]
}

fn av_level(s: &str) -> f64 {
    match s {
        "N" => 0.0,
        "A" => 0.1,
        "L" => 0.2,
        _ => 0.3,
    }
}
fn pr_level(s: &str) -> f64 {
    match s {
        "N" => 0.0,
        "L" => 0.1,
        _ => 0.2,
    }
}
fn ui_level(s: &str) -> f64 {
    match s {
        "N" => 0.0,
        "P" => 0.1,
        _ => 0.2,
    }
}
fn ac_level(s: &str) -> f64 {
    if s == "L" { 0.0 } else { 0.1 }
}
fn at_level(s: &str) -> f64 {
    if s == "N" { 0.0 } else { 0.1 }
}
fn v_impact_level(s: &str) -> f64 {
    match s {
        "H" => 0.0,
        "L" => 0.1,
        _ => 0.2,
    }
}
fn sc_level(s: &str) -> f64 {
    match s {
        "H" => 0.1,
        "L" => 0.2,
        _ => 0.3,
    }
}
fn s_impact_level(s: &str) -> f64 {
    match s {
        "S" => 0.0,
        "H" => 0.1,
        "L" => 0.2,
        _ => 0.3,
    }
}
fn req_level(s: &str) -> f64 {
    match s {
        "H" => 0.0,
        "M" => 0.1,
        _ => 0.2,
    }
}

/// Typed highest-severity compositions from `max_composed.js` (zero string parsing at runtime).
fn eq1_maxes(eq1: u8) -> &'static [(&'static str, &'static str, &'static str)] {
    match eq1 {
        0 => &[("N", "N", "N")],
        1 => &[("A", "N", "N"), ("N", "L", "N"), ("N", "N", "P")],
        _ => &[("P", "N", "N"), ("A", "L", "P")],
    }
}

fn eq2_maxes(eq2: u8) -> &'static [(&'static str, &'static str)] {
    match eq2 {
        0 => &[("L", "N")],
        _ => &[("H", "N"), ("L", "P")],
    }
}

type Eq3Eq6Max = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

fn eq3eq6_maxes(eq3: u8, eq6: u8) -> &'static [Eq3Eq6Max] {
    match (eq3, eq6) {
        (0, 0) => &[("H", "H", "H", "H", "H", "H")],
        (0, 1) => &[
            ("H", "H", "L", "M", "M", "H"),
            ("H", "H", "H", "M", "M", "M"),
        ],
        (1, 0) => &[
            ("L", "H", "H", "H", "H", "H"),
            ("H", "L", "H", "H", "H", "H"),
        ],
        (1, 1) => &[
            ("L", "H", "L", "H", "M", "H"),
            ("L", "H", "H", "H", "M", "M"),
            ("H", "L", "H", "M", "H", "M"),
            ("H", "L", "L", "M", "H", "H"),
            ("L", "L", "H", "H", "H", "M"),
        ],
        _ => &[("L", "L", "L", "H", "H", "H")],
    }
}

fn eq4_maxes(eq4: u8) -> &'static [(&'static str, &'static str, &'static str)] {
    match eq4 {
        0 => &[("H", "S", "S")],
        1 => &[("H", "H", "H")],
        _ => &[("L", "L", "L")],
    }
}

/// Round to 1 decimal place as integer tenths `0..=100` matching JS `Math.round(value * 10)`
/// (Round Half Up for non-negative values).
pub fn round_score_tenths(value: f64) -> u8 {
    let clamped = value.clamp(0.0, 10.0);
    (clamped * 10.0 + 0.5).floor() as u8
}

/// Score an already-parsed `Cvss4Vector`.
pub fn score_parsed(v: &Cvss4Vector) -> Cvss4Score {
    let eq = compute_macrovector(v);
    let macrovector = format!("{}{}{}{}{}{}", eq[0], eq[1], eq[2], eq[3], eq[4], eq[5]);

    // Shortcut: no impact on vulnerable or subsequent system -> 0.0 (none)
    let no_impact = (5..=10).all(|idx| effective(v, idx) == "N");
    if no_impact {
        return Cvss4Score {
            vector: v.to_canonical_string(),
            score: 0.0,
            score_tenths: 0,
            severity: SeverityBand::None,
            nomenclature: v.nomenclature(),
            macrovector,
            supplemental: v.supplemental(),
        };
    }

    let base_value = lookup_macrovector(eq).unwrap_or(0.0);
    let [eq1, eq2, eq3, eq4, eq5, eq6] = eq;

    let score_eq1_lower = lookup_macrovector([eq1 + 1, eq2, eq3, eq4, eq5, eq6]);
    let score_eq2_lower = lookup_macrovector([eq1, eq2 + 1, eq3, eq4, eq5, eq6]);
    let score_eq3eq6_lower = match (eq3, eq6) {
        (1, 1) | (0, 1) => lookup_macrovector([eq1, eq2, eq3 + 1, eq4, eq5, eq6]),
        (1, 0) => lookup_macrovector([eq1, eq2, eq3, eq4, eq5, eq6 + 1]),
        (0, 0) => {
            let left = lookup_macrovector([eq1, eq2, eq3, eq4, eq5, eq6 + 1]);
            let right = lookup_macrovector([eq1, eq2, eq3 + 1, eq4, eq5, eq6]);
            match (left, right) {
                (Some(l), Some(r)) => Some(if l > r { l } else { r }),
                (Some(l), None) => Some(l),
                (None, Some(r)) => Some(r),
                (None, None) => None,
            }
        }
        _ => lookup_macrovector([eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1]),
    };
    let score_eq4_lower = lookup_macrovector([eq1, eq2, eq3, eq4 + 1, eq5, eq6]);
    let score_eq5_lower = lookup_macrovector([eq1, eq2, eq3, eq4, eq5 + 1, eq6]);

    let av_v = av_level(effective(v, 0));
    let ac_v = ac_level(effective(v, 1));
    let at_v = at_level(effective(v, 2));
    let pr_v = pr_level(effective(v, 3));
    let ui_v = ui_level(effective(v, 4));
    let vc_v = v_impact_level(effective(v, 5));
    let vi_v = v_impact_level(effective(v, 6));
    let va_v = v_impact_level(effective(v, 7));
    let sc_v = sc_level(effective(v, 8));
    let si_v = s_impact_level(effective(v, 9));
    let sa_v = s_impact_level(effective(v, 10));
    let cr_v = req_level(effective(v, 12));
    let ir_v = req_level(effective(v, 13));
    let ar_v = req_level(effective(v, 14));

    let mut d_eq1 = 0.0;
    let mut d_eq2 = 0.0;
    let mut d_eq3eq6 = 0.0;
    let mut d_eq4 = 0.0;

    'outer: for &(m_av, m_pr, m_ui) in eq1_maxes(eq1) {
        let dav = av_v - av_level(m_av);
        let dpr = pr_v - pr_level(m_pr);
        let dui = ui_v - ui_level(m_ui);
        if dav < 0.0 || dpr < 0.0 || dui < 0.0 {
            continue;
        }
        for &(m_ac, m_at) in eq2_maxes(eq2) {
            let dac = ac_v - ac_level(m_ac);
            let dat = at_v - at_level(m_at);
            if dac < 0.0 || dat < 0.0 {
                continue;
            }
            for &(m_vc, m_vi, m_va, m_cr, m_ir, m_ar) in eq3eq6_maxes(eq3, eq6) {
                let dvc = vc_v - v_impact_level(m_vc);
                let dvi = vi_v - v_impact_level(m_vi);
                let dva = va_v - v_impact_level(m_va);
                let dcr = cr_v - req_level(m_cr);
                let dir = ir_v - req_level(m_ir);
                let dar = ar_v - req_level(m_ar);
                if dvc < 0.0 || dvi < 0.0 || dva < 0.0 || dcr < 0.0 || dir < 0.0 || dar < 0.0 {
                    continue;
                }
                for &(m_sc, m_si, m_sa) in eq4_maxes(eq4) {
                    let dsc = sc_v - sc_level(m_sc);
                    let dsi = si_v - s_impact_level(m_si);
                    let dsa = sa_v - s_impact_level(m_sa);
                    if dsc < 0.0 || dsi < 0.0 || dsa < 0.0 {
                        continue;
                    }
                    d_eq1 = dav + dpr + dui;
                    d_eq2 = dac + dat;
                    d_eq3eq6 = dvc + dvi + dva + dcr + dir + dar;
                    d_eq4 = dsc + dsi + dsa;
                    break 'outer;
                }
            }
        }
    }

    let step = 0.1_f64;
    let max_sev_eq1 = MAX_SEVERITY_EQ1[eq1 as usize] * step;
    let max_sev_eq2 = MAX_SEVERITY_EQ2[eq2 as usize] * step;
    let max_sev_eq3eq6 = max_severity_eq3eq6(eq3, eq6) * step;
    let max_sev_eq4 = MAX_SEVERITY_EQ4[eq4 as usize] * step;

    let mut n_existing_lower: u32 = 0;
    let mut sum_normalized = 0.0_f64;

    if let Some(low) = score_eq1_lower {
        n_existing_lower += 1;
        sum_normalized += (base_value - low) * (d_eq1 / max_sev_eq1);
    }
    if let Some(low) = score_eq2_lower {
        n_existing_lower += 1;
        sum_normalized += (base_value - low) * (d_eq2 / max_sev_eq2);
    }
    if let Some(low) = score_eq3eq6_lower {
        n_existing_lower += 1;
        sum_normalized += (base_value - low) * (d_eq3eq6 / max_sev_eq3eq6);
    }
    if let Some(low) = score_eq4_lower {
        n_existing_lower += 1;
        sum_normalized += (base_value - low) * (d_eq4 / max_sev_eq4);
    }
    if score_eq5_lower.is_some() {
        n_existing_lower += 1;
    }

    let mean_distance = if n_existing_lower == 0 {
        0.0
    } else {
        sum_normalized / (n_existing_lower as f64)
    };

    let raw_score = base_value - mean_distance;
    let score_tenths = round_score_tenths(raw_score);
    let score = (score_tenths as f64) / 10.0;

    Cvss4Score {
        vector: v.to_canonical_string(),
        score,
        score_tenths,
        severity: SeverityBand::from_tenths(score_tenths),
        nomenclature: v.nomenclature(),
        macrovector,
        supplemental: v.supplemental(),
    }
}

/// Parse and score a CVSS v4.0 vector string.
pub fn score_vector(input: &str) -> Result<Cvss4Score, ParseError> {
    let parsed = parse_vector(input)?;
    Ok(score_parsed(&parsed))
}
