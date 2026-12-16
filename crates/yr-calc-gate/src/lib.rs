//! yr-calc-gate — Zero-dependency deterministic numeric calculation gate.
//! Non-Authority checkpoint (`authority_effect: NONE`); rejects NaN, Inf,
//! division by zero, integer overflow, and unit mismatches fail-closed.

pub const EXIT_ACCEPT: i32 = 0;
pub const EXIT_REJECT: i32 = 10;
pub const EXIT_INCONCLUSIVE: i32 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Newton,
    KiloNewton,
    Millimeter,
    Meter,
    MegaPascal,
    Pascal,
    MicroUsd,
    Dimensionless,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Quantity {
    pub value: f64,
    pub unit: Unit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CalcError {
    NonFiniteInput(&'static str),
    DivisionByZero(&'static str),
    NonPositiveDomain(&'static str),
    UnitMismatch { expected: Unit, got: Unit },
    IntegerOverflow(&'static str),
    BoundaryViolated(&'static str),
}

fn require_finite(v: f64, label: &'static str) -> Result<f64, CalcError> {
    if !v.is_finite() {
        return Err(CalcError::NonFiniteInput(label));
    }
    Ok(v)
}

fn require_unit(q: &Quantity, expected: Unit) -> Result<f64, CalcError> {
    if q.unit != expected {
        return Err(CalcError::UnitMismatch {
            expected,
            got: q.unit,
        });
    }
    require_finite(q.value, "quantity.value")
}

/// Safety factor: `sf = allowable / actual`, must satisfy `sf >= min_sf`.
/// Both quantities must share the exact same unit.
pub fn check_safety_factor(
    allowable: &Quantity,
    actual: &Quantity,
    min_sf: f64,
) -> Result<f64, CalcError> {
    if allowable.unit != actual.unit {
        return Err(CalcError::UnitMismatch {
            expected: allowable.unit,
            got: actual.unit,
        });
    }
    let a = require_finite(allowable.value, "allowable")?;
    let b = require_finite(actual.value, "actual")?;
    let min = require_finite(min_sf, "min_sf")?;
    if a <= 0.0 || min <= 0.0 {
        return Err(CalcError::NonPositiveDomain("allowable_or_min_sf"));
    }
    if b == 0.0 {
        return Err(CalcError::DivisionByZero("actual_load"));
    }
    if b < 0.0 {
        return Err(CalcError::NonPositiveDomain("actual_load"));
    }
    let sf = a / b;
    if !sf.is_finite() {
        return Err(CalcError::NonFiniteInput("safety_factor_result"));
    }
    if sf < min {
        return Err(CalcError::BoundaryViolated("SAFETY_FACTOR_BELOW_MIN"));
    }
    Ok(sf)
}

/// Allowable stress: `sigma = force_n / area_mm2` (in MPa, since 1 N/mm^2 == 1 MPa),
/// must satisfy `sigma <= allowable_mpa`.
pub fn check_allowable_stress(
    force: &Quantity,
    area_mm2: f64,
    allowable: &Quantity,
) -> Result<f64, CalcError> {
    let f_n = match force.unit {
        Unit::Newton => require_finite(force.value, "force")?,
        Unit::KiloNewton => require_finite(force.value, "force")? * 1000.0,
        other => {
            return Err(CalcError::UnitMismatch {
                expected: Unit::Newton,
                got: other,
            })
        }
    };
    let area = require_finite(area_mm2, "area_mm2")?;
    if area <= 0.0 {
        return Err(CalcError::DivisionByZero("area_mm2"));
    }
    if f_n < 0.0 {
        return Err(CalcError::NonPositiveDomain("force"));
    }
    let allow_mpa = require_unit(allowable, Unit::MegaPascal)?;
    if allow_mpa <= 0.0 {
        return Err(CalcError::NonPositiveDomain("allowable_mpa"));
    }
    let sigma = f_n / area;
    if !sigma.is_finite() {
        return Err(CalcError::NonFiniteInput("sigma"));
    }
    if sigma > allow_mpa {
        return Err(CalcError::BoundaryViolated("STRESS_EXCEEDS_ALLOWABLE"));
    }
    Ok(sigma)
}

/// Dimensional tolerance: `|measured - nominal| <= tolerance`, exact same unit required.
pub fn check_dimensional_tolerance(
    nominal: &Quantity,
    measured: &Quantity,
    tolerance: &Quantity,
) -> Result<f64, CalcError> {
    if measured.unit != nominal.unit {
        return Err(CalcError::UnitMismatch {
            expected: nominal.unit,
            got: measured.unit,
        });
    }
    if tolerance.unit != nominal.unit {
        return Err(CalcError::UnitMismatch {
            expected: nominal.unit,
            got: tolerance.unit,
        });
    }
    let nom = require_finite(nominal.value, "nominal")?;
    let meas = require_finite(measured.value, "measured")?;
    let tol = require_finite(tolerance.value, "tolerance")?;
    if tol < 0.0 {
        return Err(CalcError::NonPositiveDomain("tolerance"));
    }
    let delta = (meas - nom).abs();
    if delta > tol {
        return Err(CalcError::BoundaryViolated("DIMENSION_OUT_OF_TOLERANCE"));
    }
    Ok(delta)
}

/// Checked integer budget ceiling in micro-USD: rejects u128 overflow and ceiling exceedance.
pub fn check_budget_ceiling(
    spent_micro_usd: u128,
    requested_micro_usd: u128,
    ceiling_micro_usd: u128,
) -> Result<u128, CalcError> {
    let new_total = spent_micro_usd
        .checked_add(requested_micro_usd)
        .ok_or(CalcError::IntegerOverflow("budget_micro_usd"))?;
    if new_total > ceiling_micro_usd {
        return Err(CalcError::BoundaryViolated("BUDGET_CEILING_EXCEEDED"));
    }
    Ok(new_total)
}

/// Probability distribution check: every `p` finite and in `[0.0, 1.0]`, sum within `eps` of `1.0`.
pub fn check_probability_distribution(probs: &[f64], eps: f64) -> Result<f64, CalcError> {
    if probs.is_empty() {
        return Err(CalcError::BoundaryViolated("EMPTY_DISTRIBUTION"));
    }
    let tol = require_finite(eps, "eps")?;
    if tol < 0.0 {
        return Err(CalcError::NonPositiveDomain("eps"));
    }
    let mut sum = 0.0_f64;
    for &p in probs {
        let v = require_finite(p, "probability")?;
        if !(0.0..=1.0).contains(&v) {
            return Err(CalcError::BoundaryViolated("PROBABILITY_OUT_OF_RANGE"));
        }
        sum += v;
    }
    if (sum - 1.0).abs() > tol {
        return Err(CalcError::BoundaryViolated("PROBABILITY_SUM_NOT_ONE"));
    }
    Ok(sum)
}
