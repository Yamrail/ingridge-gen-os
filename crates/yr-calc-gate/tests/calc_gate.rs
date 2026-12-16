use yr_calc_gate::{
    check_allowable_stress, check_budget_ceiling, check_dimensional_tolerance,
    check_probability_distribution, check_safety_factor, CalcError, Quantity, Unit,
};

#[test]
fn safety_factor_and_stress_pass_and_fail_closed() {
    let allow = Quantity { value: 250.0, unit: Unit::MegaPascal };
    let actual = Quantity { value: 100.0, unit: Unit::MegaPascal };
    let sf = check_safety_factor(&allow, &actual, 2.0).unwrap();
    assert!((sf - 2.5).abs() < 1e-9);

    // Below min SF -> REJECT
    assert!(matches!(
        check_safety_factor(&allow, &actual, 3.0),
        Err(CalcError::BoundaryViolated("SAFETY_FACTOR_BELOW_MIN"))
    ));
    // Division by zero -> REJECT
    let zero = Quantity { value: 0.0, unit: Unit::MegaPascal };
    assert!(matches!(
        check_safety_factor(&allow, &zero, 1.5),
        Err(CalcError::DivisionByZero(_))
    ));
    // NaN -> REJECT (including NaN min_sf where IEEE-754 `sf < NaN` is false)
    let nan = Quantity { value: f64::NAN, unit: Unit::MegaPascal };
    assert!(matches!(
        check_safety_factor(&nan, &actual, 1.5),
        Err(CalcError::NonFiniteInput(_))
    ));
    assert!(matches!(
        check_safety_factor(&allow, &actual, f64::NAN),
        Err(CalcError::NonFiniteInput("min_sf"))
    ));
    // Unit mismatch -> REJECT
    let wrong_unit = Quantity { value: 100.0, unit: Unit::Pascal };
    assert!(matches!(
        check_safety_factor(&allow, &wrong_unit, 1.5),
        Err(CalcError::UnitMismatch { .. })
    ));

    // Stress: 10 kN / 100 mm^2 = 100 MPa <= 250 MPa
    let force_kn = Quantity { value: 10.0, unit: Unit::KiloNewton };
    let sigma = check_allowable_stress(&force_kn, 100.0, &allow).unwrap();
    assert!((sigma - 100.0).abs() < 1e-9);
    assert!(matches!(
        check_allowable_stress(&force_kn, 20.0, &allow),
        Err(CalcError::BoundaryViolated("STRESS_EXCEEDS_ALLOWABLE"))
    ));
}

#[test]
fn tolerance_budget_overflow_and_probability_bounds() {
    let nom = Quantity { value: 100.0, unit: Unit::Millimeter };
    let meas = Quantity { value: 100.05, unit: Unit::Millimeter };
    let tol = Quantity { value: 0.1, unit: Unit::Millimeter };
    assert!(check_dimensional_tolerance(&nom, &meas, &tol).is_ok());

    let bad_meas = Quantity { value: 100.2, unit: Unit::Millimeter };
    assert!(matches!(
        check_dimensional_tolerance(&nom, &bad_meas, &tol),
        Err(CalcError::BoundaryViolated("DIMENSION_OUT_OF_TOLERANCE"))
    ));

    // Exact ceiling passes; +1 fails; overflow fails
    assert_eq!(check_budget_ceiling(600, 400, 1000).unwrap(), 1000);
    assert!(matches!(
        check_budget_ceiling(600, 401, 1000),
        Err(CalcError::BoundaryViolated("BUDGET_CEILING_EXCEEDED"))
    ));
    assert!(matches!(
        check_budget_ceiling(u128::MAX, 1, u128::MAX),
        Err(CalcError::IntegerOverflow(_))
    ));

    // Probability bounds
    assert!(check_probability_distribution(&[0.2, 0.3, 0.5], 1e-9).is_ok());
    assert!(matches!(
        check_probability_distribution(&[-0.1, 1.1], 1e-9),
        Err(CalcError::BoundaryViolated("PROBABILITY_OUT_OF_RANGE"))
    ));
    assert!(matches!(
        check_probability_distribution(&[0.2, 0.3], 1e-9),
        Err(CalcError::BoundaryViolated("PROBABILITY_SUM_NOT_ONE"))
    ));
}
