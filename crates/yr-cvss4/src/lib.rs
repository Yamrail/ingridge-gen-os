//! `yr-cvss4`: Zero-dependency deterministic CVSS v4.0 parser, scorer, and diff engine.
//!
//! Pure computation with zero file I/O, zero network, zero randomness, and zero
//! runtime external crate dependencies (WASM-ready).

pub mod diff;
pub mod parser;
pub mod score;
pub mod tables;

pub use diff::{diff_vectors, MetricChange, VectorDiff};
pub use parser::{
    parse_vector, Cvss4Vector, Nomenclature, ParseError, SupplementalMetrics, METRIC_NAMES,
};
pub use score::{
    compute_macrovector, round_score_tenths, score_parsed, score_vector, Cvss4Score, SeverityBand,
};

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_MAX: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H";
    const BASE_NONE: &str = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N";

    #[test]
    fn parser_rejects_invalid_prefixes_whitespace_and_control() {
        assert_eq!(parse_vector("cvss:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"), Err(ParseError::InvalidPrefix));
        assert_eq!(parse_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), Err(ParseError::InvalidPrefix));
        assert_eq!(parse_vector(&format!(" {BASE_MAX}")), Err(ParseError::LeadingOrTrailingWhitespace));
        assert_eq!(parse_vector(&format!("{BASE_MAX} ")), Err(ParseError::LeadingOrTrailingWhitespace));
        assert_eq!(parse_vector(&format!("{BASE_MAX}\0")), Err(ParseError::NonAsciiOrControl));
        assert_eq!(parse_vector(&format!("{BASE_MAX}あ")), Err(ParseError::NonAsciiOrControl));
        assert_eq!(parse_vector(&format!("{BASE_MAX}/")), Err(ParseError::EmptyTokenOrTrailingSlash));
        assert_eq!(parse_vector("CVSS:4.0/AV:N//AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"), Err(ParseError::EmptyTokenOrTrailingSlash));
    }

    #[test]
    fn parser_enforces_all_11_base_metrics_order_no_dup_no_x() {
        // Missing each of the 11 mandatory base metrics
        let pairs = [
            "AV:N", "AC:L", "AT:N", "PR:N", "UI:N", "VC:H", "VI:H", "VA:H", "SC:H", "SI:H", "SA:H",
        ];
        for (omit, &expected_missing) in METRIC_NAMES.iter().enumerate().take(11) {
            let mut v = String::from("CVSS:4.0");
            for (i, p) in pairs.iter().enumerate() {
                if i != omit {
                    v.push('/');
                    v.push_str(p);
                }
            }
            assert_eq!(
                parse_vector(&v),
                Err(ParseError::MissingBaseMetric(expected_missing)),
                "expected missing base metric {expected_missing}"
            );
        }

        // Duplicate metric rejected
        let dup = format!("{BASE_MAX}/AV:L");
        assert_eq!(
            parse_vector(&dup),
            Err(ParseError::DuplicateMetric("AV".into()))
        );

        // Out-of-order rejected
        let ooo = "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H";
        assert!(matches!(parse_vector(ooo), Err(ParseError::OutOfOrderMetric { .. })));

        // Base metric with X rejected
        let x_in_base = "CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H";
        assert!(matches!(parse_vector(x_in_base), Err(ParseError::InvalidMetricValue { .. })));

        // Unknown metric and unknown value rejected
        let unk_m = format!("{BASE_MAX}/FOO:N");
        assert_eq!(parse_vector(&unk_m), Err(ParseError::UnknownMetric("FOO".into())));
        let unk_v = format!("{BASE_MAX}/E:Z");
        assert!(matches!(parse_vector(&unk_v), Err(ParseError::InvalidMetricValue { .. })));
    }

    #[test]
    fn nomenclature_and_supplemental_invariance() {
        let s_b = score_vector(BASE_MAX).unwrap();
        assert_eq!(s_b.nomenclature, Nomenclature::CvssB);
        assert_eq!(s_b.score_tenths, 100);
        assert_eq!(s_b.severity, SeverityBand::Critical);

        // E:X and CR:X do not change nomenclature from CVSS-B
        let s_x = score_vector(&format!("{BASE_MAX}/E:X/CR:X/S:P/AU:Y/R:I/V:C/RE:H/U:Red")).unwrap();
        assert_eq!(s_x.nomenclature, Nomenclature::CvssB);
        assert_eq!(s_x.score_tenths, s_b.score_tenths);
        assert_eq!(s_x.supplemental.safety, Some("P"));
        assert_eq!(s_x.supplemental.provider_urgency, Some("Red"));

        let s_bt = score_vector(&format!("{BASE_MAX}/E:U")).unwrap();
        assert_eq!(s_bt.nomenclature, Nomenclature::CvssBt);
        let s_be = score_vector(&format!("{BASE_MAX}/CR:L")).unwrap();
        assert_eq!(s_be.nomenclature, Nomenclature::CvssBe);
        let s_bte = score_vector(&format!("{BASE_MAX}/E:P/CR:L")).unwrap();
        assert_eq!(s_bte.nomenclature, Nomenclature::CvssBte);
    }

    #[test]
    fn rounding_half_up_and_all_severity_band_boundaries() {
        // Explicit .x49 / .x50 / .x51 checks (specifically .x50 on even tenths: 2.25 -> 2.3, 4.45 -> 4.5)
        assert_eq!(round_score_tenths(2.249), 22);
        assert_eq!(round_score_tenths(2.250), 23); // Round-half-to-even would give 22!
        assert_eq!(round_score_tenths(2.251), 23);
        assert_eq!(round_score_tenths(4.450), 45); // Round-half-to-even would give 44!
        assert_eq!(round_score_tenths(6.650), 67); // Round-half-to-even would give 66!
        assert_eq!(round_score_tenths(8.950), 90);
        assert_eq!(round_score_tenths(-1.0), 0);
        assert_eq!(round_score_tenths(12.5), 100);

        // All qualitative severity band boundaries (no gaps possible with integer tenths)
        assert_eq!(SeverityBand::from_tenths(0), SeverityBand::None);
        assert_eq!(SeverityBand::from_tenths(1), SeverityBand::Low);
        assert_eq!(SeverityBand::from_tenths(39), SeverityBand::Low);
        assert_eq!(SeverityBand::from_tenths(40), SeverityBand::Medium);
        assert_eq!(SeverityBand::from_tenths(69), SeverityBand::Medium);
        assert_eq!(SeverityBand::from_tenths(70), SeverityBand::High);
        assert_eq!(SeverityBand::from_tenths(89), SeverityBand::High);
        assert_eq!(SeverityBand::from_tenths(90), SeverityBand::Critical);
        assert_eq!(SeverityBand::from_tenths(100), SeverityBand::Critical);
    }

    #[test]
    fn no_impact_shortcut_returns_zero() {
        let s = score_vector(BASE_NONE).unwrap();
        assert_eq!(s.score_tenths, 0);
        assert_eq!(s.score, 0.0);
        assert_eq!(s.severity, SeverityBand::None);
    }

    #[test]
    fn vector_diff_detects_downgrade_and_changed_metrics() {
        let old = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        let new = "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
        let d = diff_vectors(old, new).unwrap();
        assert_eq!(d.direction, "downgrade");
        assert!(d.delta_tenths < 0);
        assert_eq!(d.changed_metrics.len(), 2);
        assert_eq!(d.changed_metrics[0], MetricChange { metric: "AV", from: "N", to: "L" });
        assert_eq!(d.changed_metrics[1], MetricChange { metric: "PR", from: "N", to: "H" });
    }
}
