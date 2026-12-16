//! Vector-to-vector metric diff for board-dag flash/confirmed/downgrade audit ledgers.

use crate::parser::{parse_vector, ParseError, METRIC_NAMES};
use crate::score::score_parsed;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricChange {
    pub metric: &'static str,
    pub from: &'static str,
    pub to: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VectorDiff {
    pub old_vector: String,
    pub new_vector: String,
    pub old_score: f64,
    pub new_score: f64,
    pub old_score_tenths: u8,
    pub new_score_tenths: u8,
    pub delta_tenths: i16,
    pub direction: &'static str,
    pub changed_metrics: Vec<MetricChange>,
}

/// Compare two valid CVSS v4.0 vectors and return score delta + changed metrics.
pub fn diff_vectors(old_input: &str, new_input: &str) -> Result<VectorDiff, ParseError> {
    let old_v = parse_vector(old_input)?;
    let new_v = parse_vector(new_input)?;
    let old_s = score_parsed(&old_v);
    let new_s = score_parsed(&new_v);
    let delta_tenths = (new_s.score_tenths as i16) - (old_s.score_tenths as i16);
    let direction = if delta_tenths < 0 {
        "downgrade"
    } else if delta_tenths > 0 {
        "raise"
    } else {
        "same"
    };

    let mut changed_metrics = Vec::new();
    for (idx, &name) in METRIC_NAMES.iter().enumerate() {
        let f = old_v.raw(idx);
        let t = new_v.raw(idx);
        if f != t {
            changed_metrics.push(MetricChange {
                metric: name,
                from: f,
                to: t,
            });
        }
    }

    Ok(VectorDiff {
        old_vector: old_s.vector,
        new_vector: new_s.vector,
        old_score: old_s.score,
        new_score: new_s.score,
        old_score_tenths: old_s.score_tenths,
        new_score_tenths: new_s.score_tenths,
        delta_tenths,
        direction,
        changed_metrics,
    })
}
