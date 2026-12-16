//! Deterministic Grid/Axis and Module/BOX scope-set lock: `mutated_set <= allowed_scope_set`.

use crate::pathadmit::checked_relative;
use crate::verdict::Verdict;
use std::collections::{BTreeMap, BTreeSet};

/// Windows paths and module names alias by ASCII case: compare lowercased there.
pub fn norm(s: &str) -> String {
    #[cfg(windows)]
    {
        s.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        s.to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Atom {
    /// A grid cell on a named axis, e.g. axis 'X' index 3.
    Grid { axis: char, index: u32 },
    /// A module / BOX identifier.
    Module(String),
    /// A relative file path.
    File(String),
}

/// Parse `grid:X:3`, `module:name`, or `file:a/b.rs`.
pub fn parse_atom(s: &str) -> Result<Atom, Verdict> {
    if let Some(rest) = s.strip_prefix("grid:") {
        let mut it = rest.split(':');
        let (Some(axis), Some(idx), None) = (it.next(), it.next(), it.next()) else {
            return Err(Verdict::malformed("ATOM_FORMAT"));
        };
        let mut chars = axis.chars();
        let (Some(a), None) = (chars.next(), chars.next()) else {
            return Err(Verdict::malformed("ATOM_FORMAT"));
        };
        if !a.is_ascii_uppercase() || idx.is_empty() || !idx.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Verdict::malformed("ATOM_FORMAT"));
        }
        let index = idx
            .parse::<u32>()
            .map_err(|_| Verdict::malformed("ATOM_FORMAT"))?;
        return Ok(Atom::Grid { axis: a, index });
    }
    if let Some(rest) = s.strip_prefix("module:") {
        let ok = !rest.is_empty()
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        return if ok {
            Ok(Atom::Module(rest.to_string()))
        } else {
            Err(Verdict::malformed("ATOM_FORMAT"))
        };
    }
    if let Some(rest) = s.strip_prefix("file:") {
        checked_relative(rest)?;
        return Ok(Atom::File(rest.to_string()));
    }
    Err(Verdict::malformed("ATOM_FORMAT"))
}

#[derive(Debug, Clone, Default)]
pub struct AllowedScope {
    /// Inclusive ranges (axis, lo, hi).
    pub grid_ranges: Vec<(char, u32, u32)>,
    pub modules: BTreeSet<String>,
    pub files: BTreeSet<String>,
}

impl AllowedScope {
    pub fn is_empty(&self) -> bool {
        self.grid_ranges.is_empty() && self.modules.is_empty() && self.files.is_empty()
    }

    pub fn contains(&self, atom: &Atom) -> bool {
        match atom {
            Atom::Grid { axis, index } => self
                .grid_ranges
                .iter()
                .any(|(a, lo, hi)| a == axis && lo <= index && index <= hi),
            Atom::Module(m) => self.modules.iter().any(|x| norm(x) == norm(m)),
            Atom::File(f) => self.files.iter().any(|x| norm(x) == norm(f)),
        }
    }
}

/// Atoms whose digest changed, appeared, or disappeared between two snapshots.
pub fn mutated_atoms(
    before: &BTreeMap<Atom, String>,
    after: &BTreeMap<Atom, String>,
) -> BTreeSet<Atom> {
    let mut out = BTreeSet::new();
    for (k, v) in before {
        if after.get(k) != Some(v) {
            out.insert(k.clone());
        }
    }
    for k in after.keys() {
        if !before.contains_key(k) {
            out.insert(k.clone());
        }
    }
    out
}

/// Pass only if every mutated atom is inside the allowed scope.
/// An empty allowed scope or an empty mutated set (no vacuous truth, as FIX-02) is a fail-closed violation. Violations are returned for reporting.
pub fn check(mutated: &BTreeSet<Atom>, allowed: &AllowedScope) -> (Verdict, Vec<Atom>) {
    if allowed.is_empty() {
        return (Verdict::deny("EMPTY_ALLOWED_SCOPE"), Vec::new());
    }
    if mutated.is_empty() {
        return (Verdict::deny("EMPTY_MUTATED_SET"), Vec::new());
    }
    let violations: Vec<Atom> = mutated
        .iter()
        .filter(|a| !allowed.contains(a))
        .cloned()
        .collect();
    if violations.is_empty() {
        (Verdict::pass(), violations)
    } else {
        (Verdict::deny("MUTATION_OUT_OF_SCOPE"), violations)
    }
}
