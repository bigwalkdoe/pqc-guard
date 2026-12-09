use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::scanner::ScanReport;
use crate::scanner::rules::CryptoFinding;

/// Fingerprint-level diff between a current scan and a saved baseline.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Comparison {
    /// Baseline occurrences with no matching current occurrence.
    pub resolved: Vec<CryptoFinding>,
    /// Current occurrences that match a baseline occurrence.
    pub remaining: Vec<CryptoFinding>,
    /// Current occurrences with no matching baseline occurrence.
    pub new: Vec<CryptoFinding>,
}

/// Failure to read or parse a baseline file.
#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    #[error("failed to read baseline {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("baseline {path} is not a pqc-guard scan report: {source}")]
    Parse {
        path: String,
        source: serde_json::Error,
    },
}

/// Load a baseline from the JSON emitted by `pqc-guard scan --format json`.
pub fn load_baseline(path: &Path) -> Result<ScanReport, BaselineError> {
    let display = path.display().to_string();
    let text = fs::read_to_string(path).map_err(|source| BaselineError::Read {
        path: display.clone(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|source| BaselineError::Parse {
        path: display,
        source,
    })
}

/// Compare fingerprint occurrences in `current` against `baseline`.
pub fn compare(current: &ScanReport, baseline: &ScanReport) -> Comparison {
    let baseline_groups = group_by_fingerprint(&baseline.findings);
    let current_groups = group_by_fingerprint(&current.findings);

    let fingerprints: BTreeSet<&str> = baseline_groups
        .keys()
        .chain(current_groups.keys())
        .copied()
        .collect();

    let mut comparison = Comparison::default();
    for fingerprint in fingerprints {
        let baseline_occurrences = baseline_groups
            .get(fingerprint)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let current_occurrences = current_groups
            .get(fingerprint)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let matched = baseline_occurrences.len().min(current_occurrences.len());

        comparison.remaining.extend(
            current_occurrences[..matched]
                .iter()
                .map(|finding| (*finding).clone()),
        );
        comparison.new.extend(
            current_occurrences[matched..]
                .iter()
                .map(|finding| (*finding).clone()),
        );
        comparison.resolved.extend(
            baseline_occurrences[matched..]
                .iter()
                .map(|finding| (*finding).clone()),
        );
    }

    sort_by_location(&mut comparison.resolved);
    sort_by_location(&mut comparison.remaining);
    sort_by_location(&mut comparison.new);
    comparison
}

fn group_by_fingerprint(findings: &[CryptoFinding]) -> BTreeMap<&str, Vec<&CryptoFinding>> {
    let mut groups: BTreeMap<&str, Vec<&CryptoFinding>> = BTreeMap::new();
    for finding in findings {
        groups
            .entry(finding.fingerprint.as_str())
            .or_default()
            .push(finding);
    }
    groups
}

fn sort_by_location(findings: &mut [CryptoFinding]) {
    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line_start.cmp(&b.line_start))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
}
