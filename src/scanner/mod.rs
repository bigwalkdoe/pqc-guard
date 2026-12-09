use std::fs;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::Parser;

pub mod engine;
pub mod rules;

use engine::{Language, scan_with_parser};
use rules::{Counts, CryptoFinding, QuantumRisk};

const MAX_FILE_SIZE: u64 = 1024 * 1024;
const IGNORED_DIRS: &[&str] = &[
    "node_modules",
    "vendor",
    "target",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
];

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("not a directory: {0}")]
    NotADirectory(String),
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub root: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings: Vec<CryptoFinding>,
    pub warnings: Vec<String>,
    pub counts: Counts,
}

/// Walk `root`, parse every supported source file, and aggregate findings.
pub fn scan_directory(root: &Path) -> Result<ScanReport, ScanError> {
    let metadata = fs::metadata(root).map_err(|error| ScanError::Io(error.to_string()))?;
    if !metadata.is_dir() {
        return Err(ScanError::NotADirectory(root.display().to_string()));
    }

    let mut warnings = Vec::new();
    let mut files: Vec<PathBuf> = Vec::new();
    let walker = WalkBuilder::new(root)
        .standard_filters(true)
        .follow_links(false)
        .filter_entry(|entry| entry.depth() == 0 || !is_ignored_dir(entry))
        .build();

    for entry in walker {
        match entry {
            Ok(entry) => {
                let is_file = entry
                    .file_type()
                    .map(|kind| kind.is_file())
                    .unwrap_or(false);
                if is_file && Language::from_path(entry.path()).is_some() {
                    files.push(entry.into_path());
                }
            }
            Err(error) => warnings.push(error.to_string()),
        }
    }
    files.sort();

    let outcomes: Vec<FileOutcome> = files
        .par_iter()
        .map_init(Parser::new, |parser, path| scan_file(parser, root, path))
        .collect();

    let mut findings = Vec::new();
    let mut files_scanned = 0;
    let mut files_skipped = 0;
    for outcome in outcomes {
        if outcome.skipped {
            files_skipped += 1;
        } else {
            files_scanned += 1;
        }
        findings.extend(outcome.findings);
        if let Some(warning) = outcome.warning {
            warnings.push(warning);
        }
    }

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.line_start.cmp(&b.line_start))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    warnings.sort();

    let counts = counts_for(&findings);
    Ok(ScanReport {
        root: root.to_string_lossy().to_string(),
        files_scanned,
        files_skipped,
        findings,
        warnings,
        counts,
    })
}

/// Keep only Critical findings, recomputing counts.
pub fn filter_critical(report: &ScanReport) -> ScanReport {
    let mut filtered = report.clone();
    filtered
        .findings
        .retain(|finding| finding.risk == QuantumRisk::Critical);
    filtered.counts = counts_for(&filtered.findings);
    filtered
}

struct FileOutcome {
    findings: Vec<CryptoFinding>,
    warning: Option<String>,
    skipped: bool,
}

impl FileOutcome {
    fn skipped(warning: String) -> Self {
        Self {
            findings: Vec::new(),
            warning: Some(warning),
            skipped: true,
        }
    }
}

fn scan_file(parser: &mut Parser, root: &Path, path: &Path) -> FileOutcome {
    let rel_path = relative_path(root, path);
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return FileOutcome::skipped(format!("{rel_path}: {error}")),
    };
    if metadata.len() > MAX_FILE_SIZE {
        return FileOutcome::skipped(format!(
            "{rel_path}: skipped ({} bytes exceeds 1 MiB limit)",
            metadata.len()
        ));
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => return FileOutcome::skipped(format!("{rel_path}: {error}")),
    };
    let source = match String::from_utf8(bytes) {
        Ok(source) => source,
        Err(error) => {
            return FileOutcome::skipped(format!("{rel_path}: skipped (invalid UTF-8: {error})"));
        }
    };
    let Some(language) = Language::from_path(path) else {
        return FileOutcome::skipped(format!("{rel_path}: unsupported file type"));
    };
    match scan_with_parser(parser, language, &rel_path, &source) {
        Ok(findings) => FileOutcome {
            findings,
            warning: None,
            skipped: false,
        },
        Err(error) => FileOutcome::skipped(format!("{rel_path}: {error}")),
    }
}

fn is_ignored_dir(entry: &ignore::DirEntry) -> bool {
    let is_dir = entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
    if !is_dir {
        return false;
    }
    match entry.file_name().to_str() {
        Some(name) => IGNORED_DIRS.contains(&name),
        None => false,
    }
}

fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn counts_for(findings: &[CryptoFinding]) -> Counts {
    let mut counts = Counts::default();
    for finding in findings {
        counts.total += 1;
        match finding.risk {
            QuantumRisk::Critical => counts.critical += 1,
            QuantumRisk::Moderate => counts.moderate += 1,
        }
        *counts
            .by_language
            .entry(finding.language.clone())
            .or_insert(0) += 1;
    }
    counts
}
