use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::Parser;

use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

#[cfg(unix)]
use std::os::unix::io::FromRawFd;

pub mod aggregate;
pub mod binary;
pub mod container;
pub mod container_image;
pub mod deps;
pub mod engine;
pub mod registry;
pub mod rules;
pub mod secrets;
pub mod tls_endpoint;

use crate::scanner::container_image::scan_container_image;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suppression {
    pub fingerprint: String,
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuppressionApplied {
    pub fingerprint: String,
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub root: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub findings: Vec<CryptoFinding>,
    #[serde(default)]
    pub dependency_graph: Vec<binary::DependencyGraphFinding>,
    pub warnings: Vec<String>,
    pub counts: Counts,
    /// True when a configured resource budget stopped the scan early. The report still
    /// contains every finding observed before the budget was reached.
    #[serde(default)]
    pub partial: bool,
    /// Suppressions that matched findings in this scan (auditable; fingerprints only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<SuppressionApplied>,
}

/// Resource budgets applied while walking and scanning a directory.
#[derive(Debug, Clone, Copy)]
pub struct ScanLimits {
    pub max_files: usize,
    pub max_total_bytes: u64,
    pub max_runtime: Duration,
    pub max_binary_bytes: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_files: 10_000,
            max_total_bytes: 512 * 1024 * 1024,
            max_runtime: Duration::from_secs(300),
            max_binary_bytes: crate::scanner::binary::DEFAULT_MAX_BINARY_BYTES as u64,
        }
    }
}

impl ScanLimits {
    pub fn from_env() -> Self {
        let mut limits = Self::default();
        if let Some(value) = env_usize("PQC_GUARD_MAX_FILES") {
            limits.max_files = value;
        }
        if let Some(value) = env_u64("PQC_GUARD_MAX_TOTAL_BYTES") {
            limits.max_total_bytes = value;
        }
        if let Some(value) = env_u64("PQC_GUARD_MAX_RUNTIME_SECS") {
            limits.max_runtime = Duration::from_secs(value);
        }
        if let Some(value) = env_u64("PQC_GUARD_MAX_BINARY_BYTES") {
            limits.max_binary_bytes = value;
        }
        limits
    }
}

fn env_usize(name: &str) -> Option<usize> {
    std::env::var(name).ok()?.parse().ok()
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

/// Walk `root`, parse every supported source file, and aggregate findings.
pub fn scan_directory(root: &Path) -> Result<ScanReport, ScanError> {
    scan_directory_with_limits(root, ScanLimits::from_env())
}

/// Pull a container image by reference and scan it into a report.
pub fn scan_image_reference(reference: &str) -> Result<ScanReport, ScanError> {
    let limits = ScanLimits::from_env();
    let deadline = std::time::Instant::now() + limits.max_runtime;
    let source = crate::scanner::container_image::resolve_source(Path::new("."), Some(reference))
        .map_err(ScanError::Io)?;
    let result =
        crate::scanner::container_image::scan_container_image_source(&source, &limits, deadline)
            .map_err(ScanError::Io)?;
    let findings = result.findings;
    let counts = counts_for(&findings);
    Ok(ScanReport {
        root: reference.to_string(),
        files_scanned: 1,
        files_skipped: 0,
        findings,
        dependency_graph: Vec::new(),
        warnings: Vec::new(),
        counts,
        partial: false,
        suppressed: Vec::new(),
    })
}

/// Scan a single file (e.g., container image tarball) and return a report.
pub fn scan_single_file(path: &Path) -> Result<ScanReport, ScanError> {
    let metadata = fs::metadata(path).map_err(|error| ScanError::Io(error.to_string()))?;
    if !metadata.is_file() {
        return Err(ScanError::NotADirectory(path.display().to_string()));
    }
    let path = &path
        .canonicalize()
        .map_err(|error| ScanError::Io(error.to_string()))?;

    let limits = ScanLimits::from_env();
    let started = std::time::Instant::now();
    let deadline = started + limits.max_runtime;
    let mut warnings = Vec::new();
    let mut partial = false;
    let mut findings = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;

    let rel = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let safe_path = path.to_path_buf();

    // Check if it's a container image
    if is_container_image(path) {
        if started >= deadline {
            warnings.push("scan stopped: runtime budget reached".to_string());
            partial = true;
        } else {
            match scan_container_image(&safe_path, &limits, deadline) {
                Ok(container_result) => {
                    findings.extend(container_result.findings);
                    files_scanned += 1;
                    if container_result.budget_exceeded {
                        partial = true;
                        warnings.push(format!(
                            "{}: container scan hit resource budget; findings are partial",
                            rel
                        ));
                    }
                    for layer in &container_result.layers {
                        if layer.packages.is_empty() {
                            warnings.push(format!(
                                "{}: layer {} ({}) had no package database (dpkg/rpm/apk)",
                                rel,
                                layer.layer_index,
                                &layer.layer_digest[..19.min(layer.layer_digest.len())]
                            ));
                        }
                    }
                }
                Err(reason) => {
                    if reason.contains("manifest")
                        || reason.contains("config")
                        || reason.contains("OCI")
                    {
                        warnings.push(format!(
                            "{}: skipped (not a valid OCI image tarball: {})",
                            rel, reason
                        ));
                    } else {
                        warnings.push(format!("{}: skipped ({})", rel, reason));
                    }
                    files_skipped += 1;
                }
            }
        }
    } else {
        // Unsupported file type
        warnings.push(format!("{}: skipped (unsupported file type)", rel));
        files_skipped += 1;
    }

    if started > deadline {
        warnings.push("scan exceeded runtime budget; findings are partial".to_string());
        partial = true;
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
        root: path.parent().unwrap_or(path).to_string_lossy().to_string(),
        files_scanned,
        files_skipped,
        findings,
        dependency_graph: Vec::new(),
        warnings,
        counts,
        partial,
        suppressed: Vec::new(),
    })
}

/// Walk `root` with explicit resource limits. The walk is single-pass and read-only; files that
/// exceed limits are reported in `warnings` and counted in `files_skipped`.
pub fn scan_directory_with_limits(
    root: &Path,
    limits: ScanLimits,
) -> Result<ScanReport, ScanError> {
    let metadata = fs::metadata(root).map_err(|error| ScanError::Io(error.to_string()))?;
    if !metadata.is_dir() {
        return Err(ScanError::NotADirectory(root.display().to_string()));
    }
    let root = &root
        .canonicalize()
        .map_err(|error| ScanError::Io(error.to_string()))?;

    // An OCI image layout directory is a single container image, not a tree of files.
    if root.join("oci-layout").is_file() {
        let deadline = Instant::now() + limits.max_runtime;
        let mut warnings = Vec::new();
        let mut partial = false;
        if Instant::now() >= deadline {
            warnings.push(format!(
                "{}: scan stopped: runtime budget reached",
                root.display()
            ));
            partial = true;
        }
        let source = crate::scanner::container_image::ImageSource::Layout(root.to_path_buf());
        let mut findings = Vec::new();
        let mut files_scanned = 0usize;
        let mut files_skipped = 0usize;
        match crate::scanner::container_image::scan_container_image_source(
            &source, &limits, deadline,
        ) {
            Ok(result) => {
                findings.extend(result.findings);
                files_scanned += 1;
                if result.budget_exceeded {
                    partial = true;
                    warnings.push(format!(
                        "{}: container scan hit resource budget; findings are partial",
                        root.display()
                    ));
                }
            }
            Err(reason) => {
                warnings.push(format!("{}: skipped ({reason})", root.display()));
                files_skipped += 1;
            }
        }
        let counts = counts_for(&findings);
        return Ok(ScanReport {
            root: root.to_string_lossy().to_string(),
            files_scanned,
            files_skipped,
            findings,
            dependency_graph: Vec::new(),
            warnings,
            counts,
            partial,
            suppressed: Vec::new(),
        });
    }

    let started = Instant::now();
    let deadline = started + limits.max_runtime;
    let mut warnings = Vec::new();
    let mut partial = false;
    let mut files: Vec<PathBuf> = Vec::new();
    let mut text_files: Vec<PathBuf> = Vec::new();
    let mut cert_files: Vec<PathBuf> = Vec::new();
    let mut dep_files: Vec<PathBuf> = Vec::new();
    let mut binary_files: Vec<PathBuf> = Vec::new();
    let mut container_files: Vec<PathBuf> = Vec::new();
    let mut discovered_bytes = 0u64;
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut dependency_graph: Vec<binary::DependencyGraphFinding> = Vec::new();

    let paths = match enumerate_root_files(root) {
        Ok(paths) => paths,
        Err(error) => {
            warnings.push(error.to_string());
            Vec::new()
        }
    };

    for (idx, path) in paths.into_iter().enumerate() {
        if Instant::now() >= deadline {
            warnings.push(format!(
                "scan stopped after {:?}: runtime budget reached",
                limits.max_runtime
            ));
            partial = true;
            break;
        }
        let len = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        if idx >= limits.max_files {
            warnings.push(format!(
                "scan stopped after {} files: file budget reached",
                limits.max_files
            ));
            partial = true;
            break;
        }
        if discovered_bytes.saturating_add(len) > limits.max_total_bytes {
            warnings.push(format!(
                "scan stopped after {} bytes: aggregate byte budget reached",
                discovered_bytes
            ));
            partial = true;
            break;
        }
        discovered_bytes = discovered_bytes.saturating_add(len);
        if is_container_image(&path) {
            container_files.push(path);
        } else if Language::from_path(&path).is_some() {
            files.push(path);
        } else if is_cert_file(&path) {
            cert_files.push(path);
        } else if crate::scanner::deps::is_dep_file(&path) {
            dep_files.push(path);
        } else if crate::scanner::binary::is_binary(&path) {
            binary_files.push(path);
        } else if len <= MAX_FILE_SIZE {
            text_files.push(path);
        } else {
            warnings.push(format!(
                "{}: skipped ({} bytes exceeds {} byte text scan limit; unsupported file type)",
                relative_path(root, &path),
                len,
                MAX_FILE_SIZE
            ));
            files_skipped += 1;
        }
    }
    files.sort();
    text_files.sort();
    cert_files.sort();
    dep_files.sort();
    binary_files.sort();

    // Bound worker concurrency to the number of CPUs (rayon's pool) and cap at 8 so a
    // many-core host cannot open an unbounded number of files at once.
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(8);
    let outcomes: Vec<FileOutcome> = if Instant::now() >= deadline {
        warnings.push("scan stopped before source parse pass: runtime budget reached".to_string());
        partial = true;
        Vec::new()
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .map_err(|error| ScanError::Io(error.to_string()))?;
        pool.install(|| {
            files
                .par_iter()
                .map_init(Parser::new, |parser, path| scan_file(parser, root, path))
                .collect()
        })
    };

    let mut findings = Vec::new();
    // files_scanned/files_skipped initialized before discovery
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

    for path in &cert_files {
        if Instant::now() >= deadline {
            warnings
                .push("scan stopped before certificate pass: runtime budget reached".to_string());
            partial = true;
            break;
        }
        let outcome = scan_cert_file(root, path);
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
    for path in &dep_files {
        if Instant::now() >= deadline {
            warnings
                .push("scan stopped before dependency pass: runtime budget reached".to_string());
            partial = true;
            break;
        }
        let rel = relative_path(root, path);
        match ensure_within_root(root, path) {
            Ok(safe_path) => {
                findings.extend(crate::scanner::deps::scan_dep_file(root, &safe_path));
                files_scanned += 1;
            }
            Err(reason) => {
                warnings.push(format!("{rel}: skipped ({reason})"));
                files_skipped += 1;
            }
        }
    }
    for path in &text_files {
        if Instant::now() >= deadline {
            warnings
                .push("scan stopped before secret-text pass: runtime budget reached".to_string());
            partial = true;
            break;
        }
        let outcome = scan_text_file(root, path);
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
    for path in &binary_files {
        if Instant::now() >= deadline {
            warnings.push("scan stopped before binary pass: runtime budget reached".to_string());
            partial = true;
            break;
        }
        let rel = relative_path(root, path);
        let safe_path = match ensure_within_root(root, path) {
            Ok(p) => p,
            Err(reason) => {
                warnings.push(format!("{rel}: skipped ({reason})"));
                files_skipped += 1;
                continue;
            }
        };
        match crate::scanner::binary::scan_binary_with_graph(
            root,
            &safe_path,
            limits.max_binary_bytes,
        ) {
            Ok((binary_findings, graph_findings)) => {
                findings.extend(binary_findings);
                dependency_graph.extend(graph_findings);
                files_scanned += 1;
            }
            Err(reason) => {
                warnings.push(format!("{rel}: skipped ({reason})"));
                files_skipped += 1;
            }
        }
    }

    // Process container image files
    for path in &container_files {
        if Instant::now() >= deadline {
            warnings.push(
                "scan stopped before container image pass: runtime budget reached".to_string(),
            );
            partial = true;
            break;
        }
        let rel = relative_path(root, path);
        let safe_path = match ensure_within_root(root, path) {
            Ok(p) => p,
            Err(reason) => {
                warnings.push(format!("{rel}: skipped ({reason})"));
                files_skipped += 1;
                continue;
            }
        };
        match scan_container_image(&safe_path, &limits, deadline) {
            Ok(container_result) => {
                findings.extend(container_result.findings);
                files_scanned += 1;
                // Add warnings from container scan
                for layer in &container_result.layers {
                    if layer.packages.is_empty() {
                        warnings.push(format!(
                            "{}: layer {} ({}) had no package database (dpkg/rpm/apk)",
                            rel,
                            layer.layer_index,
                            &layer.layer_digest[..19.min(layer.layer_digest.len())]
                        ));
                    }
                }
            }
            Err(reason) => {
                // If it's not a valid OCI tarball, skip with warning (not error)
                if reason.contains("manifest")
                    || reason.contains("config")
                    || reason.contains("OCI")
                {
                    warnings.push(format!(
                        "{}: skipped (not a valid OCI image tarball: {})",
                        rel, reason
                    ));
                } else {
                    warnings.push(format!("{}: skipped ({})", rel, reason));
                }
                files_skipped += 1;
            }
        }
    }

    if Instant::now() > deadline {
        warnings.push(format!(
            "scan exceeded {:?} runtime budget; findings are partial",
            limits.max_runtime
        ));
        partial = true;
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
        dependency_graph,
        warnings,
        counts,
        partial,
        suppressed: Vec::new(),
    })
}

/// Keep only Critical findings, recomputing counts.
/// Filter graph findings in critical-only reports
pub fn filter_critical(report: &ScanReport) -> ScanReport {
    let mut filtered = report.clone();
    filtered
        .findings
        .retain(|finding| finding.risk == QuantumRisk::Critical);
    // Apply the same risk filter to the dependency graph so `--min-severity
    // critical` / MCP `severity=critical` do not leak Moderate graph findings
    // into JSON and CBOM output.
    filtered
        .dependency_graph
        .retain(|finding| finding.risk == QuantumRisk::Critical);
    filtered.counts = counts_for(&filtered.findings);
    filtered
}

#[derive(Debug, Clone, Deserialize)]
struct SuppressionFile {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    suppressions: Vec<Suppression>,
}

/// Load suppressions from JSON.
/// Accepted formats:
/// - v1 object: `{"version":1,"suppressions":[{"fingerprint":"...","rule_id":"...","reason":"..."}]}`
/// - legacy array: `[{"fingerprint":"..."}]`
pub fn load_suppressions(path: &Path) -> Result<Vec<Suppression>, ScanError> {
    let text = fs::read_to_string(path).map_err(|e| ScanError::Io(e.to_string()))?;
    if let Ok(file) = serde_json::from_str::<SuppressionFile>(&text) {
        if let Some(v) = file.version {
            if v != 1 {
                return Err(ScanError::Io(format!(
                    "unsupported suppression file version {v} in {} (supported: 1)",
                    path.display()
                )));
            }
        }
        if file.version.is_some()
            || !file.suppressions.is_empty()
            || text.contains("\"suppressions\"")
        {
            return Ok(file.suppressions);
        }
    }
    serde_json::from_str::<Vec<Suppression>>(&text).map_err(|e| {
        ScanError::Io(format!(
            "invalid suppression file {}: {e} (expected v1 object with version/suppressions or legacy array)",
            path.display()
        ))
    })
}

/// Apply occurrence-scoped suppressions by fingerprint (and optional rule_id).
/// Suppressed findings are removed from results but recorded for audit.
pub fn apply_suppressions(report: &mut ScanReport, suppressions: &[Suppression]) {
    if suppressions.is_empty() {
        return;
    }
    let mut applied = Vec::new();
    report.findings.retain(|f| {
        let matched = suppressions.iter().find(|s| {
            s.fingerprint == f.fingerprint && s.rule_id.as_deref().is_none_or(|r| r == f.rule_id)
        });
        if let Some(s) = matched {
            applied.push(SuppressionApplied {
                fingerprint: f.fingerprint.clone(),
                rule_id: f.rule_id.clone(),
                reason: s.reason.clone(),
            });
            false
        } else {
            true
        }
    });
    if !applied.is_empty() {
        report.warnings.push(format!(
            "suppressed {} finding(s) by fingerprint",
            applied.len()
        ));
        report.suppressed.extend(applied);
        report.counts = counts_for(&report.findings);
    }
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

fn ensure_within_root(root: &Path, path: &Path) -> Result<PathBuf, String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize root {}: {e}", root.display()))?;
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize {}: {e}", path.display()))?;
    if canonical == canonical_root || canonical.starts_with(&canonical_root) {
        Ok(canonical)
    } else {
        Err(format!("path escapes scan root: {}", path.display()))
    }
}

#[cfg(unix)]
fn openat_dirfd(
    dir: &std::fs::File,
    name: &std::ffi::OsStr,
    flags: i32,
) -> std::io::Result<std::fs::File> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let c = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path component contains NUL",
        )
    })?;
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Open a regular file rooted at `root` using fd/openat-style component walking on Unix.
/// This mitigates TOCTOU/symlink-swap races by:
/// - canonicalizing and containment-checking the logical path
/// - opening the root directory as a dirfd
/// - opening each path component with O_NOFOLLOW|O_CLOEXEC via openat (no symlink following)
/// - verifying the opened fd is a regular file and (on Linux) resolves under the root
/// - reading from the opened fd only
pub(crate) fn open_regular_within_root(
    root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<(fs::File, PathBuf, u64), String> {
    let canonical_root = root
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize root {}: {e}", root.display()))?;
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("failed to canonicalize {}: {e}", path.display()))?;
    if canonical != canonical_root && !canonical.starts_with(&canonical_root) {
        return Err(format!("path escapes scan root: {}", path.display()));
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let rel = canonical
            .strip_prefix(&canonical_root)
            .map_err(|_| format!("path escapes scan root: {}", path.display()))?;
        let root_dir = fs::File::open(&canonical_root)
            .map_err(|e| format!("failed to open scan root {}: {e}", canonical_root.display()))?;
        let mut cur = root_dir;
        let components: Vec<_> = rel
            .components()
            .filter_map(|c| match c {
                std::path::Component::Normal(s) => Some(s.to_os_string()),
                std::path::Component::CurDir => None,
                // Prefix/RootDir should not appear in a stripped relative path.
                _ => Some(std::ffi::OsString::from(c.as_os_str())),
            })
            .collect();
        if components.is_empty() {
            return Err(format!(
                "refusing to scan scan root as a file: {}",
                path.display()
            ));
        }
        for (i, comp) in components.iter().enumerate() {
            let last = i + 1 == components.len();
            let flags = libc::O_CLOEXEC
                | libc::O_NOFOLLOW
                | if last {
                    libc::O_RDONLY
                } else {
                    libc::O_RDONLY | libc::O_DIRECTORY
                };
            cur = openat_dirfd(&cur, comp.as_os_str(), flags).map_err(|e| {
                format!(
                    "failed to open path component {:?} for {}: {e}",
                    comp,
                    path.display()
                )
            })?;
            // Defense-in-depth: intermediate component must be a directory.
            if !last {
                let m = cur
                    .metadata()
                    .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
                if !m.is_dir() {
                    return Err(format!(
                        "path component is not a directory: {}",
                        path.display()
                    ));
                }
            }
        }
        let file = cur;
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        // Linux: verify the opened fd resolves under the canonical root.
        #[cfg(target_os = "linux")]
        {
            let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
            if let Ok(resolved) = fs::read_link(&fd_path) {
                if resolved != canonical_root && !resolved.starts_with(&canonical_root) {
                    return Err(format!(
                        "opened file resolves outside scan root: {}",
                        path.display()
                    ));
                }
            }
        }
        if meta.len() > max_bytes {
            return Err(format!(
                "{} bytes exceeds {} byte limit",
                meta.len(),
                max_bytes
            ));
        }
        // Keep the legacy lstat inode identity check best-effort for diagnostics (non-fatal mismatch is impossible here
        // because O_NOFOLLOW opened the final component). We still reject symlink lstat.
        let lmeta = fs::symlink_metadata(&canonical)
            .map_err(|e| format!("failed to lstat {}: {e}", path.display()))?;
        if lmeta.file_type().is_symlink() {
            return Err(format!("refusing to scan symlink: {}", path.display()));
        }
        Ok((file, canonical, meta.len()))
    }

    #[cfg(not(unix))]
    {
        let lmeta = fs::symlink_metadata(&canonical)
            .map_err(|e| format!("failed to lstat {}: {e}", path.display()))?;
        if lmeta.file_type().is_symlink() {
            return Err(format!("refusing to scan symlink: {}", path.display()));
        }
        if !lmeta.is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        let file = fs::File::open(&canonical)
            .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("failed to stat {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("not a regular file: {}", path.display()));
        }
        if meta.len() > max_bytes {
            return Err(format!(
                "{} bytes exceeds {} byte limit",
                meta.len(),
                max_bytes
            ));
        }
        Ok((file, canonical, meta.len()))
    }
}

fn scan_file(parser: &mut Parser, root: &Path, path: &Path) -> FileOutcome {
    let rel_path = relative_path(root, path);
    let (mut file, canonical, _len) = match open_regular_within_root(root, path, MAX_FILE_SIZE) {
        Ok(v) => v,
        Err(e) => return FileOutcome::skipped(format!("{rel_path}: skipped ({e})")),
    };
    let mut bytes = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut file, &mut bytes) {
        return FileOutcome::skipped(format!("{rel_path}: {error}"));
    }
    let source = match String::from_utf8(bytes) {
        Ok(source) => source,
        Err(error) => {
            return FileOutcome::skipped(format!("{rel_path}: skipped (invalid UTF-8: {error})"));
        }
    };
    let Some(language) = Language::from_path(&canonical) else {
        return FileOutcome::skipped(format!("{rel_path}: unsupported file type"));
    };
    match scan_with_parser(parser, language, &rel_path, &source) {
        Ok(mut findings) => {
            findings.extend(crate::scanner::secrets::scan_secrets(
                Path::new(&rel_path),
                &source,
            ));
            FileOutcome {
                findings,
                warning: None,
                skipped: false,
            }
        }
        Err(error) => FileOutcome::skipped(format!("{rel_path}: {error}")),
    }
}

/// Scan a non-source text file for secrets within the per-file size cap.
fn scan_text_file(root: &Path, path: &Path) -> FileOutcome {
    let rel_path = relative_path(root, path);
    let (mut file, _canonical, _len) = match open_regular_within_root(root, path, MAX_FILE_SIZE) {
        Ok(v) => v,
        Err(e) => return FileOutcome::skipped(format!("{rel_path}: skipped ({e})")),
    };
    let mut bytes = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut file, &mut bytes) {
        return FileOutcome::skipped(format!("{rel_path}: {error}"));
    }
    let source = match String::from_utf8(bytes) {
        Ok(source) => source,
        Err(error) => {
            return FileOutcome::skipped(format!("{rel_path}: skipped (invalid UTF-8: {error})"));
        }
    };
    FileOutcome {
        findings: crate::scanner::secrets::scan_secrets(Path::new(&rel_path), &source),
        warning: None,
        skipped: false,
    }
}

fn scan_cert_file(root: &Path, path: &Path) -> FileOutcome {
    let rel_path = relative_path(root, path);
    let (mut file, _canonical, _len) = match open_regular_within_root(root, path, MAX_FILE_SIZE) {
        Ok(v) => v,
        Err(e) => return FileOutcome::skipped(format!("{rel_path}: skipped ({e})")),
    };
    let mut bytes = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut file, &mut bytes) {
        return FileOutcome::skipped(format!("{rel_path}: {error}"));
    }

    let mut findings = Vec::new();
    let mut parsed_any = false;

    // Certificate files can also contain private keys or other secrets. Scan the PEM text with
    // the secret rules as well so `.pem`/`.crt`/`.cer` files are not a blind spot. Findings only
    // carry the redacted marker, never key material.
    if let Ok(text) = std::str::from_utf8(&bytes) {
        findings.extend(crate::scanner::secrets::scan_secrets(
            Path::new(&rel_path),
            text,
        ));
    }

    // Try PEM (possibly multiple certs).
    let mut remaining = bytes.as_slice();
    while !remaining.is_empty() {
        match parse_x509_pem(remaining) {
            Ok((rest, pem)) => {
                remaining = rest;
                if let Ok(cert) = pem.parse_x509() {
                    parsed_any = true;
                    if let Some(f) = cert_finding(&rel_path, &cert) {
                        findings.push(f);
                    }
                }
                // skip trailing whitespace/newlines
                while !remaining.is_empty()
                    && (remaining[0] == b'\n' || remaining[0] == b'\r' || remaining[0] == b' ')
                {
                    remaining = &remaining[1..];
                }
                if remaining.is_empty() {
                    break;
                }
            }
            Err(_) => break,
        }
    }

    // If no PEM parsed, try DER.
    if !parsed_any {
        if let Ok((_, cert)) = parse_x509_certificate(&bytes) {
            parsed_any = true;
            if let Some(f) = cert_finding(&rel_path, &cert) {
                findings.push(f);
            }
        }
    }

    if !parsed_any && findings.is_empty() {
        return FileOutcome::skipped(format!("{rel_path}: unsupported file type"));
    }
    FileOutcome {
        findings,
        warning: None,
        skipped: false,
    }
}

/// Public wrapper used by the labelled corpus to extract certificate findings.
pub fn cert_file_findings(root: &Path, path: &Path) -> Vec<CryptoFinding> {
    scan_cert_file(root, path).findings
}

fn cert_finding(rel_path: &str, cert: &X509Certificate) -> Option<CryptoFinding> {
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_string();
    let (primitive, bits) = if oid == "1.2.840.113549.1.1.1" {
        let bits = spki
            .parsed()
            .ok()
            .map(|pk| match pk {
                PublicKey::RSA(rsa) => rsa.key_size(),
                _ => 0,
            })
            .unwrap_or(0);
        (
            format!("RSA-{}", if bits == 0 { 2048 } else { bits }),
            Some(if bits == 0 { 2048 } else { bits as u32 }),
        )
    } else if oid == "1.2.840.10045.2.1" {
        ("ECDSA".to_string(), None)
    } else if oid == "1.3.101.112" {
        ("EdDSA".to_string(), None)
    } else if oid == "1.2.840.10040.4.1" {
        ("DSA".to_string(), None)
    } else {
        return None;
    };

    let risk = QuantumRisk::Critical;
    let nist_replacement = match primitive.split('-').next().unwrap_or("") {
        "RSA" => "ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204) by use",
        "ECDSA" => "ML-DSA-65 (FIPS 204)",
        "EdDSA" => "ML-DSA-65 (FIPS 204)",
        "DSA" => "ML-DSA-65 (FIPS 204)",
        _ => "ML-KEM-768 (FIPS 203)",
    };
    use uuid::Uuid;
    let fingerprint = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("{rel_path}\x1fcert:{primitive}\x1f").as_bytes(),
    )
    .to_string();
    let id = Uuid::new_v5(
        &Uuid::NAMESPACE_URL,
        format!("{fingerprint}\x1f1").as_bytes(),
    )
    .to_string();
    Some(CryptoFinding {
        id,
        fingerprint,
        rule_id: "pqc-cert-classical".to_string(),
        file_path: rel_path.to_string(),
        line_start: 1,
        line_end: 1,
        language: "cert".to_string(),
        primitive,
        bits,
        curve: None,
        risk,
        code_snippet: String::new(),
        nist_replacement: nist_replacement.to_string(),
        recommended_crate_or_pkg: "openssl / rustls / cryptography".to_string(),
    })
}

fn is_cert_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()),
        Some(ext) if matches!(ext.as_str(), "pem" | "crt" | "cer" | "der")
    )
}

fn is_container_image(path: &Path) -> bool {
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

fn is_ignored_dir_name(name: &std::ffi::OsStr) -> bool {
    match name.to_str() {
        Some(name) => IGNORED_DIRS.contains(&name),
        None => false,
    }
}

/// Type of a directory entry as reported by `std::fs::read_dir`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirentType {
    Dir,
    Regular,
    Symlink,
    Other,
}

#[cfg(unix)]
fn dirent_type_from_std(file_type: &std::fs::FileType) -> DirentType {
    if file_type.is_symlink() {
        DirentType::Symlink
    } else if file_type.is_dir() {
        DirentType::Dir
    } else if file_type.is_file() {
        DirentType::Regular
    } else {
        DirentType::Other
    }
}

/// Open a directory as a dirfd with `O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_RDONLY`.
/// Refuses symlinked directories at the open level.
#[cfg(unix)]
fn open_dir_fd(path: &Path) -> Result<std::fs::File, ScanError> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| ScanError::Io(format!("invalid path: {e}")))?;
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(ScanError::Io(format!(
            "failed to open dir {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Verify an opened dirfd resolves under `canonical_root` via `/proc/self/fd` (Linux).
#[cfg(target_os = "linux")]
fn verify_fd_under_root(dirfd: &std::fs::File, canonical_root: &Path) -> Result<(), ScanError> {
    use std::os::unix::io::AsRawFd;
    let fd_path = format!("/proc/self/fd/{}", dirfd.as_raw_fd());
    match std::fs::read_link(&fd_path) {
        Ok(resolved) => {
            if resolved != canonical_root && !resolved.starts_with(canonical_root) {
                return Err(ScanError::Io(format!(
                    "opened directory resolves outside scan root: {}",
                    canonical_root.display()
                )));
            }
            Ok(())
        }
        Err(_) => Ok(()),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn verify_fd_under_root(_dirfd: &std::fs::File, _canonical_root: &Path) -> Result<(), ScanError> {
    Ok(())
}

/// Walk a directory recursively, collecting regular files.
///
/// The directory itself was opened as a dirfd (refusing symlinks at open time). Descent into
/// each subdirectory uses `openat(dirfd, name, O_DIRECTORY|O_NOFOLLOW)`, so a subdirectory
/// that has been swapped to a symlink is refused at the openat level and cannot redirect the
/// walk outside the root. On Linux each opened dirfd is verified to resolve under the root
/// via `/proc/self/fd`. Directory listing uses `read_dir` for entry names; the security
/// boundary is the fd-based open/containment checks, not the listing mechanism.
#[cfg(unix)]
fn walk_dir_fd(
    dirfd: &std::fs::File,
    canonical_root: &Path,
    dir_path: &Path,
    out: &mut Vec<PathBuf>,
) -> Result<(), ScanError> {
    let entries = std::fs::read_dir(dir_path).map_err(|e| ScanError::Io(e.to_string()))?;
    for entry in entries {
        let entry = entry.map_err(|e| ScanError::Io(e.to_string()))?;
        let file_type = entry
            .file_type()
            .map_err(|e| ScanError::Io(e.to_string()))?;
        let dtype = dirent_type_from_std(&file_type);
        if is_ignored_dir_name(entry.file_name().as_os_str()) {
            continue;
        }
        match dtype {
            DirentType::Dir => {
                // Descend via openat with O_DIRECTORY|O_NOFOLLOW: a symlinked subdirectory
                // is refused here (ELOOP) and cannot redirect the walk outside the root.
                let sub_dirfd = openat_dirfd(
                    dirfd,
                    entry.file_name().as_os_str(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
                .map_err(|e| {
                    ScanError::Io(format!(
                        "failed to open dir {}/{}: {e}",
                        dir_path.display(),
                        entry.file_name().to_string_lossy()
                    ))
                })?;
                #[cfg(target_os = "linux")]
                verify_fd_under_root(&sub_dirfd, canonical_root)?;
                let sub_path = dir_path.join(entry.file_name());
                walk_dir_fd(&sub_dirfd, canonical_root, &sub_path, out)?;
            }
            DirentType::Regular => {
                out.push(dir_path.join(entry.file_name()));
            }
            DirentType::Symlink | DirentType::Other => {}
        }
    }
    Ok(())
}

/// Enumerate all regular files under `root` using fd/openat-rooted directory traversal.
///
/// The root is opened as a dirfd with `O_DIRECTORY|O_NOFOLLOW` (refusing a symlinked root).
/// Descent into subdirectories uses `openat(dirfd, name, O_DIRECTORY|O_NOFOLLOW)`, so
/// symlinked directories are refused at the openat level and cannot redirect the walk outside
/// the root. On Linux each opened dirfd is verified to resolve under the canonical root via
/// `/proc/self/fd`.
#[cfg(target_os = "linux")]
fn enumerate_root_files(root: &Path) -> Result<Vec<PathBuf>, ScanError> {
    let canonical_root = root
        .canonicalize()
        .map_err(|e| ScanError::Io(e.to_string()))?;
    let root_dir = open_dir_fd(root)?;
    verify_fd_under_root(&root_dir, &canonical_root)?;
    let mut out = Vec::new();
    walk_dir_fd(&root_dir, &canonical_root, root, &mut out)?;
    out.sort();
    Ok(out)
}

/// Fallback enumeration on non-Linux platforms: path-based `read_dir` walk that still
/// refuses symlinked directories.
#[cfg(not(target_os = "linux"))]
fn enumerate_root_files(root: &Path) -> Result<Vec<PathBuf>, ScanError> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ScanError> {
        let entries = std::fs::read_dir(dir).map_err(|e| ScanError::Io(e.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|e| ScanError::Io(e.to_string()))?;
            let file_type = entry
                .file_type()
                .map_err(|e| ScanError::Io(e.to_string()))?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if is_ignored_dir_name(&entry.file_name()) {
                    continue;
                }
                walk(&entry.path(), out)?;
            } else if file_type.is_file() {
                out.push(entry.path());
            }
        }
        Ok(())
    }

    let mut out = Vec::new();
    walk(root, &mut out)?;
    out.sort();
    Ok(out)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    #[cfg(unix)]
    #[test]
    fn open_regular_within_root_rejects_symlink_swap_target() {
        let root = std::env::temp_dir().join(format!("pqc-openat-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("pqc-openat-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let outside_file = outside.join("leak.txt");
        std::fs::write(&outside_file, "aws=AKIAIOSFODNN7EXAMPLE\n").unwrap();
        let target = root.join("target.txt");
        // Start as symlink to outside: must be rejected.
        std::os::unix::fs::symlink(&outside_file, &target).unwrap();
        let err = open_regular_within_root(&root, &target, 1024 * 1024).unwrap_err();
        assert!(
            err.contains("symlink")
                || err.contains("failed to open")
                || err.contains("escapes scan root"),
            "{err}"
        );

        // Race: swap while opening repeatedly; never return outside content.
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let target2 = target.clone();
        let outside2 = outside_file.clone();
        let swapper = thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&target2);
                let _ = std::os::unix::fs::symlink(&outside2, &target2);
                let _ = std::fs::remove_file(&target2);
                let _ = std::fs::write(&target2, "safe=hello\n");
            }
        });
        for _ in 0..200 {
            if let Ok((mut f, _, _)) = open_regular_within_root(&root, &target, 1024 * 1024) {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut f, &mut s).unwrap();
                assert!(
                    !s.contains("AKIAIOSFODNN7EXAMPLE"),
                    "leaked outside canary: {s}"
                );
            }
            // Err is expected when swapped to symlink.
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn enumerate_root_files_returns_regular_files_without_following_symlinks() {
        let base = std::env::temp_dir().join(format!("pqc-enumerate-{}", std::process::id()));
        let root = base.join("root");
        let outside = base.join("outside");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a.go"), "package a\n").unwrap();
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub").join("b.go"), "package b\n").unwrap();
        std::fs::write(outside.join("c.go"), "package c\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();

        let paths = enumerate_root_files(&root).unwrap();
        let rel: Vec<String> = paths
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().to_string())
            .collect();
        assert!(rel.contains(&"a.go".to_string()), "missing a.go: {rel:?}");
        assert!(
            rel.contains(&"sub/b.go".to_string()),
            "missing sub/b.go: {rel:?}"
        );
        assert!(
            !rel.contains(&"link/c.go".to_string()) && !rel.contains(&"link".to_string()),
            "must not follow symlink: {rel:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn enumerate_root_files_concurrent_symlink_swap_never_leaks_outside() {
        let base = std::env::temp_dir().join(format!("pqc-enumerate-race-{}", std::process::id()));
        let root = base.join("root");
        let real_dir = root.join("real_dir");
        let outside_dir = base.join("outside_dir");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&real_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(real_dir.join("secret.go"), "package secret\n").unwrap();
        std::fs::write(outside_dir.join("leak.go"), "package leak\n").unwrap();
        let link = root.join("link");
        // Start pointing at real_dir (safe).
        std::os::unix::fs::symlink(&real_dir, &link).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let link2 = link.clone();
        let real_dir2 = real_dir.clone();
        let outside_dir2 = outside_dir.clone();
        let swapper = thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                let _ = std::fs::remove_file(&link2);
                let _ = std::os::unix::fs::symlink(&outside_dir2, &link2);
                let _ = std::fs::remove_file(&link2);
                let _ = std::os::unix::fs::symlink(&real_dir2, &link2);
            }
        });

        let mut saw_leak = false;
        for _ in 0..200 {
            let paths = enumerate_root_files(&root).unwrap();
            let rel: Vec<String> = paths
                .iter()
                .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().to_string())
                .collect();
            if rel.iter().any(|p| p.contains("leak")) {
                saw_leak = true;
            }
            assert!(
                !saw_leak,
                "leaked outside file during concurrent symlink swap: {rel:?}"
            );
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().unwrap();
        // When link points at real_dir, secret.go should be discoverable.
        let paths = enumerate_root_files(&root).unwrap();
        let rel: Vec<String> = paths
            .iter()
            .map(|p| p.strip_prefix(&root).unwrap().to_string_lossy().to_string())
            .collect();
        assert!(
            rel.iter().any(|p| p.ends_with("secret.go")),
            "real_dir secret.go should be enumerated: {rel:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
