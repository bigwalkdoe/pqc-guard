use std::fs;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tree_sitter::Parser;

use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

pub mod binary;
pub mod deps;
pub mod engine;
pub mod rules;
pub mod secrets;
pub mod tls_endpoint;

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
    let mut cert_files: Vec<PathBuf> = Vec::new();
    let mut dep_files: Vec<PathBuf> = Vec::new();
    let mut binary_files: Vec<PathBuf> = Vec::new();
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
                if !is_file {
                    continue;
                }
                if Language::from_path(entry.path()).is_some() {
                    files.push(entry.into_path());
                } else if is_cert_file(entry.path()) {
                    cert_files.push(entry.into_path());
                } else if crate::scanner::deps::is_dep_file(entry.path()) {
                    dep_files.push(entry.into_path());
                } else if crate::scanner::binary::is_binary(entry.path()) {
                    binary_files.push(entry.into_path());
                }
            }
            Err(error) => warnings.push(error.to_string()),
        }
    }
    files.sort();
    cert_files.sort();
    dep_files.sort();
    binary_files.sort();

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

    for path in &cert_files {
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
        findings.extend(crate::scanner::deps::scan_dep_file(root, path));
        files_scanned += 1;
    }
    for path in &binary_files {
        findings.extend(crate::scanner::binary::scan_binary(root, path));
        files_scanned += 1;
    }
    // Secret scanning (gitleaks-style) across all text files.
    let secret_findings = crate::scanner::secrets::scan_directory_secrets(root);
    files_scanned += secret_findings.len().min(1); // count as 1 if any
    findings.extend(secret_findings);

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

fn scan_cert_file(root: &Path, path: &Path) -> FileOutcome {
    let rel_path = relative_path(root, path);
    let metadata = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return FileOutcome::skipped(format!("{rel_path}: {e}")),
    };
    if metadata.len() > MAX_FILE_SIZE {
        return FileOutcome::skipped(format!(
            "{rel_path}: skipped ({} bytes exceeds 1 MiB limit)",
            metadata.len()
        ));
    }
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) => return FileOutcome::skipped(format!("{rel_path}: {e}")),
    };

    let mut findings = Vec::new();
    let mut parsed_any = false;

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

    if !parsed_any {
        return FileOutcome::skipped(format!("{rel_path}: unsupported file type"));
    }
    FileOutcome {
        findings,
        warning: None,
        skipped: false,
    }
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
