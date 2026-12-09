use crate::scanner::{CryptoFinding, QuantumRisk};
use std::path::Path;

const CLASSICAL_CRYPTO_PACKAGES: &[&str] = &[
    "rsa",
    "ecdsa",
    "ed25519",
    "ed25519-dalek",
    "x25519-dalek",
    "ring",
    "openssl",
    "openssl-sys",
    "rustls",
    "crypto",
    "pycryptodome",
    "pycryptodomex",
    "cryptography",
];

pub fn is_dep_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("Cargo.lock" | "go.mod" | "requirements.txt" | "Pipfile.lock" | "poetry.lock")
    )
}

pub fn scan_dep_file(root: &Path, path: &Path) -> Vec<CryptoFinding> {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    let Ok(content) = std::fs::read_to_string(path) else {
        return vec![];
    };
    let mut findings = Vec::new();
    let names = extract_package_names(path, &content);
    for name in names {
        let lower = name.to_ascii_lowercase().replace('_', "-");
        if CLASSICAL_CRYPTO_PACKAGES.contains(&lower.as_str()) {
            let fingerprint = uuid5(&format!("{rel}\x1fdep:{name}"));
            let id = uuid5(&format!("{fingerprint}\x1f1"));
            findings.push(CryptoFinding {
                id,
                fingerprint,
                rule_id: "pqc-dep-classical".to_string(),
                file_path: rel.clone(),
                line_start: 1,
                line_end: 1,
                language: "deps".to_string(),
                primitive: format!("DEP-{}", name),
                bits: None,
                curve: None,
                risk: QuantumRisk::Moderate,
                code_snippet: name.clone(),
                nist_replacement: "Review transitive dependency for PQC readiness".to_string(),
                recommended_crate_or_pkg: name,
            });
        }
    }
    findings
}

fn extract_package_names(path: &Path, content: &str) -> Vec<String> {
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname == "Cargo.lock" {
        // [[package]]\nname = "foo"
        let mut out = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("name = ") {
                let name = rest.trim().trim_matches('"');
                out.push(name.to_string());
            }
        }
        out
    } else if fname == "go.mod" {
        let mut out = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("require ") {
                // require foo v1.2.3
                if let Some(name) = rest.split_whitespace().next() {
                    out.push(name.to_string());
                }
            }
        }
        out
    } else {
        // requirements.txt / Pipfile.lock / poetry.lock: package names before == or =
        let mut out = Vec::new();
        for line in content.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let name = t
                .split(['=', '<', '>', ' ', ';', '['])
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                out.push(name.to_string());
            }
        }
        out
    }
}

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}
