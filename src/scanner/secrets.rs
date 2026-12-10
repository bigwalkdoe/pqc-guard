use crate::scanner::{CryptoFinding, QuantumRisk};
use regex::Regex;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

/// A secret detection rule.
struct SecretRule {
    id: &'static str,
    name: &'static str,
    pattern: Regex,
    risk: QuantumRisk,
}

static RULES: LazyLock<Vec<SecretRule>> = LazyLock::new(|| {
    vec![
        SecretRule {
            id: "secret-aws-access-key",
            name: "AWS Access Key ID",
            pattern: Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-aws-secret-key",
            name: "AWS Secret Access Key",
            pattern: Regex::new(r#"(?i)aws_secret_access_key\s*=\s*["']?[A-Za-z0-9/+=]{40}["']?"#).unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-github-token",
            name: "GitHub Personal Access Token",
            pattern: Regex::new(r"ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{36}").unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-generic-api-key",
            name: "Generic API Key",
            pattern: Regex::new(r#"(?i)(api[_-]?key|apikey)\s*[:=]\s*["']?[A-Za-z0-9_\-]{20,}["']?"#).unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-private-key",
            name: "Private Key",
            pattern: Regex::new(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----").unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-jwt",
            name: "JWT Token",
            pattern: Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}").unwrap(),
            risk: QuantumRisk::Moderate,
        },
        SecretRule {
            id: "secret-password",
            name: "Hardcoded Password",
            pattern: Regex::new(r#"(?i)(password|passwd|pwd)\s*[:=]\s*["'][^"']{8,}["']"#).unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-slack-token",
            name: "Slack Token",
            pattern: Regex::new(r"xox[baprs]-[0-9A-Za-z\-]{10,}").unwrap(),
            risk: QuantumRisk::Critical,
        },
        SecretRule {
            id: "secret-stripe-key",
            name: "Stripe Secret Key",
            pattern: Regex::new(r"sk_live_[0-9a-zA-Z]{24,}").unwrap(),
            risk: QuantumRisk::Critical,
        },
    ]
});

/// Scan a single file for secrets.
pub fn scan_secrets(path: &Path, content: &str) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();
    for (line_num, line) in content.lines().enumerate() {
        for rule in RULES.iter() {
            if rule.pattern.is_match(line) {
                let fp = uuid::Uuid::new_v5(
                    &uuid::Uuid::NAMESPACE_URL,
                    format!("{}:{}", path.display(), rule.id).as_bytes(),
                )
                .to_string();
                findings.push(CryptoFinding {
                    id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, fp.as_bytes()).to_string(),
                    fingerprint: fp,
                    rule_id: rule.id.to_string(),
                    file_path: path.display().to_string(),
                    line_start: line_num + 1,
                    line_end: line_num + 1,
                    language: "secrets".to_string(),
                    primitive: rule.name.to_string(),
                    bits: None,
                    curve: None,
                    risk: rule.risk,
                    code_snippet: "[REDACTED]".to_string(),
                    nist_replacement: "Remove secret from source; use environment variables or a secret manager (Vault, AWS Secrets Manager).".to_string(),
                    recommended_crate_or_pkg: "dotenv / vault".to_string(),
                });
            }
        }
    }
    findings
}

/// Scan a directory for secrets (all text files).
pub fn scan_directory_secrets(root: &Path) -> Vec<CryptoFinding> {
    use ignore::WalkBuilder;
    let mut findings = Vec::new();
    let walker = WalkBuilder::new(root)
        .standard_filters(true)
        .follow_links(false)
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let path = entry.path();
        // Skip binary files and large files
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() > 1024 * 1024 {
            continue;
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let content = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let rel = path.strip_prefix(root).unwrap_or(path);
        findings.extend(scan_secrets(rel, &content));
    }
    findings
}
