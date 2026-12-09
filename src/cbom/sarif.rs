use serde_json::{json, Value};

use crate::scanner::rules::{QuantumRisk, RULES};
use crate::scanner::ScanReport;

/// Serialize a scan report as SARIF 2.1.0.
pub fn to_sarif(report: &ScanReport, version: &str) -> Value {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.rule_id,
                "shortDescription": {
                    "text": format!(
                        "{} {} is quantum-vulnerable",
                        rule.primitive, rule.crypto_function
                    )
                },
                "fullDescription": {
                    "text": format!(
                        "{} {} is quantum-vulnerable; migrate to {}.",
                        rule.primitive, rule.crypto_function, rule.nist_replacement
                    )
                },
                "helpUri": rule.help_uri,
                "properties": {
                    "tags": ["cryptography", "post-quantum", rule.risk.as_str()]
                },
                "defaultConfiguration": { "level": sarif_level(rule.risk) }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            json!({
                "ruleId": finding.rule_id,
                "level": sarif_level(finding.risk),
                "message": {
                    "text": format!(
                        "{} is quantum-vulnerable; migrate to {}",
                        finding.primitive, finding.nist_replacement
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": encode_uri(&finding.file_path) },
                        "region": {
                            "startLine": finding.line_start,
                            "endLine": finding.line_end,
                            "startColumn": 1
                        }
                    }
                }],
                "partialFingerprints": { "pqcGuard/v1": finding.fingerprint }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc-guard",
                    "version": version,
                    "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

fn sarif_level(risk: QuantumRisk) -> &'static str {
    match risk {
        QuantumRisk::Critical => "error",
        QuantumRisk::Moderate => "warning",
    }
}

fn encode_uri(path: &str) -> String {
    let mut encoded = String::new();
    for character in path.chars() {
        match character {
            '%' => encoded.push_str("%25"),
            ' ' => encoded.push_str("%20"),
            '#' => encoded.push_str("%23"),
            '?' => encoded.push_str("%3F"),
            _ => encoded.push(character),
        }
    }
    encoded
}
