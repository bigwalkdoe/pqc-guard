use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::scanner::ScanReport;
use crate::scanner::binary::DependencyGraphFinding;
use crate::scanner::rules::{CryptoFinding, QuantumRisk, RULES};

/// Current time, honoring `SOURCE_DATE_EPOCH` for reproducible builds.
pub fn timestamp_now() -> DateTime<Utc> {
    std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .and_then(|seconds| DateTime::from_timestamp(seconds, 0))
        .unwrap_or_else(Utc::now)
}

/// Serialize a scan report as a CycloneDX 1.6 CBOM.
pub fn to_cbom(report: &ScanReport, timestamp: DateTime<Utc>) -> Value {
    let mut groups: BTreeMap<String, Vec<&CryptoFinding>> = BTreeMap::new();
    for finding in &report.findings {
        groups
            .entry(finding.primitive.clone())
            .or_default()
            .push(finding);
    }

    let mut components: Vec<Value> = groups
        .iter()
        .map(|(name, findings)| component(name, findings))
        .collect();

    // Add dependency graph findings as library components
    for dg in &report.dependency_graph {
        components.push(component_dependency_graph(dg));
    }

    components.sort_by(|a, b| {
        a["bom-ref"]
            .as_str()
            .unwrap_or_default()
            .cmp(b["bom-ref"].as_str().unwrap_or_default())
    });

    let bom_refs: Vec<&str> = components
        .iter()
        .filter_map(|component| component["bom-ref"].as_str())
        .collect();
    let serial = Uuid::new_v5(&Uuid::NAMESPACE_URL, bom_refs.join("\n").as_bytes());

    let root_name = Path::new(&report.root)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(&report.root);

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": timestamp.to_rfc3339_opts(SecondsFormat::Secs, true),
            "properties": [
                { "name": "pqc-guard:scanRoot", "value": report.root },
                { "name": "pqc-guard:filesScanned", "value": report.files_scanned.to_string() },
                { "name": "pqc-guard:filesSkipped", "value": report.files_skipped.to_string() },
                { "name": "pqc-guard:partial", "value": report.partial.to_string() },
                { "name": "pqc-guard:warnings", "value": report.warnings.join(" | ") }
            ],
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "pqc-guard",
                    "version": env!("CARGO_PKG_VERSION")
                }]
            },
            "component": {
                "type": "application",
                "bom-ref": "scan-target",
                "name": root_name
            }
        },
        "components": components
    })
}

fn component(name: &str, findings: &[&CryptoFinding]) -> Value {
    let is_protocol = name.eq_ignore_ascii_case("tls");
    let asset_type = if is_protocol { "protocol" } else { "algorithm" };
    let bom_ref = format!("crypto/{asset_type}/{}", slug(name));

    let mut functions: BTreeSet<String> = BTreeSet::new();
    let mut risk = QuantumRisk::Moderate;
    let mut bits: Option<u32> = None;
    let mut curve: Option<String> = None;
    let mut family = "";
    let mut occurrences: BTreeMap<(String, usize), Value> = BTreeMap::new();

    for finding in findings {
        if finding.risk == QuantumRisk::Critical {
            risk = QuantumRisk::Critical;
        }
        if bits.is_none() {
            bits = finding.bits;
        }
        if curve.is_none() {
            curve = finding.curve.clone();
        }
        if let Some(rule) = RULES.iter().find(|rule| rule.rule_id == finding.rule_id) {
            functions.insert(rule.crypto_function.to_string());
            family = rule.primitive;
        }
        occurrences
            .entry((finding.file_path.clone(), finding.line_start))
            .or_insert_with(|| {
                json!({
                    "location": finding.file_path,
                    "line": finding.line_start,
                    "additionalContext": finding.code_snippet
                })
            });
    }

    let mut crypto_properties = Map::new();
    crypto_properties.insert("assetType".into(), json!(asset_type));

    if is_protocol {
        crypto_properties.insert("protocolProperties".into(), json!({ "type": "tls" }));
    } else {
        let mut algorithm = Map::new();
        algorithm.insert(
            "primitive".into(),
            json!(cbom_primitive(family, &functions)),
        );
        if let Some(parameter_set) = parameter_set(name, family, bits) {
            algorithm.insert("parameterSetIdentifier".into(), json!(parameter_set));
        }
        if let Some(curve) = &curve {
            algorithm.insert("curve".into(), json!(curve));
        }
        algorithm.insert(
            "cryptoFunctions".into(),
            json!(
                functions
                    .iter()
                    .map(|function| cbom_function(function))
                    .collect::<Vec<_>>()
            ),
        );
        algorithm.insert("nistQuantumSecurityLevel".into(), json!(nist_level(risk)));
        crypto_properties.insert("algorithmProperties".into(), Value::Object(algorithm));
    }

    json!({
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "cryptoProperties": Value::Object(crypto_properties),
        "evidence": {
            "occurrences": occurrences.into_values().collect::<Vec<_>>()
        }
    })
}

fn slug(name: &str) -> String {
    let mut slug = String::new();
    for character in name.chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_string()
}

fn component_dependency_graph(dg: &DependencyGraphFinding) -> Value {
    json!({
        "type": "library",
        "bom-ref": dg.id,
        "name": format!("{}({})", dg.linked_lib, dg.primitive),
        "properties": [
            {"name": "linked_lib", "value": dg.linked_lib.clone()},
            {"name": "primitive", "value": dg.primitive.clone()},
            {"name": "kind", "value": format!("{:?}", dg.kind)},
            {"name": "link", "value": dg.link.as_deref().unwrap_or("unknown")},
            {"name": "risk", "value": dg.risk.as_str()},
        ],
    })
}

fn cbom_primitive(family: &str, functions: &BTreeSet<String>) -> &'static str {
    match family {
        "RSA" => {
            if functions.contains("sign") && !functions.contains("encrypt") {
                "signature"
            } else {
                "pke"
            }
        }
        "ECDSA" | "EdDSA" | "DSA" => "signature",
        "ECDH" | "DH" => "key-agree",
        "ML-KEM" => "kem",
        "SHA" | "SHA-1" => "hash",
        _ => "unknown",
    }
}

fn cbom_function(function: &str) -> &str {
    match function {
        "hash" => "digest",
        other => other,
    }
}

fn parameter_set(name: &str, family: &str, bits: Option<u32>) -> Option<String> {
    if let Some(bits) = bits {
        return Some(bits.to_string());
    }
    if matches!(family, "RSA" | "DSA" | "DH") {
        return name
            .rsplit_once('-')
            .and_then(|(_, tail)| tail.parse::<u32>().ok())
            .map(|value| value.to_string());
    }
    None
}

fn nist_level(risk: QuantumRisk) -> u8 {
    match risk {
        QuantumRisk::Critical => 0,
        QuantumRisk::Moderate => 1,
    }
}
