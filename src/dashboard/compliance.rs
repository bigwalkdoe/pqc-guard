//! Compliance export for NIST, FedRAMP, DORA and NIS2.
//!
//! Maps pqc-guard scan findings to cryptographic control requirements across
//! regulatory frameworks. Each control is marked `Compliant` (no vulnerable
//! finding covers it), `AtRisk` (a vulnerable finding covers it) or
//! `NotApplicable` (no scan data exists for any primitive it covers). The
//! resulting report is signed with HMAC-SHA256 so auditors can verify integrity.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use crate::dashboard::api::{
    AppState, check_auth, evidence_signing_secret, evidence_signing_secret_lenient,
    sign_evidence_pack,
};
use crate::dashboard::storage::ReportRow;

/// Regulatory framework used for the assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Framework {
    Nist,
    Fedramp,
    Dora,
    Nis2,
}

impl Framework {
    pub fn as_str(&self) -> &'static str {
        match self {
            Framework::Nist => "nist",
            Framework::Fedramp => "fedramp",
            Framework::Dora => "dora",
            Framework::Nis2 => "nis2",
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            Framework::Nist => "NIST (FIPS 203/204 migration guidance)",
            Framework::Fedramp => "FedRAMP (moderate baseline)",
            Framework::Dora => "DORA (ICT risk management)",
            Framework::Nis2 => "NIS2 (cybersecurity risk management)",
        }
    }

    pub fn all() -> &'static [Framework] {
        &[
            Framework::Nist,
            Framework::Fedramp,
            Framework::Dora,
            Framework::Nis2,
        ]
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Framework> {
        match s.to_ascii_lowercase().as_str() {
            "nist" => Some(Framework::Nist),
            "fedramp" => Some(Framework::Fedramp),
            "dora" => Some(Framework::Dora),
            "nis2" => Some(Framework::Nis2),
            _ => None,
        }
    }
}

/// Status of a single control within an assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlStatus {
    Compliant,
    AtRisk,
    NotApplicable,
}

/// A cryptographic control within a framework.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Control {
    pub id: String,
    pub name: String,
    pub framework: Framework,
    /// Cryptographic primitives this control covers.
    pub primitives: Vec<String>,
    /// Whether the control is mandatory or advisory.
    pub mandatory: bool,
    /// Remediation guidance.
    pub remediation: String,
}

/// Result of assessing one control against an organization's scan data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlAssessment {
    pub control: Control,
    pub status: ControlStatus,
    /// Finding IDs that put this control at risk (empty otherwise).
    pub finding_ids: Vec<String>,
    /// Repos where at-risk findings were observed.
    pub affected_repos: Vec<String>,
}

/// Signed compliance report for one organization and framework.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplianceReport {
    pub org: String,
    pub framework: Framework,
    pub generated_at: String,
    pub total_controls: usize,
    pub compliant_controls: usize,
    pub at_risk_controls: usize,
    pub not_applicable_controls: usize,
    pub controls: Vec<ControlAssessment>,
    pub signature: String,
    pub signature_alg: String,
}

/// Static control catalogue, keyed by framework.
static ALL_CONTROLS: LazyLock<Vec<Control>> = LazyLock::new(|| {
    vec![
        // NIST (FIPS 203/204 migration guidance).
        Control {
            id: "SC-13".into(),
            name: "Cryptographic Protection".into(),
            framework: Framework::Nist,
            primitives: vec!["RSA".into(), "ECDSA".into(), "DSA".into()],
            mandatory: true,
            remediation: "Transition to FIPS 203 ML-KEM and FIPS 204 ML-DSA.".into(),
        },
        Control {
            id: "SC-8".into(),
            name: "Transmission Confidentiality and Integrity".into(),
            framework: Framework::Nist,
            primitives: vec!["DH".into(), "ECDH".into()],
            mandatory: true,
            remediation: "Replace classical key exchange with ML-KEM-based encapsulation.".into(),
        },
        Control {
            id: "SC-12".into(),
            name: "Cryptographic Key Establishment and Management".into(),
            framework: Framework::Nist,
            primitives: vec!["RSA".into(), "ECDH".into(), "DH".into()],
            mandatory: true,
            remediation: "Use hybrid key establishment during the transition.".into(),
        },
        Control {
            id: "IA-7".into(),
            name: "Authentication Management".into(),
            framework: Framework::Nist,
            primitives: vec!["ECDSA".into(), "EdDSA".into(), "RSA".into()],
            mandatory: false,
            remediation: "Transition signatures to FIPS 204 ML-DSA.".into(),
        },
        Control {
            id: "SI-7".into(),
            name: "Software and Information Integrity".into(),
            framework: Framework::Nist,
            primitives: vec!["SHA-1".into()],
            mandatory: true,
            remediation: "Replace SHA-1 with SHA-256 or SHA-384.".into(),
        },
        // FedRAMP (moderate baseline).
        Control {
            id: "SC-13".into(),
            name: "Cryptographic Protection".into(),
            framework: Framework::Fedramp,
            primitives: vec!["RSA".into(), "ECDSA".into(), "DSA".into()],
            mandatory: true,
            remediation: "Transition to FIPS 203 ML-KEM and FIPS 204 ML-DSA.".into(),
        },
        Control {
            id: "SC-8".into(),
            name: "Transmission Confidentiality and Integrity".into(),
            framework: Framework::Fedramp,
            primitives: vec!["DH".into(), "ECDH".into()],
            mandatory: true,
            remediation: "Use ML-KEM-based key encapsulation for TLS and IPsec.".into(),
        },
        Control {
            id: "SC-12".into(),
            name: "Cryptographic Key Establishment and Management".into(),
            framework: Framework::Fedramp,
            primitives: vec!["RSA".into(), "ECDH".into(), "DH".into()],
            mandatory: true,
            remediation: "Implement hybrid classical/PQC key establishment.".into(),
        },
        Control {
            id: "IA-5".into(),
            name: "Authenticator Management".into(),
            framework: Framework::Fedramp,
            primitives: vec!["ECDSA".into(), "EdDSA".into()],
            mandatory: false,
            remediation: "Replace classical signatures with ML-DSA.".into(),
        },
        Control {
            id: "SC-28".into(),
            name: "Protection of Information at Rest".into(),
            framework: Framework::Fedramp,
            primitives: vec!["RSA".into(), "SHA-1".into()],
            mandatory: true,
            remediation: "Encrypt at rest with PQC-resistant algorithms; hash with SHA-256+."
                .into(),
        },
        // DORA (ICT risk management).
        Control {
            id: "ICT-01".into(),
            name: "Cryptographic Asset Inventory".into(),
            framework: Framework::Dora,
            primitives: vec![
                "RSA".into(),
                "ECDSA".into(),
                "DH".into(),
                "ECDH".into(),
                "DSA".into(),
                "SHA-1".into(),
            ],
            mandatory: true,
            remediation: "Maintain an inventory of classical crypto assets and plan migration."
                .into(),
        },
        Control {
            id: "ICT-02".into(),
            name: "Quantum-Readiness Assessment".into(),
            framework: Framework::Dora,
            primitives: vec!["RSA".into(), "ECDSA".into(), "DH".into(), "ECDH".into()],
            mandatory: true,
            remediation: "Assess harvest-now-decrypt-later exposure and prioritize migration."
                .into(),
        },
        Control {
            id: "ICT-03".into(),
            name: "Cryptographic Algorithm Transition".into(),
            framework: Framework::Dora,
            primitives: vec![
                "RSA".into(),
                "ECDSA".into(),
                "DH".into(),
                "ECDH".into(),
                "SHA-1".into(),
            ],
            mandatory: true,
            remediation: "Transition to FIPS 203/204 algorithms.".into(),
        },
        // NIS2 (cybersecurity risk management).
        Control {
            id: "AC-01".into(),
            name: "Cryptographic Risk Management".into(),
            framework: Framework::Nis2,
            primitives: vec![
                "RSA".into(),
                "ECDSA".into(),
                "DH".into(),
                "ECDH".into(),
                "SHA-1".into(),
            ],
            mandatory: true,
            remediation: "Manage cryptographic risk including the quantum threat.".into(),
        },
        Control {
            id: "AC-02".into(),
            name: "Secure Communications".into(),
            framework: Framework::Nis2,
            primitives: vec!["DH".into(), "ECDH".into(), "RSA".into()],
            mandatory: true,
            remediation: "Use quantum-resistant key exchange for communications.".into(),
        },
        Control {
            id: "AC-03".into(),
            name: "Cryptographic Integrity".into(),
            framework: Framework::Nis2,
            primitives: vec!["SHA-1".into(), "ECDSA".into(), "RSA".into()],
            mandatory: true,
            remediation: "Replace SHA-1 and classical signatures with PQC alternatives.".into(),
        },
    ]
});

/// Normalize a finding primitive to uppercase with any `pqc-` rule prefix removed.
fn normalize_primitive(primitive: &str) -> String {
    let upper = primitive.to_ascii_uppercase();
    upper.strip_prefix("PQC-").unwrap_or(&upper).to_string()
}

/// Match a finding primitive to a covered control primitive using token equality.
///
/// Token equality (rather than substring matching) prevents post-quantum names such as
/// `ML-DSA-65` from being mistaken for classical `DSA`.
fn primitive_matches(primitive: &str, covered: &str) -> bool {
    let full = normalize_primitive(primitive);
    let covered_upper = covered.to_ascii_uppercase();
    if full == covered_upper {
        return true;
    }
    let base = full.split('-').next().unwrap_or(&full);
    if base == covered_upper {
        return true;
    }
    let primitive_tokens: Vec<&str> = full.split('-').collect();
    let covered_tokens: Vec<&str> = covered_upper.split('-').collect();
    primitive_tokens == covered_tokens
}

/// Map a finding primitive to the control IDs that cover it.
fn primitive_to_control_ids(framework: Framework, primitive: &str) -> BTreeSet<String> {
    ALL_CONTROLS
        .iter()
        .filter(|c| c.framework == framework)
        .filter(|c| c.primitives.iter().any(|p| primitive_matches(primitive, p)))
        .map(|c| c.id.clone())
        .collect()
}

/// Assess an organization's compliance against a framework, signing the
/// canonical report with an explicit secret.
pub fn assess_compliance_with_secret(
    org: &str,
    framework: Framework,
    reports: &[ReportRow],
    secret: &str,
) -> ComplianceReport {
    let mut finding_controls: HashMap<String, Vec<String>> = HashMap::new();
    let mut finding_repos: HashMap<String, String> = HashMap::new();

    for report in reports {
        for finding in &report.report.findings {
            let ids = primitive_to_control_ids(framework, &finding.primitive);
            if !ids.is_empty() {
                finding_controls.insert(finding.id.clone(), ids.into_iter().collect());
                finding_repos.insert(finding.id.clone(), report.repo.clone());
            }
        }
    }

    let mut controls: Vec<ControlAssessment> = ALL_CONTROLS
        .iter()
        .filter(|c| c.framework == framework)
        .map(|control| {
            let mut affected: Vec<String> = Vec::new();
            let mut repos: BTreeSet<String> = BTreeSet::new();
            for (finding_id, ids) in &finding_controls {
                if ids.contains(&control.id) {
                    affected.push(finding_id.clone());
                    if let Some(repo) = finding_repos.get(finding_id) {
                        repos.insert(repo.clone());
                    }
                }
            }
            affected.sort();

            let status = if !affected.is_empty() {
                ControlStatus::AtRisk
            } else {
                let has_covered_scan_data = reports.iter().any(|r| {
                    r.report.findings.iter().any(|f| {
                        control
                            .primitives
                            .iter()
                            .any(|p| primitive_matches(&f.primitive, p))
                    })
                });
                if has_covered_scan_data {
                    ControlStatus::Compliant
                } else {
                    ControlStatus::NotApplicable
                }
            };

            ControlAssessment {
                control: control.clone(),
                status,
                finding_ids: affected,
                affected_repos: repos.into_iter().collect(),
            }
        })
        .collect();
    controls.sort_by(|a, b| a.control.id.cmp(&b.control.id));

    let total_controls = controls.len();
    let compliant_controls = controls
        .iter()
        .filter(|c| c.status == ControlStatus::Compliant)
        .count();
    let at_risk_controls = controls
        .iter()
        .filter(|c| c.status == ControlStatus::AtRisk)
        .count();
    let not_applicable_controls = controls
        .iter()
        .filter(|c| c.status == ControlStatus::NotApplicable)
        .count();

    // The signature covers only stable fields, so assessments are reproducible.
    let canonical = serde_json::json!({
        "org": org,
        "framework": framework.as_str(),
        "total_controls": total_controls,
        "compliant_controls": compliant_controls,
        "at_risk_controls": at_risk_controls,
        "not_applicable_controls": not_applicable_controls,
        "controls": controls,
    });
    let body = canonical.to_string();
    let signature = sign_evidence_pack(body.as_bytes(), secret);

    ComplianceReport {
        org: org.to_string(),
        framework,
        generated_at: chrono::Utc::now().to_rfc3339(),
        total_controls,
        compliant_controls,
        at_risk_controls,
        not_applicable_controls,
        controls,
        signature,
        signature_alg: "hmac-sha256".to_string(),
    }
}

/// Assess compliance using the configured signing secret when it is valid,
/// otherwise a random per-process key. HTTP evidence endpoints use
/// [`assess_compliance_signed`] so they fail closed instead of falling back.
pub fn assess_compliance(
    org: &str,
    framework: Framework,
    reports: &[ReportRow],
) -> ComplianceReport {
    let secret = evidence_signing_secret_lenient();
    assess_compliance_with_secret(org, framework, reports, &secret)
}

/// Build a signed compliance report for an HTTP response, failing closed when
/// the deployment has no strong evidence-signing secret configured.
pub fn assess_compliance_signed(
    org: &str,
    framework: Framework,
    reports: &[ReportRow],
) -> Result<ComplianceReport, StatusCode> {
    let secret = evidence_signing_secret()?;
    Ok(assess_compliance_with_secret(
        org, framework, reports, &secret,
    ))
}

/// List all controls for a framework, sorted by ID.
pub fn controls_for_framework(framework: Framework) -> Vec<Control> {
    let mut controls: Vec<Control> = ALL_CONTROLS
        .iter()
        .filter(|c| c.framework == framework)
        .cloned()
        .collect();
    controls.sort_by(|a, b| a.id.cmp(&b.id));
    controls
}

/// List the controls defined for a framework as a JSON value.
pub fn framework_controls_json(framework: Framework) -> serde_json::Value {
    serde_json::json!({
        "framework": framework.as_str(),
        "title": framework.title(),
        "controls": controls_for_framework(framework),
    })
}

/// GET /api/compliance/frameworks — list supported frameworks and their controls.
async fn list_frameworks() -> Json<serde_json::Value> {
    let frameworks: Vec<serde_json::Value> = Framework::all()
        .iter()
        .map(|f| framework_controls_json(*f))
        .collect();
    Json(serde_json::json!({ "frameworks": frameworks }))
}

/// GET /api/compliance/:framework/evidence-pack — signed assessment for a framework.
async fn framework_evidence_pack(
    State(state): State<AppState>,
    Path(framework): Path<String>,
    headers: HeaderMap,
) -> Result<Json<ComplianceReport>, StatusCode> {
    check_auth(&state, &headers)?;
    let framework = Framework::from_str(&framework).ok_or(StatusCode::BAD_REQUEST)?;
    let org = crate::dashboard::api::authenticated_org(&state, &headers)?
        .unwrap_or_else(|| "default".to_string());
    let org = authorize_framework_org(&state, &headers, &org)?;
    let reports = state
        .storage
        .org_aggregate(&org)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(assess_compliance_signed(&org, framework, &reports)?))
}

fn authorize_framework_org(
    state: &AppState,
    headers: &HeaderMap,
    org: &str,
) -> Result<String, StatusCode> {
    crate::dashboard::api::authorize_org(state, headers, org)?;
    Ok(org.to_string())
}

/// Compliance-specific routes. Added by `api::router` via `Router::merge`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/compliance/frameworks", get(list_frameworks))
        .route(
            "/api/compliance/:framework/evidence-pack",
            get(framework_evidence_pack),
        )
}
