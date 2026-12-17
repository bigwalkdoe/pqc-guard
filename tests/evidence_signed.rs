#![cfg(feature = "dashboard")]

// Positive path: a configured strong secret signs evidence reports, and the
// signature verifies with that secret (not with any public default).

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use pqc_guard::dashboard::Storage;
use pqc_guard::dashboard::api::{AppState, router, sign_evidence_pack};
use pqc_guard::dashboard::compliance::ComplianceReport;
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use tower::ServiceExt;

const SECRET: &str = "unit-test-evidence-secret-0123456789abcdef";

fn sample_report() -> ScanReport {
    ScanReport {
        root: ".".into(),
        files_scanned: 1,
        files_skipped: 0,
        partial: false,
        suppressed: vec![],
        findings: vec![CryptoFinding {
            id: "f1".into(),
            fingerprint: "fp1".into(),
            rule_id: "pqc-rsa-keygen".into(),
            file_path: "a.go".into(),
            line_start: 1,
            line_end: 1,
            language: "go".into(),
            primitive: "RSA-2048".into(),
            bits: Some(2048),
            curve: None,
            risk: QuantumRisk::Critical,
            code_snippet: "rsa.GenerateKey(nil, 2048)".into(),
            nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
            recommended_crate_or_pkg: "crypto/mlkem".into(),
        }],
        warnings: vec![],
        counts: Counts {
            total: 1,
            critical: 1,
            moderate: 0,
            by_language: Default::default(),
        },
    }
}

fn app() -> axum::Router {
    let state = AppState {
        storage: Arc::new(Storage::open_in_memory().unwrap()),
        token: Some("global-admin".to_string()),
        auth_required: true,
        tenants: Arc::new(Default::default()),
        tenant_roles: Arc::new(Default::default()),
        secure_cookies: false,
        sso_states: Arc::new(Mutex::new(Default::default())),
        webhook_url: None,
        audit_log: None,
        github_token: None,
        github_base_url: None,
        rate: Arc::new(Mutex::new((0, std::time::Instant::now()))),
    };
    state.storage.set_org_tier("acme", "team").unwrap();
    state
        .storage
        .insert_report("acme", "svc", "c1", Some("main"), &sample_report())
        .unwrap();
    router(state)
}

#[tokio::test]
async fn evidence_endpoint_uses_configured_secret() {
    // SAFETY: this is a single-test test binary; the value is fixed and never unset.
    unsafe {
        std::env::set_var("EVIDENCE_SIGNING_SECRET", SECRET);
    }

    let app = app();
    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/compliance/nist/evidence-pack?org=acme")
                .header(header::AUTHORIZATION, "Bearer global-admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let report: ComplianceReport = serde_json::from_slice(&bytes).unwrap();

    // Recompute the canonical signed payload and verify the HMAC with the
    // configured secret.
    let canonical = serde_json::json!({
        "org": report.org,
        "framework": report.framework.as_str(),
        "total_controls": report.total_controls,
        "compliant_controls": report.compliant_controls,
        "at_risk_controls": report.at_risk_controls,
        "not_applicable_controls": report.not_applicable_controls,
        "controls": report.controls,
    });
    let expected = sign_evidence_pack(canonical.to_string().as_bytes(), SECRET);
    assert_eq!(report.signature, expected);
}
