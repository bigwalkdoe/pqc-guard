#![cfg(feature = "dashboard")]

// Fail-closed evidence signing: without a strong EVIDENCE_SIGNING_SECRET the
// evidence endpoints must not sign with any public/default/weak key.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use pqc_guard::dashboard::Storage;
use pqc_guard::dashboard::api::{AppState, router};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use tower::ServiceExt;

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

async fn status_of(app: axum::Router, uri: &str, token: Option<&str>) -> StatusCode {
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    app.oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
        .status()
}

fn set_secret(secret: Option<&str>) {
    match secret {
        Some(secret) => unsafe { std::env::set_var("EVIDENCE_SIGNING_SECRET", secret) },
        None => unsafe { std::env::remove_var("EVIDENCE_SIGNING_SECRET") },
    }
}

#[tokio::test]
async fn evidence_endpoint_fails_closed_without_strong_secret() {
    // Single-test binary: setting the secret per case cannot race with another
    // test in this process.
    for secret in [None, Some("changeme"), Some("short"), Some("dev")] {
        set_secret(secret);
        let app = app();
        assert_eq!(
            status_of(
                app.clone(),
                "/api/compliance/nist/evidence-pack?org=acme",
                Some("global-admin")
            )
            .await,
            StatusCode::INTERNAL_SERVER_ERROR,
            "weak or missing secret should be rejected",
        );
        assert_eq!(
            status_of(
                app,
                "/api/compliance/evidence-pack?org=acme",
                Some("global-admin")
            )
            .await,
            StatusCode::INTERNAL_SERVER_ERROR,
            "weak or missing secret should be rejected",
        );
    }
}
