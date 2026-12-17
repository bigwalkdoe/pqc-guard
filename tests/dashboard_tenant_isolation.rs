#![cfg(feature = "dashboard")]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use pqc_guard::dashboard::Storage;
use pqc_guard::dashboard::api::{AppState, router};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use tower::ServiceExt;

fn finding(id: &str) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{id}"),
        fingerprint: id.into(),
        rule_id: "pqc-rsa-keygen".into(),
        file_path: "a.go".into(),
        line_start: 1,
        line_end: 1,
        language: "go".into(),
        primitive: "RSA-2048".into(),
        bits: Some(2048),
        curve: None,
        risk: QuantumRisk::Critical,
        code_snippet: "rsa.GenerateKey(rand.Reader, 2048)".into(),
        nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
        recommended_crate_or_pkg: "crypto/mlkem".into(),
    }
}

fn report() -> ScanReport {
    ScanReport {
        root: ".".into(),
        files_scanned: 1,
        files_skipped: 0,
        partial: false,
        suppressed: vec![],
        findings: vec![finding("f1")],
        warnings: vec![],
        counts: Counts {
            total: 1,
            critical: 1,
            moderate: 0,
            by_language: BTreeMap::new(),
        },
    }
}

fn state_with_two_tenants() -> AppState {
    let mut tenants = HashMap::new();
    tenants.insert("tok-a".to_string(), "tenant-a".to_string());
    tenants.insert("tok-b".to_string(), "tenant-b".to_string());
    let mut roles = HashMap::new();
    roles.insert("tok-a".to_string(), "admin".to_string());
    roles.insert("tok-b".to_string(), "admin".to_string());
    AppState {
        storage: Arc::new(Storage::open_in_memory().unwrap()),
        token: Some("global-admin".to_string()),
        auth_required: true,
        tenants: Arc::new(tenants),
        tenant_roles: Arc::new(roles),
        secure_cookies: false,
        sso_states: Arc::new(Mutex::new(HashMap::new())),
        webhook_url: None,
        audit_log: None,
        github_token: None,
        github_base_url: None,
        rate: Arc::new(Mutex::new((0, std::time::Instant::now()))),
    }
}

async fn send_raw(
    app: axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, axum::http::HeaderMap) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = if let Some(body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let response = app.oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let _ = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, headers)
}

async fn send(
    app: axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = if let Some(body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

async fn ingest(
    app: &axum::Router,
    token: &str,
    org: &str,
    repo: &str,
    commit: &str,
) -> StatusCode {
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/reports",
        Some(token),
        Some(serde_json::json!({
            "org": org,
            "repo": repo,
            "commit": commit,
            "branch": "main",
            "report": report()
        })),
    )
    .await;
    status
}

#[tokio::test]
async fn tenant_cannot_list_or_read_other_tenants_reports() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc", "c1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-b", "tenant-b", "svc", "c2").await,
        StatusCode::CREATED
    );

    // A listing repos sees only A, even if asking for tenant-b.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["org"], "tenant-a");
    assert_eq!(repos[0]["name"], "svc");

    // A cannot read B's report by id via B's repo name (same name) - should see only own data.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos/svc/reports?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reports: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["commit"], "c1");

    // B sees only B.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos/svc/reports?org=tenant-a",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reports: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["commit"], "c2");
}

#[tokio::test]
async fn tenant_cannot_delete_other_tenant_repo_or_get_its_data() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc", "c1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-b", "tenant-b", "svc", "c2").await,
        StatusCode::CREATED
    );

    // Tenant A tries to delete svc but scoped to own tenant; should not affect tenant B.
    let (status, _) = send(
        app.clone(),
        "DELETE",
        "/api/repos/svc?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT); // deletes within tenant-a only

    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos?org=tenant-a",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["org"], "tenant-b", "tenant B repo must remain");
}

#[tokio::test]
async fn tenant_routes_scope_org_overview_and_exports() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc-a", "c1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-b", "tenant-b", "svc-b", "c2").await,
        StatusCode::CREATED
    );

    for (token, own_org, other_repo) in [
        ("tok-a", "tenant-a", "svc-b"),
        ("tok-b", "tenant-b", "svc-a"),
    ] {
        let (status, body) = send(
            app.clone(),
            "GET",
            &format!("/api/overview?org={own_org}-wrong"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let overview: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(overview["org"], own_org);
        let repos = overview["repos"].as_array().unwrap();
        assert!(repos.iter().all(|r| r["org"] == own_org));
        assert!(repos.iter().all(|r| r["name"] != other_repo));

        let (status, body) = send(
            app.clone(),
            "GET",
            "/api/export?org=tenant-a",
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let exported: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(exported["org"], own_org);

        let (status, body) = send(
            app.clone(),
            "GET",
            "/api/export/csv?org=tenant-b",
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let csv = String::from_utf8(body).unwrap();
        assert!(
            !csv.contains(other_repo),
            "CSV must not contain other tenant repo"
        );
    }
}

#[tokio::test]
async fn tenant_cannot_use_admin_only_global_routes() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc-a", "c1").await,
        StatusCode::CREATED
    );

    // /api/stats is admin-only global; tenant token should be forbidden.
    let (status, _) = send(app.clone(), "GET", "/api/stats", Some("tok-a"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // /api/orgs is admin-only global.
    let (status, _) = send(app.clone(), "GET", "/api/orgs", Some("tok-a"), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // global admin can see.
    let (status, _) = send(app.clone(), "GET", "/api/stats", Some("global-admin"), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn cross_tenant_report_access_is_isolated() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc", "c1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-b", "tenant-b", "svc", "c2").await,
        StatusCode::CREATED
    );

    // Get B's report id.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos/svc/reports",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let reports: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    let b_id = reports[0]["id"].as_i64().unwrap();

    // Tenant A trying to fetch tenant B's report id under same repo name should not find it.
    let (status, _) = send(
        app.clone(),
        "GET",
        &format!("/api/repos/svc/reports/{b_id}?org=tenant-b"),
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Tenant A cannot see B's timeline/drift/findings/summary/remediation/pr/workflow.
    for path in [
        "/api/repos/svc/timeline?org=tenant-b",
        "/api/repos/svc/findings?org=tenant-b",
        "/api/repos/svc/summary?org=tenant-b",
        "/api/repos/svc/remediation?org=tenant-b",
        "/api/repos/svc/pr-template?org=tenant-b",
        "/api/repos/svc/workflow?org=tenant-b",
    ] {
        let (status, body) = send(app.clone(), "GET", path, Some("tok-a"), None).await;
        // Must not return tenant B data; either 404 or own-tenant empty/own data.
        if status == StatusCode::OK {
            let text = String::from_utf8_lossy(&body);
            assert!(
                !text.contains("c2"),
                "tenant A got tenant B data from {path}: {text}"
            );
        } else {
            assert!(matches!(
                status,
                StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
            ));
        }
    }
}

#[tokio::test]
async fn tenant_ingest_binds_org_to_token_not_body() {
    let st = state_with_two_tenants();
    let app = router(st.clone());

    // Tenant A tries to ingest into tenant-b by supplying org=tenant-b.
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/reports",
        Some("tok-a"),
        Some(serde_json::json!({
            "org": "tenant-b",
            "repo": "evil",
            "commit": "c1",
            "branch": "main",
            "report": report()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED); // request accepted but must be bound to tenant-a

    // tenant-b must not see it
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos?org=tenant-b",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert!(
        repos.is_empty(),
        "tenant-b should not see tenant-a ingest: {:?}",
        repos
    );

    // tenant-a sees it
    let (status, body) = send(app.clone(), "GET", "/api/repos", Some("tok-a"), None).await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["org"], "tenant-a");
}

fn ensure_evidence_secret() {
    // The compliance evidence endpoint requires a strong signing secret. Set a
    // fixed test-only value so signed routes can be exercised; the fail-closed
    // path without a secret is covered by tests/evidence_secret.rs in a clean
    // process. This is a test process, so the global value is never unset.
    unsafe {
        std::env::set_var(
            "EVIDENCE_SIGNING_SECRET",
            "test-evidence-signing-secret-0123456789abcdef",
        );
    }
}

#[tokio::test]
async fn tenant_cannot_access_other_tenant_data_routes() {
    ensure_evidence_secret();
    let st = state_with_two_tenants();
    st.storage.set_org_tier("tenant-a", "team").unwrap();
    st.storage.set_org_tier("tenant-b", "team").unwrap();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc", "c1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc", "c2").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-b", "tenant-b", "svc", "b1").await,
        StatusCode::CREATED
    );

    // Routes that must return only tenant-a data even when org=tenant-b is requested.
    let ok_json_routes = [
        "/api/alerts?org=tenant-b",
        "/api/top-findings?org=tenant-b",
        "/api/history?org=tenant-b",
        "/api/findings?q=RSA&org=tenant-b",
        "/api/compare?repo1=svc&repo2=svc&org=tenant-b",
        "/api/org/aggregate?org=tenant-b",
        "/api/compliance/evidence-pack?org=tenant-b",
    ];
    for path in ok_json_routes {
        let (status, body) = send(app.clone(), "GET", path, Some("tok-a"), None).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("\"b1\""), "tenant B leak via {path}: {text}");
        assert!(
            !text.contains("tenant-b"),
            "tenant B org leak via {path}: {text}"
        );
    }

    // Drift/timeline/remediation/summary/pr/workflow for same-named repo must not expose B.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos/svc/drift?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "drift");
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("c1") || text.contains("c2"));
    assert!(!text.contains("b1"));

    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos/svc/pr-remediation?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8_lossy(&body);
    assert!(!text.contains("b1"));

    // Batch ingest must bind to token org.
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/reports/batch",
        Some("tok-a"),
        Some(serde_json::json!({
            "reports": [{
                "org": "tenant-b",
                "repo": "batch-evil",
                "commit": "c9",
                "branch": "main",
                "report": report()
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/repos?org=tenant-b",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert!(
        repos.iter().all(|r| r["name"] != "batch-evil"),
        "batch ingest leaked: {repos:?}"
    );

    // Tenant cannot delete another org.
    let (status, _) = send(
        app.clone(),
        "DELETE",
        "/api/orgs/tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn global_admin_routes_require_global_admin() {
    let st = state_with_two_tenants();
    let app = router(st.clone());

    for (method, path) in [
        ("GET", "/api/stats"),
        ("GET", "/api/orgs"),
        ("GET", "/api/config"),
        ("POST", "/api/onboard"),
        ("POST", "/api/webhook/test"),
    ] {
        let body = if path == "/api/onboard" {
            Some(serde_json::json!({"org":"x","tier":"community"}))
        } else {
            None
        };
        let (status, _) = send(app.clone(), method, path, Some("tok-a"), body).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "tenant admin must not access {method} {path}"
        );
    }

    // Global admin can access.
    let (status, _) = send(app.clone(), "GET", "/api/stats", Some("global-admin"), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(app.clone(), "GET", "/api/orgs", Some("global-admin"), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn tenant_cannot_read_or_write_other_tenant_sso_config() {
    let st = state_with_two_tenants();
    let app = router(st.clone());

    let sso_body = serde_json::json!({
        "org": "tenant-b",
        "provider": "oidc",
        "issuer": "https://issuer.example",
        "client_id": "cid",
        "client_secret": "csecret",
        "redirect_uri": "https://app.example/cb",
        "scopes": "openid profile email"
    });
    // Tenant A cannot configure tenant B SSO.
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/sso/configure",
        Some("tok-a"),
        Some(sso_body),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Tenant B configures own SSO.
    let sso_body_b = serde_json::json!({
        "org": "tenant-b",
        "provider": "oidc",
        "issuer": "https://issuer.example",
        "client_id": "cid",
        "client_secret": "csecret",
        "redirect_uri": "https://app.example/cb",
        "scopes": "openid profile email"
    });
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/sso/configure",
        Some("tok-b"),
        Some(sso_body_b),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // Tenant A cannot read tenant B SSO config.
    let (status, _) = send(
        app.clone(),
        "GET",
        "/api/sso/config?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Tenant B can read own.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/sso/config?org=tenant-b",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cfg: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(cfg["org"], "tenant-b");

    // Same for SAML config.
    let saml = serde_json::json!({
        "org": "tenant-b",
        "idp_entity_id": "idp",
        "idp_sso_url": "https://idp/sso",
        "sp_entity_id": "sp",
        "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    });
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/sso/saml/configure",
        Some("tok-a"),
        Some(saml.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/sso/saml/configure",
        Some("tok-b"),
        Some(saml),
    )
    .await;
    // may fail due to bad cert format storage not validating, but must not be FORBIDDEN for own tenant
    assert_ne!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tenant_tier_routes_are_scoped() {
    let st = state_with_two_tenants();
    let app = router(st.clone());

    // Tenant admins cannot change their own or another org's billing tier.
    for body in [
        serde_json::json!({"org":"tenant-b","tier":"enterprise"}),
        serde_json::json!({"org":"tenant-a","tier":"enterprise"}),
        serde_json::json!({"org":"tenant-a","tier":"team"}),
    ] {
        let (status, _) = send(app.clone(), "POST", "/api/tier", Some("tok-a"), Some(body)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // The global operator can still set a tier, and GET stays tenant-scoped.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/tier?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["org"], "tenant-a");
    assert_eq!(v["tier"], "community");

    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/tier",
        Some("global-admin"),
        Some(serde_json::json!({"org":"tenant-a","tier":"enterprise"})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // A tenant token still sees its own org (now upgraded by the operator),
    // never the org named in the query/body.
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/tier?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["org"], "tenant-a");
    assert_eq!(v["tier"], "enterprise");

    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/tier?org=tenant-a",
        Some("global-admin"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["org"], "tenant-a");
    assert_eq!(v["tier"], "enterprise");
}

#[tokio::test]
async fn viewer_cannot_trigger_pr_remediation() {
    let mut tenants = HashMap::new();
    tenants.insert("admin-a".to_string(), "tenant-a".to_string());
    tenants.insert("viewer-a".to_string(), "tenant-a".to_string());
    let mut roles = HashMap::new();
    roles.insert("admin-a".to_string(), "admin".to_string());
    roles.insert("viewer-a".to_string(), "viewer".to_string());
    let st = AppState {
        storage: Arc::new(Storage::open_in_memory().unwrap()),
        token: Some("global-admin".to_string()),
        auth_required: true,
        tenants: Arc::new(tenants),
        tenant_roles: Arc::new(roles),
        secure_cookies: false,
        sso_states: Arc::new(Mutex::new(HashMap::new())),
        webhook_url: None,
        audit_log: None,
        github_token: Some("ghp_test".to_string()),
        github_base_url: Some("http://127.0.0.1:1".to_string()),
        rate: Arc::new(Mutex::new((0, Instant::now()))),
    };
    st.storage.set_org_tier("tenant-a", "enterprise").unwrap();
    st.storage
        .insert_report("tenant-a", "svc", "a1", Some("main"), &report())
        .unwrap();
    let app = router(st);

    // A viewer must never reach the GitHub write operations, even with an
    // Enterprise tier and a valid-looking request.
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/repos/svc/pr-remediation?org=tenant-a",
        Some("viewer-a"),
        Some(serde_json::json!({"org": "tenant-a"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A tenant admin still passes the role gate (fails later on the unreachable
    // GitHub endpoint, not with 403).
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/repos/svc/pr-remediation?org=tenant-a",
        Some("admin-a"),
        Some(serde_json::json!({"org": "tenant-a"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn sso_issuer_rejects_unsafe_endpoints() {
    let st = state_with_two_tenants();
    let app = router(st.clone());

    let configure = |issuer: &str| {
        serde_json::json!({
            "org": "tenant-a",
            "provider": "oidc",
            "issuer": issuer,
            "client_id": "cid",
            "client_secret": "csecret",
            "redirect_uri": "https://app.example/cb",
            "scopes": "openid"
        })
    };

    for issuer in [
        "http://idp.example.com",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.5",
        "https://192.168.1.10",
        "https://localhost",
        "https://metadata.google.internal",
        "https://user:pass@idp.example.com",
    ] {
        let (status, _) = send(
            app.clone(),
            "POST",
            "/api/sso/configure",
            Some("tok-a"),
            Some(configure(issuer)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "unsafe issuer should be rejected: {issuer}"
        );
    }

    // A public, HTTPS issuer (unresolvable .invalid domain) is accepted.
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/sso/configure",
        Some("tok-a"),
        Some(configure("https://idp.invalid/realms/corp")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn sso_callback_rejects_unsafe_stored_issuer() {
    let st = state_with_two_tenants();
    // Simulate a config that predates issuer validation. Login now rejects it,
    // so pre-seed a valid, tenant-bound state nonce to exercise the callback's
    // defense-in-depth check directly.
    st.storage
        .save_sso_config(&pqc_guard::dashboard::sso::SsoConfig {
            org: "tenant-a".to_string(),
            provider: "oidc".to_string(),
            issuer: "https://127.0.0.1".to_string(),
            client_id: "cid".to_string(),
            client_secret: "csecret".to_string(),
            redirect_uri: "https://app.example/cb".to_string(),
            scopes: "openid".to_string(),
        })
        .unwrap();
    st.sso_states.lock().unwrap().insert(
        "callback-defense-nonce".to_string(),
        ("tenant-a".to_string(), Instant::now()),
    );
    let app = router(st);

    // The callback must refuse to POST the authorization code to the internal
    // issuer instead of forwarding it.
    let (status, _) = send(
        app,
        "GET",
        "/api/sso/callback?code=abc&state=callback-defense-nonce",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sso_login_rejects_unsafe_issuer() {
    let st = state_with_two_tenants();
    st.storage
        .save_sso_config(&pqc_guard::dashboard::sso::SsoConfig {
            org: "tenant-a".to_string(),
            provider: "oidc".to_string(),
            issuer: "https://127.0.0.1".to_string(),
            client_id: "cid".to_string(),
            client_secret: "csecret".to_string(),
            redirect_uri: "https://app.example/cb".to_string(),
            scopes: "openid".to_string(),
        })
        .unwrap();
    let app = router(st);

    let (status, _) = send(app, "GET", "/api/sso/login?org=tenant-a", None, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sso_login_redirects_for_valid_issuer() {
    let st = state_with_two_tenants();
    st.storage
        .save_sso_config(&pqc_guard::dashboard::sso::SsoConfig {
            org: "tenant-a".to_string(),
            provider: "oidc".to_string(),
            issuer: "https://idp.invalid/realms/corp".to_string(),
            client_id: "cid".to_string(),
            client_secret: "csecret".to_string(),
            redirect_uri: "https://app.example/cb".to_string(),
            scopes: "openid".to_string(),
        })
        .unwrap();
    let app = router(st);

    let (status, headers) = send_raw(app, "GET", "/api/sso/login?org=tenant-a", None, None).await;
    assert!(status.is_redirection(), "expected a redirect, got {status}");
    let location = headers
        .get(axum::http::header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(location.contains("idp.invalid/realms/corp/authorize"));
    assert!(location.contains("state="));
}

#[tokio::test]
async fn sso_and_saml_endpoints_require_auth_and_scope() {
    let st = state_with_two_tenants();
    let app = router(st.clone());

    // unauthenticated
    for (method, path) in [
        ("GET", "/api/sso/config?org=tenant-a"),
        ("POST", "/api/sso/configure"),
        ("GET", "/api/sso/saml/config?org=tenant-a"),
        ("POST", "/api/sso/saml/configure"),
    ] {
        let (status, _) = send(app.clone(), method, path, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    // tenant A cannot read tenant B SAML config after B creates it (using DB directly for setup)
    st.storage
        .save_saml_config(&pqc_guard::dashboard::SamlConfig {
            org: "tenant-b".into(),
            idp_entity_id: "idp".into(),
            idp_sso_url: "https://idp/sso".into(),
            sp_entity_id: "sp".into(),
            certificate: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into(),
        })
        .unwrap();
    let (status, _) = send(
        app.clone(),
        "GET",
        "/api/sso/saml/config?org=tenant-b",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = send(
        app.clone(),
        "GET",
        "/api/sso/saml/config?org=tenant-b",
        Some("tok-b"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["org"], "tenant-b");
}

#[tokio::test]
async fn viewer_role_cannot_perform_admin_actions() {
    let mut tenants = HashMap::new();
    tenants.insert("admin-a".to_string(), "tenant-a".to_string());
    tenants.insert("viewer-a".to_string(), "tenant-a".to_string());
    let mut roles = HashMap::new();
    roles.insert("admin-a".to_string(), "admin".to_string());
    roles.insert("viewer-a".to_string(), "viewer".to_string());
    let st = AppState {
        storage: Arc::new(Storage::open_in_memory().unwrap()),
        token: Some("global-admin".to_string()),
        auth_required: true,
        tenants: Arc::new(tenants),
        tenant_roles: Arc::new(roles),
        secure_cookies: false,
        sso_states: Arc::new(Mutex::new(HashMap::new())),
        webhook_url: None,
        audit_log: None,
        github_token: None,
        github_base_url: None,
        rate: Arc::new(Mutex::new((0, std::time::Instant::now()))),
    };
    let app = router(st.clone());
    // viewer can read own repos
    let (status, _) = send(app.clone(), "GET", "/api/repos", Some("viewer-a"), None).await;
    assert_eq!(status, StatusCode::OK);
    // viewer cannot ingest
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/reports",
        Some("viewer-a"),
        Some(serde_json::json!({
            "org":"tenant-a","repo":"svc","commit":"c1","branch":"main","report":report()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // viewer cannot delete repo
    let (status, _) = send(
        app.clone(),
        "DELETE",
        "/api/repos/svc",
        Some("viewer-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // viewer cannot configure SSO
    let (status, _) = send(app.clone(), "POST", "/api/sso/configure", Some("viewer-a"), Some(serde_json::json!({
        "org":"tenant-a","provider":"oidc","issuer":"https://i","client_id":"c","client_secret":"s","redirect_uri":"https://cb","scopes":"openid"
    }))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // admin can ingest
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/reports",
        Some("admin-a"),
        Some(serde_json::json!({
            "org":"tenant-a","repo":"svc","commit":"c1","branch":"main","report":report()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn container_diff_is_scoped_to_tenant() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    // Tenant-a's baseline has two findings, tenant-b's has one, so a
    // cross-tenant baseline lookup is visible in the response.
    st.storage
        .insert_report(
            "tenant-a",
            "svc",
            "a1",
            Some("main"),
            &report_with_findings(2),
        )
        .unwrap();
    st.storage
        .insert_report("tenant-b", "svc", "b1", Some("main"), &report())
        .unwrap();

    let body =
        serde_json::json!({"dockerfile":"FROM ubuntu:latest\n","org":"tenant-b","repo":"svc"});
    let (status, bytes) = send(
        app.clone(),
        "POST",
        "/api/scan/container/diff",
        Some("tok-a"),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // Must use tenant-a's own baseline (2), not tenant-b's (1).
    assert_eq!(v["baseline"], 2);
    // The reported delta is relative to the authenticated tenant's baseline.
    let current = v["current"].as_u64().unwrap();
    assert_eq!(v["new_findings"], current.saturating_sub(2));
}

fn report_with_findings(n: usize) -> ScanReport {
    let mut r = report();
    r.findings = (0..n).map(|i| finding(&format!("f{i}"))).collect();
    r
}

#[tokio::test]
async fn tenant_admin_can_delete_own_org_but_not_other() {
    let st = state_with_two_tenants();
    let app = router(st.clone());
    assert_eq!(
        ingest(&app, "tok-a", "tenant-a", "svc", "c1").await,
        StatusCode::CREATED
    );
    assert_eq!(
        ingest(&app, "tok-b", "tenant-b", "svc", "c2").await,
        StatusCode::CREATED
    );

    // own org delete allowed
    let (status, _) = send(
        app.clone(),
        "DELETE",
        "/api/orgs/tenant-a",
        Some("tok-a"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = send(app.clone(), "GET", "/api/repos", Some("tok-a"), None).await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert!(repos.is_empty());

    // other tenant still intact
    let (status, body) = send(app.clone(), "GET", "/api/repos", Some("tok-b"), None).await;
    assert_eq!(status, StatusCode::OK);
    let repos: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
    assert_eq!(repos.len(), 1);
}
