use pqc_guard::mcp::tools::{
    get_recipe_impl, scan_codebase_impl, GetRemediationRecipeRequest, ScanRepoRequest,
};

#[test]
fn scan_tool_returns_json_and_rejects_bad_severity() {
    let req = ScanRepoRequest {
        path: "tests/fixtures/go".into(),
        severity: None,
    };
    let json = scan_codebase_impl(&req).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v["findings"].as_array().unwrap().len() >= 7);

    let critical = scan_codebase_impl(&ScanRepoRequest {
        path: "tests/fixtures/go".into(),
        severity: Some("critical".into()),
    });
    assert!(critical.is_ok());

    let bad = scan_codebase_impl(&ScanRepoRequest {
        path: "tests/fixtures/go".into(),
        severity: Some("severe".into()),
    });
    assert!(bad.is_err());
    let missing = scan_codebase_impl(&ScanRepoRequest {
        path: "/nope".into(),
        severity: None,
    });
    assert!(missing.is_err());
}

#[test]
fn recipe_tool_returns_the_matching_section() {
    let go = get_recipe_impl(&GetRemediationRecipeRequest {
        language: "go".into(),
        primitive: "ECDSA".into(),
        mode: "pure".into(),
    })
    .unwrap();
    assert!(go.contains("ML-DSA-65"));
    let bad = get_recipe_impl(&GetRemediationRecipeRequest {
        language: "go".into(),
        primitive: "RSA".into(),
        mode: "wrong".into(),
    });
    assert!(bad.is_err());
}
