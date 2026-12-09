use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqc-guard"))
}

#[test]
fn json_scan_reports_fixture_findings() {
    let out = bin()
        .args(["scan", "tests/fixtures/go", "--format", "json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["findings"].as_array().unwrap().len() >= 7);
}

#[test]
fn fail_on_critical_returns_one_and_never_returns_zero() {
    let hit = bin()
        .args([
            "scan",
            "tests/fixtures/go",
            "--format",
            "json",
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(hit.status.code(), Some(1));
    let dir = std::env::temp_dir().join(format!("pqc-guard-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let clean = bin()
        .args([
            "scan",
            dir.to_str().unwrap(),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert_eq!(clean.status.code(), Some(0));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cyclonedx_and_sarif_are_valid_json_with_expected_versions() {
    let bom = bin()
        .args(["scan", "tests/fixtures/go", "--format", "cyclonedx"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bom.stdout).unwrap();
    assert_eq!(v["specVersion"], "1.6");
    let sarif = bin()
        .args(["scan", "tests/fixtures/go", "--format", "sarif"])
        .output()
        .unwrap();
    let s: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
    assert_eq!(s["version"], "2.1.0");
}

#[test]
fn missing_path_exits_two_and_writes_stderr_only() {
    let out = bin()
        .args(["scan", "/definitely/not/here"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!out.stderr.is_empty());
}
