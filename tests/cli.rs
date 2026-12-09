use std::path::PathBuf;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pqc-guard"))
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-guard-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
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

#[test]
fn verify_fails_while_baseline_findings_remain() {
    let dir = temp_dir("verify-remaining");
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan", "tests/fixtures/go", "--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let out = bin()
        .args(["verify", "tests/fixtures/go", "--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Remaining:"), "{stdout}");
    assert!(stdout.contains("REMAINING"), "{stdout}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_passes_when_baseline_is_gone_and_ignores_new_findings() {
    let dir = temp_dir("verify-clean");
    let clean = dir.join("clean");
    std::fs::create_dir_all(&clean).unwrap();
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan"])
        .arg(&clean)
        .args(["--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let out = bin()
        .args(["verify", "tests/fixtures/go", "--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Remaining: 0"), "{stdout}");
    assert!(stdout.contains("New:"), "{stdout}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ci_passes_for_known_findings_and_fails_on_new_ones() {
    let dir = temp_dir("ci");
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan", "tests/fixtures/go", "--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let known = bin()
        .args(["ci", "tests/fixtures/go", "--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(known.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&known.stdout).contains("New: 0"));

    let extra = dir.join("extra.go");
    std::fs::write(
        &extra,
        r#"package extra

import (
    "crypto/rand"
    "crypto/rsa"
)

func generate() {
    rsa.GenerateKey(rand.Reader, 2048)
}
"#,
    )
    .unwrap();
    let new = bin()
        .args(["ci"])
        .arg(&dir)
        .args(["--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(new.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&new.stdout);
    assert!(stdout.contains("NEW"), "{stdout}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn compare_commands_reject_missing_or_invalid_baseline() {
    let missing = bin()
        .args([
            "verify",
            "tests/fixtures/go",
            "--baseline",
            "/definitely/not/here.json",
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(!missing.stderr.is_empty());

    let dir = temp_dir("bad-baseline");
    let bad = dir.join("bad.json");
    std::fs::write(&bad, "{not json").unwrap();
    let invalid = bin()
        .args(["ci", "tests/fixtures/go", "--baseline"])
        .arg(&bad)
        .output()
        .unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(!invalid.stderr.is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn compare_commands_surface_scan_warnings() {
    let dir = temp_dir("compare-warnings");
    let clean = dir.join("clean");
    std::fs::create_dir_all(&clean).unwrap();
    let baseline = dir.join("empty.json");
    let scan = bin()
        .args(["scan"])
        .arg(&clean)
        .args(["--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let unreadable = dir.join("bad.go");
    std::fs::write(&unreadable, [0xff, 0xfe, 0x00]).unwrap();

    for command in ["verify", "ci"] {
        let out = bin()
            .args([command])
            .arg(&dir)
            .args(["--baseline"])
            .arg(&baseline)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{command}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("invalid UTF-8"), "{command}: {stderr}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_warns_when_no_baseline_fingerprint_matches() {
    let dir = temp_dir("verify-root-mismatch");
    let baseline = dir.join("baseline.json");
    let scan = bin()
        .args(["scan", "tests/fixtures/go", "--format", "json", "--output"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(scan.status.success());

    let other = dir.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(
        other.join("extra.go"),
        r#"package extra

import (
    "crypto/rand"
    "crypto/rsa"
)

func generate() {
    rsa.GenerateKey(rand.Reader, 2048)
}
"#,
    )
    .unwrap();

    let out = bin()
        .args(["verify"])
        .arg(&other)
        .args(["--baseline"])
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Remaining: 0"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no baseline fingerprints matched"),
        "{stderr}"
    );
    std::fs::remove_dir_all(dir).unwrap();
}
