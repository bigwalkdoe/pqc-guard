use pqc_guard::scanner::{filter_critical, scan_directory};
use std::fs;

fn tempdir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("pqc-guard-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn scans_relative_paths_and_sorts_findings() {
    let dir = tempdir("sort");
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(
        dir.join("sub/a.go"),
        "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
    )
    .unwrap();
    fs::write(
        dir.join("b.go"),
        "package b\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
    )
    .unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 2);
    assert_eq!(r.findings.len(), 2);
    assert_eq!(r.findings[0].file_path, "b.go");
    assert_eq!(r.findings[1].file_path, "sub/a.go");
    let again = scan_directory(&dir).unwrap();
    assert_eq!(r.findings, again.findings);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn skips_huge_binary_and_invalid_utf8_files() {
    let dir = tempdir("skip");
    fs::write(dir.join("huge.go"), "x".repeat(2 * 1024 * 1024)).unwrap();
    fs::write(dir.join("binary.go"), [0xff, 0xfe, 0x00, 0x9f]).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 0);
    assert_eq!(r.files_skipped, 2);
    assert_eq!(r.warnings.len(), 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn ignores_vendor_directories_and_unsupported_files() {
    let dir = tempdir("vendor");
    fs::create_dir_all(dir.join("node_modules")).unwrap();
    fs::write(
        dir.join("node_modules/x.go"),
        "package x\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
    )
    .unwrap();
    fs::write(
        dir.join("notes.txt"),
        "rsa.GenerateKey(rand.Reader, 2048)",
    )
    .unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.files_scanned, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn empty_directory_is_a_valid_empty_report() {
    let dir = tempdir("empty");
    let r = scan_directory(&dir).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.counts.total, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn permission_denied_becomes_a_warning() {
    let uid = std::process::Command::new("id")
        .arg("-u")
        .output()
        .unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        return; // root can read anything
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir("perm");
    let locked = dir.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(!r.warnings.is_empty());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn critical_filter_drops_moderate_and_recounts() {
    let dir = tempdir("filter");
    fs::write(
        dir.join("a.go"),
        "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048); sha1.Sum(nil) }\n",
    )
    .unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.counts.total, 2);
    let c = filter_critical(&r);
    assert_eq!(c.counts.total, 1);
    assert_eq!(c.counts.critical, 1);
    assert_eq!(c.counts.moderate, 0);
    fs::remove_dir_all(dir).unwrap();
}
