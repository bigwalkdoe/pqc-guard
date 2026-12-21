//! Integration tests for container image scanning.

use pqc_guard::scanner::{ScanLimits, container_image::*};
use std::fs;
use tar::Builder;
use tempfile::NamedTempFile;

#[test]
#[ignore]
fn generate_fixture() {
    let tar_data = create_minimal_oci_tarball();
    fs::write("tests/fixtures/container/minimal-image.tar", tar_data).unwrap();
    println!("Written fixture to tests/fixtures/container/minimal-image.tar");
}

/// Create a minimal OCI image tarball for testing.
/// This creates a tarball with:
/// - manifest.json with one manifest
/// - config blob with history containing FROM ubuntu:22.04
/// - Two layer tarballs (base + one RUN layer)
fn create_minimal_oci_tarball() -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut builder = Builder::new(&mut buf);

        // Create manifest.json
        let manifest_json = r#"[{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "config": {
    "mediaType": "application/vnd.oci.image.config.v1+json",
    "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "size": 7023
  },
  "layers": [
    {
      "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
      "digest": "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
      "size": 32654
    },
    {
      "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
      "digest": "sha256:c6f988f4874bb0add23a778f753c65efe992244e148a1d2ec2a8b664fb66bbd1",
      "size": 16724
    }
  ]
}]"#;
        let mut header = tar::Header::new_gnu();
        header.set_path("manifest.json").unwrap();
        header.set_size(manifest_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, manifest_json.as_bytes()).unwrap();

        // Create config blob
        let config_json = r#"{
  "created": "2015-10-31T22:22:56.015925234Z",
  "architecture": "amd64",
  "os": "linux",
  "config": {
    "Env": [
      "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    ],
    "Cmd": ["sh"]
  },
  "rootfs": {
    "type": "layers",
    "diff_ids": [
      "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
      "sha256:c6f988f4874bb0add23a778f753c65efe992244e148a1d2ec2a8b664fb66bbd1"
    ]
  },
  "history": [
    {
      "created": "2015-10-31T22:22:54.690851953Z",
      "created_by": "/bin/sh -c #(nop) ADD file:a3bc1e842b69636f9df5256c49c5374fb4eef1e281fe3f282c65fb853ee171c5 in /"
    },
    {
      "created": "2015-10-31T22:22:55.613815829Z",
      "created_by": "/bin/sh -c #(nop) FROM ubuntu:22.04"
    },
    {
      "created": "2015-10-31T22:22:56.015925234Z",
      "created_by": "/bin/sh -c #(nop) RUN apt-get install -y openssl"
    }
  ]
}"#;
        let mut header = tar::Header::new_gnu();
        header
            .set_path(
                "blobs/sha256/44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            )
            .unwrap();
        header.set_size(config_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, config_json.as_bytes()).unwrap();

        // Create layer 1 (base) - minimal tarball with just a few files
        let layer1_content = create_minimal_layer_tar();
        let mut header = tar::Header::new_gnu();
        header
            .set_path(
                "blobs/sha256/5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
            )
            .unwrap();
        header.set_size(layer1_content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &layer1_content[..]).unwrap();

        // Create layer 2 (RUN layer) - minimal tarball with dpkg status showing openssl
        let layer2_content = create_dpkg_layer_tar();
        let mut header = tar::Header::new_gnu();
        header
            .set_path(
                "blobs/sha256/c6f988f4874bb0add23a778f753c65efe992244e148a1d2ec2a8b664fb66bbd1",
            )
            .unwrap();
        header.set_size(layer2_content.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, &layer2_content[..]).unwrap();
    }
    buf
}

/// Create a minimal layer tarball (base layer)
fn create_minimal_layer_tar() -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut builder = Builder::new(&mut buf);
        // Add a few basic files
        let files = vec![
            ("etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\n"),
            ("bin/sh", ""),
        ];
        for (path, content) in files {
            let mut header = tar::Header::new_gnu();
            header.set_path(path).unwrap();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, content.as_bytes()).unwrap();
        }
    }
    buf
}

/// Create a layer tarball with dpkg status showing openssl installed
fn create_dpkg_layer_tar() -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut builder = Builder::new(&mut buf);
        // Add var/lib/dpkg/status with openssl package
        let dpkg_status = r#"Package: openssl
Version: 3.0.2-0ubuntu1
Status: install ok installed
Architecture: amd64
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Installed-Size: 2456

Package: libssl3
Version: 3.0.2-0ubuntu1
Status: install ok installed
Architecture: amd64
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Installed-Size: 1890

Package: ca-certificates
Version: 20211016ubuntu0.22.04.1
Status: install ok installed
Architecture: all
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Installed-Size: 345
"#;
        let mut header = tar::Header::new_gnu();
        header.set_path("var/lib/dpkg/status").unwrap();
        header.set_size(dpkg_status.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, dpkg_status.as_bytes()).unwrap();
    }
    buf
}

#[test]
fn scan_minimal_image_emits_openssl_finding() {
    let tar_data = create_minimal_oci_tarball();
    let tmp = NamedTempFile::new().unwrap();
    fs::write(tmp.path(), tar_data).unwrap();
    let limits = ScanLimits::default();
    let deadline = std::time::Instant::now() + limits.max_runtime;
    let result = scan_container_image(tmp.path(), &limits, deadline).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.primitive.contains("openssl"))
    );
}

#[test]
fn parse_manifest_extracts_layers_and_config() {
    let tar_data = create_minimal_oci_tarball();
    let tmp = NamedTempFile::new().unwrap();
    fs::write(tmp.path(), tar_data).unwrap();
    let materialized = parse_oci_tarball(tmp.path()).unwrap();
    let layout = &materialized.layout;
    assert_eq!(layout.layer_paths.len(), 2);
    assert!(layout.config.history().is_some());
}

#[test]
fn base_image_from_history_from_instruction() {
    let tar_data = create_minimal_oci_tarball();
    let tmp = NamedTempFile::new().unwrap();
    fs::write(tmp.path(), tar_data).unwrap();
    let materialized = parse_oci_tarball(tmp.path()).unwrap();
    let layout = &materialized.layout;
    let base = identify_base_image(layout).unwrap();
    assert!(base.name.contains("ubuntu"));
    assert_eq!(base.tag, Some("22.04".to_string()));
}

#[test]
fn layer_inventory_finds_openssl_in_run_layer() {
    let tar_data = create_minimal_oci_tarball();
    let tmp = NamedTempFile::new().unwrap();
    fs::write(tmp.path(), tar_data).unwrap();
    let materialized = parse_oci_tarball(tmp.path()).unwrap();
    let layout = &materialized.layout;
    // second layer (index 1) is the RUN layer
    let layer_path = &layout.layer_paths[1];
    let pkgs = inventory_layer(layer_path, &ScanLimits::default()).unwrap();
    assert!(pkgs.iter().any(|p| p.name == "openssl"));
}

#[test]
fn findings_emitted_for_classical_crypto_packages() {
    let tar_data = create_minimal_oci_tarball();
    let tmp = NamedTempFile::new().unwrap();
    fs::write(tmp.path(), tar_data).unwrap();
    let limits = ScanLimits::default();
    let deadline = std::time::Instant::now() + limits.max_runtime;
    let result = scan_container_image(tmp.path(), &limits, deadline).unwrap();
    assert!(
        result
            .findings
            .iter()
            .any(|f| f.primitive.contains("openssl"))
    );
    assert_eq!(result.findings[0].language, "container");
    assert!(result.findings[0].file_path.contains("sha256:"));
}
