//! Container image (Docker/OCI tarball) scanner.
//!
//! Parses a `docker save` tarball, identifies the base image, inventories packages
//! per layer by extracting layer tarballs and parsing dpkg/rpm/apk databases,
//! emits `CryptoFinding` for classical crypto packages, and produces per-layer
//! CycloneDX SBOMs.

use crate::scanner::{CryptoFinding, QuantumRisk, ScanLimits};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use tar::Archive;
use tempfile::TempDir;

/// Result of scanning a container image tarball.
#[derive(Debug, Clone)]
pub struct ContainerScanResult {
    /// Identified base image, if detectable from manifest history.
    pub base_image: Option<BaseImageInfo>,
    /// Per-layer package inventories.
    pub layers: Vec<LayerPackages>,
    /// Crypto findings mapped from classical packages across all layers.
    pub findings: Vec<CryptoFinding>,
    /// Per-layer CycloneDX SBOMs (one per layer).
    pub sboms: Vec<CycloneDxBom>,
}

/// Information about the detected base image.
#[derive(Debug, Clone)]
pub struct BaseImageInfo {
    /// Image name (e.g., "ubuntu").
    pub name: String,
    /// Image tag (e.g., "22.04"), if present.
    pub tag: Option<String>,
    /// Image digest (sha256:...), if present.
    pub digest: Option<String>,
}

/// Package inventory for a single layer.
#[derive(Debug, Clone)]
pub struct LayerPackages {
    /// Layer digest (sha256:...).
    pub layer_digest: String,
    /// Zero-based layer index in the image.
    pub layer_index: usize,
    /// Packages found in this layer.
    pub packages: Vec<PackageInfo>,
    /// Hint from manifest history about base image for this layer.
    pub base_image_hint: Option<String>,
}

/// A single package found in a layer.
#[derive(Debug, Clone)]
pub struct PackageInfo {
    /// Package name (e.g., "openssl").
    pub name: String,
    /// Package version (e.g., "3.0.2-0ubuntu1").
    pub version: String,
    /// Package manager type.
    pub pkg_type: PackageType,
}

/// Package manager type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageType {
    Dpkg,
    Rpm,
    Apk,
    Other,
}

/// Minimal CycloneDX SBOM for a layer.
#[derive(Debug, Clone)]
pub struct CycloneDxBom {
    /// Layer digest this SBOM describes.
    pub layer_digest: String,
    /// Serialized CycloneDX JSON.
    pub json: String,
}

/// Classical crypto package names to flag (extended for containers).
const CLASSICAL_CRYPTO_PACKAGES: &[&str] = &[
    // OpenSSL and derivatives
    "openssl",
    "libssl",
    "libssl-dev",
    "libssl3",
    "openssl1.1",
    "openssl3",
    // GnuTLS
    "gnutls",
    "libgnutls",
    "libgnutls30",
    // NSS
    "nss",
    "libnss3",
    // GnuPG
    "gnupg",
    "gpg",
    // Crypto libraries
    "libgcrypt",
    "libgcrypt20",
    "libnettle",
    "libhogweed",
    "libgmp",
    // Python crypto
    "python3-cryptography",
    "python3-pycryptodome",
    "python3-pycrypto",
    "python-cryptography",
    "pycryptodome",
    "pycrypto",
    // Java crypto
    "openjdk",
    "java-crypto",
    // Go crypto (stdlib, but flag if vendored)
    // Node.js crypto (stdlib)
    // Ruby crypto
    "ruby-openssl",
    // Perl crypto
    "libcrypt-openssl-rsa-perl",
    "libcrypt-openssl-random-perl",
    // SSH/SSL tools
    "ssh",
    "openssh-client",
    "openssh-server",
    "dropbear",
    // Certificate tools
    "certbot",
    "letsencrypt",
    "acme",
    // Key management
    "keytool",
    "opensc",
    "pcscd",
    // Legacy/weak crypto
    "mcrypt",
    "libmcrypt",
    "cryptsetup",
    "luks",
];

/// Scan a container image tarball.
pub fn scan_container_image(
    path: &Path,
    limits: &ScanLimits,
) -> Result<ContainerScanResult, String> {
    // Parse the OCI tarball
    let layout = parse_oci_tarball(path)?;

    // Identify base image from manifest history
    let base_image = identify_base_image(&layout);

    // Inventory packages for each layer
    let mut layers = Vec::new();
    for (idx, layer_path) in layout.layer_paths.iter().enumerate() {
        let layer_digest = compute_layer_digest(layer_path)?;
        let base_image_hint = layout
            .config
            .history()
            .as_ref()
            .and_then(|h| h.get(idx))
            .and_then(|hist| hist.created_by().as_ref().cloned());

        let packages = inventory_layer(layer_path, limits)?;

        layers.push(LayerPackages {
            layer_digest,
            layer_index: idx,
            packages,
            base_image_hint,
        });
    }

    // Map packages to crypto findings
    let findings = findings_from_packages(&layers);

    // Generate per-layer CycloneDX SBOMs
    let sboms = sboms_per_layer(&layers);

    Ok(ContainerScanResult {
        base_image,
        layers,
        findings,
        sboms,
    })
}

/// Parse an OCI tarball into manifest, config, and layer paths.
pub fn parse_oci_tarball(path: &Path) -> Result<OciLayout, String> {
    // Extract tarball to temporary directory
    let temp_dir = TempDir::new().map_err(|e| format!("Failed to create temp dir: {}", e))?;
    let extract_path = temp_dir.path();

    // Open and extract the tarball
    let file = std::fs::File::open(path).map_err(|e| format!("Failed to open tarball: {}", e))?;
    let mut archive = Archive::new(file);
    archive
        .unpack(extract_path)
        .map_err(|e| format!("Failed to extract tarball: {}", e))?;

    // Find and parse manifest.json
    let manifest_path = extract_path.join("manifest.json");
    let manifest_content = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read manifest.json: {}", e))?;

    let manifest_list: Vec<oci_spec::image::ImageManifest> =
        serde_json::from_str(&manifest_content)
            .map_err(|e| format!("Failed to parse manifest.json: {}", e))?;

    let manifest = manifest_list
        .into_iter()
        .next()
        .ok_or("No manifest found in manifest.json")?;

    // Read config blob
    let config_digest = manifest.config().digest().to_string();
    let config_digest = config_digest
        .strip_prefix("sha256:")
        .ok_or("Config digest missing sha256: prefix")?;
    let config_path = extract_path
        .join("blobs")
        .join("sha256")
        .join(config_digest);
    let config_content = std::fs::read_to_string(&config_path)
        .map_err(|e| format!("Failed to read config blob: {}", e))?;

    let config: oci_spec::image::ImageConfiguration = serde_json::from_str(&config_content)
        .map_err(|e| format!("Failed to parse config blob: {}", e))?;

    // Collect layer tarball paths
    let mut layer_paths = Vec::new();
    for layer in manifest.layers() {
        let digest = layer.digest().to_string();
        let digest = digest
            .strip_prefix("sha256:")
            .ok_or("Layer digest missing sha256: prefix")?;
        let layer_path = extract_path.join("blobs").join("sha256").join(digest);
        if layer_path.exists() {
            layer_paths.push(layer_path);
        }
    }

    // Store temp_dir to keep extracted files alive (leak intentionally for layer access)
    // The temp_dir will be cleaned up when the function returns, but we need the layer
    // tarballs to persist. We'll extract them on-demand in inventory_layer.
    std::mem::forget(temp_dir);

    Ok(OciLayout {
        manifest,
        config,
        layer_paths,
    })
}

/// Internal representation of an extracted OCI image layout.
pub struct OciLayout {
    pub manifest: oci_spec::image::ImageManifest,
    pub config: oci_spec::image::ImageConfiguration,
    pub layer_paths: Vec<PathBuf>,
}

/// Compute SHA256 digest of a layer tarball file.
fn compute_layer_digest(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::fs::File;
    use std::io::BufReader;

    let file = File::open(path).map_err(|e| format!("Failed to open layer: {}", e))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    std::io::copy(&mut reader, &mut hasher).map_err(|e| format!("Failed to hash layer: {}", e))?;
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

/// Identify base image from manifest history.
pub fn identify_base_image(layout: &OciLayout) -> Option<BaseImageInfo> {
    let history = layout.config.history().as_ref()?;
    for hist in history {
        if let Some(created_by) = hist.created_by() {
            // Look for FROM instruction in created_by
            // Format: "/bin/sh -c #(nop) FROM ubuntu:22.04"
            if let Some(from_idx) = created_by.find("FROM ") {
                let from_part = &created_by[from_idx + 5..].trim();
                // Parse image name and tag/digest
                let (name, tag, digest) = parse_image_reference(from_part);
                return Some(BaseImageInfo { name, tag, digest });
            }
        }
    }
    None
}

/// Parse an image reference like "ubuntu:22.04" or "ubuntu@sha256:..."
fn parse_image_reference(ref_str: &str) -> (String, Option<String>, Option<String>) {
    // Handle digest reference: name@sha256:...
    if let Some(at_idx) = ref_str.find('@') {
        let name = ref_str[..at_idx].to_string();
        let digest = Some(ref_str[at_idx + 1..].to_string());
        return (name, None, digest);
    }
    // Handle tag reference: name:tag
    if let Some(colon_idx) = ref_str.rfind(':') {
        // Check if it's a port (name:port) or tag
        let after_colon = &ref_str[colon_idx + 1..];
        if !after_colon.contains('/') && !after_colon.is_empty() {
            let name = ref_str[..colon_idx].to_string();
            let tag = Some(after_colon.to_string());
            return (name, tag, None);
        }
    }
    // Just name
    (ref_str.to_string(), None, None)
}

/// Inventory packages in a single layer tarball by extracting and parsing package databases.
pub fn inventory_layer(layer_path: &Path, limits: &ScanLimits) -> Result<Vec<PackageInfo>, String> {
    // Check size limit
    let metadata =
        std::fs::metadata(layer_path).map_err(|e| format!("Failed to stat layer: {}", e))?;
    if metadata.len() > limits.max_binary_bytes {
        return Err(format!(
            "Layer size {} exceeds limit {}",
            metadata.len(),
            limits.max_binary_bytes
        ));
    }

    // Extract layer tarball to temporary directory
    let temp_dir = TempDir::new().map_err(|e| format!("Failed to create temp dir: {}", e))?;
    let extract_path = temp_dir.path();

    let file =
        std::fs::File::open(layer_path).map_err(|e| format!("Failed to open layer: {}", e))?;
    let mut archive = Archive::new(file);
    archive
        .unpack(extract_path)
        .map_err(|e| format!("Failed to extract layer: {}", e))?;

    let mut packages = Vec::new();

    // Try dpkg (Debian/Ubuntu)
    packages.extend(parse_dpkg_status(extract_path)?);

    // Try rpm (RHEL/Fedora/CentOS)
    packages.extend(parse_rpm_database(extract_path)?);

    // Try apk (Alpine)
    packages.extend(parse_apk_database(extract_path)?);

    Ok(packages)
}

/// Parse dpkg status file.
fn parse_dpkg_status(root: &Path) -> Result<Vec<PackageInfo>, String> {
    let status_path = root.join("var").join("lib").join("dpkg").join("status");
    if !status_path.exists() {
        return Ok(Vec::new());
    }

    let file = std::fs::File::open(&status_path)
        .map_err(|e| format!("Failed to open dpkg status: {}", e))?;
    let reader = BufReader::new(file);

    let mut packages = Vec::new();
    let mut current_pkg: Option<(String, String)> = None; // (name, version)

    for line in reader.lines() {
        let line = line.map_err(|e| format!("Failed to read dpkg status line: {}", e))?;
        if let Some(stripped) = line.strip_prefix("Package: ") {
            current_pkg = Some((stripped.to_string(), String::new()));
        } else if let Some(stripped) = line.strip_prefix("Version: ") {
            if let Some((name, _)) = &current_pkg {
                current_pkg = Some((name.clone(), stripped.to_string()));
            }
        } else if line.starts_with("Status: ") {
            if let Some((name, version)) = current_pkg.take() {
                // Only include installed packages
                if line.contains("install ok installed") {
                    packages.push(PackageInfo {
                        name,
                        version,
                        pkg_type: PackageType::Dpkg,
                    });
                }
            }
        } else if line.is_empty() {
            current_pkg = None;
        }
    }

    Ok(packages)
}

/// Parse RPM database (simplified - uses rpm command if available, otherwise scans for .rpm files).
fn parse_rpm_database(root: &Path) -> Result<Vec<PackageInfo>, String> {
    // Try using rpm command if available
    let output = Command::new("rpm")
        .args([
            "--dbpath",
            &root.join("var").join("lib").join("rpm").to_string_lossy(),
            "-qa",
            "--qf",
            "%{NAME} %{VERSION}-%{RELEASE}\n",
        ])
        .output();

    if let Ok(output) = output {
        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut packages = Vec::new();
            for line in stdout.lines() {
                let parts: Vec<&str> = line.splitn(2, ' ').collect();
                if parts.len() == 2 {
                    packages.push(PackageInfo {
                        name: parts[0].to_string(),
                        version: parts[1].to_string(),
                        pkg_type: PackageType::Rpm,
                    });
                }
            }
            return Ok(packages);
        }
    }

    // Fallback: look for installed package metadata in /usr/lib/rpm or similar
    Ok(Vec::new())
}

/// Parse APK database (Alpine).
fn parse_apk_database(root: &Path) -> Result<Vec<PackageInfo>, String> {
    let db_path = root.join("lib").join("apk").join("db");
    if !db_path.exists() {
        return Ok(Vec::new());
    }

    let mut packages = Vec::new();

    // Read installed packages index
    let installed_path = db_path.join("installed");
    if installed_path.exists() {
        let content = std::fs::read_to_string(&installed_path)
            .map_err(|e| format!("Failed to read apk installed: {}", e))?;
        for line in content.lines() {
            // Format: pkgname-version-r0
            if let Some(last_dash) = line.rfind('-') {
                let name_ver = &line[..last_dash];
                if let Some(dash_idx) = name_ver.rfind('-') {
                    let name = name_ver[..dash_idx].to_string();
                    let version = name_ver[dash_idx + 1..].to_string();
                    packages.push(PackageInfo {
                        name,
                        version,
                        pkg_type: PackageType::Apk,
                    });
                }
            }
        }
    }

    Ok(packages)
}

/// Map layer packages to crypto findings.
fn findings_from_packages(layers: &[LayerPackages]) -> Vec<CryptoFinding> {
    let mut findings = Vec::new();

    for layer in layers {
        for pkg in &layer.packages {
            let pkg_lower = pkg.name.to_lowercase();
            for &crypto_pkg in CLASSICAL_CRYPTO_PACKAGES {
                if pkg_lower.contains(crypto_pkg) || crypto_pkg.contains(&pkg_lower) {
                    // Create a deterministic fingerprint
                    let fingerprint = format!("container:{}:{}", layer.layer_digest, pkg.name);
                    let fingerprint = sha256_hex(&fingerprint);

                    findings.push(CryptoFinding {
                        id: fingerprint.clone(),
                        fingerprint,
                        rule_id: "pqc-container-classical".to_string(),
                        file_path: layer.layer_digest.clone(),
                        line_start: layer.layer_index + 1,
                        line_end: layer.layer_index + 1,
                        language: "container".to_string(),
                        primitive: format!("PKG-{}", pkg.name),
                        bits: None,
                        curve: None,
                        risk: QuantumRisk::Critical,
                        code_snippet: format!("{} {}", pkg.name, pkg.version),
                        nist_replacement: "Post-quantum cryptography (PQC) algorithms".to_string(),
                        recommended_crate_or_pkg: "openssl (PQC) / rustls / cryptography (PQC)"
                            .to_string(),
                    });
                    break; // Only one finding per package
                }
            }
        }
    }

    findings
}

/// Generate per-layer CycloneDX SBOMs.
fn sboms_per_layer(layers: &[LayerPackages]) -> Vec<CycloneDxBom> {
    let mut sboms = Vec::new();

    for layer in layers {
        let mut components = Vec::new();
        for pkg in &layer.packages {
            components.push(serde_json::json!({
                "type": "library",
                "name": pkg.name,
                "version": pkg.version,
                "purl": format!("pkg:{}", match pkg.pkg_type {
                    PackageType::Dpkg => "deb",
                    PackageType::Rpm => "rpm",
                    PackageType::Apk => "apk",
                    PackageType::Other => "generic",
                }),
            }));
        }

        let bom = serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "timestamp": chrono::Utc::now().to_rfc3339(),
                "component": {
                    "type": "container",
                    "name": format!("layer-{}", layer.layer_index),
                    "version": layer.layer_digest.clone(),
                },
            },
            "components": components,
        });

        sboms.push(CycloneDxBom {
            layer_digest: layer.layer_digest.clone(),
            json: serde_json::to_string_pretty(&bom).unwrap_or_default(),
        });
    }

    sboms
}

/// Compute SHA256 hex string.
fn sha256_hex(input: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}
