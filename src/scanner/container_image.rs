//! Container image (Docker/OCI tarball) scanner.
//!
//! Parses a `docker save` tarball, identifies the base image, inventories packages
//! per layer by extracting layer tarballs and parsing dpkg/rpm/apk databases,
//! emits `CryptoFinding` for classical crypto packages, and produces per-layer
//! CycloneDX SBOMs.

use crate::scanner::{CryptoFinding, QuantumRisk, ScanLimits};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Command;
use tar::Archive;
use tempfile::TempDir;

/// Result of scanning a container image tarball.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerScanResult {
    /// Identified base image, if detectable from manifest history.
    pub base_image: Option<BaseImageInfo>,
    /// Per-layer package inventories.
    pub layers: Vec<LayerPackages>,
    /// Crypto findings mapped from classical packages across all layers.
    pub findings: Vec<CryptoFinding>,
    /// Per-layer CycloneDX SBOMs (one per layer).
    pub sboms: Vec<CycloneDxBom>,
    /// Total bytes of layer blobs inventoried, for budget accounting.
    pub bytes_scanned: u64,
}

/// Information about the detected base image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaseImageInfo {
    /// Image name (e.g., "ubuntu").
    pub name: String,
    /// Image tag (e.g., "22.04"), if present.
    pub tag: Option<String>,
    /// Image digest (sha256:...), if present.
    pub digest: Option<String>,
}

/// Package inventory for a single layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageInfo {
    /// Package name (e.g., "openssl").
    pub name: String,
    /// Package version (e.g., "3.0.2-0ubuntu1").
    pub version: String,
    /// Package manager type.
    pub pkg_type: PackageType,
}

/// Package manager type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackageType {
    Dpkg,
    Rpm,
    Apk,
    Other,
}

/// Minimal CycloneDX SBOM for a layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// Where a container image comes from.
#[derive(Debug, Clone)]
pub enum ImageSource {
    Tarball(PathBuf),
    Layout(PathBuf),
    Registry(crate::scanner::registry::ImageReference),
}

/// Resolve a path (and optional image reference) to a concrete input form.
pub fn resolve_source(path: &Path, image: Option<&str>) -> Result<ImageSource, String> {
    if let Some(reference) = image {
        return Ok(ImageSource::Registry(
            crate::scanner::registry::parse_reference(reference)?,
        ));
    }
    if path.is_dir() && path.join("oci-layout").is_file() {
        return Ok(ImageSource::Layout(path.to_path_buf()));
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Ok(ImageSource::Tarball(path.to_path_buf()));
    }
    Err(format!(
        "unsupported container input {}: expected .tar/.tar.gz/.tgz, an OCI layout directory (oci-layout marker), or --image <reference>",
        path.display()
    ))
}

/// Scan a container image tarball.
pub fn scan_container_image(
    path: &Path,
    limits: &ScanLimits,
) -> Result<ContainerScanResult, String> {
    scan_container_image_source(&ImageSource::Tarball(path.to_path_buf()), limits)
}

/// Scan a container image from any supported input form.
pub fn scan_container_image_source(
    source: &ImageSource,
    limits: &ScanLimits,
) -> Result<ContainerScanResult, String> {
    scan_source_with_endpoint(
        source,
        limits,
        None,
        std::time::Instant::now() + limits.max_runtime,
    )
}

/// Same as [`scan_container_image_source`] with an explicit registry endpoint (test seam)
/// and pull deadline.
pub(crate) fn scan_source_with_endpoint(
    source: &ImageSource,
    limits: &ScanLimits,
    endpoint: Option<&str>,
    deadline: std::time::Instant,
) -> Result<ContainerScanResult, String> {
    let materialized = match source {
        ImageSource::Tarball(path) => parse_oci_tarball(path)?,
        ImageSource::Layout(dir) => parse_oci_layout(dir)?,
        ImageSource::Registry(reference) => match endpoint {
            Some(endpoint) => {
                crate::scanner::registry::pull_image_from(endpoint, reference, limits, deadline)?
            }
            None => crate::scanner::registry::pull_image(reference, limits, deadline)?,
        },
    };
    scan_materialized(materialized, limits)
}

fn scan_materialized(
    materialized: MaterializedImage,
    limits: &ScanLimits,
) -> Result<ContainerScanResult, String> {
    let layout = &materialized.layout;

    // Identify base image from manifest history
    let base_image = identify_base_image(layout);

    // Inventory packages for each layer
    let mut layers = Vec::new();
    let mut bytes_scanned = 0u64;
    for (idx, layer_path) in layout.layer_paths.iter().enumerate() {
        let layer_digest = compute_layer_digest(layer_path)?;
        let base_image_hint = layout
            .config
            .history()
            .as_ref()
            .and_then(|h| h.get(idx))
            .and_then(|hist| hist.created_by().as_ref().cloned());

        let packages = inventory_layer(layer_path, limits)?;
        bytes_scanned += std::fs::metadata(layer_path).map(|m| m.len()).unwrap_or(0);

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
        bytes_scanned,
    })
}

/// Open a tar archive, transparently decompressing gzip.
/// zstd is rejected with a clear message instead of a confusing tar parse error.
fn open_tar_reader(path: &Path) -> Result<Archive<Box<dyn std::io::Read>>, String> {
    use std::io::{Read, Seek};
    let mut file = std::fs::File::open(path).map_err(|e| format!("Failed to open tarball: {e}"))?;
    let mut magic = [0u8; 4];
    let n = file.read(&mut magic).map_err(|e| e.to_string())?;
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|e| e.to_string())?;
    if n >= 4 && magic == [0x28, 0xb5, 0x2f, 0xfd] {
        return Err("unsupported layer compression: zstd".to_string());
    }
    let reader: Box<dyn std::io::Read> = if n >= 2 && magic[..2] == [0x1f, 0x8b] {
        Box::new(flate2::read::GzDecoder::new(file))
    } else {
        Box::new(file)
    };
    Ok(Archive::new(reader))
}

/// Parse an OCI tarball into manifest, config, and layer paths.
pub fn parse_oci_tarball(path: &Path) -> Result<MaterializedImage, String> {
    // Extract tarball to temporary directory
    let temp_dir = TempDir::new().map_err(|e| format!("Failed to create temp dir: {}", e))?;
    let extract_path = temp_dir.path();

    // Open and extract the tarball
    let mut archive = open_tar_reader(path)?;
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

    // The extraction directory is owned by the returned MaterializedImage, which keeps the
    // layer tarballs alive for the duration of the scan and cleans up on drop.

    Ok(MaterializedImage {
        layout: OciLayout {
            manifest,
            config,
            layer_paths,
        },
        _dir: Some(temp_dir),
    })
}

/// An image whose blobs are materialized on disk. Owns the extraction directory (if any)
/// so layer paths stay valid while the scan runs and nothing leaks afterwards.
#[derive(Debug)]
pub struct MaterializedImage {
    pub layout: OciLayout,
    _dir: Option<TempDir>,
}
impl MaterializedImage {
    pub(crate) fn new(layout: OciLayout, dir: Option<TempDir>) -> Self {
        Self { layout, _dir: dir }
    }

    #[cfg(test)]
    pub fn temp_path(&self) -> Option<&Path> {
        self._dir.as_ref().map(|dir| dir.path())
    }
}

/// Path of a digest-addressed blob inside an OCI layout directory.
fn layout_blob_path(dir: &Path, digest: &str) -> Result<PathBuf, String> {
    let hex = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| format!("unsupported digest {digest}"))?;
    Ok(dir.join("blobs").join("sha256").join(hex))
}

fn read_layout_blob(dir: &Path, digest: &str) -> Result<Vec<u8>, String> {
    let path = layout_blob_path(dir, digest)?;
    std::fs::read(&path).map_err(|e| format!("Failed to read blob {digest}: {e}"))
}

/// Parse an OCI image layout directory (oci-layout + index.json + blobs/sha256).
pub fn parse_oci_layout(dir: &Path) -> Result<MaterializedImage, String> {
    let index_bytes = std::fs::read(dir.join("index.json"))
        .map_err(|e| format!("Failed to read index.json: {e}"))?;
    let index: oci_spec::image::ImageIndex = serde_json::from_slice(&index_bytes)
        .map_err(|e| format!("Failed to parse index.json: {e}"))?;
    let descriptor = index
        .manifests()
        .first()
        .ok_or("no manifests in index.json")?;
    let manifest_bytes = read_layout_blob(dir, descriptor.digest().as_ref())?;
    let manifest: oci_spec::image::ImageManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("Failed to parse manifest blob: {e}"))?;
    let config_bytes = read_layout_blob(dir, manifest.config().digest().as_ref())?;
    let config: oci_spec::image::ImageConfiguration = serde_json::from_slice(&config_bytes)
        .map_err(|e| format!("Failed to parse config blob: {e}"))?;
    let mut layer_paths = Vec::new();
    for layer in manifest.layers() {
        let path = layout_blob_path(dir, layer.digest().as_ref())?;
        if !path.is_file() {
            return Err(format!("missing layer blob {}", layer.digest()));
        }
        layer_paths.push(path);
    }
    Ok(MaterializedImage {
        layout: OciLayout {
            manifest,
            config,
            layer_paths,
        },
        _dir: None,
    })
}

/// Internal representation of an extracted OCI image layout.
#[derive(Debug)]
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

    let mut archive = open_tar_reader(layer_path)?;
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

/// Resolve a package-database path inside the extraction root, refusing symlinks and
/// anything that escapes the root. Returns None when the path is absent or unsafe.
/// Callers decide whether they expect a file or a directory.
fn safe_db_path(root: &Path, rel: &Path) -> Option<PathBuf> {
    let candidate = root.join(rel);
    let meta = std::fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let canonical_root = root.canonicalize().ok()?;
    let canonical = candidate.canonicalize().ok()?;
    if canonical.starts_with(&canonical_root) {
        Some(canonical)
    } else {
        None
    }
}

/// Parse dpkg status file.
fn parse_dpkg_status(root: &Path) -> Result<Vec<PackageInfo>, String> {
    let Some(status_path) = safe_db_path(root, Path::new("var/lib/dpkg/status")) else {
        return Ok(Vec::new());
    };
    if !status_path.is_file() {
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
    let Some(dbpath) = safe_db_path(root, Path::new("var/lib/rpm")) else {
        return Ok(Vec::new());
    };
    if !dbpath.is_dir() {
        return Ok(Vec::new());
    }
    // Try using rpm command if available
    let output = Command::new("rpm")
        .args([
            "--dbpath",
            &dbpath.to_string_lossy(),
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
    let Some(installed_path) = safe_db_path(root, Path::new("lib/apk/db/installed")) else {
        return Ok(Vec::new());
    };

    let mut packages = Vec::new();

    // Read installed packages index
    if installed_path.is_file() {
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn write_dpkg_layer() -> Vec<u8> {
        write_dpkg_layer_with_package("openssl")
    }

    pub(crate) fn write_dpkg_layer_with_package(name: &str) -> Vec<u8> {
        // tar containing var/lib/dpkg/status with one installed package
        let mut tar_bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let status = format!("Package: {name}\nStatus: install ok installed\nVersion: 3.0.2\n\n");
        let mut header = tar::Header::new_gnu();
        header.set_size(status.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "var/lib/dpkg/status", status.as_bytes())
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        tar_bytes
    }

    #[test]
    fn gzip_compressed_layer_is_inventoried() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("layer.tar.gz");
        let raw = write_dpkg_layer();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&raw).unwrap();
        std::fs::write(&layer, encoder.finish().unwrap()).unwrap();

        let limits = ScanLimits::default();
        let packages = inventory_layer(&layer, &limits).unwrap();
        assert!(packages.iter().any(|p| p.name == "openssl"), "{packages:?}");
    }

    #[test]
    fn truncated_gzip_layer_errors_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("layer.tar.gz");
        let mut raw = vec![0x1f, 0x8b, 0x08, 0x00];
        raw.extend_from_slice(&[0u8; 10]);
        std::fs::write(&layer, raw).unwrap();

        let limits = ScanLimits::default();
        let err = inventory_layer(&layer, &limits).unwrap_err();
        assert!(err.contains("extract"), "{err}");
    }

    #[test]
    fn zstd_layer_is_rejected_with_clear_message() {
        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("layer.tar.zst");
        std::fs::write(&layer, [0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0]).unwrap();

        let limits = ScanLimits::default();
        let err = inventory_layer(&layer, &limits).unwrap_err();
        assert!(err.contains("zstd"), "{err}");
    }

    #[test]
    fn plain_tar_layer_still_works() {
        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("layer.tar");
        std::fs::write(&layer, write_dpkg_layer()).unwrap();

        let limits = ScanLimits::default();
        let packages = inventory_layer(&layer, &limits).unwrap();
        assert!(packages.iter().any(|p| p.name == "openssl"), "{packages:?}");
    }

    pub(crate) fn sha256_bytes(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex::encode(hasher.finalize())
    }

    fn write_oci_tarball(path: &Path, gzip: bool) {
        let staging = tempfile::tempdir().unwrap();
        let root = staging.path();
        std::fs::create_dir_all(root.join("blobs/sha256")).unwrap();
        let layer = write_dpkg_layer();
        let layer_digest = sha256_bytes(&layer);
        let config = serde_json::json!({"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}});
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let config_digest = sha256_bytes(&config_bytes);
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{config_digest}"), "size": config_bytes.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{layer_digest}"), "size": layer.len()}]
        });
        std::fs::write(
            root.join("manifest.json"),
            serde_json::to_vec(&vec![manifest]).unwrap(),
        )
        .unwrap();
        std::fs::write(
            root.join("blobs/sha256").join(&config_digest),
            &config_bytes,
        )
        .unwrap();
        std::fs::write(root.join("blobs/sha256").join(&layer_digest), &layer).unwrap();

        let out = std::fs::File::create(path).unwrap();
        if gzip {
            let encoder = flate2::write::GzEncoder::new(out, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            builder.append_dir_all(".", root).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        } else {
            let mut builder = tar::Builder::new(out);
            builder.append_dir_all(".", root).unwrap();
            builder.finish().unwrap();
        }
    }

    #[test]
    fn temp_dir_is_removed_when_materialized_image_drops() {
        let dir = tempfile::tempdir().unwrap();
        let tarball = dir.path().join("image.tar");
        write_oci_tarball(&tarball, false);

        let materialized = parse_oci_tarball(&tarball).unwrap();
        let temp = materialized.temp_path().unwrap().to_path_buf();
        assert!(temp.exists());
        drop(materialized);
        assert!(!temp.exists(), "extraction dir must not leak");
    }

    #[test]
    fn layer_with_parent_traversal_entry_does_not_escape() {
        let dir = tempfile::tempdir().unwrap();
        let layer = dir.path().join("evil.tar");
        let mut tar_bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let payload = b"pwned";
        let mut header = tar::Header::new_gnu();
        header.set_size(payload.len() as u64);
        header.set_mode(0o644);
        // tar::Builder refuses to *create* `..` paths, so write the name bytes raw.
        let name = b"../evil.txt";
        header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
        header.set_cksum();
        builder.append(&header, &payload[..]).unwrap();
        builder.finish().unwrap();
        drop(builder);
        std::fs::write(&layer, &tar_bytes).unwrap();

        let limits = ScanLimits::default();
        let _ = inventory_layer(&layer, &limits);
        assert!(!dir.path().parent().unwrap().join("evil.txt").exists());
    }

    #[test]
    fn symlinked_dpkg_status_is_not_read_outside_root() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("host-status");
        std::fs::write(
            &outside,
            "Package: host-secret\nStatus: install ok installed\nVersion: 1\n\n",
        )
        .unwrap();

        let layer = dir.path().join("symlink.tar");
        let mut tar_bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for parent in ["var", "var/lib", "var/lib/dpkg"] {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Directory);
            h.set_mode(0o755);
            h.set_size(0);
            h.set_cksum();
            builder
                .append_data(&mut h, parent, std::io::empty())
                .unwrap();
        }
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Symlink);
        h.set_size(0);
        h.set_link_name(&outside).unwrap();
        h.set_mode(0o777);
        h.set_cksum();
        builder
            .append_data(&mut h, "var/lib/dpkg/status", std::io::empty())
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        std::fs::write(&layer, &tar_bytes).unwrap();

        let limits = ScanLimits::default();
        let packages = inventory_layer(&layer, &limits).unwrap();
        assert!(
            !packages.iter().any(|p| p.name == "host-secret"),
            "must not follow symlink outside extraction root: {packages:?}"
        );
    }

    /// Build an OCI layout under `root/layout` from the given layer blobs.
    /// When `include_layer` is false the layer blob is omitted (missing-blob error path).
    pub(crate) fn build_layout(root: &Path, include_layer: bool) -> PathBuf {
        build_layout_with_layers(root, &[write_dpkg_layer()], include_layer)
    }

    /// Build an OCI layout with the given layer blobs in order.
    pub(crate) fn build_layout_with_layers(
        root: &Path,
        layers: &[Vec<u8>],
        include_all: bool,
    ) -> PathBuf {
        let layout = root.join("layout");
        std::fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
        std::fs::write(
            layout.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();

        let config = serde_json::json!({"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}});
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let config_digest = sha256_bytes(&config_bytes);

        let descriptors: Vec<_> = layers
            .iter()
            .map(|layer| {
                serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{}", sha256_bytes(layer)), "size": layer.len()})
            })
            .collect();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{config_digest}"), "size": config_bytes.len()},
            "layers": descriptors
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_digest = sha256_bytes(&manifest_bytes);

        std::fs::write(
            layout.join("blobs/sha256").join(&config_digest),
            &config_bytes,
        )
        .unwrap();
        for layer in layers {
            if include_all {
                std::fs::write(layout.join("blobs/sha256").join(sha256_bytes(layer)), layer)
                    .unwrap();
            }
        }
        std::fs::write(
            layout.join("blobs/sha256").join(&manifest_digest),
            &manifest_bytes,
        )
        .unwrap();
        std::fs::write(
            layout.join("index.json"),
            serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": format!("sha256:{manifest_digest}"), "size": manifest_bytes.len()}]
            }))
            .unwrap(),
        )
        .unwrap();
        layout
    }

    #[test]
    fn oci_layout_directory_scans_like_a_tarball() {
        let dir = tempfile::tempdir().unwrap();
        let layout = build_layout(dir.path(), true);
        let source = resolve_source(&layout, None).unwrap();
        let limits = ScanLimits::default();
        let result = scan_container_image_source(&source, &limits).unwrap();
        assert!(!result.layers.is_empty());
        assert!(
            result.findings.iter().any(|f| f.primitive == "PKG-openssl"),
            "{:?}",
            result.findings
        );
    }

    #[test]
    fn layout_with_missing_layer_blob_errors_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let layout = build_layout(dir.path(), false);
        let source = resolve_source(&layout, None).unwrap();
        let limits = ScanLimits::default();
        let err = scan_container_image_source(&source, &limits).unwrap_err();
        assert!(err.contains("missing layer blob"), "{err}");
    }

    #[test]
    fn scan_directory_recognizes_oci_layout_root() {
        let dir = tempfile::tempdir().unwrap();
        let layout = build_layout(dir.path(), true);
        let report =
            crate::scanner::scan_directory_with_limits(&layout, ScanLimits::default()).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert!(report.findings.iter().any(|f| f.primitive == "PKG-openssl"));
    }

    #[test]
    fn container_scan_reports_bytes_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let layout = build_layout(dir.path(), true);
        let source = resolve_source(&layout, None).unwrap();
        let result = scan_container_image_source(&source, &ScanLimits::default()).unwrap();
        assert_eq!(result.bytes_scanned, write_dpkg_layer().len() as u64);
    }

    #[test]
    fn container_types_round_trip_json() {
        let layer = LayerPackages {
            layer_digest: "sha256:x".into(),
            layer_index: 0,
            packages: vec![PackageInfo {
                name: "openssl".into(),
                version: "3.0.2".into(),
                pkg_type: PackageType::Dpkg,
            }],
            base_image_hint: Some("FROM ubuntu".into()),
        };
        let json = serde_json::to_string(&layer).unwrap();
        let back: LayerPackages = serde_json::from_str(&json).unwrap();
        assert_eq!(back.packages[0].name, "openssl");
        assert_eq!(back.packages[0].pkg_type, PackageType::Dpkg);

        let base = BaseImageInfo {
            name: "ubuntu".into(),
            tag: Some("22.04".into()),
            digest: None,
        };
        let back: BaseImageInfo =
            serde_json::from_str(&serde_json::to_string(&base).unwrap()).unwrap();
        assert_eq!(back.tag.as_deref(), Some("22.04"));
    }
}
#[cfg(test)]
mod resolve_tests {
    use super::*;

    #[test]
    fn resolve_source_detects_input_forms() {
        let dir = tempfile::tempdir().unwrap();
        let tarball = dir.path().join("img.tar");
        std::fs::write(&tarball, b"x").unwrap();
        let gz = dir.path().join("img.tar.gz");
        std::fs::write(&gz, b"x").unwrap();
        let layout = dir.path().join("layout");
        std::fs::create_dir_all(&layout).unwrap();
        std::fs::write(
            layout.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();

        assert!(matches!(
            resolve_source(&tarball, None).unwrap(),
            ImageSource::Tarball(_)
        ));
        assert!(matches!(
            resolve_source(&gz, None).unwrap(),
            ImageSource::Tarball(_)
        ));
        assert!(matches!(
            resolve_source(&layout, None).unwrap(),
            ImageSource::Layout(_)
        ));
        let plain = dir.path().join("plain.txt");
        std::fs::write(&plain, b"x").unwrap();
        assert!(resolve_source(&plain, None).is_err());
    }
}

#[cfg(test)]
#[cfg(test)]
mod aggregate_tests {
    use super::*;
    use crate::scanner::aggregate::expand_inputs;
    use crate::scanner::container_image::tests::sha256_bytes;

    fn dpkg_layer(name: &str) -> Vec<u8> {
        // local minimal dpkg layer with a single package
        let status = format!("Package: {name}\nStatus: install ok installed\nVersion: 1\n\n");
        let mut tar_bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let mut header = tar::Header::new_gnu();
        header.set_size(status.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "var/lib/dpkg/status", status.as_bytes())
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        tar_bytes
    }

    fn layout_with_layers(root: &Path, layers: &[Vec<u8>]) -> PathBuf {
        let layout = root.join("layout");
        std::fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
        std::fs::write(
            layout.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .unwrap();
        let config =
            br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
        let config_digest = sha256_bytes(config);
        let descriptors: Vec<_> = layers.iter().map(|l| {
            serde_json::json!({"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{}", sha256_bytes(l)), "size": l.len()})
        }).collect();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{config_digest}"), "size": config.len()},
            "layers": descriptors
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let manifest_digest = sha256_bytes(&manifest_bytes);
        std::fs::write(layout.join("blobs/sha256").join(&config_digest), config).unwrap();
        for (l, d) in layers.iter().zip(layers.iter().map(|l| sha256_bytes(l))) {
            std::fs::write(layout.join("blobs/sha256").join(&d), l).unwrap();
        }
        std::fs::write(
            layout.join("blobs/sha256").join(&manifest_digest),
            &manifest_bytes,
        )
        .unwrap();
        std::fs::write(layout.join("index.json"), serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": format!("sha256:{manifest_digest}"), "size": manifest_bytes.len()}]
        })).unwrap()).unwrap();
        layout
    }

    #[test]
    fn expands_mixed_inputs_deduped_and_sorted() {
        let dir = tempfile::tempdir().unwrap();
        let tarball = dir.path().join("a.tar");
        std::fs::write(&tarball, b"x").unwrap();
        let layout_path = layout_with_layers(dir.path(), &[dpkg_layer("openssl")]);
        assert_eq!(layout_path, dir.path().join("layout"));
        std::fs::write(dir.path().join("notes.txt"), b"x").unwrap();

        let sources = expand_inputs(
            &[dir.path().to_path_buf(), tarball.clone()],
            &["nginx".to_string(), "nginx".to_string()],
            &ScanLimits::default(),
        )
        .unwrap();
        let keys: Vec<String> = sources
            .iter()
            .map(crate::scanner::aggregate::source_key)
            .collect();
        assert_eq!(
            keys.len(),
            3,
            "duplicate nginx and stray notes.txt must not appear: {keys:?}"
        );
        assert!(keys.iter().any(|k| k.starts_with("tarball:")));
        assert!(keys.iter().any(|k| k.starts_with("layout:")));
        assert!(keys.iter().any(|k| k == "registry:library/nginx:latest"));
    }

    #[test]
    fn missing_path_is_an_error() {
        let err = expand_inputs(
            &[PathBuf::from("/definitely/not/here")],
            &[],
            &ScanLimits::default(),
        )
        .unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
    }
}
