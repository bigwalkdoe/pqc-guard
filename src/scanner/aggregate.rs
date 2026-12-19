//! Multi-image aggregation: scan several container images under one shared budget
//! and report per-image results plus layers shared across images.

use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::scanner::container_image::{BaseImageInfo, ImageSource, LayerPackages, PackageType};
use crate::scanner::{CryptoFinding, QuantumRisk, ScanLimits};

/// One image's scan result. On failure `error` is set and the other fields are empty.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageScan {
    /// Stable key of the input (`layout:<path>`, `tarball:<path>`, `registry:<repo>:<ref>`).
    pub reference: String,
    /// Identified base image, when detectable.
    pub base_image: Option<BaseImageInfo>,
    /// Per-layer package inventories (empty on failure).
    pub layers: Vec<LayerPackages>,
    /// Crypto findings for this image (empty on failure).
    pub findings: Vec<CryptoFinding>,
    /// Error message when this image failed or was skipped.
    pub error: Option<String>,
}

/// A layer (by digest) that appears in more than one image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedLayer {
    /// Layer digest (sha256:...).
    pub layer_digest: String,
    /// Image keys containing this layer.
    pub images: Vec<String>,
    /// Union of "name version" packages across those images.
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AggregateTotals {
    pub images_requested: usize,
    pub images_scanned: usize,
    pub images_failed: usize,
    pub findings: usize,
    pub critical: usize,
    pub shared_layers: usize,
}

/// Result of scanning a set of images.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateReport {
    pub images: Vec<ImageScan>,
    pub shared_layers: Vec<SharedLayer>,
    pub totals: AggregateTotals,
    pub warnings: Vec<String>,
    /// True when a shared budget stopped the run early.
    pub partial: bool,
}

/// Stable, type-prefixed key for an image source.
pub fn source_key(source: &ImageSource) -> String {
    match source {
        ImageSource::Tarball(path) => format!("tarball:{}", path.display()),
        ImageSource::Layout(dir) => format!("layout:{}", dir.display()),
        ImageSource::Registry(reference) => {
            format!(
                "registry:{}:{}",
                reference.repository,
                reference.manifest_ref()
            )
        }
    }
}

/// Expand command-line paths and `--image` references into deduped, sorted image sources.
///
/// A path that exists is resolved through [`ImageSource`]; directories without an
/// `oci-layout` marker are walked and collect tarballs and nested layout directories,
/// skipping symlinks and ignored names. Files that are not images are ignored with a
/// warning surfaced by the caller via the returned count.
pub fn expand_inputs(
    paths: &[PathBuf],
    images: &[String],
    limits: &ScanLimits,
) -> Result<Vec<ImageSource>, String> {
    let mut sources: Vec<ImageSource> = images
        .iter()
        .map(|image| {
            Ok(ImageSource::Registry(
                crate::scanner::registry::parse_reference(image)?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;

    let mut budget = limits.max_files;
    for path in paths {
        if !path.exists() {
            return Err(format!("input path does not exist: {}", path.display()));
        }
        if path.is_file() {
            let source = resolve_path(path)?;
            sources.push(source);
            continue;
        }
        if path.join("oci-layout").is_file() {
            sources.push(ImageSource::Layout(path.to_path_buf()));
            continue;
        }
        // A plain directory: walk it for image inputs.
        let mut collected = Vec::new();
        collect_image_inputs(path, &mut collected, &mut budget)?;
        sources.extend(collected.into_iter().map(|p| {
            if p.join("oci-layout").is_file() {
                ImageSource::Layout(p)
            } else {
                ImageSource::Tarball(p)
            }
        }));
    }

    sources.sort_by_key(source_key);
    sources.dedup_by(|a, b| source_key(a) == source_key(b));
    Ok(sources)
}

/// Resolve a single file that is expected to be a container image tarball.
fn resolve_path(path: &Path) -> Result<ImageSource, String> {
    crate::scanner::container_image::resolve_source(path, None)
}

/// Walk `dir` collecting image inputs, skipping symlinks and ignored directories,
/// stopping when the file budget is exhausted.
fn collect_image_inputs(
    dir: &Path,
    out: &mut Vec<PathBuf>,
    budget: &mut usize,
) -> Result<(), String> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => return Err(format!("cannot read directory {}: {error}", dir.display())),
    };
    for entry in entries {
        let entry = entry.map_err(|error| format!("cannot read directory entry: {error}"))?;
        if *budget == 0 {
            return Err("file budget reached while expanding inputs".to_string());
        }
        *budget -= 1;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("cannot stat {}: {error}", entry.path().display()))?;
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            if path.join("oci-layout").is_file() {
                out.push(path);
            } else if !crate::scanner::IGNORED_DIRS
                .contains(&entry.file_name().to_str().unwrap_or(""))
            {
                collect_image_inputs(&path, out, budget)?;
            }
        } else if is_image_tarball(&path) {
            out.push(path);
        }
    }
    Ok(())
}

fn is_image_tarball(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.ends_with(".tar") || lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

/// Scan every source under one shared budget. Failures are recorded per image and do
/// not abort the run; when the deadline or byte budget is reached, remaining images
/// are recorded as skipped and the report is partial.
pub fn scan_aggregate(sources: &[ImageSource], limits: &ScanLimits) -> AggregateReport {
    let deadline = Instant::now() + limits.max_runtime;
    let mut spent = 0u64;
    let mut images = Vec::new();
    let mut warnings = Vec::new();
    let mut partial = false;

    for source in sources {
        if Instant::now() >= deadline || spent >= limits.max_total_bytes {
            partial = true;
            images.push(ImageScan {
                reference: source_key(source),
                base_image: None,
                layers: Vec::new(),
                findings: Vec::new(),
                error: Some("skipped: aggregate budget exhausted".to_string()),
            });
            warnings.push(format!(
                "{}: skipped (aggregate budget exhausted)",
                source_key(source)
            ));
            continue;
        }
        let per_image = ScanLimits {
            max_total_bytes: limits.max_total_bytes - spent,
            ..*limits
        };
        match crate::scanner::container_image::scan_source_with_endpoint(
            source, &per_image, None, deadline,
        ) {
            Ok(result) => {
                spent += result.bytes_scanned;
                let image = ImageScan {
                    reference: source_key(source),
                    base_image: result.base_image,
                    layers: result.layers,
                    findings: result.findings,
                    error: None,
                };
                images.push(image);
            }
            Err(error) => {
                images.push(ImageScan {
                    reference: source_key(source),
                    base_image: None,
                    layers: Vec::new(),
                    findings: Vec::new(),
                    error: Some(error),
                });
            }
        }
    }

    let shared = shared_layers(&images);
    let mut report = AggregateReport {
        images,
        shared_layers: shared,
        totals: AggregateTotals::default(),
        warnings,
        partial,
    };
    report.totals = compute_totals(&report);
    report
}

fn compute_totals(report: &AggregateReport) -> AggregateTotals {
    let mut totals = AggregateTotals {
        images_requested: report.images.len(),
        ..AggregateTotals::default()
    };
    for image in &report.images {
        if image.error.is_some() {
            totals.images_failed += 1;
        } else {
            totals.images_scanned += 1;
        }
        totals.findings += image.findings.len();
        totals.critical += image
            .findings
            .iter()
            .filter(|finding| finding.risk == QuantumRisk::Critical)
            .count();
    }
    totals.shared_layers = report.shared_layers.len();
    totals
}

/// Find layers (by digest) that appear in more than one image.
pub fn shared_layers(images: &[ImageScan]) -> Vec<SharedLayer> {
    use std::collections::{BTreeMap, BTreeSet};

    let mut layers: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for image in images {
        if image.error.is_some() {
            continue;
        }
        for layer in &image.layers {
            let entry = layers
                .entry(layer.layer_digest.clone())
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            entry.0.insert(image.reference.clone());
            for package in &layer.packages {
                entry
                    .1
                    .insert(format!("{} {}", package.name, package.version));
            }
        }
    }
    layers
        .into_iter()
        .filter(|(_, (images, _))| images.len() > 1)
        .map(|(layer_digest, (images, packages))| SharedLayer {
            layer_digest,
            images: images.into_iter().collect(),
            packages: packages.into_iter().collect(),
        })
        .collect()
}

/// Build one merged CycloneDX 1.6 SBOM over every scanned image, with per-component
/// provenance listing the images and layers that contain each package.
pub fn to_merged_cbom(report: &AggregateReport, timestamp: DateTime<Utc>) -> Value {
    use std::collections::{BTreeMap, BTreeSet};

    type ProvenanceSets = (BTreeSet<String>, BTreeSet<String>);
    let mut packages: BTreeMap<(String, String, String), ProvenanceSets> = BTreeMap::new();
    for image in &report.images {
        for layer in &image.layers {
            for package in &layer.packages {
                let key = (
                    pkg_type_label(package.pkg_type).to_string(),
                    package.name.clone(),
                    package.version.clone(),
                );
                let entry = packages.entry(key).or_default();
                entry.0.insert(image.reference.clone());
                entry.1.insert(layer.layer_digest.clone());
            }
        }
    }

    let mut components: Vec<Value> = packages
        .into_iter()
        .map(|((pkg_type, name, version), (images, layers))| {
            let bom_ref = format!("pkg:{pkg_type}/{name}@{version}");
            json!({
                "type": "library",
                "bom-ref": bom_ref,
                "name": name,
                "version": version,
                "purl": bom_ref,
                "properties": [
                    { "name": "pqc-guard:images", "value": images.into_iter().collect::<Vec<_>>().join(",") },
                    { "name": "pqc-guard:layers", "value": layers.into_iter().collect::<Vec<_>>().join(",") }
                ]
            })
        })
        .collect();
    components.sort_by(|a, b| {
        a["bom-ref"]
            .as_str()
            .unwrap_or_default()
            .cmp(b["bom-ref"].as_str().unwrap_or_default())
    });

    let bom_refs: Vec<&str> = components
        .iter()
        .filter_map(|component| component["bom-ref"].as_str())
        .collect();
    let serial = Uuid::new_v5(&Uuid::NAMESPACE_URL, bom_refs.join("\n").as_bytes());

    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": timestamp.to_rfc3339_opts(SecondsFormat::Secs, true),
            "component": {
                "type": "application",
                "name": "pqc-guard-aggregate"
            }
        },
        "components": components
    })
}

fn pkg_type_label(pkg_type: PackageType) -> &'static str {
    match pkg_type {
        PackageType::Dpkg => "deb",
        PackageType::Rpm => "rpm",
        PackageType::Apk => "apk",
        PackageType::Other => "generic",
    }
}

/// Render an aggregate report as a compact table.
pub fn render_table(report: &AggregateReport) -> String {
    let mut output = String::from("IMAGE STATUS FINDINGS ERROR\n");
    for image in &report.images {
        let status = if image.error.is_some() {
            "failed"
        } else {
            "ok"
        };
        let error = image.error.as_deref().unwrap_or("");
        output.push_str(&format!(
            "{} {} {} {}\n",
            image.reference,
            status,
            image.findings.len(),
            error
        ));
    }
    output.push_str(&format!("shared layers: {}\n", report.shared_layers.len()));
    output.push_str(&format!(
        "{} images ({} scanned, {} failed), {} findings ({} critical)\n",
        report.totals.images_requested,
        report.totals.images_scanned,
        report.totals.images_failed,
        report.totals.findings,
        report.totals.critical,
    ));
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::container_image::ImageSource;
    use crate::scanner::container_image::tests::{
        build_layout, build_layout_with_layers, sha256_bytes, write_dpkg_layer,
        write_dpkg_layer_with_package,
    };

    #[test]
    fn shared_layers_only_lists_layers_in_multiple_images() {
        let common = write_dpkg_layer();
        let unique = write_dpkg_layer_with_package("bash");
        let dir = tempfile::tempdir().unwrap();
        let a = build_layout_with_layers(&dir.path().join("a"), &[common.clone(), unique], true);
        let b =
            build_layout_with_layers(&dir.path().join("b"), std::slice::from_ref(&common), true);
        let report = scan_aggregate(
            &[ImageSource::Layout(a), ImageSource::Layout(b)],
            &ScanLimits::default(),
        );
        assert_eq!(report.shared_layers.len(), 1);
        let shared = &report.shared_layers[0];
        assert_eq!(
            shared.layer_digest,
            format!("sha256:{}", sha256_bytes(&common))
        );
        assert_eq!(shared.images.len(), 2);
        assert!(shared.packages.iter().any(|p| p.starts_with("openssl")));
        assert_eq!(report.totals.shared_layers, 1);
    }

    #[test]
    fn merged_cbom_has_unique_components_with_provenance() {
        let layer = write_dpkg_layer();
        let dir = tempfile::tempdir().unwrap();
        let a = build_layout_with_layers(&dir.path().join("a"), std::slice::from_ref(&layer), true);
        let b = build_layout_with_layers(&dir.path().join("b"), std::slice::from_ref(&layer), true);
        let report = scan_aggregate(
            &[ImageSource::Layout(a), ImageSource::Layout(b)],
            &ScanLimits::default(),
        );
        let bom = to_merged_cbom(&report, chrono::DateTime::from_timestamp(0, 0).unwrap());
        let components = bom["components"].as_array().unwrap();
        assert_eq!(
            components.len(),
            1,
            "same package must appear once: {components:?}"
        );
        let component = &components[0];
        assert_eq!(component["type"], "library");
        assert_eq!(component["bom-ref"], "pkg:deb/openssl@3.0.2");
        let props = component["properties"].as_array().unwrap();
        let images = props
            .iter()
            .find(|p| p["name"] == "pqc-guard:images")
            .unwrap()["value"]
            .as_str()
            .unwrap();
        assert!(images.contains("layout:"), "{images}");
        assert!(images.contains(','), "both images must be listed: {images}");
        let layers = props
            .iter()
            .find(|p| p["name"] == "pqc-guard:layers")
            .unwrap()["value"]
            .as_str()
            .unwrap();
        assert!(
            layers.contains(&format!("sha256:{}", sha256_bytes(&layer))),
            "{layers}"
        );
        assert_eq!(bom["metadata"]["component"]["name"], "pqc-guard-aggregate");
    }

    #[test]
    fn table_lists_each_image_and_shared_layers() {
        let dir = tempfile::tempdir().unwrap();
        let a = build_layout(&dir.path().join("a"), true);
        let b = build_layout(&dir.path().join("b"), true);
        let report = scan_aggregate(
            &[ImageSource::Layout(a), ImageSource::Layout(b)],
            &ScanLimits::default(),
        );
        let table = render_table(&report);
        assert!(table.contains("IMAGE"), "{table}");
        assert!(table.contains("ok"), "{table}");
        assert!(table.contains("shared layers: 1"), "{table}");
        assert!(table.contains("2 images (2 scanned, 0 failed)"), "{table}");
    }

    #[test]
    fn merged_cbom_is_deterministic_across_input_order() {
        let dir = tempfile::tempdir().unwrap();
        let a = build_layout(&dir.path().join("a"), true);
        let b = build_layout(&dir.path().join("b"), true);
        let ts = chrono::DateTime::from_timestamp(0, 0).unwrap();
        let first = scan_aggregate(
            &[
                ImageSource::Layout(a.clone()),
                ImageSource::Layout(b.clone()),
            ],
            &ScanLimits::default(),
        );
        let second = scan_aggregate(
            &[ImageSource::Layout(b), ImageSource::Layout(a)],
            &ScanLimits::default(),
        );
        assert_eq!(to_merged_cbom(&first, ts), to_merged_cbom(&second, ts));
    }
}
