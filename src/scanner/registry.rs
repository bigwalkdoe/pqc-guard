//! Minimal OCI registry client: image reference parsing and bounded pulls.

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::scanner::ScanLimits;
use crate::scanner::container_image::{MaterializedImage, OciLayout};

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
application/vnd.docker.distribution.manifest.list.v2+json, \
application/vnd.oci.image.manifest.v1+json, \
application/vnd.docker.distribution.manifest.v2+json";

/// A parsed container image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl ImageReference {
    /// Registry host to send requests to (Docker Hub uses a different API host).
    pub fn endpoint(&self) -> String {
        if self.registry == "docker.io" {
            "registry-1.docker.io".to_string()
        } else {
            self.registry.clone()
        }
    }

    /// Digest when pinned, else tag (always present after parsing).
    pub fn manifest_ref(&self) -> String {
        self.digest
            .clone()
            .or_else(|| self.tag.clone())
            .unwrap_or_else(|| "latest".to_string())
    }
}

/// Parse a reference such as `nginx`, `nginx:1.25`, `ghcr.io/org/app@sha256:...`.
pub fn parse_reference(input: &str) -> Result<ImageReference, String> {
    if input.trim().is_empty() {
        return Err("empty image reference".to_string());
    }
    let (name_part, digest) = match input.split_once('@') {
        Some((name, digest)) => {
            if digest.is_empty() {
                return Err(format!("empty digest in reference {input:?}"));
            }
            (name, Some(digest.to_string()))
        }
        None => (input, None),
    };

    let (registry, repo_part) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_string(), rest.to_string())
        }
        _ => ("docker.io".to_string(), name_part.to_string()),
    };

    let (repo_no_tag, tag) = match repo_part.rsplit_once(':') {
        Some((repo, tag)) => {
            if tag.is_empty() {
                return Err(format!("empty tag in reference {input:?}"));
            }
            (repo.to_string(), Some(tag.to_string()))
        }
        None => (repo_part, None),
    };

    if repo_no_tag.is_empty() {
        return Err(format!("empty repository in reference {input:?}"));
    }
    let mut repository = repo_no_tag.to_ascii_lowercase();
    if registry == "docker.io" && !repository.contains('/') {
        repository = format!("library/{repository}");
    }

    let tag = match (&tag, &digest) {
        (Some(tag), _) => Some(tag.clone()),
        (None, Some(_)) => None,
        (None, None) => Some("latest".to_string()),
    };

    Ok(ImageReference {
        registry,
        repository,
        tag,
        digest,
    })
}

/// Pull an image into a temp dir, bounded by `limits` and `deadline`.
pub fn pull_image(
    reference: &ImageReference,
    limits: &ScanLimits,
    deadline: Instant,
) -> Result<MaterializedImage, String> {
    pull_image_from(
        &format!("https://{}", reference.endpoint()),
        reference,
        limits,
        deadline,
    )
}

/// Same as [`pull_image`] with an explicit base URL (the test seam; production passes
/// `https://<endpoint>`).
pub fn pull_image_from(
    base: &str,
    reference: &ImageReference,
    limits: &ScanLimits,
    deadline: Instant,
) -> Result<MaterializedImage, String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(limits.max_runtime)
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;
    if Instant::now() >= deadline {
        return Err("registry pull exceeded runtime budget".to_string());
    }
    let token = fetch_token(&client, base, reference, deadline)?;
    if Instant::now() >= deadline {
        return Err("registry pull exceeded runtime budget".to_string());
    }
    let manifest_bytes = resolve_manifest(&client, base, reference, &token, limits, deadline)?;
    let manifest: oci_spec::image::ImageManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("failed to parse manifest: {e}"))?;

    let temp_dir =
        tempfile::TempDir::new().map_err(|e| format!("failed to create temp dir: {e}"))?;
    let mut total = 0u64;

    let config_limit = limits.max_binary_bytes.min(limits.max_total_bytes);
    let config_bytes = download_blob(
        &client,
        base,
        &reference.repository,
        manifest.config().digest().as_ref(),
        &token,
        &temp_dir.path().join("config"),
        config_limit,
        deadline,
    )?;
    total += config_bytes;
    let config: oci_spec::image::ImageConfiguration = serde_json::from_slice(
        &std::fs::read(temp_dir.path().join("config"))
            .map_err(|e| format!("failed to read config blob: {e}"))?,
    )
    .map_err(|e| format!("failed to parse config blob: {e}"))?;

    let mut layer_paths = Vec::new();
    for (idx, layer) in manifest.layers().iter().enumerate() {
        if Instant::now() >= deadline {
            return Err("registry pull exceeded runtime budget".to_string());
        }
        let remaining = limits.max_total_bytes.saturating_sub(total);
        let blob_limit = limits.max_binary_bytes.min(remaining);
        let dest = temp_dir.path().join(format!("layer-{idx}"));
        let written = download_blob(
            &client,
            base,
            &reference.repository,
            layer.digest().as_ref(),
            &token,
            &dest,
            blob_limit,
            deadline,
        )?;
        total += written;
        layer_paths.push(dest);
    }

    Ok(MaterializedImage::new(
        OciLayout {
            manifest,
            config,
            layer_paths,
        },
        Some(temp_dir),
    ))
}

/// Fetch a bearer token for anonymous (or env-var basic auth) pulls.
fn fetch_token(
    client: &reqwest::blocking::Client,
    base: &str,
    reference: &ImageReference,
    deadline: Instant,
) -> Result<String, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let response = client
        .get(format!("{base}/v2/"))
        .timeout(remaining)
        .send()
        .map_err(|e| format!("registry request failed: {e}"))?;
    if response.status().is_success() {
        return Ok(String::new());
    }
    if response.status().as_u16() != 401 {
        return Err(format!("registry returned HTTP {}", response.status()));
    }
    let header = response
        .headers()
        .get(reqwest::header::WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .ok_or("registry challenge missing WWW-Authenticate")?;
    let (realm, service) =
        parse_www_authenticate(header).ok_or("unsupported WWW-Authenticate challenge")?;

    let mut url = format!("{realm}?scope=repository:{}:pull", reference.repository);
    if let Some(service) = service {
        url.push_str(&format!("&service={service}"));
    }
    let mut request = client.get(&url);
    if let (Ok(user), Ok(pass)) = (
        std::env::var("PQC_GUARD_REGISTRY_USERNAME"),
        std::env::var("PQC_GUARD_REGISTRY_PASSWORD"),
    ) {
        request = request.basic_auth(user, Some(pass));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    let body: serde_json::Value = request
        .timeout(remaining)
        .send()
        .map_err(|e| format!("token request failed: {e}"))?
        .json()
        .map_err(|e| format!("token response was not JSON: {e}"))?;
    body.get("token")
        .or_else(|| body.get("access_token"))
        .and_then(|value| value.as_str())
        .map(str::to_string)
        .ok_or_else(|| "token response missing token".to_string())
}

/// Parse `Bearer realm="...",service="..."` into (realm, service).
/// The scheme is case-insensitive per RFC 7235.
fn parse_www_authenticate(header: &str) -> Option<(String, Option<String>)> {
    let scheme_len = header.find(' ')?;
    if !header[..scheme_len].eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = &header[scheme_len + 1..];
    let mut realm = None;
    let mut service = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix("realm=") {
            realm = Some(value.trim_matches('"').to_string());
        }
        if let Some(value) = part.strip_prefix("service=") {
            service = Some(value.trim_matches('"').to_string());
        }
    }
    realm.map(|realm| (realm, service))
}

/// Fetch the manifest, resolving an index/list to the linux/amd64 entry.
fn resolve_manifest(
    client: &reqwest::blocking::Client,
    base: &str,
    reference: &ImageReference,
    token: &str,
    limits: &ScanLimits,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    if Instant::now() >= deadline {
        return Err("registry pull exceeded runtime budget".to_string());
    }
    let bytes = fetch_manifest(
        client,
        base,
        &reference.repository,
        &reference.manifest_ref(),
        token,
        limits,
        deadline,
    )?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse manifest JSON: {e}"))?;
    if value.get("manifests").is_some() {
        let index: oci_spec::image::ImageIndex = serde_json::from_value(value)
            .map_err(|e| format!("failed to parse image index: {e}"))?;
        let digest = select_platform_digest(&index).ok_or("no linux/amd64 manifest in index")?;
        if Instant::now() >= deadline {
            return Err("registry pull exceeded runtime budget".to_string());
        }
        return fetch_manifest(
            client,
            base,
            &reference.repository,
            &digest,
            token,
            limits,
            deadline,
        );
    }
    Ok(bytes)
}

fn fetch_manifest(
    client: &reqwest::blocking::Client,
    base: &str,
    repository: &str,
    reference: &str,
    token: &str,
    limits: &ScanLimits,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    let response = client
        .get(format!("{base}/v2/{repository}/manifests/{reference}"))
        .timeout(remaining)
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, MANIFEST_ACCEPT)
        .send()
        .map_err(|e| format!("manifest request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "manifest request returned HTTP {}",
            response.status()
        ));
    }
    read_body_bounded(response, limits.max_binary_bytes)
}

/// Pick the linux/amd64 manifest digest from an index.
fn select_platform_digest(index: &oci_spec::image::ImageIndex) -> Option<String> {
    index
        .manifests()
        .iter()
        .find(|descriptor| {
            descriptor.platform().as_ref().is_some_and(|platform| {
                let os = format!("{:?}", platform.os()).to_ascii_lowercase();
                let arch = format!("{:?}", platform.architecture()).to_ascii_lowercase();
                os == "linux" && arch == "amd64"
            })
        })
        .map(|descriptor| descriptor.digest().to_string())
}

/// Read an HTTP body, never more than `max_bytes`.
fn read_body_bounded(
    response: reqwest::blocking::Response,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    if let Some(len) = response.content_length() {
        if len > max_bytes {
            return Err(format!(
                "response {len} bytes exceeds {max_bytes} byte limit"
            ));
        }
    }
    let mut bytes = Vec::new();
    response
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read response body: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("response exceeds {max_bytes} byte limit"));
    }
    Ok(bytes)
}

/// Download a blob to `dest`, verifying its sha256 digest and enforcing `max_bytes`.
#[allow(clippy::too_many_arguments)]
fn download_blob(
    client: &reqwest::blocking::Client,
    base: &str,
    repository: &str,
    digest: &str,
    token: &str,
    dest: &Path,
    max_bytes: u64,
    deadline: Instant,
) -> Result<u64, String> {
    let url = format!("{base}/v2/{repository}/blobs/{digest}");
    let mut last_error = String::new();
    for attempt in 0..3 {
        if Instant::now() >= deadline {
            return Err(format!("blob request for {digest} exceeded runtime budget"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let response = client
            .get(&url)
            .timeout(remaining)
            .bearer_auth(token)
            .send();
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                last_error = format!("blob request failed: {error}");
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(250));
                    continue;
                }
                return Err(last_error);
            }
        };
        if response.status().is_server_error() && attempt < 2 {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        if !response.status().is_success() {
            return Err(format!(
                "blob {digest} request returned HTTP {}",
                response.status()
            ));
        }
        if let Some(len) = response.content_length() {
            if len > max_bytes {
                return Err(format!(
                    "blob {digest} {len} bytes exceeds {max_bytes} byte limit"
                ));
            }
        }
        let mut file =
            std::fs::File::create(dest).map_err(|e| format!("failed to create blob file: {e}"))?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let mut reader = response.take(max_bytes + 1);
        let mut buf = [0u8; 8192];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("failed to read blob {digest}: {e}"))?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > max_bytes {
                return Err(format!("blob {digest} exceeds {max_bytes} byte limit"));
            }
            hasher.update(&buf[..n]);
            file.write_all(&buf[..n])
                .map_err(|e| format!("failed to write blob {digest}: {e}"))?;
        }
        let actual = format!("sha256:{}", hex::encode(hasher.finalize()));
        if actual != digest {
            return Err(format!("digest mismatch for {digest}: got {actual}"));
        }
        return Ok(written);
    }
    Err(last_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_bytes(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        hex::encode(hasher.finalize())
    }

    fn write_dpkg_layer() -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        let mut builder = tar::Builder::new(&mut tar_bytes);
        let status = b"Package: openssl\nStatus: install ok installed\nVersion: 3.0.2\n\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(status.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "var/lib/dpkg/status", &status[..])
            .unwrap();
        builder.finish().unwrap();
        drop(builder);
        tar_bytes
    }

    fn http_response(status: &str, headers: &[(&str, String)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n").into_bytes();
        for (name, value) in headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
        out.extend_from_slice(b"Connection: close\r\n\r\n");
        out.extend_from_slice(body);
        out
    }

    fn serve_requests(listener: std::net::TcpListener, responses: Vec<Vec<u8>>) {
        for response in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let _ = std::io::Read::read(&mut stream, &mut buf);
            std::io::Write::write_all(&mut stream, &response).unwrap();
        }
    }

    /// Standard five-response sequence: /v2/ challenge, token, manifest, config, layer.
    fn registry_responses(
        base: &str,
        manifest: &str,
        config: &[u8],
        layer_response: Vec<u8>,
    ) -> Vec<Vec<u8>> {
        vec![
            http_response(
                "401 Unauthorized",
                &[(
                    "WWW-Authenticate",
                    format!("Bearer realm=\"{base}/token\",service=\"test\""),
                )],
                b"",
            ),
            http_response("200 OK", &[], br#"{"token":"testtoken"}"#),
            http_response("200 OK", &[], manifest.as_bytes()),
            http_response("200 OK", &[], config),
            layer_response,
        ]
    }

    #[test]
    fn parses_docker_hub_short_forms() {
        let r = parse_reference("nginx").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.repository, "library/nginx");
        assert_eq!(r.tag.as_deref(), Some("latest"));
        assert_eq!(r.endpoint(), "registry-1.docker.io");

        let r = parse_reference("nginx:1.25").unwrap();
        assert_eq!(r.repository, "library/nginx");
        assert_eq!(r.tag.as_deref(), Some("1.25"));

        let r = parse_reference("someuser/app").unwrap();
        assert_eq!(r.repository, "someuser/app");
        assert_eq!(r.tag.as_deref(), Some("latest"));
    }

    #[test]
    fn parses_registry_and_digest_forms() {
        let r = parse_reference("ghcr.io/org/app@sha256:abc123").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "org/app");
        assert_eq!(r.digest.as_deref(), Some("sha256:abc123"));
        assert_eq!(r.tag, None);
        assert_eq!(r.manifest_ref(), "sha256:abc123");

        let r = parse_reference("localhost:5000/my/repo:dev").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.repository, "my/repo");
        assert_eq!(r.tag.as_deref(), Some("dev"));
        assert_eq!(r.endpoint(), "localhost:5000");
    }

    #[test]
    fn rejects_or_normalizes_odd_input() {
        // repository names are lowercase per the distribution spec
        let r = parse_reference("ghcr.io/Org/App:v1").unwrap();
        assert_eq!(r.repository, "org/app", "repository must be lowercased");

        assert!(parse_reference("").is_err());
        assert!(
            parse_reference("ghcr.io/org/app:").is_err(),
            "empty tag must be rejected"
        );
        assert!(
            parse_reference("ghcr.io/").is_err(),
            "empty repository must be rejected"
        );
        let r = parse_reference("ghcr.io/org/app:tag@sha256:abc").unwrap();
        assert_eq!(
            r.digest.as_deref(),
            Some("sha256:abc"),
            "digest wins over tag"
        );
        assert_eq!(r.manifest_ref(), "sha256:abc");
        assert_eq!(r.tag.as_deref(), Some("tag"));
    }

    #[test]
    fn lowercase_bearer_challenge_is_accepted() {
        let (realm, service) =
            parse_www_authenticate(r#"bearer realm="https://auth.example/token",service="reg""#)
                .unwrap();
        assert_eq!(realm, "https://auth.example/token");
        assert_eq!(service.as_deref(), Some("reg"));
    }

    #[test]
    fn pulls_manifest_config_and_layers_from_mock_registry() {
        let layer = write_dpkg_layer();
        let config =
            br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#
                .to_vec();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", sha256_bytes(&config)), "size": config.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{}", sha256_bytes(&layer)), "size": layer.len()}]
        })
        .to_string();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let layer_response = http_response("200 OK", &[], &layer);
        let responses = registry_responses(&base, &manifest, &config, layer_response);
        std::thread::spawn(move || serve_requests(listener, responses));

        let reference = parse_reference("test/repo:latest").unwrap();
        let limits = ScanLimits::default();
        let deadline = std::time::Instant::now() + limits.max_runtime;
        let materialized = pull_image_from(&base, &reference, &limits, deadline).unwrap();
        assert_eq!(materialized.layout.layer_paths.len(), 1);
        assert_eq!(materialized.layout.manifest.layers().len(), 1);
    }

    #[test]
    fn oversized_stream_without_content_length_is_cut_off() {
        let big_layer = vec![0u8; 1024];
        let config = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", sha256_bytes(&config)), "size": config.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{}", sha256_bytes(&big_layer)), "size": big_layer.len()}]
        })
        .to_string();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        // blob response has NO Content-Length header: body ends at connection close
        let blob_without_length = {
            let mut out = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
            out.extend_from_slice(&big_layer);
            out
        };
        let responses = registry_responses(&base, &manifest, &config, blob_without_length);
        std::thread::spawn(move || serve_requests(listener, responses));

        let reference = parse_reference("test/repo:latest").unwrap();
        let limits = ScanLimits {
            max_binary_bytes: 64,
            ..ScanLimits::default()
        };
        let deadline = std::time::Instant::now() + limits.max_runtime;
        let err = pull_image_from(&base, &reference, &limits, deadline).unwrap_err();
        assert!(
            err.contains("byte limit") || err.contains("exceeds"),
            "{err}"
        );
    }

    #[test]
    fn platform_selection_prefers_linux_amd64() {
        let index: oci_spec::image::ImageIndex = serde_json::from_value(serde_json::json!({
            "schemaVersion": 2,
            "manifests": [
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "size": 1, "platform": {"architecture": "arm64", "os": "linux"}},
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "size": 1, "platform": {"architecture": "amd64", "os": "linux"}},
                {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "size": 1, "platform": {"architecture": "amd64", "os": "windows"}}
            ]
        }))
        .unwrap();
        assert_eq!(
            select_platform_digest(&index),
            Some(format!("sha256:{}", "b".repeat(64)))
        );
    }

    #[test]
    fn scan_source_pulls_registry_source() {
        let layer = write_dpkg_layer();
        let config =
            br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#
                .to_vec();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": format!("sha256:{}", sha256_bytes(&config)), "size": config.len()},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": format!("sha256:{}", sha256_bytes(&layer)), "size": layer.len()}]
        })
        .to_string();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        let layer_response = http_response("200 OK", &[], &layer);
        let responses = registry_responses(&base, &manifest, &config, layer_response);
        std::thread::spawn(move || serve_requests(listener, responses));

        let source = crate::scanner::container_image::ImageSource::Registry(
            parse_reference("test/repo:latest").unwrap(),
        );
        let limits = ScanLimits::default();
        let deadline = std::time::Instant::now() + limits.max_runtime;
        let result = crate::scanner::container_image::scan_source_with_endpoint(
            &source,
            &limits,
            Some(&base),
            deadline,
        )
        .unwrap();
        assert!(!result.layers.is_empty());
    }
}
