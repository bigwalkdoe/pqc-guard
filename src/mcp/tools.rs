use std::path::Path;

use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::playbook::lookup;
use crate::scanner::filter_critical;

/// Request for the `scan_codebase` tool.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ScanRepoRequest {
    /// Directory to scan, relative to the server's working directory or absolute.
    pub path: String,
    /// `all` (default) or `critical`.
    pub severity: Option<String>,
}

/// Request for the `get_pqc_remediation_recipe` tool.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct GetRemediationRecipeRequest {
    /// Source language: `go`, `python`, `rust`, `java`, or `cpp`.
    pub language: String,
    /// Detected primitive, for example `RSA`, `ECDSA`, or `TLS`.
    pub primitive: String,
    /// `hybrid` for a transitional rollout or `pure` for post-quantum only.
    pub mode: String,
}

/// Scan a directory and return the report as JSON.
///
/// MCP servers must be configured with explicit, canonical workspace roots. Falling back to the
/// process working directory would silently authorize an unbounded filesystem tree.
fn parse_roots(value: Option<&str>) -> Result<Vec<std::path::PathBuf>, String> {
    let value = value.ok_or_else(|| {
        "PQC_GUARD_WORKSPACE_ROOTS is not set; refusing to scan without an explicit workspace root"
            .to_string()
    })?;
    let mut roots = Vec::new();
    for raw in value.split(',') {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let canonical = std::path::PathBuf::from(raw)
            .canonicalize()
            .map_err(|error| format!("invalid workspace root `{raw}`: {error}"))?;
        roots.push(canonical);
    }
    if roots.is_empty() {
        return Err("PQC_GUARD_WORKSPACE_ROOTS contains no usable paths".to_string());
    }
    Ok(roots)
}

fn authorized_roots() -> Result<Vec<std::path::PathBuf>, String> {
    parse_roots(std::env::var("PQC_GUARD_WORKSPACE_ROOTS").ok().as_deref())
}

/// Canonicalize and validate that `requested` stays within one of the supplied roots.
fn authorize_path_with_roots(
    requested: &str,
    roots: &[std::path::PathBuf],
) -> Result<std::path::PathBuf, String> {
    let canonical = Path::new(requested)
        .canonicalize()
        .map_err(|e| format!("invalid path `{requested}`: {e}"))?;
    if roots
        .iter()
        .any(|root| canonical == *root || canonical.starts_with(root))
    {
        return Ok(canonical);
    }
    Err(format!(
        "path `{requested}` is outside authorized workspace roots"
    ))
}

pub fn scan_codebase_impl(req: &ScanRepoRequest) -> Result<String, String> {
    let roots = authorized_roots()?;
    scan_codebase_with_roots(req, &roots)
}

/// Scan using an explicit root allow-list. The path is canonicalized before the walker runs and
/// the walker never follows symlinks, so a nested symlink cannot escape the approved tree.
pub fn scan_codebase_with_roots(
    req: &ScanRepoRequest,
    roots: &[std::path::PathBuf],
) -> Result<String, String> {
    let severity = req
        .severity
        .as_deref()
        .unwrap_or("all")
        .to_ascii_lowercase();
    if severity != "all" && severity != "critical" {
        return Err(format!(
            "invalid severity `{severity}`; expected `all` or `critical`"
        ));
    }
    let path = authorize_path_with_roots(&req.path, roots)?;
    let limits = crate::scanner::ScanLimits::from_env();
    let report = crate::scanner::scan_directory_with_limits(&path, limits)
        .map_err(|error| error.to_string())?;
    let report = if severity == "critical" {
        filter_critical(&report)
    } else {
        report
    };
    // Output budgets are enforced after serialization because JSON size depends on findings.
    let out = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
    let max_bytes: usize = std::env::var("PQC_GUARD_MCP_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10 * 1024 * 1024);
    if out.len() > max_bytes {
        return Err(format!(
            "scan output exceeded byte budget ({} > {max_bytes}); use severity=critical or narrow the path",
            out.len()
        ));
    }
    Ok(out)
}

/// Return the playbook recipe for a language, primitive, and rollout mode.
pub fn get_recipe_impl(req: &GetRemediationRecipeRequest) -> Result<String, String> {
    lookup(&req.language, &req.primitive, &req.mode).map_err(|error| error.to_string())
}

fn tool_result(result: Result<String, String>) -> CallToolResult {
    match result {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(message) => CallToolResult::error(vec![ContentBlock::text(message)]),
    }
}

#[derive(Debug, Clone)]
pub struct PqcServer;

impl Default for PqcServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router]
impl PqcServer {
    pub fn new() -> Self {
        Self
    }

    #[tool(
        description = "Scan a directory for quantum-vulnerable cryptography. Returns JSON with \
                       findings, counts, and warnings. Use severity `critical` to exclude \
                       moderate findings."
    )]
    async fn scan_codebase(
        &self,
        Parameters(request): Parameters<ScanRepoRequest>,
    ) -> CallToolResult {
        let outcome = tokio::task::spawn_blocking(move || scan_codebase_impl(&request)).await;
        match outcome {
            Ok(result) => tool_result(result),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                "scan task failed: {error}"
            ))]),
        }
    }

    #[tool(
        description = "Get the FIPS 203/204 migration recipe for a detected primitive. Returns \
                       language-specific code for hybrid (transitional dual-stack) or pure \
                       (post-quantum only) deployments."
    )]
    async fn get_pqc_remediation_recipe(
        &self,
        Parameters(request): Parameters<GetRemediationRecipeRequest>,
    ) -> CallToolResult {
        let outcome = tokio::task::spawn_blocking(move || get_recipe_impl(&request)).await;
        match outcome {
            Ok(result) => tool_result(result),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                "recipe task failed: {error}"
            ))]),
        }
    }
}

#[tool_handler(
    name = "pqc-guard",
    version = "0.7.0",
    instructions = "Use scan_codebase first to find quantum-vulnerable cryptography, then \
                    get_pqc_remediation_recipe with the reported language and primitive. Re-run \
                    scan_codebase after the migration to confirm the finding is gone."
)]
impl ServerHandler for PqcServer {}

/// Serve the two tools over MCP stdio until the client closes the connection.
pub async fn run_mcp() -> anyhow::Result<()> {
    let service = PqcServer::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use std::fs;

    fn roots(path: &Path) -> Vec<std::path::PathBuf> {
        vec![path.canonicalize().unwrap()]
    }

    fn req(path: &Path) -> ScanRepoRequest {
        ScanRepoRequest {
            path: path.display().to_string(),
            severity: None,
        }
    }

    #[test]
    fn missing_workspace_roots_are_rejected() {
        let err = parse_roots(None).unwrap_err();
        assert!(
            err.contains("PQC_GUARD_WORKSPACE_ROOTS is not set"),
            "{err}"
        );
        let err = parse_roots(Some("  ,  ")).unwrap_err();
        assert!(err.contains("no usable paths"), "{err}");
    }

    #[test]
    fn absolute_path_outside_workspace_is_rejected() {
        let root = std::env::temp_dir().join(format!("pqc-guard-root-{}", std::process::id()));
        let outside =
            std::env::temp_dir().join(format!("pqc-guard-outside-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let allowed = roots(&root);
        let err = authorize_path_with_roots(&outside.display().to_string(), &allowed).unwrap_err();
        assert!(err.contains("outside authorized workspace roots"), "{err}");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn traversal_escape_is_rejected() {
        let root = std::env::temp_dir().join(format!("pqc-guard-trav-{}", std::process::id()));
        fs::create_dir_all(root.join("inner")).unwrap();
        fs::write(root.join("inner/a.go"), "package a\n").unwrap();
        let allowed = roots(&root);
        let escape = root.join("inner/../../../");
        let err = authorize_path_with_roots(&escape.display().to_string(), &allowed).unwrap_err();
        assert!(err.contains("outside authorized workspace roots"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_rejected() {
        let root = std::env::temp_dir().join(format!("pqc-guard-symroot-{}", std::process::id()));
        let outside =
            std::env::temp_dir().join(format!("pqc-guard-symtarget-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let link = root.join("escape-link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let allowed = roots(&root);
        let err = authorize_path_with_roots(&link.display().to_string(), &allowed).unwrap_err();
        assert!(err.contains("outside authorized workspace roots"), "{err}");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn nested_symlink_is_not_followed_during_scan() {
        let root = std::env::temp_dir().join(format!("pqc-guard-nested-{}", std::process::id()));
        let outside =
            std::env::temp_dir().join(format!("pqc-guard-nested-out-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(
            outside.join("vulnerable.go"),
            "package p\nfunc f(){ rsa.GenerateKey(nil, 2048) }\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
        let allowed = roots(&root);
        let out = scan_codebase_with_roots(&req(&root), &allowed).unwrap();
        let report: crate::scanner::ScanReport = serde_json::from_str(&out).unwrap();
        assert!(
            report
                .findings
                .iter()
                .all(|f| !f.file_path.contains("vulnerable")),
            "{:?}",
            report.findings
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn missing_path_is_rejected() {
        let root =
            std::env::temp_dir().join(format!("pqc-guard-missing-root-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let allowed = roots(&root);
        let missing = root.join("nope");
        let err = authorize_path_with_roots(&missing.display().to_string(), &allowed).unwrap_err();
        assert!(err.contains("invalid path"), "{err}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn scan_rejects_path_outside_root_even_if_named_similarly() {
        let base = std::env::temp_dir().join(format!("pqc-guard-prefix-{}", std::process::id()));
        let root = base.join("root");
        let outside = base.join("root-evil");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let allowed = roots(&root);
        let err = authorize_path_with_roots(&outside.display().to_string(), &allowed).unwrap_err();
        assert!(err.contains("outside authorized workspace roots"), "{err}");
        let _ = fs::remove_dir_all(&base);
    }
}
