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
use crate::scanner::{filter_critical, scan_directory};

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
pub fn scan_codebase_impl(req: &ScanRepoRequest) -> Result<String, String> {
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
    let report = scan_directory(Path::new(&req.path)).map_err(|error| error.to_string())?;
    let report = if severity == "critical" {
        filter_critical(&report)
    } else {
        report
    };
    serde_json::to_string_pretty(&report).map_err(|error| error.to_string())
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
    version = "0.1.0",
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
