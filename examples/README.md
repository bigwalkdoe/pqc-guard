# Examples

## Scan a repository

```bash
# Human-readable table
pqc-guard scan .

# JSON report
pqc-guard scan . --format json

# CycloneDX 1.6 CBOM
pqc-guard scan . --format cyclonedx --output cbom.json

# SARIF 2.1.0
pqc-guard scan . --format sarif --output pqc-guard.sarif
```

## Adopt incrementally with a baseline

```bash
# Save current findings
pqc-guard scan . --format json --output pqc-baseline.json

# After a migration, fail while any baseline finding remains
pqc-guard verify . --baseline pqc-baseline.json

# In CI, fail only on findings not in the baseline
pqc-guard ci . --baseline pqc-baseline.json
```

## MCP server

`examples/mcp.json` configures the MCP server for an agent:

```json
{
  "mcpServers": {
    "pqc-guard": {
      "command": "pqc-guard",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed: `scan_codebase` and `get_pqc_remediation_recipe`.

## GitHub Action

See the README "GitHub Action" section and `.github/workflows/pqc-guard.yml` in this repository for a working dogfood workflow.
