# pqc-guard Demo Video Script (v2 — Step-by-Step)

## Format
- Screen recording: 1080p, 16:9, dark terminal theme
- Voiceover (clear, paced, ~150 words/min)
- Total runtime: ~3:00
- Captions on every command

---

## Scene 1: Hook (0:00–0:20)

**Visual:** Black screen → fade to landing page (https://bigwalkdoe.github.io/pqc-guard/)
**Voiceover:**
"NIST deprecated RSA and ECDSA. Your auditor will ask where classical cryptography lives in your codebase. Most teams can't answer that question. pqc-guard finds every call site in milliseconds and maps each one to its post-quantum replacement."

**On-screen text:** "Find quantum-vulnerable crypto before your next audit"

---

## Scene 2: Install (0:20–0:35)

**Visual:** Terminal. Clean prompt.
**Voiceover:**
"Install is one command. Single binary, no runtime dependencies, no network calls during scanning."

**Commands typed (slowly, with 1s pause after each):**
```
$ cargo install pqc-guard
```
*Wait for completion output*
```
$ pqc-guard --version
pqc-guard 0.6.0
```

---

## Scene 3: First Scan (0:35–1:00)

**Visual:** Terminal on a real Go project (payment-gateway repo).
**Voiceover:**
"Run scan. pqc-guard uses Tree-sitter to parse Abstract Syntax Trees — not regex — so it only matches real call sites. No false positives from comments or strings."

**Command:**
```
$ pqc-guard scan . --format table
```

**On-screen highlight:** Point to the output columns:
- LOCATION (file:line)
- RISK (critical/moderate)
- PRIMITIVE (RSA-2048, ECDH-P256, SHA-1, TLS)
- REPLACEMENT (ML-KEM-768, ML-DSA-65, SHA-384)

**Voiceover continues:**
"Eleven findings in 68 milliseconds. Each one maps to a NIST FIPS 203 or 204 replacement. RSA key generation becomes ML-KEM. ECDSA signatures become ML-DSA. SHA-1 becomes SHA-384."

---

## Scene 4: Baseline + CI Gate (1:00–1:30)

**Visual:** Terminal, step by step.

**Step 4a (1:00–1:10):**
```
$ pqc-guard scan . --format json --output pqc-baseline.json
```
**Voiceover:** "Save the current findings as a baseline. Commit it to your repo."

**Step 4b (1:10–1:20):**
```
$ pqc-guard ci . --baseline pqc-baseline.json
Baseline: 11 findings
Resolved: 0
Remaining: 11
New: 0
Exit code: 0
```
**Voiceover:** "CI passes. Zero new findings. Legacy debt stays visible but doesn't block PRs."

**Step 4c (1:20–1:30):**
*Add a fake RSA call to a file, then re-run:*
```
$ pqc-guard ci . --baseline pqc-baseline.json
Baseline: 11 findings
Resolved: 0
Remaining: 11
New: 1
Exit code: 1
```
**Voiceover:** "Introduce a new RSA call site and CI fails. Only new findings block the PR."

---

## Scene 5: CBOM Export (1:30–1:45)

**Visual:** Terminal + file viewer side by side.
**Voiceover:**
"Export a CycloneDX 1.6 CBOM for your auditor. Machine-readable, deterministic, reproducible."

**Command:**
```
$ pqc-guard scan . --format cyclonedx --output cbom.json
```
**Visual:** Open cbom.json in editor. Highlight:
- `bomFormat: "CycloneDX"`
- `specVersion: "1.6"`
- Component with `cryptoProperties` showing algorithm, primitive, nistQuantumSecurityLevel

**Voiceover:** "Every finding becomes a CBOM component with cryptographic properties. Hand this to your auditor."

---

## Scene 6: Secret Scanning (1:45–2:00)

**Visual:** Terminal on a repo with a hardcoded secret.
**Voiceover:**
"pqc-guard also scans for leaked secrets — AWS keys, GitHub tokens, private keys, hardcoded passwords. Same scan, same report."

**Command:**
```
$ pqc-guard scan . --format table
```
**Output shows:**
```
config.py:1 critical AWS Access Key ID → Remove secret from source
config.py:2 critical Hardcoded Password → Use env vars or secret manager
config.py:3 critical GitHub Personal Access Token → Remove secret from source
```

**Voiceover:** "Secrets are redacted in output. The report tells you what to fix and how."

---

## Scene 7: MCP Server (2:00–2:30)

**Visual:** Cursor IDE with pqc-guard configured as MCP server.
**Voiceover:**
"Connect pqc-guard as an MCP server to your AI coding assistant. Instead of guessing, the agent fetches verified FIPS 203 and 204 migration recipes."

**On-screen:** Show MCP config:
```json
{"mcpServers": {"pqc-guard": {"command": "pqc-guard", "args": ["mcp"]}}}
```

**Visual:** In Cursor, type: "Migrate the RSA keygen in jwt.go to post-quantum"
**Visual:** Agent fetches the recipe and produces code using ML-KEM-768.

**Voiceover:** "The agent gets a verified code template, not a hallucination. It applies the migration with context from your actual codebase."

---

## Scene 8: GitHub Action (2:30–2:45)

**Visual:** GitHub PR with pqc-guard check running.
**Voiceover:**
"Add the composite GitHub Action to your CI. It downloads the release binary or builds from source, runs the scan, and gates the PR."

**On-screen:** Show workflow YAML:
```yaml
- uses: bigwalkdoe/pqc-guard@v0.6.0
  with:
    path: .
    baseline: .github/pqc-baseline.json
```

**Voiceover:** "New findings fail the check. Legacy debt stays visible. Your PRs stay clean."

---

## Scene 9: Dashboard (2:45–2:55)

**Visual:** Fly.io dashboard (https://pqc-guard.fly.dev)
**Voiceover:**
"Org-wide dashboard tracks remediation progress across repositories. Multi-tenant, with webhook alerts for new findings."

**Visual:** Show dashboard with repo list, drift chart, tier badge.

---

## Scene 10: CTA (2:55–3:00)

**Visual:** Landing page with install command.
**Voiceover:**
"Open source. Apache 2.0. Scan your first repo in 60 seconds."

**On-screen:**
```
cargo install pqc-guard
pqc-guard scan .
```
**Text:** "github.com/bigwalkdoe/pqc-guard"

---

## Recording Checklist

- [ ] Use `asciinema` or `terminalizer` for crisp terminal capture
- [ ] Dark theme: Tokyo Night or Dracula
- [ ] Font: JetBrains Mono or SF Mono, 14px
- [ ] Each command visible for at least 3 seconds
- [ ] Add captions for accessibility
- [ ] Show cursor movements slowly
- [ ] Record at 1080p, 30fps minimum
- [ ] End with GitHub URL on screen for 5 seconds
- [ ] Export as MP4 (H.264) and GIF (for README)

## File Naming
- `pqc-guard-demo-v2.mp4` (full video)
- `pqc-guard-demo-v2.gif` (README embed, 15s loop)
- `pqc-guard-demo-short.mp4` (60s cut for Twitter/LinkedIn)