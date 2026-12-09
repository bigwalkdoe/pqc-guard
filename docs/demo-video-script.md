# pqc-guard Demo Video Script (2 minutes)

## Format
- Screen recording, 1080p, dark terminal theme
- Voiceover (or text captions)
- Total runtime: ~2:00

## Scene 1: Hook (0:00–0:15)
**Visual:** Landing page (https://bigwalkdoe.github.io/pqc-guard/) zoomed on hero.
**Voiceover:** "NIST deprecated RSA and ECDSA. Your auditor will ask. The only question is whether you find the call sites now, or during a fire drill."

## Scene 2: Install (0:15–0:25)
**Visual:** Terminal. Type `cargo install pqc-guard`. Show it completing in ~10s.
**Voiceover:** "pqc-guard installs in seconds. Single binary, no runtime dependencies."

## Scene 3: Scan (0:25–0:50)
**Visual:** `pqc-guard scan . --format table` on a real repo. Show findings appearing with file:line, primitive, risk, and NIST replacement.
**Voiceover:** "It parses Go, Python, Rust, Java, and C++ with Tree-sitter. AST-accurate — no false positives from comments. Every finding maps to its FIPS 203 or 204 replacement."

## Scene 4: Baseline + CI gate (0:50–1:15)
**Visual:** 
1. `pqc-guard scan . --format json --output pqc-baseline.json`
2. `pqc-guard ci . --baseline pqc-baseline.json` → "New: 0"
3. Add a fake RSA call, re-run → "New: 1" with exit code 1.
**Voiceover:** "Save a baseline. CI only fails on new findings. Legacy debt stays visible but doesn't block PRs."

## Scene 5: CBOM export (1:15–1:30)
**Visual:** `pqc-guard scan . --format cyclonedx --output cbom.json`. Open cbom.json, show components with cryptoProperties.
**Voiceover:** "Export a CycloneDX 1.6 CBOM for your auditor. Machine-readable, deterministic, reproducible."

## Scene 6: MCP server (1:30–1:50)
**Visual:** Cursor/Claude Code with `pqc-guard mcp` configured. Ask "migrate this RSA keygen to post-quantum." Show the agent fetching the FIPS 204 recipe and producing code.
**Voiceover:** "The MCP server gives your AI agent verified migration recipes. No hallucinated crypto."

## Scene 7: CTA (1:50–2:00)
**Visual:** Landing page with install command and "Book a demo" button.
**Voiceover:** "Open source, Apache 2.0. Scan your first repo in 60 seconds. Link in the description."

## Recording tips
- Use `asciinema` or `terminalizer` for crisp terminal capture.
- Add captions for accessibility.
- Keep each command visible for at least 3 seconds.
- End with the GitHub URL and landing page URL on screen for 5 seconds.