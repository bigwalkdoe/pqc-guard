# pqc-guard — X.509 certificate inspection design

Date: 2026-12-09
Status: proposed
Scope: inspect X.509 certificate files (.pem/.crt/.cer/.der) for classical (quantum-vulnerable) signature and key algorithms. Adds a new file type to the scanner rather than new source-language rules.

## 1. Intent

The scanner currently only reads source code. Certificates in a repo (TLS certs, CA bundles, code-signing certs) are binary/PEM artifacts that also carry classical algorithms. Inspecting them closes a blind spot.

## 2. Goals

- Detect certificate files by extension (`.pem`, `.crt`, `.cer`, `.der`) and parse each certificate.
- Flag certificates whose signature algorithm or public key is classical (RSA, ECDSA, EdDSA, DSA, DH) as critical.
- Emit findings with file path, line 1, primitive (e.g. `RSA-2048`, `ECDSA-P-256`), and FIPS 204/203 replacement.
- Reuse the existing `CryptoFinding`/`ScanReport` pipeline and fingerprinting.

## 3. Non-goals

- Certificate chain validation or trust evaluation.
- Parsing PKCS#12 / keystores.
- Modifying certificates or generating replacements.
- OCSP/CRL checks.

## 4. Approach

- Add dependency `x509-parser` (behind optional feature `x509`, default on) and `pem` (or use x509-parser's PEM helpers).
- Extend `Language::from_path`? Certificates aren't a language. Instead, handle them in `scan_directory` as a separate file class: if extension is a cert extension, parse as cert(s) instead of skipping (currently unsupported type → skipped). Add a `scan_certificate_file` helper.
- Parse PEM (possibly multiple certs) and DER; for each cert, extract signature algorithm and subject public key algorithm + size; map to a primitive and emit a finding.
- Add rule-ish metadata: reuse `RULE_RSA_KEYGEN`-style constants or a new `cert` module. Simplest: build findings directly in scanner with primitive/risk/replacement hardcoded per algorithm (RSA→ML-DSA/ML-KEM, ECDSA→ML-DSA, etc.).
- Counts: critical for RSA/ECDSA/EdDSA/DSA/DH; (SHA-1 in cert signature? moderate) — keep critical for asymmetric.

## 5. Testing

- Unit tests: parse a committed test cert (RSA 2048 self-signed) → one finding.
- Decoy: a cert using... (can't easily generate PQC cert; skip PQC cert test or use a classical-only assertion).
- `tests/fixtures/certs/` with sample PEM/DER.
- Engine test update? The `every_query_capture_has_a_rule` test only covers tree-sitter captures; cert scanning is separate, no query. No change needed.

## 6. Risks

- `x509-parser` is a new dependency; offline build must succeed (it did for others).
- Binary file handling: ensure large files skipped (already 1 MiB limit).
- Invalid certs → warning, not error (consistent with skipped files).

## 7. Done when

- Cert files produce findings.
- Tests pass; baseline regenerated.
- README documents cert scanning.
- Pushed.
