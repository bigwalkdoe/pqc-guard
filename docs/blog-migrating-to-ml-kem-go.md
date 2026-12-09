# Migrating to ML-KEM in Go: A Practical Guide

*Post-quantum cryptography is no longer theoretical. NIST finalized FIPS 203 (ML-KEM) in 2024, and Go 1.24 ships it in the standard library. Here's how to migrate your Go codebase without breaking production.*

## Why ML-KEM?

Shor's algorithm breaks RSA and ECC on a sufficiently large quantum computer. ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism) is NIST's standardized replacement for key establishment. It's based on the Module Learning With Errors (MLWE) problem, which has no known efficient quantum attack.

Go 1.24 added `crypto/mlkem` to the standard library. The `MLKEM768` variant provides NIST security category 3 (roughly equivalent to AES-192).

## Finding Classical Crypto in Your Go Codebase

Before migrating, you need to know where RSA, ECDH, and DH are used. Manual grep is unreliable — comments, strings, and dead code create false positives.

```bash
cargo install pqc-guard
pqc-guard scan . --format table
```

pqc-guard uses Tree-sitter to parse Go's AST, so it only matches real call sites. A typical output:

```
vulnerable.go:14 critical RSA-2048 ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204) by use
vulnerable.go:19 critical ECDH-P-256 ML-KEM-768 (FIPS 203)
vulnerable.go:20 critical ECDH-X25519 ML-KEM-768 (FIPS 203)
```

## Migration Patterns

### Pattern 1: RSA Key Transport → ML-KEM

**Before (RSA):**
```go
import "crypto/rsa"

key, err := rsa.GenerateKey(rand.Reader, 2048)
ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, plaintext, nil)
plaintext, err := key.Decrypt(nil, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
```

**After (ML-KEM-768):**
```go
import "crypto/mlkem"

// Receiver generates a key pair
dk, err := mlkem.GenerateKey768()
ek := dk.EncapsulationKey()

// Sender encapsulates a shared secret
ciphertext, sharedSecret, err := ek.Encapsulate()

// Receiver decapsulates
sharedSecret, err := dk.Decapsulate(ciphertext)
```

### Pattern 2: ECDH Key Exchange → ML-KEM

**Before (ECDH):**
```go
import "crypto/ecdh"

priv, _ := ecdh.P256().GenerateKey(rand.Reader)
shared, _ := priv.ECDH(peerPub)
```

**After (ML-KEM-768):**
```go
import "crypto/mlkem"

dk, _ := mlkem.GenerateKey768()
ek := dk.EncapsulationKey()
ct, ss, _ := ek.Encapsulate()
ss2, _ := dk.Decapsulate(ct)
```

### Pattern 3: Hybrid (Transitional)

During migration, use a hybrid approach: combine ML-KEM-768 with X25519 so classical and post-quantum peers interoperate.

```go
// Go 1.24+ TLS defaults to X25519MLKEM768 automatically.
// For application-level hybrid:
import (
    "crypto/mlkem"
    "golang.org/x/crypto/curve25519"
)

// Combine ML-KEM shared secret with X25519 shared secret via HKDF
```

## Incremental Rollout with Baselines

Don't try to migrate everything at once. Use baseline diffing:

```bash
# 1. Save current findings as baseline
pqc-guard scan . --format json --output pqc-baseline.json
git add pqc-baseline.json && git commit -m "chore: pqc baseline"

# 2. In CI, fail only on NEW findings
pqc-guard ci . --baseline pqc-baseline.json
```

This lets you migrate file by file without breaking the build. Each PR removes findings from the baseline.

## Common Pitfalls

1. **Don't use RSA for new code.** Even during migration, new services should use ML-KEM directly.
2. **TLS is already hybrid in Go 1.24+.** A bare `tls.Config` uses `X25519MLKEM768` by default. Only explicit `CurvePreferences` lists with classical curves are flagged.
3. **Key size matters.** ML-KEM-768 (category 3) is the recommended default. ML-KEM-1024 (category 5) is for long-term secrets.
4. **Test both peers.** Hybrid key exchange requires both sides to support ML-KEM. Fall back gracefully.

## Automate with AI Agents

pqc-guard ships an MCP server that gives AI coding agents (Cursor, Claude Code, Windsurf) verified migration recipes:

```bash
pqc-guard mcp
```

Configure in your IDE's MCP settings, then ask: "Migrate the RSA keygen in jwt.go to ML-KEM-768." The agent fetches the FIPS 203 recipe and applies it with context.

## Summary

1. Scan your codebase: `pqc-guard scan .`
2. Save a baseline: `pqc-guard scan . --format json -o pqc-baseline.json`
3. Migrate file by file using ML-KEM-768
4. Gate CI with `pqc-guard ci --baseline`
5. Export CBOM for auditors: `pqc-guard scan . --format cyclonedx`

The migration is mechanical once you know where the call sites are. The hard part is finding them all — which is what pqc-guard does.

---

*Questions? Open an issue on [GitHub](https://github.com/bigwalkdoe/pqc-guard) or try the [live demo](https://bigwalkdoe.github.io/pqc-guard/).*