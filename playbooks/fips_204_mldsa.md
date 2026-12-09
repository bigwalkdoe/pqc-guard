# FIPS 204 (ML-DSA) migration playbook

ML-DSA replaces quantum-vulnerable digital signatures: RSA PKCS#1 v1.5 and PSS, ECDSA, EdDSA, and finite-field DSA. Use ML-DSA-65 (NIST category 3) as the default parameter set. Hybrid deployments dual-sign during the transition, emitting both the classical signature and an ML-DSA signature so old and new verifiers keep working; pure deployments use ML-DSA-65 alone.

RSA appears in both playbooks. RSA key generation can feed encryption or signing, so migrate the key-establishment path with FIPS 203 and the signing path with FIPS 204. Review every RSA key to see which path it actually serves.

SLH-DSA (FIPS 205) is the hash-based alternative when you need a signature scheme whose security rests only on hash functions, or when you want hedge against lattice cryptanalysis. It has much larger signatures and slower signing; prefer ML-DSA-65 unless your threat model calls for hash-based signatures.

Verify every API against the versions you actually ship; implementations and feature flags change.

## Go

### Go signatures (hybrid)

CIRCL's `mldsa65` package implements ML-DSA-65. Dual-sign with your existing ECDSA or RSA key and carry both signatures in the wire format until every verifier understands ML-DSA. `SignTo` writes into a caller-supplied buffer of `mldsa65.SignatureSize` bytes.

```go
package hybridsign

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Sign emits an ECDSA signature and an ML-DSA-65 signature. Verifiers
// should require both while the rollout is in progress.
func Sign(sk *ecdsa.PrivateKey, pq *mldsa65.PrivateKey, message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	classical, err := ecdsa.SignASN1(rand.Reader, sk, digest[:])
	if err != nil {
		return nil, err
	}

	postQuantum := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(pq, message, nil, false, postQuantum); err != nil {
		return nil, err
	}
	return append(classical, postQuantum...), nil
}

func Verify(pk *ecdsa.PublicKey, pq *mldsa65.PublicKey, message, classical, postQuantum []byte) bool {
	digest := sha256.Sum256(message)
	if !ecdsa.VerifyASN1(pk, digest[:], classical) {
		return false
	}
	return mldsa65.Verify(pq, message, nil, postQuantum)
}
```

Generate the ML-DSA key pair with `mldsa65.GenerateKey(rand.Reader)` and persist the returned public and private keys with their `MarshalBinary` methods.

### Go signatures (pure)

Use ML-DSA-65 alone once every verifier supports FIPS 204. The package-level `SignTo` and `Verify` functions are the simplest API; `PrivateKey.Sign` also implements `crypto.Signer`.

```go
package puresign

import (
	"crypto/rand"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func Generate() (*mldsa65.PublicKey, *mldsa65.PrivateKey, error) {
	return mldsa65.GenerateKey(rand.Reader)
}

func Sign(sk *mldsa65.PrivateKey, message []byte) ([]byte, error) {
	signature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, message, nil, false, signature); err != nil {
		return nil, err
	}
	return signature, nil
}

func Verify(pk *mldsa65.PublicKey, message, signature []byte) bool {
	return mldsa65.Verify(pk, message, nil, signature)
}
```

The standard library does not yet ship ML-DSA; keep CIRCL current and avoid retired Dilithium round-3 packages for new work.

## Python

### Python signatures (hybrid)

Recent releases of the `cryptography` package expose ML-DSA through `cryptography.hazmat.primitives.asymmetric.mldsa`. Dual-sign by producing both an ECDSA signature and an ML-DSA-65 signature, then require both during verification.

```python
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

classical_key = ec.generate_private_key(ec.SECP256R1())
post_quantum_key = MLDSA65PrivateKey.generate()


def sign_hybrid(message: bytes) -> tuple[bytes, bytes]:
    classical = classical_key.sign(message, ec.ECDSA(hashes.SHA256()))
    post_quantum = post_quantum_key.sign(message)
    return classical, post_quantum


def verify_hybrid(classical_public, post_quantum_public, message: bytes,
                  classical: bytes, post_quantum: bytes) -> None:
    classical_public.verify(classical, message, ec.ECDSA(hashes.SHA256()))
    post_quantum_public.verify(post_quantum, message)
```

Both signatures bind the same message. Keep the pair together in your protocol so a verifier cannot be tricked into checking only the classical half.

### Python signatures (pure)

Use ML-DSA-65 alone once all verifiers support it. `sign` and `verify` accept an optional context string of at most 255 bytes; the same context must be supplied on both sides.

```python
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

private_key = MLDSA65PrivateKey.generate()
signature = private_key.sign(b"authenticated message")

public_key = private_key.public_key()
public_key.verify(signature, b"authenticated message")
```

If the import raises `ImportError` on an older release, upgrade `cryptography` or use a maintained backend that implements FIPS 204; do not fall back silently to a classical algorithm.

## Rust

### Rust signatures (hybrid)

The `ml-dsa` crate implements FIPS 204. Dual-sign by emitting both your existing ECDSA signature and an ML-DSA-65 signature while peers migrate. Enable the `getrandom` feature for key generation.

```toml
ml-dsa = { version = "0.1", features = ["getrandom"] }
```

```rust
use ml_dsa::{Generate, Keypair, MlDsa65, Signer};
use p256::ecdsa::{signature::Signer as P256Signer, Signature as P256Signature, SigningKey};

fn ml_dsa_sign(key: &ml_dsa::SigningKey<MlDsa65>, message: &[u8]) -> ml_dsa::Signature<MlDsa65> {
    key.sign(message)
}

fn ecdsa_sign(key: &SigningKey, message: &[u8]) -> P256Signature {
    P256Signer::sign(key, message)
}
```

Store both signatures alongside the message and require both on verification until the classical half can be retired.

### Rust signatures (pure)

Use ML-DSA-65 alone when every verifier is post-quantum ready. `SigningKey::generate` needs the `getrandom` feature; `Signer` and `Verifier` come from the crate's `signature` re-export.

```rust
use ml_dsa::{Generate, Keypair, MlDsa65, Signer, Verifier};

fn sign_and_verify(message: &[u8]) -> bool {
    let signing_key = ml_dsa::SigningKey::<MlDsa65>::generate();
    let signature = signing_key.sign(message);
    signing_key
        .verifying_key()
        .verify(message, &signature)
        .is_ok()
}
```

The crate has not been independently audited; review that status before production use, and evaluate SLH-DSA (FIPS 205) if you need hash-based signatures.

## Java

### Java signatures (hybrid)

BouncyCastle provides ML-DSA. Use hybrid (classical + PQ) during transition.

```java
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider;
Security.addProvider(new BouncyCastlePQCProvider());
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA", "BCPQC");
```

### Java signatures (pure)

```java
KeyPairGenerator kpg = KeyPairGenerator.getInstance("ML-DSA", "BCPQC");
kpg.initialize(new MLDSAParameterSpec(MLDSAParameterSpec.ml_dsa_65));
```

## C++

### C++ signatures (hybrid)

Use `liboqs` for ML-DSA and combine with ECDSA during transition.

```cpp
#include <oqs/oqs.h>
OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
OQS_SIG_keypair(sig, public_key, secret_key);
OQS_SIG_sign(sig, signature, &sig_len, message, msg_len, secret_key);
OQS_SIG_verify(sig, message, msg_len, signature, sig_len, public_key);
```

### C++ signatures (pure)

```cpp
OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
OQS_SIG_keypair(sig, public_key, secret_key);
```
