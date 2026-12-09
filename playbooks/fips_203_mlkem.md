# FIPS 203 (ML-KEM) migration playbook

ML-KEM replaces quantum-vulnerable key establishment: RSA key transport, ECDH, and finite-field DH. Use ML-KEM-768 (NIST category 3) as the default. Hybrid deployments combine ML-KEM-768 with X25519 so classical and post-quantum peers interoperate during migration; pure deployments use ML-KEM-768 alone.

RSA appears in both playbooks. RSA key generation can feed encryption or signing, so migrate the encryption and key-transport path with FIPS 203 and the signing path with FIPS 204. TLS certificate signatures remain a FIPS 204 concern even after key exchange moves to ML-KEM.

Verify every API against the versions you actually ship; implementations and feature flags change.

## Go

### Go key exchange (hybrid)

Go 1.24 and newer ship `crypto/mlkem` and offer `tls.X25519MLKEM768` in `crypto/tls`. If your code sets `CurvePreferences`, keep the hybrid group instead of pinning a classical-only list.

```go
package tlsconfig

import "crypto/tls"

func hybridTLS() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.X25519,
		},
	}
}
```

For application-level key establishment, combine X25519 with ML-KEM-768 and pass both secrets through a KDF. The standard-library KEM API is small:

```go
package kem

import "crypto/mlkem"

func exchange() ([]byte, []byte, error) {
	decapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	encapsulationKey := decapsulationKey.EncapsulationKey()

	// Sender: transmit ciphertext to the holder of decapsulationKey.
	sharedKey, ciphertext := encapsulationKey.Encapsulate()

	// Receiver: recover the same shared key.
	recoveredKey, err := decapsulationKey.Decapsulate(ciphertext)
	if err != nil {
		return nil, nil, err
	}
	return sharedKey, recoveredKey, nil
}
```

CIRCL (`github.com/cloudflare/circl/kem`) is an alternative when you must support Go versions older than 1.24; do not use retired Kyber round-3 packages for new work.

### Go key exchange (pure)

Use ML-KEM-768 without X25519 only when both peers implement FIPS 203 and you do not need a classical fallback.

```go
package kem

import "crypto/mlkem"

func pureExchange() ([]byte, []byte, error) {
	decapsulationKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	sharedKey, ciphertext := decapsulationKey.EncapsulationKey().Encapsulate()
	recoveredKey, err := decapsulationKey.Decapsulate(ciphertext)
	if err != nil {
		return nil, nil, err
	}
	return sharedKey, recoveredKey, nil
}
```

TLS 1.3 deployments standardize the hybrid `X25519MLKEM768` group, not standalone ML-KEM. For internal protocols, carry the ML-KEM ciphertext in your own message format rather than inventing a TLS extension.

## Python

### Python key exchange (hybrid)

The `cryptography` package exposes ML-KEM-768 through `cryptography.hazmat.primitives.asymmetric.mlkem`. Combine it with X25519 when you need a hybrid secret.

```python
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

x25519_private = x25519.X25519PrivateKey.generate()
x25519_public = x25519_private.public_key()

kem_private = MLKEM768PrivateKey.generate()
kem_public = kem_private.public_key()
kem_shared, kem_ciphertext = kem_public.encapsulate()
kem_recovered = kem_private.decapsulate(kem_ciphertext)

# Mix the X25519 secret with kem_shared using HKDF before using it as a key.
```

TLS users need an OpenSSL 3.5 or newer backend. Check the linked version, then request the hybrid group if your build recognizes it:

```python
import ssl

print(ssl.OPENSSL_VERSION)  # expect OpenSSL 3.5 or newer
context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.set_ecdh_curve("X25519MLKEM768")
```

### Python key exchange (pure)

Use ML-KEM-768 alone when both ends speak FIPS 203. Catch `UnsupportedAlgorithm` and fail closed rather than silently falling back to a classical exchange.

```python
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

try:
    private_key = MLKEM768PrivateKey.generate()
except UnsupportedAlgorithm as error:
    raise RuntimeError("ML-KEM-768 is unavailable in this cryptography backend") from error

public_key = private_key.public_key()
shared_secret, ciphertext = public_key.encapsulate()
recovered_secret = private_key.decapsulate(ciphertext)
assert shared_secret == recovered_secret
```

## Rust

### Rust key exchange (hybrid)

`rustls` 0.23 with the `aws-lc-rs` provider supports `X25519MLKEM768` and includes it in the provider's default key-exchange list. Do not replace that list with a classical-only list.

```rust
use rustls::crypto::aws_lc_rs;

fn server_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<rustls::ServerConfig, rustls::Error> {
    let provider = aws_lc_rs::default_provider();
    rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)
}
```

For application-level key establishment, combine `ml-kem` with `x25519-dalek` and a KDF. The `ml-kem` crate needs the `getrandom` feature for key generation:

```toml
ml-kem = { version = "0.3", features = ["getrandom"] }
```

```rust
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::MlKem768;

fn exchange() {
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let (ciphertext, sender_secret) = encapsulation_key.encapsulate();
    let receiver_secret = decapsulation_key.decapsulate(&ciphertext);
    assert_eq!(sender_secret, receiver_secret);
}
```

### Rust key exchange (pure)

Use ML-KEM-768 alone when both peers are post-quantum. Keep the TLS hybrid group even in a pure application rollout: TLS 1.3 standardizes `X25519MLKEM768`, not standalone ML-KEM.

```rust
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::MlKem768;

fn pure_exchange() {
    let (decapsulation_key, encapsulation_key) = MlKem768::generate_keypair();
    let (ciphertext, shared_key) = encapsulation_key.encapsulate();
    let recovered_key = decapsulation_key.decapsulate(&ciphertext);
    assert_eq!(shared_key, recovered_key);
}
```

## Java

### Java key exchange (hybrid)

JDK 21+ (JEP 496) ships `ML-KEM` in `javax.crypto`. Use the hybrid `X25519MLKEM768` group when available, otherwise fall back to `X25519`.

```java
import javax.crypto.KEM;
import javax.crypto.SecretKey;

KEM kem = KEM.getInstance("ML-KEM-768");
KEM.Encapsulator enc = kem.newEncapsulator(publicKey);
KEM.Encapsulated encapsulated = enc.encapsulate();
SecretKey shared = encapsulated.key();
```

### Java key exchange (pure)

```java
KEM kem = KEM.getInstance("ML-KEM-768");
KEM.Decapsulator dec = kem.newDecapsulator(privateKey);
SecretKey shared = dec.decapsulate(encapsulated);
```

## C++

### C++ key exchange (hybrid)

Use `liboqs` for ML-KEM and combine with X25519 via OpenSSL EVP.

```cpp
#include <oqs/oqs.h>
OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
OQS_KEM_keypair(kem, public_key, secret_key);
OQS_KEM_encaps(kem, ciphertext, shared_secret, public_key);
OQS_KEM_decaps(kem, shared_secret, ciphertext, secret_key);
```

### C++ key exchange (pure)

Use ML-KEM-768 alone when both peers are post-quantum; keep the TLS hybrid group for transport.

```cpp
OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
OQS_KEM_keypair(kem, public_key, secret_key);
```
