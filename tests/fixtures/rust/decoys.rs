// RsaPrivateKey::new(rng, 2048)
// RsaPublicKey::encrypt(&RsaPublicKey::default(), rng, b"x", rsa::Pkcs1v15Encrypt)
// ring::signature::RsaKeyPair::from_pkcs8(&[])
// ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, rng)
// p256::SecretKey::random(rng)
// ed25519_dalek::SigningKey::generate(rng)

const A: &str = "RsaPrivateKey::new(rng, 2048)";
const B: &str = "RsaPublicKey::encrypt(&RsaPublicKey::default(), rng, b\"x\", rsa::Pkcs1v15Encrypt)";
const C: &str = "ring::signature::RsaKeyPair::from_pkcs8(&[])";
const D: &str =
    "ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, rng)";
const E: &str = "p256::SecretKey::random(rng)";
const F: &str = "ed25519_dalek::SigningKey::generate(rng)";
