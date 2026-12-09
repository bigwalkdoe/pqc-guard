use p256::SecretKey;
use rsa::{RsaPrivateKey, RsaPublicKey};

fn f(rng: &mut impl rand::RngCore) {
    let _ = RsaPrivateKey::new(rng, 2048);
    let _ = RsaPublicKey::encrypt(&RsaPublicKey::default(), rng, b"x", rsa::Pkcs1v15Encrypt);
    let _ = ring::signature::RsaKeyPair::from_pkcs8(&[]);
    let _ = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, rng);
    let _ = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::X25519, rng);
    let _ = p256::SecretKey::random(rng);
    let _ = ed25519_dalek::SigningKey::generate(rng);
    let _ = openssl::rsa::Rsa::generate(2048);
    let _ = openssl::ec::EcKey::generate(openssl::nid::Nid::X9_62_PRIME256V1);
    let _ = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, rng);
}
