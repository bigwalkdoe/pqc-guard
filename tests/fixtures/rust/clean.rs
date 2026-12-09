use aes_gcm::Aes256Gcm;
use sha2::{Digest, Sha256};

fn f(data: &[u8]) {
    let _ = Sha256::digest(data);
    let _ = core::mem::size_of::<Aes256Gcm>();
}
