// Never built (the crates it calls are not dependencies): only scanned.
use sha2::{Digest, Sha256};

fn main() {
    let private_key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"a release to sign");
    let digest = hasher.finalize();
    println!("{} {}", private_key.size(), digest.len());
}
