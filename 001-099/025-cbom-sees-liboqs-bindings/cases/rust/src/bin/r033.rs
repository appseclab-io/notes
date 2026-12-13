use oqs::kem::{Algorithm, Kem};

fn run(algorithm: Algorithm) -> oqs::Result<()> {
    let kem = Kem::new(algorithm)?;
    let (public_key, secret_key) = kem.keypair()?;
    let (ciphertext, shared_secret) = kem.encapsulate(&public_key)?;
    let decapsulated = kem.decapsulate(&secret_key, &ciphertext)?;
    lab031::report_kem(Some(kem.algorithm().name()), Some(kem.claimed_nist_level()), public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), shared_secret == decapsulated);
    Ok(())
}

fn main() -> oqs::Result<()> {
    oqs::init();
    run(Algorithm::MlKem1024)
}
