use oqs::kem::{Algorithm, Kem};

const PLANNED: &str = "ML-KEM-768";

fn main() -> oqs::Result<()> {
    oqs::init();
    eprintln!("planned: {PLANNED}");
    let kem = Kem::new(Algorithm::MlKem512)?;
    let (public_key, secret_key) = kem.keypair()?;
    let (ciphertext, shared_secret) = kem.encapsulate(&public_key)?;
    let decapsulated = kem.decapsulate(&secret_key, &ciphertext)?;
    lab031::report_kem(Some(kem.algorithm().name()), Some(kem.claimed_nist_level()), public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), shared_secret == decapsulated);
    Ok(())
}
