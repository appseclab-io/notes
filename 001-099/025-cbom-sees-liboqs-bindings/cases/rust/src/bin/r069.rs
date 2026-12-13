use oqs::kem::{Algorithm, Kem};

fn main() -> oqs::Result<()> {
    oqs::init();
    let algorithm = [Algorithm::MlKem512, Algorithm::MlKem768, Algorithm::MlKem1024]
        .into_iter()
        .find(|algorithm| algorithm.name() == "ML-KEM-1024")
        .expect("liboqs names the set");
    let kem = Kem::new(algorithm)?;
    let (public_key, secret_key) = kem.keypair()?;
    let (ciphertext, shared_secret) = kem.encapsulate(&public_key)?;
    let decapsulated = kem.decapsulate(&secret_key, &ciphertext)?;
    lab031::report_kem(Some(kem.algorithm().name()), Some(kem.claimed_nist_level()), public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), shared_secret == decapsulated);
    Ok(())
}
