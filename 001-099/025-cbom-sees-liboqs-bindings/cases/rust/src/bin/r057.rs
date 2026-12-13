use oqs::kem::{Algorithm, Kem};

fn algorithm(name: &str) -> Algorithm {
    match name {
        "ML-KEM-512" => Algorithm::MlKem512,
        "ML-KEM-768" => Algorithm::MlKem768,
        "ML-KEM-1024" => Algorithm::MlKem1024,
        other => panic!("unknown algorithm {other}"),
    }
}

fn main() -> oqs::Result<()> {
    oqs::init();
    let name = std::env::var("KEM_ALGORITHM").unwrap_or_else(|_| "ML-KEM-1024".to_owned());
    let kem = Kem::new(algorithm(&name))?;
    let (public_key, secret_key) = kem.keypair()?;
    let (ciphertext, shared_secret) = kem.encapsulate(&public_key)?;
    let decapsulated = kem.decapsulate(&secret_key, &ciphertext)?;
    lab031::report_kem(Some(kem.algorithm().name()), Some(kem.claimed_nist_level()), public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), shared_secret == decapsulated);
    Ok(())
}
