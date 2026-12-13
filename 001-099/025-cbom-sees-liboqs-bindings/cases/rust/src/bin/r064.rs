use oqs::sig::{Algorithm, Sig};

fn algorithm(name: &str) -> Algorithm {
    match name {
        "ML-DSA-44" => Algorithm::MlDsa44,
        "ML-DSA-65" => Algorithm::MlDsa65,
        "ML-DSA-87" => Algorithm::MlDsa87,
        other => panic!("unknown algorithm {other}"),
    }
}

fn main() -> oqs::Result<()> {
    oqs::init();
    let name = std::env::var("SIG_ALGORITHM").unwrap_or_else(|_| "ML-DSA-87".to_owned());
    let sig = Sig::new(algorithm(&name))?;
    let (public_key, secret_key) = sig.keypair()?;
    let signature = sig.sign(lab031::MESSAGE, &secret_key)?;
    let verified = sig.verify(lab031::MESSAGE, &signature, &public_key).is_ok();
    let tampered = sig.verify(lab031::OTHER_MESSAGE, &signature, &public_key).is_ok();
    lab031::report_sig(Some(sig.algorithm().name()), Some(sig.claimed_nist_level()), public_key.len(), secret_key.len(), signature.len(), verified, tampered);
    Ok(())
}
