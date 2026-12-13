use oqs::sig::{Algorithm, Sig};

fn main() -> oqs::Result<()> {
    oqs::init();
    let algorithm = [Algorithm::MlDsa44, Algorithm::MlDsa65, Algorithm::MlDsa87]
        .into_iter()
        .find(|algorithm| algorithm.name() == "ML-DSA-65")
        .expect("liboqs names the set");
    let sig = Sig::new(algorithm)?;
    let (public_key, secret_key) = sig.keypair()?;
    let signature = sig.sign(lab031::MESSAGE, &secret_key)?;
    let verified = sig.verify(lab031::MESSAGE, &signature, &public_key).is_ok();
    let tampered = sig.verify(lab031::OTHER_MESSAGE, &signature, &public_key).is_ok();
    lab031::report_sig(Some(sig.algorithm().name()), Some(sig.claimed_nist_level()), public_key.len(), secret_key.len(), signature.len(), verified, tampered);
    Ok(())
}
