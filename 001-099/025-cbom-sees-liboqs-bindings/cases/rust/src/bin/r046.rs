use oqs::sig::{Algorithm, Sig};

struct Settings {
    algorithm: Algorithm,
}

fn main() -> oqs::Result<()> {
    oqs::init();
    let settings = Settings { algorithm: Algorithm::MlDsa44 };
    let sig = Sig::new(settings.algorithm)?;
    let (public_key, secret_key) = sig.keypair()?;
    let signature = sig.sign(lab031::MESSAGE, &secret_key)?;
    let verified = sig.verify(lab031::MESSAGE, &signature, &public_key).is_ok();
    let tampered = sig.verify(lab031::OTHER_MESSAGE, &signature, &public_key).is_ok();
    lab031::report_sig(Some(sig.algorithm().name()), Some(sig.claimed_nist_level()), public_key.len(), secret_key.len(), signature.len(), verified, tampered);
    Ok(())
}
