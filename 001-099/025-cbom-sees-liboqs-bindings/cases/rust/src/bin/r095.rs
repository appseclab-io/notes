use oqs_sys::sig::{
    OQS_SIG_ml_dsa_65_keypair, OQS_SIG_ml_dsa_65_length_public_key, OQS_SIG_ml_dsa_65_length_secret_key, OQS_SIG_ml_dsa_65_length_signature,
    OQS_SIG_ml_dsa_65_sign, OQS_SIG_ml_dsa_65_verify, OQS_STATUS,
};

fn main() {
    let mut public_key = vec![0u8; OQS_SIG_ml_dsa_65_length_public_key as usize];
    let mut secret_key = vec![0u8; OQS_SIG_ml_dsa_65_length_secret_key as usize];
    let mut signature = vec![0u8; OQS_SIG_ml_dsa_65_length_signature as usize];
    let mut signature_len = 0usize;
    // SAFETY: every buffer has the length liboqs's header gives for this set.
    let (signed, verified, tampered) = unsafe {
        oqs_sys::common::OQS_init();
        let signed = matches!(OQS_SIG_ml_dsa_65_keypair(public_key.as_mut_ptr(), secret_key.as_mut_ptr()), OQS_STATUS::OQS_SUCCESS)
            && matches!(OQS_SIG_ml_dsa_65_sign(signature.as_mut_ptr(), &mut signature_len, lab031::MESSAGE.as_ptr(), lab031::MESSAGE.len(), secret_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
        let verified = matches!(OQS_SIG_ml_dsa_65_verify(lab031::MESSAGE.as_ptr(), lab031::MESSAGE.len(), signature.as_ptr(), signature_len, public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
        let tampered = matches!(OQS_SIG_ml_dsa_65_verify(lab031::OTHER_MESSAGE.as_ptr(), lab031::OTHER_MESSAGE.len(), signature.as_ptr(), signature_len, public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
        (signed, verified, tampered)
    };
    lab031::report_sig(None, None, public_key.len(), secret_key.len(), signature_len, signed && verified, tampered);
}
