use oqs_sys::kem::{
    OQS_KEM_ml_kem_1024_decaps, OQS_KEM_ml_kem_1024_encaps, OQS_KEM_ml_kem_1024_keypair, OQS_KEM_ml_kem_1024_length_ciphertext,
    OQS_KEM_ml_kem_1024_length_public_key, OQS_KEM_ml_kem_1024_length_secret_key, OQS_KEM_ml_kem_1024_length_shared_secret, OQS_STATUS,
};

fn main() {
    let mut public_key = vec![0u8; OQS_KEM_ml_kem_1024_length_public_key as usize];
    let mut secret_key = vec![0u8; OQS_KEM_ml_kem_1024_length_secret_key as usize];
    let mut ciphertext = vec![0u8; OQS_KEM_ml_kem_1024_length_ciphertext as usize];
    let mut shared_secret = vec![0u8; OQS_KEM_ml_kem_1024_length_shared_secret as usize];
    let mut decapsulated = vec![0u8; OQS_KEM_ml_kem_1024_length_shared_secret as usize];
    // SAFETY: every buffer has the length liboqs's header gives for this set.
    let worked = unsafe {
        oqs_sys::common::OQS_init();
        matches!(OQS_KEM_ml_kem_1024_keypair(public_key.as_mut_ptr(), secret_key.as_mut_ptr()), OQS_STATUS::OQS_SUCCESS)
            && matches!(OQS_KEM_ml_kem_1024_encaps(ciphertext.as_mut_ptr(), shared_secret.as_mut_ptr(), public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS)
            && matches!(OQS_KEM_ml_kem_1024_decaps(decapsulated.as_mut_ptr(), ciphertext.as_ptr(), secret_key.as_ptr()), OQS_STATUS::OQS_SUCCESS)
    };
    lab031::report_kem(None, None, public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), worked && shared_secret == decapsulated);
}
