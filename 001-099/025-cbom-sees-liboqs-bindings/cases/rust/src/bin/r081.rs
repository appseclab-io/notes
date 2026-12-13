use oqs_sys::kem::{OQS_KEM_alg_ml_kem_1024, OQS_KEM_new};

fn main() {
    // SAFETY: the constant is liboqs's own NUL-terminated name, and lab031 frees the object.
    let code = unsafe {
        oqs_sys::common::OQS_init();
        lab031::ffi_kem(OQS_KEM_new(OQS_KEM_alg_ml_kem_1024.as_ptr().cast()))
    };
    std::process::exit(code);
}
