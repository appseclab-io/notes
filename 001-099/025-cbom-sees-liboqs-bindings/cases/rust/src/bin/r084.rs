use oqs_sys::sig::{OQS_SIG_alg_ml_dsa_87, OQS_SIG_new};

fn main() {
    // SAFETY: the constant is liboqs's own NUL-terminated name, and lab031 frees the object.
    let code = unsafe {
        oqs_sys::common::OQS_init();
        lab031::ffi_sig(OQS_SIG_new(OQS_SIG_alg_ml_dsa_87.as_ptr().cast()))
    };
    std::process::exit(code);
}
