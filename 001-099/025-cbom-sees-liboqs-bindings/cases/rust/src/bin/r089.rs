use std::ffi::CString;

use oqs_sys::sig::OQS_SIG_new;

fn main() {
    let name = std::env::var("SIG_ALGORITHM").unwrap_or_else(|_| "ML-DSA-65".to_owned());
    let name = CString::new(name).expect("a name without NUL");
    // SAFETY: the name outlives the call, and lab031 frees the object.
    let code = unsafe {
        oqs_sys::common::OQS_init();
        lab031::ffi_sig(OQS_SIG_new(name.as_ptr()))
    };
    std::process::exit(code);
}
