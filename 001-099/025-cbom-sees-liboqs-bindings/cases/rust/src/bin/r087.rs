use std::ffi::CString;

use oqs_sys::kem::OQS_KEM_new;

fn main() {
    let name = std::env::var("KEM_ALGORITHM").unwrap_or_else(|_| "ML-KEM-1024".to_owned());
    let name = CString::new(name).expect("a name without NUL");
    // SAFETY: the name outlives the call, and lab031 frees the object.
    let code = unsafe {
        oqs_sys::common::OQS_init();
        lab031::ffi_kem(OQS_KEM_new(name.as_ptr()))
    };
    std::process::exit(code);
}
