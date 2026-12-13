use oqs_sys::sig::OQS_SIG_new;

fn main() {
    // SAFETY: the name is NUL-terminated, and lab031 frees the object.
    let code = unsafe {
        oqs_sys::common::OQS_init();
        lab031::ffi_sig(OQS_SIG_new(c"ML-DSA-44".as_ptr()))
    };
    std::process::exit(code);
}
