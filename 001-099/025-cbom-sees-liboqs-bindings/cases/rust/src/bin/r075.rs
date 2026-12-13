use oqs_sys::kem::OQS_KEM_new;

fn main() {
    // SAFETY: the name is NUL-terminated, and lab031 frees the object.
    let code = unsafe {
        oqs_sys::common::OQS_init();
        lab031::ffi_kem(OQS_KEM_new(c"ML-KEM-1024".as_ptr()))
    };
    std::process::exit(code);
}
