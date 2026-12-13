//! What the programs of lab 031 share: the messages they sign, and one line of
//! JSON per run with what liboqs did. No key is printed: the name of the set, the
//! category liboqs claims for it, the sizes of what it made, whether the exchange or
//! the signature worked, the version of the liboqs the program runs on, and the
//! liboqs file the process mapped (none when liboqs is linked into the program).
use std::ffi::CStr;

use oqs_sys::common::OQS_STATUS;
use oqs_sys::kem::{OQS_KEM, OQS_KEM_decaps, OQS_KEM_encaps, OQS_KEM_free, OQS_KEM_keypair};
use oqs_sys::sig::{OQS_SIG, OQS_SIG_free, OQS_SIG_keypair, OQS_SIG_sign, OQS_SIG_verify};

pub const MESSAGE: &[u8] = b"a release to sign";
pub const OTHER_MESSAGE: &[u8] = b"another release";

/// The version string of the liboqs the program runs on.
pub fn liboqs_version() -> String {
    // SAFETY: OQS_version returns a static NUL-terminated string.
    unsafe { CStr::from_ptr(oqs_sys::common::OQS_version()) }
        .to_string_lossy()
        .into_owned()
}

/// The liboqs file this process mapped, from /proc/self/maps.
fn loaded_liboqs() -> Option<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    maps.lines()
        .filter_map(|line| line.split_whitespace().nth(5))
        .find(|path| path.contains("/liboqs"))
        .map(str::to_owned)
}

fn text(value: Option<&str>) -> String {
    match value {
        Some(value) => format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")),
        None => "null".to_owned(),
    }
}

fn number(value: Option<u8>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn common() -> String {
    format!(
        "\"liboqs\":{},\"lib\":{}",
        text(Some(&liboqs_version())),
        text(loaded_liboqs().as_deref())
    )
}

/// One line for a key exchange: what liboqs called the set, the category it claims, the sizes, and whether both sides agree.
pub fn report_kem(name: Option<&str>, level: Option<u8>, public_key: usize, secret_key: usize, ciphertext: usize, shared_secret: usize, agree: bool) {
    println!(
        "{{\"op\":\"kem\",\"name\":{},\"level\":{},\"pk\":{public_key},\"sk\":{secret_key},\"ct\":{ciphertext},\"ss\":{shared_secret},\"agree\":{agree},{}}}",
        text(name),
        number(level),
        common()
    );
}

/// One line for a signature: what liboqs called the set, the category it claims, the sizes, and whether the signature verifies on its message and not on another.
pub fn report_sig(name: Option<&str>, level: Option<u8>, public_key: usize, secret_key: usize, signature: usize, verified: bool, tampered: bool) {
    println!(
        "{{\"op\":\"sig\",\"name\":{},\"level\":{},\"pk\":{public_key},\"sk\":{secret_key},\"sig\":{signature},\"verified\":{verified},\"tampered\":{tampered},{}}}",
        text(name),
        number(level),
        common()
    );
}

/// One line for a program that uses no set.
pub fn report_none(note: Option<&str>, enabled: Option<bool>) {
    let enabled = enabled.map_or_else(|| "null".to_owned(), |value| value.to_string());
    println!("{{\"op\":null,\"name\":null,\"note\":{},\"enabled\":{enabled},{}}}", text(note), common());
}

/// Runs a key exchange on an OQS_KEM object, prints its line and frees it. Returns the exit code.
///
/// # Safety
/// `kem` must be null or an object from OQS_KEM_new that nothing else frees.
pub unsafe fn ffi_kem(kem: *mut OQS_KEM) -> i32 {
    if kem.is_null() {
        eprintln!("OQS_KEM_new returned NULL");
        return 2;
    }
    let object = &*kem;
    let mut public_key = vec![0u8; object.length_public_key];
    let mut secret_key = vec![0u8; object.length_secret_key];
    let mut ciphertext = vec![0u8; object.length_ciphertext];
    let mut shared_secret = vec![0u8; object.length_shared_secret];
    let mut decapsulated = vec![0u8; object.length_shared_secret];
    let worked = matches!(OQS_KEM_keypair(kem, public_key.as_mut_ptr(), secret_key.as_mut_ptr()), OQS_STATUS::OQS_SUCCESS)
        && matches!(OQS_KEM_encaps(kem, ciphertext.as_mut_ptr(), shared_secret.as_mut_ptr(), public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS)
        && matches!(OQS_KEM_decaps(kem, decapsulated.as_mut_ptr(), ciphertext.as_ptr(), secret_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
    let name = CStr::from_ptr(object.method_name).to_string_lossy().into_owned();
    report_kem(Some(&name), Some(object.claimed_nist_level), public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), worked && shared_secret == decapsulated);
    OQS_KEM_free(kem);
    0
}

/// Signs with an OQS_SIG object, prints its line and frees it. Returns the exit code.
///
/// # Safety
/// `sig` must be null or an object from OQS_SIG_new that nothing else frees.
pub unsafe fn ffi_sig(sig: *mut OQS_SIG) -> i32 {
    if sig.is_null() {
        eprintln!("OQS_SIG_new returned NULL");
        return 2;
    }
    let object = &*sig;
    let mut public_key = vec![0u8; object.length_public_key];
    let mut secret_key = vec![0u8; object.length_secret_key];
    let mut signature = vec![0u8; object.length_signature];
    let mut signature_len = 0usize;
    let signed = matches!(OQS_SIG_keypair(sig, public_key.as_mut_ptr(), secret_key.as_mut_ptr()), OQS_STATUS::OQS_SUCCESS)
        && matches!(OQS_SIG_sign(sig, signature.as_mut_ptr(), &mut signature_len, MESSAGE.as_ptr(), MESSAGE.len(), secret_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
    let verified = matches!(OQS_SIG_verify(sig, MESSAGE.as_ptr(), MESSAGE.len(), signature.as_ptr(), signature_len, public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
    let tampered = matches!(OQS_SIG_verify(sig, OTHER_MESSAGE.as_ptr(), OTHER_MESSAGE.len(), signature.as_ptr(), signature_len, public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);
    let name = CStr::from_ptr(object.method_name).to_string_lossy().into_owned();
    report_sig(Some(&name), Some(object.claimed_nist_level), public_key.len(), secret_key.len(), signature_len, signed && verified, tampered);
    OQS_SIG_free(sig);
    0
}
