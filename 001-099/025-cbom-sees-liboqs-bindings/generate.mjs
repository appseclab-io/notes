// Writes the cases of the lab, manifest.json and cases.md.
//
//   cases/rust/    A Cargo package on the crates of crates.io: oqs 0.11.0 and
//                  oqs-sys 0.11.0+liboqs-0.13.0. src/lib.rs prints what liboqs did;
//                  each program of src/bin/ uses one set one way: 16 ways for each
//                  of the 6 sets, and 8 programs that name a set and do not use it.
//   cases/python/  liboqs-python 0.16.0.2 (requirements.txt). report.py prints what
//                  liboqs did; each program uses one set one way: 11 ways for each
//                  set, and 8 that name a set and do not use it.
//
// File names are neutral (r001.rs, p001.py), so a scanner cannot read the set from
// the name of the file. manifest.json says what each file does; cases.md is the
// same list for people. Neither is under cases/, so no scanner reads them.
//
// Run it from this folder: node generate.mjs
import { mkdirSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { SET_NAMES, SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const CASES = join(HERE, 'cases');

const FAMILY = {
  kem: { module: 'kem', type: 'Kem', variable: 'kem', env: 'KEM_ALGORITHM', ffiNew: 'OQS_KEM_new', ffiRun: 'ffi_kem', pyClass: 'KeyEncapsulation', pyVariable: 'kem', pyEnabled: 'is_kem_enabled', pyList: 'get_enabled_kem_mechanisms', pyKey: 'kem' },
  sig: { module: 'sig', type: 'Sig', variable: 'sig', env: 'SIG_ALGORITHM', ffiNew: 'OQS_SIG_new', ffiRun: 'ffi_sig', pyClass: 'Signature', pyVariable: 'signer', pyEnabled: 'is_sig_enabled', pyList: 'get_enabled_sig_mechanisms', pyKey: 'signature' },
};
const opOf = (set) => SETS[set].op;
const familyOf = (set) => FAMILY[opOf(set)];
// MlKem768, MlDsa65: the variant of oqs::kem::Algorithm or oqs::sig::Algorithm.
const variantOf = (set) => set.replace(/^ML-(KEM|DSA)-(\d+)$/, (_, family, number) => `Ml${family === 'KEM' ? 'Kem' : 'Dsa'}${number}`);
// ml_kem_768: the part of liboqs's own names (OQS_KEM_ml_kem_768_keypair, OQS_KEM_alg_ml_kem_768).
const ffiOf = (set) => set.toLowerCase().replace(/-/g, '_');
const levelOf = (set) => set.split('-').pop();
const siblings = (set) => SET_NAMES.filter((other) => SETS[other].family === SETS[set].family);
// The default the "other" environment variable falls back to: the set of the same
// family one level down, turned round (512 -> 1024, 768 -> 512, 1024 -> 768).
const otherOf = (set) => {
  const list = siblings(set);
  return list[(list.indexOf(set) + list.length - 1) % list.length];
};
// The set a "beside" negative runs while it names `set`: the one below it.
const besideOf = (set) => ({ 'ML-KEM-768': 'ML-KEM-512', 'ML-DSA-65': 'ML-DSA-44' })[set];

// ---------------------------------------------------------------- Rust

const RUST_LIB = `//! What the programs of lab 031 share: the messages they sign, and one line of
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
        Some(value) => format!("\\"{}\\"", value.replace('\\\\', "\\\\\\\\").replace('"', "\\\\\\"")),
        None => "null".to_owned(),
    }
}

fn number(value: Option<u8>) -> String {
    value.map_or_else(|| "null".to_owned(), |value| value.to_string())
}

fn common() -> String {
    format!(
        "\\"liboqs\\":{},\\"lib\\":{}",
        text(Some(&liboqs_version())),
        text(loaded_liboqs().as_deref())
    )
}

/// One line for a key exchange: what liboqs called the set, the category it claims, the sizes, and whether both sides agree.
pub fn report_kem(name: Option<&str>, level: Option<u8>, public_key: usize, secret_key: usize, ciphertext: usize, shared_secret: usize, agree: bool) {
    println!(
        "{{\\"op\\":\\"kem\\",\\"name\\":{},\\"level\\":{},\\"pk\\":{public_key},\\"sk\\":{secret_key},\\"ct\\":{ciphertext},\\"ss\\":{shared_secret},\\"agree\\":{agree},{}}}",
        text(name),
        number(level),
        common()
    );
}

/// One line for a signature: what liboqs called the set, the category it claims, the sizes, and whether the signature verifies on its message and not on another.
pub fn report_sig(name: Option<&str>, level: Option<u8>, public_key: usize, secret_key: usize, signature: usize, verified: bool, tampered: bool) {
    println!(
        "{{\\"op\\":\\"sig\\",\\"name\\":{},\\"level\\":{},\\"pk\\":{public_key},\\"sk\\":{secret_key},\\"sig\\":{signature},\\"verified\\":{verified},\\"tampered\\":{tampered},{}}}",
        text(name),
        number(level),
        common()
    );
}

/// One line for a program that uses no set.
pub fn report_none(note: Option<&str>, enabled: Option<bool>) {
    let enabled = enabled.map_or_else(|| "null".to_owned(), |value| value.to_string());
    println!("{{\\"op\\":null,\\"name\\":null,\\"note\\":{},\\"enabled\\":{enabled},{}}}", text(note), common());
}

/// Runs a key exchange on an OQS_KEM object, prints its line and frees it. Returns the exit code.
///
/// # Safety
/// \`kem\` must be null or an object from OQS_KEM_new that nothing else frees.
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
/// \`sig\` must be null or an object from OQS_SIG_new that nothing else frees.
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
`;

// The lines that use a set through the safe API, on a variable that holds a Kem or a Sig.
function rustUse(set, variable = familyOf(set).variable) {
  if (opOf(set) === 'kem') {
    return [
      `    let (public_key, secret_key) = ${variable}.keypair()?;`,
      `    let (ciphertext, shared_secret) = ${variable}.encapsulate(&public_key)?;`,
      `    let decapsulated = ${variable}.decapsulate(&secret_key, &ciphertext)?;`,
      `    lab031::report_kem(Some(${variable}.algorithm().name()), Some(${variable}.claimed_nist_level()), public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), shared_secret == decapsulated);`,
    ];
  }
  return [
    `    let (public_key, secret_key) = ${variable}.keypair()?;`,
    `    let signature = ${variable}.sign(lab031::MESSAGE, &secret_key)?;`,
    `    let verified = ${variable}.verify(lab031::MESSAGE, &signature, &public_key).is_ok();`,
    `    let tampered = ${variable}.verify(lab031::OTHER_MESSAGE, &signature, &public_key).is_ok();`,
    `    lab031::report_sig(Some(${variable}.algorithm().name()), Some(${variable}.claimed_nist_level()), public_key.len(), secret_key.len(), signature.len(), verified, tampered);`,
  ];
}

const lines = (...parts) => parts.flat().join('\n') + '\n';
const useLine = (set) => `use oqs::${familyOf(set).module}::{Algorithm, ${familyOf(set).type}};`;

// fn main around a set made by `make` (an expression that gives Result<Kem> or Result<Sig>).
function safeMain(set, make, { before = [], first = [] } = {}) {
  const { variable } = familyOf(set);
  return lines(before, before.length ? [''] : [], 'fn main() -> oqs::Result<()> {', '    oqs::init();', first, `    let ${variable} = ${make}?;`, rustUse(set), '    Ok(())', '}');
}

function byName(set) {
  return ['fn algorithm(name: &str) -> Algorithm {', '    match name {', ...siblings(set).map((other) => `        "${other}" => Algorithm::${variantOf(other)},`), '        other => panic!("unknown algorithm {other}"),', '    }', '}'];
}

function ffiMain(set, uses, before, call) {
  const { ffiRun } = familyOf(set);
  return lines(before, uses, '', 'fn main() {', ...(call.prepare ?? []), `    // SAFETY: ${call.safety}`, '    let code = unsafe {', '        oqs_sys::common::OQS_init();', `        lab031::${ffiRun}(${call.expression})`, '    };', '    std::process::exit(code);', '}');
}

function ffiFunction(set) {
  const f = ffiOf(set);
  if (opOf(set) === 'kem') {
    const name = (part) => `OQS_KEM_${f}_${part}`;
    return lines(
      'use oqs_sys::kem::{',
      `    ${name('decaps')}, ${name('encaps')}, ${name('keypair')}, ${name('length_ciphertext')},`,
      `    ${name('length_public_key')}, ${name('length_secret_key')}, ${name('length_shared_secret')}, OQS_STATUS,`,
      '};',
      '',
      'fn main() {',
      `    let mut public_key = vec![0u8; ${name('length_public_key')} as usize];`,
      `    let mut secret_key = vec![0u8; ${name('length_secret_key')} as usize];`,
      `    let mut ciphertext = vec![0u8; ${name('length_ciphertext')} as usize];`,
      `    let mut shared_secret = vec![0u8; ${name('length_shared_secret')} as usize];`,
      `    let mut decapsulated = vec![0u8; ${name('length_shared_secret')} as usize];`,
      "    // SAFETY: every buffer has the length liboqs's header gives for this set.",
      '    let worked = unsafe {',
      '        oqs_sys::common::OQS_init();',
      `        matches!(${name('keypair')}(public_key.as_mut_ptr(), secret_key.as_mut_ptr()), OQS_STATUS::OQS_SUCCESS)`,
      `            && matches!(${name('encaps')}(ciphertext.as_mut_ptr(), shared_secret.as_mut_ptr(), public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS)`,
      `            && matches!(${name('decaps')}(decapsulated.as_mut_ptr(), ciphertext.as_ptr(), secret_key.as_ptr()), OQS_STATUS::OQS_SUCCESS)`,
      '    };',
      '    lab031::report_kem(None, None, public_key.len(), secret_key.len(), ciphertext.len(), shared_secret.len(), worked && shared_secret == decapsulated);',
      '}',
    );
  }
  const name = (part) => `OQS_SIG_${f}_${part}`;
  return lines(
    'use oqs_sys::sig::{',
    `    ${name('keypair')}, ${name('length_public_key')}, ${name('length_secret_key')}, ${name('length_signature')},`,
    `    ${name('sign')}, ${name('verify')}, OQS_STATUS,`,
    '};',
    '',
    'fn main() {',
    `    let mut public_key = vec![0u8; ${name('length_public_key')} as usize];`,
    `    let mut secret_key = vec![0u8; ${name('length_secret_key')} as usize];`,
    `    let mut signature = vec![0u8; ${name('length_signature')} as usize];`,
    '    let mut signature_len = 0usize;',
    "    // SAFETY: every buffer has the length liboqs's header gives for this set.",
    '    let (signed, verified, tampered) = unsafe {',
    '        oqs_sys::common::OQS_init();',
    `        let signed = matches!(${name('keypair')}(public_key.as_mut_ptr(), secret_key.as_mut_ptr()), OQS_STATUS::OQS_SUCCESS)`,
    `            && matches!(${name('sign')}(signature.as_mut_ptr(), &mut signature_len, lab031::MESSAGE.as_ptr(), lab031::MESSAGE.len(), secret_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);`,
    `        let verified = matches!(${name('verify')}(lab031::MESSAGE.as_ptr(), lab031::MESSAGE.len(), signature.as_ptr(), signature_len, public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);`,
    `        let tampered = matches!(${name('verify')}(lab031::OTHER_MESSAGE.as_ptr(), lab031::OTHER_MESSAGE.len(), signature.as_ptr(), signature_len, public_key.as_ptr()), OQS_STATUS::OQS_SUCCESS);`,
    '        (signed, verified, tampered)',
    '    };',
    '    lab031::report_sig(None, None, public_key.len(), secret_key.len(), signature_len, signed && verified, tampered);',
    '}',
  );
}

// [way, what it is, code(set)]. The KEM spelling is shown; the signature cases are the same with Sig.
const RUST_WAYS = [
  ['enum', '`Kem::new(Algorithm::MlKem768)`, the variant written in place, as in the crate docs', (set) => safeMain(set, `${familyOf(set).type}::new(Algorithm::${variantOf(set)})`, { before: [useLine(set)] })],
  ['path', '`oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem768)`, no `use`', (set) => safeMain(set, `oqs::${familyOf(set).module}::${familyOf(set).type}::new(oqs::${familyOf(set).module}::Algorithm::${variantOf(set)})`)],
  ['variant', '`use oqs::kem::Algorithm::MlKem768;` then `Kem::new(MlKem768)`', (set) => safeMain(set, `${familyOf(set).type}::new(${variantOf(set)})`, { before: [`use oqs::${familyOf(set).module}::Algorithm::${variantOf(set)};`, `use oqs::${familyOf(set).module}::${familyOf(set).type};`] })],
  ['alias', '`use oqs::kem::{Algorithm as Scheme, Kem as Mechanism}`, then `Mechanism::new(Scheme::MlKem768)`', (set) => safeMain(set, `Mechanism::new(Scheme::${variantOf(set)})`, { before: [`use oqs::${familyOf(set).module}::{Algorithm as Scheme, ${familyOf(set).type} as Mechanism};`] })],
  ['const', '`const ALGORITHM: Algorithm = Algorithm::MlKem768;`', (set) => safeMain(set, `${familyOf(set).type}::new(ALGORITHM)`, { before: [useLine(set), '', `const ALGORITHM: Algorithm = Algorithm::${variantOf(set)};`] })],
  ['parameter', 'a function that takes the `Algorithm`, called with `Algorithm::MlKem768`', (set) => lines(useLine(set), '', 'fn run(algorithm: Algorithm) -> oqs::Result<()> {', `    let ${familyOf(set).variable} = ${familyOf(set).type}::new(algorithm)?;`, rustUse(set), '    Ok(())', '}', '', 'fn main() -> oqs::Result<()> {', '    oqs::init();', `    run(Algorithm::${variantOf(set)})`, '}')],
  ['try-from', '`Kem::try_from(Algorithm::MlKem768)`', (set) => safeMain(set, `${familyOf(set).type}::try_from(Algorithm::${variantOf(set)})`, { before: [useLine(set)] })],
  ['field', 'a struct field set to `Algorithm::MlKem768`', (set) => lines(useLine(set), '', 'struct Settings {', '    algorithm: Algorithm,', '}', '', 'fn main() -> oqs::Result<()> {', '    oqs::init();', `    let settings = Settings { algorithm: Algorithm::${variantOf(set)} };`, `    let ${familyOf(set).variable} = ${familyOf(set).type}::new(settings.algorithm)?;`, rustUse(set), '    Ok(())', '}')],
  ['string', 'the name `"ML-KEM-768"`, turned into the variant by a `match` that lists the three sets', (set) => safeMain(set, `${familyOf(set).type}::new(algorithm("${set}"))`, { before: [useLine(set), '', ...byName(set)] })],
  ['env-same', 'the name from an environment variable whose default in the code is the set it runs (the run does not set it)', (set) => safeMain(set, `${familyOf(set).type}::new(algorithm(&name))`, { before: [useLine(set), '', ...byName(set)], first: [`    let name = std::env::var("${familyOf(set).env}").unwrap_or_else(|_| "${set}".to_owned());`] })],
  ['env-other', 'the same, with another set as the default in the code; the run sets the variable to the set', (set) => safeMain(set, `${familyOf(set).type}::new(algorithm(&name))`, { before: [useLine(set), '', ...byName(set)], first: [`    let name = std::env::var("${familyOf(set).env}").unwrap_or_else(|_| "${otherOf(set)}".to_owned());`] })],
  ['search', 'the variant found in a list of the three by the name liboqs gives it', (set) => safeMain(set, `${familyOf(set).type}::new(algorithm)`, { before: [useLine(set)], first: [`    let algorithm = [${siblings(set).map((other) => `Algorithm::${variantOf(other)}`).join(', ')}]`, '        .into_iter()', `        .find(|algorithm| algorithm.name() == "${set}")`, '        .expect("liboqs names the set");'] })],
  ['ffi-name', '`oqs_sys`: `OQS_KEM_new(c"ML-KEM-768".as_ptr())`', (set) => ffiMain(set, [`use oqs_sys::${familyOf(set).module}::${familyOf(set).ffiNew};`], [], { safety: 'the name is NUL-terminated, and lab031 frees the object.', expression: `${familyOf(set).ffiNew}(c"${set}".as_ptr())` })],
  ['ffi-const', "`oqs_sys`: `OQS_KEM_new(OQS_KEM_alg_ml_kem_768.as_ptr().cast())`, liboqs's own constant", (set) => ffiMain(set, [`use oqs_sys::${familyOf(set).module}::{${opOf(set) === 'kem' ? 'OQS_KEM' : 'OQS_SIG'}_alg_${ffiOf(set)}, ${familyOf(set).ffiNew}};`], [], { safety: "the constant is liboqs's own NUL-terminated name, and lab031 frees the object.", expression: `${familyOf(set).ffiNew}(${opOf(set) === 'kem' ? 'OQS_KEM' : 'OQS_SIG'}_alg_${ffiOf(set)}.as_ptr().cast())` })],
  ['ffi-env', '`oqs_sys`: `OQS_KEM_new` with a name from an environment variable whose default is the set it runs', (set) => ffiMain(set, [`use oqs_sys::${familyOf(set).module}::${familyOf(set).ffiNew};`], ['use std::ffi::CString;', ''], { prepare: [`    let name = std::env::var("${familyOf(set).env}").unwrap_or_else(|_| "${set}".to_owned());`, '    let name = CString::new(name).expect("a name without NUL");'], safety: 'the name outlives the call, and lab031 frees the object.', expression: `${familyOf(set).ffiNew}(name.as_ptr())` })],
  ['ffi-function', "`oqs_sys`: the set's own functions, `OQS_KEM_ml_kem_768_keypair` and the rest; no name string at all", (set) => ffiFunction(set)],
];

// Programs that name a set and do not use it, for ML-KEM-768 and ML-DSA-65.
const NEGATIVE_SETS = ['ML-KEM-768', 'ML-DSA-65'];
const RUST_NEGATIVES = [
  ['comment', 'the call in a comment', (set) => lines('fn main() {', '    oqs::init();', `    // let ${familyOf(set).variable} = oqs::${familyOf(set).module}::${familyOf(set).type}::new(oqs::${familyOf(set).module}::Algorithm::${variantOf(set)})?;`, '    lab031::report_none(None, None);', '}')],
  ['string', 'the name in a string that is printed', (set) => lines('fn main() {', '    oqs::init();', `    let planned = "${set}";`, '    lab031::report_none(Some(planned), None);', '}')],
  ['enabled', 'asks liboqs whether the set is enabled (`Algorithm::MlKem768.is_enabled()`), and makes nothing', (set) => lines(`use oqs::${familyOf(set).module}::Algorithm;`, '', 'fn main() {', '    oqs::init();', `    lab031::report_none(None, Some(Algorithm::${variantOf(set)}.is_enabled()));`, '}')],
  ['beside', 'names the set in a constant and runs the set below it (ML-KEM-512, ML-DSA-44)', (set) => safeMain(besideOf(set), `${familyOf(set).type}::new(Algorithm::${variantOf(besideOf(set))})`, { before: [useLine(set), '', `const PLANNED: &str = "${set}";`], first: ['    eprintln!("planned: {PLANNED}");'] })],
];

// ---------------------------------------------------------------- Python

const PY_REPORT = `"""What the Python programs of lab 031 print: one line of JSON with what liboqs did.

No key is printed: the name liboqs gives the set, the category it claims, the
sizes of what it made, whether the exchange or the signature worked, the version
of the liboqs the program runs on, and the liboqs file the process mapped.
"""

import json

import oqs

MESSAGE = b"a release to sign"
OTHER_MESSAGE = b"another release"


def _loaded_liboqs():
    """The liboqs file this process mapped, from /proc/self/maps."""
    try:
        with open("/proc/self/maps", encoding="utf-8") as maps:
            for line in maps:
                fields = line.split()
                if len(fields) >= 6 and "/liboqs" in fields[5]:
                    return fields[5]
    except OSError:
        return None
    return None


def _line(fields):
    fields["liboqs"] = oqs.oqs_version()
    fields["lib"] = _loaded_liboqs()
    print(json.dumps(fields, separators=(",", ":")))


def kem_line(kem, public_key, secret_key, ciphertext, shared_secret, decapsulated):
    details = kem.details
    _line({"op": "kem", "name": details["name"], "level": details["claimed_nist_level"], "pk": len(public_key), "sk": len(secret_key), "ct": len(ciphertext), "ss": len(shared_secret), "agree": shared_secret == decapsulated})


def sig_line(signer, public_key, secret_key, signature, verified, tampered):
    details = signer.details
    _line({"op": "sig", "name": details["name"], "level": details["claimed_nist_level"], "pk": len(public_key), "sk": len(secret_key), "sig": len(signature), "verified": verified, "tampered": tampered})


def none_line(note=None, enabled=None):
    _line({"op": None, "name": None, "note": note, "enabled": enabled})
`;

// The lines that use a set, at an indentation, on the variable the way opened.
function pyUse(set, indent = '    ') {
  const v = familyOf(set).pyVariable;
  const body = opOf(set) === 'kem'
    ? [`public_key = ${v}.generate_keypair()`, `ciphertext, shared_secret = ${v}.encap_secret(public_key)`, `report.kem_line(${v}, public_key, ${v}.export_secret_key(), ciphertext, shared_secret, ${v}.decap_secret(ciphertext))`]
    : [`public_key = ${v}.generate_keypair()`, `signature = ${v}.sign(report.MESSAGE)`, `report.sig_line(${v}, public_key, ${v}.export_secret_key(), signature, ${v}.verify(report.MESSAGE, signature, public_key), ${v}.verify(report.OTHER_MESSAGE, signature, public_key))`];
  return body.map((line) => indent + line);
}

// A program: imports, lines before, then `with <make> as <variable>:` and the use.
function pyWith(set, make, { stdlib = [], from = null, before = [] } = {}) {
  const imports = [...stdlib.map((name) => `import ${name}`), ...(stdlib.length ? [''] : []), from ?? 'import oqs', '', 'import report'];
  return lines(imports, '', before, before.length ? [''] : [], `with ${make} as ${familyOf(set).pyVariable}:`, pyUse(set));
}

const PY_WAYS = [
  ['literal', '`oqs.KeyEncapsulation("ML-KEM-768")`, in a `with`', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}("${set}")`)],
  ['from-import', '`from oqs import KeyEncapsulation`, then `KeyEncapsulation("ML-KEM-768")`', (set) => pyWith(set, `${familyOf(set).pyClass}("${set}")`, { from: `from oqs import ${familyOf(set).pyClass}` })],
  ['alias', '`from oqs import KeyEncapsulation as Mechanism`', (set) => pyWith(set, `Mechanism("${set}")`, { from: `from oqs import ${familyOf(set).pyClass} as Mechanism` })],
  ['constant', '`ALGORITHM = "ML-KEM-768"`', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}(ALGORITHM)`, { before: [`ALGORITHM = "${set}"`] })],
  ['parameter', 'a function that takes the name, called with `"ML-KEM-768"`', (set) => lines('import oqs', '', 'import report', '', '', 'def run(name):', `    with oqs.${familyOf(set).pyClass}(name) as ${familyOf(set).pyVariable}:`, pyUse(set, '        '), '', '', `run("${set}")`)],
  ['env-same', 'an environment variable whose default in the code is the set it runs (the run does not set it)', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}(ALGORITHM)`, { stdlib: ['os'], before: [`ALGORITHM = os.environ.get("${familyOf(set).env}", "${set}")`] })],
  ['env-other', 'the same, with another set as the default; the run sets the variable to the set', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}(ALGORITHM)`, { stdlib: ['os'], before: [`ALGORITHM = os.environ.get("${familyOf(set).env}", "${otherOf(set)}")`] })],
  ['parts', '`"ML-KEM-" + str(768)`', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}(ALGORITHM)`, { before: [`ALGORITHM = "${SETS[set].family}-" + str(${levelOf(set)})`] })],
  ['dict', 'a settings dictionary, `SETTINGS["kem"]`', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}(SETTINGS["${familyOf(set).pyKey}"])`, { before: [`SETTINGS = {"${familyOf(set).pyKey}": "${set}"}`] })],
  ['search', 'the enabled mechanism whose name starts with the family and ends with the level', (set) => pyWith(set, `oqs.${familyOf(set).pyClass}(ALGORITHM)`, { before: [`ALGORITHM = next(name for name in oqs.${familyOf(set).pyList}() if name.startswith("${SETS[set].family}-") and name.endswith("-${levelOf(set)}"))`] })],
  ['no-with', 'the object made without `with` and freed by hand', (set) => lines('import oqs', '', 'import report', '', `${familyOf(set).pyVariable} = oqs.${familyOf(set).pyClass}("${set}")`, pyUse(set, ''), `${familyOf(set).pyVariable}.free()`)],
];

const PY_NEGATIVES = [
  ['comment', 'the call in a comment', (set) => lines('import report', '', `# with oqs.${familyOf(set).pyClass}("${set}") as ${familyOf(set).pyVariable}:`, 'report.none_line()')],
  ['string', 'the name in a string that is printed', (set) => lines('import report', '', `PLANNED = "${set}"`, 'report.none_line(note=PLANNED)')],
  ['enabled', `asks liboqs whether the set is enabled (\`oqs.is_kem_enabled("ML-KEM-768")\`), and makes nothing`, (set) => lines('import oqs', '', 'import report', '', `report.none_line(enabled=oqs.${familyOf(set).pyEnabled}("${set}"))`)],
  ['beside', 'names the set in a constant and runs the set below it', (set) => pyWith(besideOf(set), `oqs.${familyOf(set).pyClass}("${besideOf(set)}")`, { stdlib: ['sys'], before: [`PLANNED = "${set}"`, 'print(f"planned: {PLANNED}", file=sys.stderr)'] })],
];

// ---------------------------------------------------------------- write

const RUST_DIR = join(CASES, 'rust');
const PY_DIR = join(CASES, 'python');
rmSync(join(RUST_DIR, 'src'), { recursive: true, force: true });
mkdirSync(join(RUST_DIR, 'src', 'bin'), { recursive: true });
mkdirSync(PY_DIR, { recursive: true });
for (const name of readdirSync(PY_DIR, { withFileTypes: true }).filter((entry) => entry.isFile()).map((entry) => entry.name)) rmSync(join(PY_DIR, name));
writeFileSync(join(RUST_DIR, 'src', 'lib.rs'), RUST_LIB);
writeFileSync(join(PY_DIR, 'report.py'), PY_REPORT);
writeFileSync(join(PY_DIR, 'requirements.txt'), 'liboqs-python==0.16.0.2\n');

const cases = [];
const add = (lang, entry, code) => {
  const number = String(cases.filter((other) => other.lang === lang).length + 1).padStart(3, '0');
  const id = `${lang === 'rust' ? 'r' : 'p'}${number}`;
  const file = lang === 'rust' ? `rust/src/bin/${id}.rs` : `python/${id}.py`;
  writeFileSync(join(CASES, file), code);
  cases.push({ id, lang, file, ...entry });
};

for (const [way, , code] of RUST_WAYS) {
  for (const set of SET_NAMES) {
    const env = way === 'env-other' ? { [familyOf(set).env]: set } : null;
    add('rust', { kind: 'use', way, set, expect: set, default: way === 'env-other' ? otherOf(set) : null, env, api: way.startsWith('ffi-') ? 'oqs-sys' : 'oqs' }, code(set));
  }
}
for (const [way, , code] of RUST_NEGATIVES) {
  for (const set of NEGATIVE_SETS) add('rust', { kind: 'negative', way, set, expect: way === 'beside' ? besideOf(set) : null, default: null, env: null, api: 'oqs' }, code(set));
}
for (const [way, , code] of PY_WAYS) {
  for (const set of SET_NAMES) {
    const env = way === 'env-other' ? { [familyOf(set).env]: set } : null;
    add('python', { kind: 'use', way, set, expect: set, default: way === 'env-other' ? otherOf(set) : null, env, api: 'liboqs-python' }, code(set));
  }
}
for (const [way, , code] of PY_NEGATIVES) {
  for (const set of NEGATIVE_SETS) add('python', { kind: 'negative', way, set, expect: way === 'beside' ? besideOf(set) : null, default: null, env: null, api: 'liboqs-python' }, code(set));
}

const ways = (list) => list.map(([way, how]) => ({ way, how }));
writeFileSync(join(HERE, 'manifest.json'), JSON.stringify({ sets: SET_NAMES, rustWays: ways(RUST_WAYS), rustNegatives: ways(RUST_NEGATIVES), pythonWays: ways(PY_WAYS), pythonNegatives: ways(PY_NEGATIVES), negativeSets: NEGATIVE_SETS, cases }, null, 1) + '\n');

// cases.md: which file is which.
const table = (title, list, lang, kind, sets) => {
  const out = [`## ${title}`, '', `| Way | What it is | ${sets.join(' | ')} |`, `| --- | --- | ${sets.map(() => '---').join(' | ')} |`];
  for (const { way, how } of list) out.push(`| ${way} | ${how} | ${sets.map((set) => cases.find((entry) => entry.lang === lang && entry.kind === kind && entry.way === way && entry.set === set)?.id ?? '').join(' | ')} |`);
  return out.join('\n');
};
writeFileSync(join(HERE, 'cases.md'), [
  '# The cases',
  '',
  'Written by `generate.mjs`. The names of the files say nothing of the set: this list does. The KEM spelling is shown; the signature programs are the same with `Sig`, `Signature` and `OQS_SIG`.',
  '',
  table('Rust, crate `oqs` 0.11.0 (and `oqs-sys` for the `ffi-` ways)', ways(RUST_WAYS), 'rust', 'use', SET_NAMES),
  '',
  table('Rust, a set named and not used (`beside` runs the set below it)', ways(RUST_NEGATIVES), 'rust', 'negative', NEGATIVE_SETS),
  '',
  table('Python, liboqs-python 0.16.0.2', ways(PY_WAYS), 'python', 'use', SET_NAMES),
  '',
  table('Python, a set named and not used (`beside` runs the set below it)', ways(PY_NEGATIVES), 'python', 'negative', NEGATIVE_SETS),
  '',
].join('\n'));

const count = (lang, kind) => cases.filter((entry) => entry.lang === lang && entry.kind === kind).length;
console.log(`rust: ${count('rust', 'use')} programs that use a set, ${count('rust', 'negative')} that do not; python: ${count('python', 'use')} and ${count('python', 'negative')}`);
