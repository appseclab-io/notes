# The cases

Written by `generate.mjs`. The names of the files say nothing of the set: this list does. The KEM spelling is shown; the signature programs are the same with `Sig`, `Signature` and `OQS_SIG`.

## Rust, crate `oqs` 0.11.0 (and `oqs-sys` for the `ffi-` ways)

| Way | What it is | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| enum | `Kem::new(Algorithm::MlKem768)`, the variant written in place, as in the crate docs | r001 | r002 | r003 | r004 | r005 | r006 |
| path | `oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem768)`, no `use` | r007 | r008 | r009 | r010 | r011 | r012 |
| variant | `use oqs::kem::Algorithm::MlKem768;` then `Kem::new(MlKem768)` | r013 | r014 | r015 | r016 | r017 | r018 |
| alias | `use oqs::kem::{Algorithm as Scheme, Kem as Mechanism}`, then `Mechanism::new(Scheme::MlKem768)` | r019 | r020 | r021 | r022 | r023 | r024 |
| const | `const ALGORITHM: Algorithm = Algorithm::MlKem768;` | r025 | r026 | r027 | r028 | r029 | r030 |
| parameter | a function that takes the `Algorithm`, called with `Algorithm::MlKem768` | r031 | r032 | r033 | r034 | r035 | r036 |
| try-from | `Kem::try_from(Algorithm::MlKem768)` | r037 | r038 | r039 | r040 | r041 | r042 |
| field | a struct field set to `Algorithm::MlKem768` | r043 | r044 | r045 | r046 | r047 | r048 |
| string | the name `"ML-KEM-768"`, turned into the variant by a `match` that lists the three sets | r049 | r050 | r051 | r052 | r053 | r054 |
| env-same | the name from an environment variable whose default in the code is the set it runs (the run does not set it) | r055 | r056 | r057 | r058 | r059 | r060 |
| env-other | the same, with another set as the default in the code; the run sets the variable to the set | r061 | r062 | r063 | r064 | r065 | r066 |
| search | the variant found in a list of the three by the name liboqs gives it | r067 | r068 | r069 | r070 | r071 | r072 |
| ffi-name | `oqs_sys`: `OQS_KEM_new(c"ML-KEM-768".as_ptr())` | r073 | r074 | r075 | r076 | r077 | r078 |
| ffi-const | `oqs_sys`: `OQS_KEM_new(OQS_KEM_alg_ml_kem_768.as_ptr().cast())`, liboqs's own constant | r079 | r080 | r081 | r082 | r083 | r084 |
| ffi-env | `oqs_sys`: `OQS_KEM_new` with a name from an environment variable whose default is the set it runs | r085 | r086 | r087 | r088 | r089 | r090 |
| ffi-function | `oqs_sys`: the set's own functions, `OQS_KEM_ml_kem_768_keypair` and the rest; no name string at all | r091 | r092 | r093 | r094 | r095 | r096 |

## Rust, a set named and not used (`beside` runs the set below it)

| Way | What it is | ML-KEM-768 | ML-DSA-65 |
| --- | --- | --- | --- |
| comment | the call in a comment | r097 | r098 |
| string | the name in a string that is printed | r099 | r100 |
| enabled | asks liboqs whether the set is enabled (`Algorithm::MlKem768.is_enabled()`), and makes nothing | r101 | r102 |
| beside | names the set in a constant and runs the set below it (ML-KEM-512, ML-DSA-44) | r103 | r104 |

## Python, liboqs-python 0.16.0.2

| Way | What it is | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| literal | `oqs.KeyEncapsulation("ML-KEM-768")`, in a `with` | p001 | p002 | p003 | p004 | p005 | p006 |
| from-import | `from oqs import KeyEncapsulation`, then `KeyEncapsulation("ML-KEM-768")` | p007 | p008 | p009 | p010 | p011 | p012 |
| alias | `from oqs import KeyEncapsulation as Mechanism` | p013 | p014 | p015 | p016 | p017 | p018 |
| constant | `ALGORITHM = "ML-KEM-768"` | p019 | p020 | p021 | p022 | p023 | p024 |
| parameter | a function that takes the name, called with `"ML-KEM-768"` | p025 | p026 | p027 | p028 | p029 | p030 |
| env-same | an environment variable whose default in the code is the set it runs (the run does not set it) | p031 | p032 | p033 | p034 | p035 | p036 |
| env-other | the same, with another set as the default; the run sets the variable to the set | p037 | p038 | p039 | p040 | p041 | p042 |
| parts | `"ML-KEM-" + str(768)` | p043 | p044 | p045 | p046 | p047 | p048 |
| dict | a settings dictionary, `SETTINGS["kem"]` | p049 | p050 | p051 | p052 | p053 | p054 |
| search | the enabled mechanism whose name starts with the family and ends with the level | p055 | p056 | p057 | p058 | p059 | p060 |
| no-with | the object made without `with` and freed by hand | p061 | p062 | p063 | p064 | p065 | p066 |

## Python, a set named and not used (`beside` runs the set below it)

| Way | What it is | ML-KEM-768 | ML-DSA-65 |
| --- | --- | --- | --- |
| comment | the call in a comment | p067 | p068 |
| string | the name in a string that is printed | p069 | p070 |
| enabled | asks liboqs whether the set is enabled (`oqs.is_kem_enabled("ML-KEM-768")`), and makes nothing | p071 | p072 |
| beside | names the set in a constant and runs the set below it | p073 | p074 |
