# Lab 025: does the CBOM see liboqs through its bindings?

Note: [025 162 programs on liboqs, none with its set in a CBOM](https://www.appseclab.io/blog/025-cbom-sees-liboqs-bindings/). The programs and scripts still say 031, the lab's working name before publication; changing it would change the case files whose hash `results.txt` records.

[liboqs](https://github.com/open-quantum-safe/liboqs) is a C library, and most code that uses it is not C. Rust code reaches it through the `oqs` crate of [liboqs-rust](https://github.com/open-quantum-safe/liboqs-rust); Python code through [liboqs-python](https://github.com/open-quantum-safe/liboqs-python). The program names the set in the binding's words, `Algorithm::MlKem768` or `"ML-KEM-768"`, and liboqs does the work. A CBOM scanner reads the program.

This lab asks two things:

1. **When Rust or Python code uses ML-KEM or ML-DSA through these bindings, does the CBOM say which set?** The six sets are ML-KEM-512, ML-KEM-768 and ML-KEM-1024 ([FIPS 203](https://doi.org/10.6028/NIST.FIPS.203), categories 1, 3 and 5) and ML-DSA-44, ML-DSA-65 and ML-DSA-87 ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), categories 2, 3 and 5).
2. **Does the SBOM say which liboqs ended up in the program?** One `Cargo.lock` can give a program that carries its own copy of liboqs 0.13.0 or a program that loads the system's liboqs, depending on the machine that builds it; liboqs-python loads the first liboqs it finds.

## What is in the folder

| File | What it is |
| --- | --- |
| `facts.mjs` | The six sets: sizes, category and object identifier. Copied from the lab-standards base (commit `00b2a77`), which cites FIPS 203 Table 3 and section 8, FIPS 204 Table 2 and section 4, and the NIST Computer Security Objects Register |
| `generate.mjs`, `cases.md`, `manifest.json` | Write the cases and list them. File names are neutral (`r001.rs`, `p001.py`): `cases.md` says the set and the way of each one |
| `cases/rust/` | One crate on `oqs` 0.11.0, one `Cargo.lock`, **104 programs**: 16 ways × 6 sets, and 8 that name a set and do not use it |
| `cases/python/` | **74 programs** for liboqs-python 0.16.0.2: 11 ways × 6 sets, and 8 that name a set and do not use it |
| `controls/` | Two programs that are only scanned, never built: RSA-2048 and SHA-256 through crates and a module the scanners know (`rsa` and `sha2`; pyca `cryptography`). They tell "the scanner does not read this language" from "the scanner does not know liboqs", except for cdxgen and Python (section 1) |
| `build-liboqs.sh` | Builds the system liboqs to test against: 0.13.0 (the copy inside `oqs-sys`), 0.13.0 with only ML-KEM-768 and ML-DSA-65, and 0.16.0 with only those two |
| `build.sh`, `link-facts.sh` | Build the Rust programs six ways (A to F, below) and record what each program links and whether liboqs is inside it |
| `run-cases.sh`, `run-cases.mjs` | Run every case in ten variants and save what it printed |
| `checks.mjs`, `oracle.mjs` | What each build and each run must do, and the check of every one |
| `mutants.sh`, `mutants.mjs` | Check the oracle: twelve mistakes planted on purpose must fail it |
| `scan.sh` | Scans with cdxgen 13.9.0, cdxgen master `cdb9f7a` and CBOMkit-theia |
| `sonar-scan.sh` | Scans the Python cases and the Python control with SonarQube and sonar-cryptography; its CBOM is `cboms/python-sonar.json`, and what the scanner says of itself (server, profile, files analysed) is `cboms/python-sonar.txt` |
| `cbom.mjs`, `read-matrix.mjs` | Read the CBOMs against the cases and the builds, and print every table |
| `run.sh`, `results.txt` | Every step, and our run |
| `verdicts.csv` | One line per case, with the verdict of each scan |
| `cboms/` | The 24 CBOMs, and `python-sonar.txt` |
| `upstream/cdxgen/` | The four texts as posted to cdxgen on 11 December 2026 (issues 5044, 5045 and 5048, discussion 5049) and our replies: two on 11 December, on 5045 and 5048, and five on 12 December, two each on 5044 and 5049 and one on 5045. The first line of each says where and when. In the discussion and the replies it also says what we checked afterwards |

No key is in the folder: the programs make their keys in memory and print only sizes.

## How a case is judged

1. **It runs.** Every program prints one line of JSON: the name of the set and the category liboqs claims for it (in the 72 programs on the `oqs` API the name is `Algorithm::name()`, an identifier the crate took from liboqs's header when it was built; the six `ffi-function` programs print neither: they call the set's own functions and never ask liboqs for a name), the sizes of what it made, whether the two sides of the exchange agree (or the signature verifies and a changed one does not), and which liboqs did the work: its version, and the file the process loaded or "inside the program". The oracle (`checks.mjs`) names the set by the size of the public key (each set has its own), checks every other size against `facts.mjs` and the name and category against the set, and, in P1 and P4, that liboqs-python gives no warning. A negative must make nothing, or, for `beside`, the set below the one it names.

   The Rust programs are built six ways from the same `Cargo.lock`. The build script of `oqs-sys` 0.11.0+liboqs-0.13.0 asks pkg-config for a liboqs from 0.13.0 up to, not including, 0.14.0 (`range_version` in its `build.rs`). If there is one, it links it; if not, it builds its own copy of liboqs 0.13.0 and links it statically. The feature `vendored` makes it always build the copy; `LIBOQS_NO_VENDOR=1` makes it panic instead.

   | Build | Features | liboqs pkg-config finds | The build script | The programs |
   | --- | --- | --- | --- | --- |
   | A | default | none | builds the copy, links it static | carry liboqs 0.13.0 (r001: 1,598,392 bytes) |
   | B | default | 0.13.0 | links the system's | need `liboqs.so.7` (r001: 539,144 bytes) |
   | C | `oqs/vendored` | none | builds the copy, static | carry liboqs 0.13.0 |
   | D | `oqs/vendored` | 0.13.0 | builds the copy, static | carry liboqs 0.13.0 |
   | E | default | 0.16.0 | builds the copy, static: 0.16.0 is out of range | carry liboqs 0.13.0 |
   | F | default, `LIBOQS_NO_VENDOR=1` | 0.16.0 | panics: "a suitable system liboqs could not be found" | none |

   Whether liboqs is inside a program is read from the program itself: every program calls `OQS_version`, so it either defines that symbol (`nm`) or takes it from a `liboqs.so` it needs (`readelf`). All 104 programs of A, C, D and E define it; all 104 of B need `liboqs.so.7`.

   | Variant | Programs | liboqs at run time | What they did |
   | --- | --- | --- | --- |
   | A, C, D, E | 104 Rust each | the copy inside the program | all as the oracle expects |
   | B | 104 Rust, build B | the system's 0.13.0 | all as expected |
   | B-min | 104 Rust, build B | a system 0.13.0 with only ML-KEM-768 and ML-DSA-65: same version, same file name | 32 run; 66 fail, each the way the binding fails for a set that is not there (`AlgorithmDisabled` 50, `OQS_KEM_new` or `OQS_SIG_new` returns NULL 12, `symbol lookup error` for the set's own function 4) |
   | P1 | 74 Python | `OQS_INSTALL_PATH` at liboqs 0.16.0 | all as expected |
   | P2 | 74 Python | the same, and liboqs 0.13.0 in the system | `import oqs` fails in all 74: liboqs-python loads the system's 0.13.0 first, warns that its version differs, and stops on a symbol 0.13.0 does not have (`OQS_SIG_supports_ctx_str`) |
   | P3 | 1 Python | none anywhere | liboqs-python tries to clone liboqs from GitHub to build it (the network is off) |
   | P4 | 74 Python | `OQS_INSTALL_PATH` at the full 0.16.0, and a 0.16.0 with two sets in the system | the system's wins, with no warning: 22 run, 42 fail with `MechanismNotEnabledError`, the 4 that search the enabled list find nothing |

   **All 104 × 6 Rust runs, 74 × 3 Python runs and the one install attempt do what the oracle expects** (`work/oracle.txt`, in `results.txt`).
2. **The oracle is checked.** `mutants.sh` and `mutants.mjs` plant twelve mistakes, and the oracle must catch each: a Rust program rebuilt to run ML-KEM-512 where it should run 768 (M1), and a negative rebuilt to run the set it names (M5); an environment variable left unset, so the program runs its default (M2); a signature size off by one byte (M3); a key exchange whose sides disagree (M4); a build of A judged as B (M6); the B-min runs judged as B (M7, which must flag exactly the 66 cases whose set is gone); a Python program changed to run ML-KEM-1024 (M8); a negative replaced by a program that makes a key (M9); liboqs-python pointed at 0.13.0 (M10); a program that prints no name for its set (M11); and, in P4, liboqs-python warning that its liboqs has another version (M12). Each counts only when the oracle gives the problem it plants: a program that did not build or did not run fails the oracle too, and that is not a catch. **All twelve are caught** (`work/mutants.txt`, in `results.txt`).
3. **It is scanned and read.** The entries of a program are the cryptographic entries whose location is its file. A name a scanner copied from our file names never counts, and our names say nothing.

| Verdict | What it means |
| --- | --- |
| right | An algorithm entry names the set the program runs, and no other |
| more | It names that set, and another |
| wrong | It names another set |
| family | ML-KEM or ML-DSA (or Kyber, Dilithium), no set |
| material only | Key or secret entries, no algorithm |
| none | No entry |

## Run it

```bash
TOOLS=/path/to/031/tools TOOLS028=/path/to/028/tools CDXGEN=/path/to/cdxgen-checkout sh run.sh > results.txt 2>&1
SONAR_HOST_URL=https://sonar.example.com ./sonar-scan.sh
```

It needs Docker with `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64` (`sha256:bb9084e7…`: AlmaLinux 10.3 on arm64, with Rust 1.97.1, Python 3.12.16, Node.js 26.12.1, clang 21, pkgconf 2.1.0 and OpenSSL 3.5.9's libraries; `run.sh` prints these versions first), the CBOMkit-theia image named in `scan.sh`, `jq`, and, for the Sonar step, Maven with `sonar-maven-plugin` 5.9.0.7382 in the local repository. Every build, run and scan runs in a container with the network off, except the Sonar scan (`sonar-scan.sh`), which runs Maven on the host and sends the Python cases and the control to the SonarQube server at `SONAR_HOST_URL`. What they need was fetched once, on 9 December 2026:

- **36 crates from crates.io** (20,134,612 bytes): the 35 of `cases/rust/Cargo.lock` for Linux on arm64 (`cargo fetch --locked --target aarch64-unknown-linux-gnu`), and `windows-link` 0.2.1 (6,133 bytes), which `cargo metadata` needs and the first fetch left out. They are `TOOLS/cargo-home`; every container works on a copy.
- **Four wheels from pypi.org** (5,177,788 bytes), checked against PyPI's SHA-256: liboqs-python 0.16.0.2, and pyca `cryptography` 51.0.1 with `cffi` 2.1.1 and `pycparser` 3.12. They are `TOOLS/wheels`, used only by the `pip install` that cdxgen runs while it scans.
- From an earlier lab's tools folder (`TOOLS028`), not fetched again: liboqs 0.16.0 built as a shared library and its source at tag 0.16.0, liboqs-python 0.16.0.2 (what the Python cases run on), and CMake 4.5.1 and Ninja 1.13.2.

`CDXGEN` is a checkout of cdxgen at `cdb9f7a` with its `node_modules`; its Rust plugin is rusi 4.4.0, the same version as in the 13.9.0 image. `build-liboqs.sh` keeps an install that is already there: delete its folder in `TOOLS` to build it again.

We ran `run.sh` twice: the two `results.txt` are the same but for the date line (see "Two runs" below).

## Reading the output

All numbers are in `results.txt`.

### 1. No scan gives any of the 162 programs an entry for ML-KEM or ML-DSA

| Scan | Rust, 96 programs | Python, 66 programs |
| --- | --- | --- |
| cdxgen 13.9.0, `--include-crypto` on `cases/` | material only 6, none 90 | none 66 |
| cdxgen master, the same | material only 6, none 90 | none 66 |
| cdxgen 13.9.0, `cbom -t rust` and `cbom -t python` | material only 6, none 90 | none 66 |
| cdxgen master, the same | material only 6, none 90 | none 66 |
| CBOMkit-theia `dir` on `cases/` | none 96 | none 66 |
| sonar-cryptography 1.7.0 | not scanned: no Rust | none 66 |

The 16 negatives (a set in a comment, in a printed string, asked about with `is_enabled`, or named beside another set that runs) get no entry from any scan.

**The six "material only" programs are the six `ffi-function` programs** (r091 to r096), which call the set's own functions of `oqs-sys`, such as `OQS_KEM_ml_kem_512_keypair`. cdxgen's entries for Rust come from rusi, the Rust Source Inspector plugin that cdxgen runs when it can run `cargo metadata`. It lists three key entries, `public_key`, `secret_key` and `shared_secret` (type `related-crypto-material`, no algorithm), on the lines that declare the zeroed buffers handed to liboqs, `let mut public_key = vec![0u8; …]`: lines 7 and 8 of those programs and line 10 of the three ML-KEM ones, and lines 87, 88, 90, 111 and 112 of `rust/src/lib.rs`, the helpers that the `ffi-name`, `ffi-const` and `ffi-env` programs call. The 72 programs that use the `oqs` API have variables named `public_key` and `secret_key` too, bound together in `let (public_key, secret_key) = kem.keypair()?`, and get nothing; the 18 `ffi-name`, `ffi-const` and `ffi-env` programs have none of their own (their buffers are the ones in `lib.rs`). So the entries follow the form of the `let`, not liboqs: rusi gives an entry to a `let` that binds one name containing "key" or "secret", and skips a pair (`visit_stmt` and `looks_like_secret_name` in rusi-core, read at tag `v4.4.0` of cdxgen-plugins-bin). No entry names an algorithm.

This is about cryptographic entries. cdxgen's Rust output does carry the set names, as imports, in the property `cdx:rusi:importPath`: the component `oqs` lists `oqs::kem::Algorithm::MlKem768` and the like (from the six `variant` programs, which `use` the variant), the component `oqs-sys` lists `oqs_sys::kem::OQS_KEM_alg_ml_kem_768`, `oqs_sys::kem::OQS_KEM_ml_kem_768_keypair` and the like (from the `ffi-const` and `ffi-function` programs), and our crate lists both; all six sets are there. They are lists for the whole crate, with no file beside a name: they say the crate imports six sets, not which program runs which. For Python, the component `oqs` lists where `oqs.KeyEncapsulation` and `oqs.Signature` are called, file and line, without the argument.

**The controls show what each scanner reads** (`controls/`, never built, scanned with the same commands):

| Control | cdxgen 13.9.0 and master, `cbom` | sonar-cryptography 1.7.0 |
| --- | --- | --- |
| Rust: `rsa::RsaPrivateKey::new(…, 2048)` and `sha2::Sha256` | `RSA` (no key size) and `private_key`, on line 5; nothing for SHA-256 | not scanned |
| Python: `rsa.generate_private_key(…, key_size=2048)` of pyca `cryptography`, and `hashlib.sha256` | nothing | `RSA-2048`, with `parameterSetIdentifier` 2048, and a private key, on line 6; nothing for SHA-256 |

The Rust control declares no dependencies, so the `cargo check` that cdxgen runs on it fails (`unresolved import sha2`); rusi reads the source anyway.

So cdxgen reads Rust through rusi and knows the `rsa` crate, and has nothing for `oqs`: rusi's list of crypto crates is fixed, and `oqs` is not in it. For Python, cdxgen wrote no cryptographic entry, not even for the control. It has a path for Python: the flows atom tags as crypto, matched by text against its list of algorithm names (`collectReachableFrames` in `lib/evinser/evinser.js`, `findCryptoAlgos` in `lib/inventory/cbomutils.js`; cdxgen issue [4921](https://github.com/cdxgen/cdxgen/issues/4921) describes it). The step ran ("Creating reachables slice") and gave nothing for pyca `cryptography` either, so for cdxgen and Python the control does not tell "this path did not work on this code" from "cdxgen does not know liboqs". sonar-cryptography reads Python and knows pyca `cryptography`, and has nothing for liboqs-python. Its plugin has no Rust: the jar's manifest says `Plugin-RequiredForLanguages: java,jsp,py,ipynb,go,cs`. CBOMkit-theia's four plugins read certificates, secrets, OpenSSL configuration and problematic CAs: no code.

### 2. No SBOM says which liboqs is in the program

**The SBOM of the source.** Every cdxgen scan of the Rust code lists `pkg:cargo/oqs@0.11.0` and `pkg:cargo/oqs-sys@0.11.0%2Bliboqs-0.13.0`: the crate's version carries the liboqs it bundles. `cbom -t rust` adds the native library from the crate's `links = "oqs"`:

| | cdxgen 13.9.0 and master, `cbom -t rust` |
| --- | --- |
| `cases/rust` as it is | `pkg:generic/oqs@0.13.0`, `cdx:cargo:linkage` dynamic, `isExternal` |
| the same with `features = ["vendored"]` written in `Cargo.toml` | `pkg:generic/oqs@0.13.0`, linkage static (`linkageEvidence` vendored) |

Beside the six builds of that one `Cargo.lock`:

| Build | Measured | "dynamic" in the SBOM of the source | The SBOM of the program (`-t binary`, r001) |
| --- | --- | --- | --- |
| A | static, 0.13.0 inside | wrong | no liboqs |
| B | dynamic, the system's 0.13.0 | right | `pkg:file/liboqs.so.7`, no version |
| C | static, 0.13.0 inside | wrong (static, right, with the feature written in `Cargo.toml`) | no liboqs |
| D | static, 0.13.0 inside | wrong (the same) | no liboqs |
| E | static, 0.13.0 inside, though the system has 0.16.0 | wrong | no liboqs |
| F | no program | | |

cdxgen calls the linkage static only when the crate has a feature named `bundled`, `static`, `static-link`, `static-linking` or `vendored` turned on, or a `*-src` crate among its dependencies (`CARGO_STATIC_LINK_FEATURES` in `lib/ecosystems/parsers-rust.js`). `oqs-sys` builds its own copy with no feature at all when the build machine has no liboqs 0.13.x, so with default features the SBOM says dynamic and external for programs that carry liboqs inside. The SBOM of the program lists the shared libraries it needs (`libc`, `libgcc_s`, `ld-linux`, and, for the static builds, `libcrypto`, which the build script of `oqs-sys` also links); a static liboqs is not one of them, so nothing in it says liboqs.

**Same version, other content.** B-min ran build B against a liboqs with the same version, 0.13.0, and the same file name, built with only two sets: 66 of the 104 programs failed. Neither SBOM can tell those two libraries apart: one names `oqs@0.13.0` from the crate, the other `liboqs.so.7` from the program.

**Python.** `cbom -t python` (13.9.0 and master) lists two components:

- `pkg:pypi/liboqs-python@0.16.0.2`, from `requirements.txt`, with scope **optional**;
- `pkg:pypi/oqs@latest`, scope **required**, from the imports of `oqs` in 70 of the 74 programs (58 `import oqs`, 12 `from oqs import …`) and in `report.py` (p067 to p070, negatives that write a set only in a comment or a string, import only `report`). `oqs` is the module liboqs-python installs, not a package name: cdxgen's map from module to package (`data/pypi-pkg-aliases.json`) has no `oqs`, so `getPyModules` took the module's name for the package's, with no version (identity evidence "Module oqs", `source-code-analysis`, confidence 0). On pypi.org, `oqs` is another project, "OQS (Open Quick Script)", 0.10.2 (read from `https://pypi.org/pypi/oqs/json` on 9 December 2026).

`--include-crypto` without `cbom` lists only liboqs-python, with no scope. None of these say which liboqs the code will load, which, as P1, P2 and P4 show, depends on the machine: the full 0.16.0, an `import` that fails, or a 0.16.0 with two sets.

### 3. Other things the scans showed

- **`cbom -t rust` exits 1, in 13.9.0 and master.** The CBOM is written but fails the CycloneDX 1.7 schema: in `formulation`, the source files of `clang-sys` 1.9.1 list `build/common.rs`, `build/dynamic.rs` and `build/macros.rs` twice (the crate's library and its build script both compile them), and `components` must have unique items. `clang-sys` comes in through `bindgen`, which the build script of `oqs-sys` uses.
- **Two native libraries that are not in any program.** `cbom -t rust` also lists `pkg:generic/clang` (from `links = "clang"` of `clang-sys`) and `pkg:generic/prettyplease02` (from `links = "prettyplease02"` of `prettyplease`), both linkage dynamic and `isExternal`. Both are build-time crates, there for `bindgen`; `readelf` shows no program needs either, and the build script of `prettyplease` links nothing: it uses `links` only to hand its version to other crates (`cargo:VERSION`). The two crates themselves are in `formulation`, marked `cdx:cargo:hostOnly`, as cdxgen's documentation says build dependencies should be; only their `links` names stayed in `components`.

We searched cdxgen's tracker by terms on 9 and 11 December 2026 and found no issue about any of these four. On 11 December 2026 we took them to cdxgen:

- **The linkage of `oqs`**, as a question, since the rule reads features as cdxgen documents: [discussion 5049](https://github.com/cdxgen/cdxgen/discussions/5049). It matters beyond the SBOM: the condition of cdxgen's audit rule CARGO-SEC-002, "Native C library is vendored into the Rust artifact", is linkage static (`data/rules/cargo-rust.yaml`), so it cannot fire for builds A and E, which carry liboqs, nor for C and D unless the feature is written in `Cargo.toml`. We did not run the audit.
- **The invented `pkg:pypi/oqs`**: [issue 5044](https://github.com/cdxgen/cdxgen/issues/5044). Taking the module's name is a fallback by design, and a debug message of cdxgen asks for a ticket to add the module to `pypi-pkg-aliases.json`. Here cdxgen installed liboqs-python in its own environment during the scan, and the installed package's `RECORD` lists `oqs/`: the answer was on disk. And `oqs` on PyPI is another project.
- **The schema failure**: [issue 5045](https://github.com/cdxgen/cdxgen/issues/5045). The documentation says those file lists are "unioned".
- **The two `links` components**: [issue 5048](https://github.com/cdxgen/cdxgen/issues/5048). The documentation says build-time crates leave `components`.

rusi has no entry for the liboqs bindings by design: it reads a fixed list of crates; cdxgen-plugins-bin issue [261](https://github.com/cdxgen/cdxgen-plugins-bin/issues/261) asks to extend that list and does not name `oqs`. For sonar-cryptography the request exists: issue [497](https://github.com/cbomkit/sonar-cryptography/issues/497), "Add Python liboqs ML-KEM and ML-DSA detection".

## Two runs

`run.sh` ran twice from the same tools, 13 and 12 minutes. The two `results.txt` are identical except the first line, the date. That covers the versions of the tools, the hash of every case file (so `generate.mjs` wrote the same cases), the six builds, the 847 runs, the twelve mutants and every table above. The Sonar scan is apart from `run.sh`: it ran twice on 9 December in our local time (UTC−3; the CBOM is stamped 2026-12-10T02:58:04Z), before both runs, and its two CBOMs differ only in the serial number, the timestamp and the random identifiers of the private key's entry; the Sonar column of both runs reads the second. Underneath:

- The programs of each build have the same size in both runs (`link.tsv`), and the build script of `oqs-sys` gave cargo the same instructions. Its CMake output has the same lines, in another order and with other progress percentages, since CMake builds in parallel, and other timings.
- Every program printed the same, except the temporary folder that liboqs-python names when it tries to clone liboqs (P3).
- The CBOMs differ in their serial numbers, timestamps, the random identifiers of `formulation`, the random name of cdxgen's Python virtual environment, and the order in which CBOMkit-theia lists its four plugins.

In the four runs before these two, cargo's `target` folder was in the lab's folder, mounted from macOS into the container, and rustc failed now and then with `error[E0463]: can't find crate for oqs` (or `oqs_sys`), a crate cargo had just built: once in build B, which then stopped at 12 programs (the oracle flagged it, and M6 and M7 were reported as survived, because what they leave unmutated, build B and the B-min runs of its programs, no longer passed), and three times in the `cargo check` of a scan, whose CBOM then listed 104, 87 or 48 of the crate's 105 source files, with the same cryptographic entries and components. Since then `build.sh`, `mutants.sh` and `scan.sh` keep `target` inside the container, and the builds copy the programs out. These two runs had no such failure.

After these two runs, `mutants.mjs` and the CBOM reader (`cbom.mjs`) became stricter: a mutant counts only by the problem it plants, and the reader fails on any string of an entry that names a case file it did not map. Run again on the records of the second run, they print the same `mutants.txt`, the same tables and the same `verdicts.csv`.

## Not done yet

- **With the network on, cdxgen asks PyPI** for the version of the modules it turns into packages (`getPyModules` calls `getPyMetadata`). Every cdxgen scan here ran with the network off, so `oqs` stayed at `latest`. What cdxgen writes when it can reach pypi.org, where `oqs` is another project, is not measured.
- Linux on arm64 only, in the cdxgen image. liboqs-rust after 0.11.0 is not tested.
- cdxgen master is `cdb9f7a` of 4 December 2026, the commit lab 024 also used; the grid did not run on later commits. Four retests did, each on the source of master `5b46a1830` with a fix of ours, and our replies rest on them.
  - On 11 December 2026: `cbom -t rust` on the Rust crate, with our fix for issue 5048 and the dependencies of `cdb9f7a` (`cdxgen-plugins-bin` 4.4.0, where `5b46a1830` asks for 4.5.0). It still failed the schema check and listed `pkg:generic/oqs@0.13.0` as its only `pkg:generic` component.
  - On 12 December: one retest per branch we offered, with `5b46a1830`'s `node_modules`. It was installed on macOS, so its plugin binaries could not run in the Linux image.
    - For discussion 5049, `oqs` came out `static`, read from its build script's output. The scan still failed the schema check of issue 5045.
    - For issue 5044, the only Python package was `pkg:pypi/liboqs-python@0.16.0.2`, `required`.
    - For issue 5045, `cbom -t rust` exited 0.
  - Our follow-ups of 12 December on 5044 and 5049 say their results are unchanged on the branches' later commits (`eac748106`, `9b474b365`). No scan of those commits was made.
  - The 5045 reply was posted with the branch at its second commit, `992df6625`. Its retest ran on the first.
  - A clean run of a later master is not done.
- sonar-cryptography reads Python only here: its plugin has no Rust.
- Why cdxgen's Python path found nothing even for pyca `cryptography` is not looked into. Its log warns that atom's memory is below what slicing likes.

## Credits

[liboqs](https://github.com/open-quantum-safe/liboqs) (MIT) and [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) (MIT) are by the Open Quantum Safe project, part of PQCA. [liboqs-rust](https://github.com/open-quantum-safe/liboqs-rust), the crates `oqs` and `oqs-sys`, is by Thom Wiggers and the Open Quantum Safe project (MIT or Apache 2.0). [cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project by Prabhu Subramanian and its contributors (Apache 2.0); its plugin rusi is part of [cdxgen-plugins-bin](https://github.com/cdxgen/cdxgen-plugins-bin), by Team AppThreat (MIT). [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) and [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) are part of CBOMkit, a PQCA project (Apache 2.0). [SonarQube Community Build](https://www.sonarsource.com/open-source-editions/sonarqube-community-edition/) is by SonarSource, under the LGPL 3.0. [CMake](https://cmake.org/) is by Kitware and its contributors (BSD 3-Clause), and [Ninja](https://ninja-build.org/) by its contributors (Apache 2.0); both came as the Python packages of scikit-build. [pyca/cryptography](https://github.com/pyca/cryptography) is by the Python Cryptographic Authority and its contributors (Apache 2.0 or BSD 3-Clause), with [cffi](https://github.com/python-cffi/cffi) by Armin Rigo, Maciej Fijalkowski and contributors (MIT-0) and [pycparser](https://github.com/eliben/pycparser) by Eli Bendersky (BSD 3-Clause). The other 34 crates of `Cargo.lock` keep their own licenses: 29 MIT, Apache 2.0 or a choice of the two; `bindgen` BSD 3-Clause; `libloading` ISC; `aho-corasick` and `memchr` Unlicense or MIT; `unicode-ident` MIT or Apache 2.0, with Unicode 3.0. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. None of them is ours. The cases, the scripts and the tables are.
