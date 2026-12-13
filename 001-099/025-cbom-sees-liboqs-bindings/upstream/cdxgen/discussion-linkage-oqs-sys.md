<!-- Posted 11/12/2026 at 18:42 UTC as https://github.com/cdxgen/cdxgen/discussions/5049. cdxgen discussion, category Q&A. Title: Rust native libraries: linkage "dynamic" for a -sys crate that builds its own copy without a feature. "AI use" section already in the post. Replace <link after publication> when the lab is published. GitHub does not show the marker: until then the page reads "The lab, with the six builds and the CBOMs: ." Copied from GitHub on 12/12/2026, 00:37 UTC. -->

`cdx:cargo:linkage` is `static` only when the resolver turned on a feature in `CARGO_STATIC_LINK_FEATURES` (`bundled`, `static`, `static-link`, `static-linking`, `vendored`) or the crate depends on a `*-src` crate (`buildCargoNativeLibraryComponents`, `lib/ecosystems/parsers-rust.js`, master cdb9f7a). Some `-sys` crates decide in their build script instead.

`oqs-sys` 0.11.0+liboqs-0.13.0 (liboqs-rust) asks pkg-config for a liboqs in `>=0.13.0, <0.14.0`. If it finds one, it links it; if not, it builds its bundled liboqs 0.13.0 and links it statically, with no feature. So one `Cargo.lock` gives either kind of program, depending on the build machine.

The crate:

```toml
[dependencies]
oqs = "0.11.0"
oqs-sys = { version = "0.11.0", default-features = false }
```

`cbom -t rust` (13.9.0 image and master cdb9f7a, `--spec-version 1.7`, network off) writes:

```
pkg:generic/oqs@0.13.0   isExternal: true
  cdx:cargo:linkage      dynamic
  cdx:cargo:providedBy   pkg:cargo/oqs-sys@0.11.0+liboqs-0.13.0
```

With `oqs = { version = "0.11.0", features = ["vendored"] }` it writes `static`, `linkageEvidence` vendored, as documented.

We built that crate six ways (cdxgen 13.9.0 arm64 image, Rust 1.97.1) and read each program with `nm` and `readelf`:

| Build | pkg-config finds | Program | SBOM of the source |
| --- | --- | --- | --- |
| default | none | liboqs 0.13.0 inside (`OQS_version` defined) | dynamic |
| default | liboqs 0.13.0 | needs `liboqs.so.7` | dynamic |
| `--features oqs/vendored` | none | inside | dynamic |
| `--features oqs/vendored` | 0.13.0 | inside | dynamic |
| default | liboqs 0.16.0 (out of range) | inside | dynamic |
| default, `LIBOQS_NO_VENDOR=1` | liboqs 0.16.0 | build script panics, no program | |

The SBOM column is the scan of the manifest above; written into `Cargo.toml`, the feature gives `static` (scanned, not built). So in four of the five builds that give a program the SBOM says dynamic and external for a program that carries liboqs; in the first and the last no feature is on at all, so no manifest could say it. CARGO-SEC-002 ("Native C library is vendored into the Rust artifact") cannot fire there: its condition is `cdx:cargo:linkage = 'static'` (`data/rules/cargo-rust.yaml`); we did not run the audit. `-t binary` on one program of each build lists `libc`, `libgcc_s`, `ld-linux` and `libcrypto`, and nothing for liboqs.

Questions:

1. Is `dynamic` meant as "dynamic unless a feature says otherwise"? If so, would cdxgen take a value such as `unknown` (or no `linkage`) for a crate whose build script can go either way, rather than `dynamic` plus `isExternal`?
2. With `--deep`, `cargo check` has already run the build script. Its output, in `target/.../build/oqs-sys-*/output`, says which one happened on that machine: in our builds it was `cargo:rustc-link-lib=static=oqs` for the copy and `cargo:rustc-link-lib=oqs` for the system's. Is reading it in scope, or does cdxgen keep the SBOM of the source independent of the build host on purpose?

The lab, with the six builds and the CBOMs: <link after publication>.

Credits: liboqs-rust is by Thom Wiggers and the Open Quantum Safe project; the linkage properties and the cargo audit rules are cdxgen's.

### AI use

`ai-copilot`. The builds, scans and this text were made with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
