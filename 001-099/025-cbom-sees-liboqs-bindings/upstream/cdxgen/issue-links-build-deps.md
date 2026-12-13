<!-- Posted 11/12/2026 at 18:21 UTC as https://github.com/cdxgen/cdxgen/issues/5048. cdxgen issue. Title: Rust: `links` of build-only crates become native-library components (pkg:generic/clang, pkg:generic/prettyplease02). "AI use" section already in the post. Copied from GitHub on 12/12/2026, 00:37 UTC. -->

On a crate that depends on `oqs-sys` 0.11.0, `cbom -t rust --spec-version 1.7` (13.9.0 image and master cdb9f7a) lists three `pkg:generic` native libraries in `components`, each with `cdx:cargo:linkage` dynamic and `isExternal: true`:

| Component | From | Linked into a program? |
| --- | --- | --- |
| `pkg:generic/oqs@0.13.0` | `links = "oqs"` of `oqs-sys` | yes: static in four builds, `liboqs.so.7` in one |
| `pkg:generic/clang` | `links = "clang"` of `clang-sys` 1.9.1 | no |
| `pkg:generic/prettyplease02` | `links = "prettyplease02"` of `prettyplease` | no |

`clang-sys` and `prettyplease` are there only for `bindgen`, a build dependency of `oqs-sys`. cdxgen itself moves both crates to `formulation` with `cdx:cargo:hostOnly` true, as `docs/PROJECT_TYPES.md` says build dependencies should be. Only their `links` names stayed in `components`, which describes the delivered assembly. `prettyplease` links no library at all: it uses `links` to pass its version to dependent build scripts (`cargo:VERSION`).

We built the crate's 104 programs in five builds (520 binaries) and read them with `readelf -d`: none needs libclang or anything named prettyplease.

`buildCargoNativeLibraryComponents` (`lib/ecosystems/parsers-rust.js`) skips a crate that no build reaches, but not one that only the build host reaches.

Suggested: skip `links` of crates whose rolled-up kind is host-only (or put their native library in `formulation` beside the crate), and do not treat `links` as a native library when the crate's build script emits no `rustc-link-lib`.

The crate:

```toml
[dependencies]
oqs = "0.11.0"
oqs-sys = { version = "0.11.0", default-features = false }
```

### AI use

`ai-copilot`. The builds, scans and this text were made with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
