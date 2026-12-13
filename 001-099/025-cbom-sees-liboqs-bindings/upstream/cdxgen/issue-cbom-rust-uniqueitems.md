<!-- Posted 11/12/2026 at 18:01 UTC as https://github.com/cdxgen/cdxgen/issues/5045. cdxgen issue. Title: cbom -t rust exits 1: clang-sys's file list in formulation has duplicate items. "AI use" section already in the post. Copied from GitHub on 12/12/2026, 00:37 UTC. -->

`cbom -t rust --spec-version 1.7` on a crate that depends on `oqs-sys` 0.11.0 writes the CBOM and exits 1, in the 13.9.0 image and on master cdb9f7a:

```
/formulation/0/components/7/components: must NOT have duplicate items
```

Component 7 is `pkg:cargo/clang-sys@1.9.1` (pulled in by `bindgen`, a build dependency of `oqs-sys`). Its file components are:

```
lib.rs support.rs link.rs macros.rs common.rs dynamic.rs build.rs macros.rs common.rs dynamic.rs static.rs
```

`build/macros.rs`, `build/common.rs` and `build/dynamic.rs` appear twice. Both the library (`src/link.rs` `include!`s them) and `build.rs` (`#[path]`) compile them, so both dep-info files list them. Each file component has the name and an `internal:SrcFile` property with the path, and no bom-ref, so the two entries for each file are byte-identical and fail `uniqueItems`. `docs/PROJECT_TYPES.md` says a package with several dep-info files "has them unioned".

The crate:

```toml
[dependencies]
oqs = "0.11.0"
oqs-sys = { version = "0.11.0", default-features = false }
```

(network off, crates from a local `CARGO_HOME`, `LIBCLANG_PATH` set so the build script of `oqs-sys` runs). All four `cbom -t rust` scans failed the same way: this crate and the same with `features = ["vendored"]`, each on 13.9.0 and master.

Suggested: deduplicate the files of a package by `internal:SrcFile` when uniting its dep-info files.

### AI use

`ai-copilot`. The scans and this text were made with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
