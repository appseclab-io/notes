<!-- Posted 12/12/2026 at 03:00 UTC as https://github.com/cdxgen/cdxgen/discussions/5049#discussioncomment-20332385, answering Inkesk-Dozing (11/12/2026, 20:31 UTC). Edited on 12/12/2026 at 14:52 UTC: the sentence on the rules said "CARGO-SEC-002 still fires only on `dynamic`." CARGO-SEC-002 needs `static`, as CARGO-SEC-001 does, and the rule on `dynamic` is CARGO-SEC-003. The run behind the oqs paragraph (12/12/2026 02:02 UTC, network off, the crate of cases/rust) used commit c512418dd with 5b46a1830's node_modules. "Before" comes from runs without the branch: the lab's grid on cdb9f7a, and 5b46a1830's source with our fix for 5048. Copied from GitHub on 12/12/2026, 15:05 UTC. -->

Thanks, that split made sense, so I tried it: https://github.com/arrudacelso/cdxgen/tree/feat/cargo-linkage-unknown (commit c512418dd, on master 5b46a1830).

- A vendoring feature or a `-src` dependency still makes it `static`.
- Otherwise, when a build has populated the target directory (`target_directory` from `cargo metadata`), the `cargo:rustc-link-lib=` lines in `*/build/<crate>-<hash>/output` decide it. The request that names the `links` value wins. The file and line go into `cdx:cargo:linkageEvidence`.
- With neither, `cdx:cargo:linkage` is `unknown` and the component is not marked `isExternal`. CARGO-SEC-001 and CARGO-SEC-002 still fire only on `static`, and CARGO-SEC-003 only on `dynamic`.

On the oqs 0.11.0 crate from the original question, after `cargo build`, oqs-sys printed `rustc-link-lib=crypto` and `rustc-link-lib=static=oqs`. The CBOM now has `pkg:generic/oqs@0.13.0` as `static`, with `debug/build/oqs-sys-…/output: rustc-link-lib=static=oqs` as evidence and no `isExternal`. Before, it was `dynamic` and external.

Tests for both paths and the output reader are in `parsers-rust.poku.js`, and the docs are updated. I wrote it with Claude Code and reviewed it before pushing. I can't open PRs on this repo, so the branch is here if it's useful.
