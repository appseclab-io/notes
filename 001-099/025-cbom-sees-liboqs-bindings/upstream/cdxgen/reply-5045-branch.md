<!-- Posted 12/12/2026 at 14:57 UTC as https://github.com/cdxgen/cdxgen/issues/5045#issuecomment-7653712786. The retest it reports ran on 12/12/2026 at 14:28 UTC (network off, the crate of cases/rust) on the tree committed as da9173a6d, the first of the branch's two commits, with 5b46a1830's node_modules. The second commit, 992df6625 (the leading // of UNC paths), came after the run. Copied from GitHub on 12/12/2026, 15:05 UTC. -->

Branch with a fix: https://github.com/arrudacelso/cdxgen/tree/fix/cargo-depinfo-duplicate-files (two commits on master 5b46a1830).

The cause was not quite what I suggested above. The two dep-info files don't list the same path twice. The library's file records `clang-sys-1.9.1/src/../build/macros.rs` (pulled in through `include!`), and the build script's records `clang-sys-1.9.1/build/macros.rs`. `collectCargoDepInfoFiles` already unions them in a set, but as two different strings, and both survive until postgen makes the paths relative (`path.relative` collapses the `..`). At that point they become identical file components.

`parseMakeDFile` now runs each path through `posix.normalize` before recording it (keeping the leading `//` of a UNC path), which covers any crate that includes files with `..`. A test with two dep-info files shaped like clang-sys's is in `parsers-misc.poku.js`.

Retest on the same crate: `cbom -t rust --spec-version 1.7` exits 0, and clang-sys lists `lib.rs support.rs link.rs macros.rs common.rs dynamic.rs build.rs static.rs`, each once.

Written with Claude Code and reviewed by me.
