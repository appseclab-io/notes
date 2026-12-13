<!-- Posted 11/12/2026 at 22:15 UTC as https://github.com/cdxgen/cdxgen/issues/5048#issuecomment-7636667692, answering the maintainer's request for a branch (19:07 UTC). The reply says the known gaps are in the commit message; the message of b07832639 names none (they are only in the PR text, which was not opened). Copied from GitHub on 12/12/2026, 00:37 UTC. -->

Here's the branch: https://github.com/arrudacelso/cdxgen/tree/fix/cargo-links-host-only (commit b07832639). I couldn't open a PR: GitHub says my account lacks permission to create one on this repo.

It skips the `links` of build dependencies and proc-macros. With it, a CBOM of an `oqs` 0.11.0 crate lists only `pkg:generic/oqs@0.13.0`, with no `clang` component. Details and the known gaps are in the commit message. Written with Claude Code; I reviewed it before pushing.
