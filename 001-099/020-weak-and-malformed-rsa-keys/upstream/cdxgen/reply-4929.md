<!--
Posted by the founder on 1 Dec 2026, at 16:40 UTC:
https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7318007395
The comment on GitHub and the body of this file are the same, character for character.
It answers the maintainer's comment of 12:25 UTC on the issue, where he asks about the harness, the test infrastructure and the
ground source of truth, and whether the founder would collaborate on a specification with an implementation plan.
The founder's two decisions (1 Dec 2026): say yes and start small, with no date; and leave the remark about an AI
model breaking weak algorithms unanswered.
The paragraph on care was added on the founder's word, the same day: he validates a finding before it goes out, so
that it harms no one. What it says of the keys is in the lab's README: every key is made for the run, and none was
looked for in real code or in real certificates.
Every statement about lab 018 comes from its README on the public main of appseclab-io/notes. The one reference
with a number sign, to pull request 4926, is meant. The text is ASCII only.
-->

Thank you, and thanks for the quick fixes on the earlier reports.

There is a harness, and it is public for the notes that are out: https://github.com/appseclab-io/notes, one folder per note. The CBOM labs are 011, 013 and 015 to 018. The fullest example is [018](https://github.com/appseclab-io/notes/tree/main/001-099/018-rsa-written-2048-ways), eight RSA calls written 2,048 ways:

- **The cases are generated.** `generate.mjs` writes every file of a complete grid (8 calls x 16 ways to reach the function x 16 ways to write the name or the options) and a `manifest.json` that says, for each file, what it must do when run and what a CBOM should say of it.
- **The ground truth is the runtime.** `oracle.mjs` runs every case once, with keys made in memory, and checks what it did: the padding, the digest, the key size, the algorithm in a token's header. All 2,156 cases pass it before any scan. I saw `cbomRsaOracle.poku.js` in #4926: it is the same idea.
- **Controls.** Seventeen files that name RSA and do not use it, and 36 cases as TypeScript and esbuild write them.
- **Scans.** The release image, and the head of `master` run inside that image, with the network off and the folder read-only. `verdicts.csv` has one line per case with what each scan says.

For keys and certificates, as in this issue, one library is not enough as ground truth. Each file is read by OpenSSL, LibreSSL, pyca/cryptography and Node.js before the scan, and each key's property is checked on its numbers.

One more thing, because it matters to me: I take care that no finding causes harm to anyone. Nothing is reported or published before a run reproduces it. And the keys and certificates behind this issue were made for the lab: none comes from anyone else's code or certificates.

And yes, I would like to collaborate. I would start small:

1. A short specification of the case format: one entry per file, with what the file does when run, how an oracle proves it, and what the CBOM should say and should not say. Written so that your poku tests and your golden harness can read it.
2. The cases as fixtures, by pull request, starting with the ones behind this issue.

Two questions, so I start in the right place. Would a draft under `docs/`, in a pull request, suit you for the first, or do you prefer a discussion? And which area helps you most first: JavaScript calls, certificates and keys, or Java?
