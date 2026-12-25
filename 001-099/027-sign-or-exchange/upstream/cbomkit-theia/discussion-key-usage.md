<!-- Posted 7 Dec 2026 as CBOMkit-theia issue 266 (https://github.com/cbomkit/cbomkit-theia/issues/266); the repository has no Discussions. -->

**Title:** Could certificate entries carry keyUsage (and the curve of NIST EC keys)?

Running `cbomkit-theia dir` (edge, `bf314b9`) on a folder with a P-256 CA certificate (`keyCertSign`), a P-256 server certificate (`digitalSignature`, `serverAuth`), a P-256 certificate with `keyAgreement` only, and an X25519 certificate with `keyAgreement`:

- the certificate entries have no `certificateExtensions`, so the key usage is not in the CBOM;
- the P-256 keys are `ECDSA` with no curve, as already raised in issue 265;
- the X25519 key is named `1.3.101.110`, which is the only sign of key agreement.

My use case: telling signing keys apart from key-exchange keys, because hybrid key exchange covers only the second. For certificates, key usage is what says it. Is that in scope for the certificate plugin, or is it left to another tool on purpose?

### AI use

The cases and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
