<!-- Posted 7/12/2026 (8/12 UTC) as https://github.com/cdxgen/cdxgen/discussions/5018. cdxgen Q&A discussion. Title: Should parseIssues cover ML-KEM keys that fail the FIPS 203 input check, and small-order X25519/Ed25519 keys? "AI use" section added by edit. -->

On master (`cdb9f7ae7`, the commit we ran), `cdx:crypto:parseIssues` marks EC points that are off the curve (`ec-invalid-point`) and an ML-DSA-65 key one byte short (`invalid-public-key`). As far as I can read `lib/inventory/certificateParse.js`, the issues follow what Go's `parsePublicKey` refuses.

Two kinds of key get no issue, in a `.pub.pem` or in a certificate:

1. **ML-KEM-768 encapsulation keys that fail the check of FIPS 203, section 7.2.** One has a coefficient of 4095, which fails the modulus check. The others are 1,183 and 1,185 bytes, which fail the type check. pyca/cryptography, OpenSSL 4.1, Node.js 26, BouncyCastle 1.87, the JDK 27 and Go 1.27 all refuse them. The CBOM lists them as `ML-KEM-768`, the same as a sound key.
2. **X25519 and Ed25519 keys of small order**, for example u = 0 or the Ed25519 identity point. RFC 7748 and RFC 8032 do not ask a parser to refuse them. Every library we tried refuses to finish an X25519 exchange with one. With the identity as Ed25519 public key, the signature R = identity, S = 0 verifies on any message in several libraries.

Is either one in scope for `parseIssues`, or do you keep it to what Go's parser refuses? I am asking before suggesting anything.

All 44 keys were written for the run; none comes from real code or a real certificate, and no private key was written. The files and the run are in a private lab; I can attach the smallest set of files if that helps.


### AI use

`ai-copilot`. The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
