<!-- Posted 9/12/2026 as https://github.com/cdxgen/cdxgen/discussions/5018#discussioncomment-20263292, with cdxgen-5018-corpus.zip attached. -->

Sure, attached: [cdxgen-5018-corpus.zip]

It has the 25 cases this question is about: 6 ML-KEM-768, 10 X25519 and 9 Ed25519. Each one is a `.pub.pem` and a `.crt` carrying the same key. `README.txt` says what each case is, and `SHA256SUMS` lists the files. There are only public keys, and every key was written for the run.

On master `cdb9f7ae7`, none of the 50 files gets a `cdx:crypto:parseIssues` entry. The ones that matter most for the question:

- `k03` (a coefficient of 4095), `k04` and `k05` (wrong length) fail the FIPS 203 7.2 check. Each library that reads ML-KEM refuses them.
- `x02`, `x03`, `x04` to `x08` are small-order or non-canonical X25519 keys. LibreSSL refuses them at load; the other libraries load them and then refuse the exchange.
- `e02` to `e06` are small-order or non-canonical Ed25519 keys. With `e02`, the signature R = identity, S = 0 verifies in several libraries.

Thanks @varien199x for the pointer to `CBOM_CERTIFICATES.md`. That explains why nothing is flagged, and I agree it is a scope call.

### AI use

`ai-copilot`. The corpus and this text were written with an AI coding assistant (Claude) and reviewed by me.
