<!-- Posted 7/12/2026 (8/12 UTC) as https://github.com/cbomkit/cbomkit-theia/issues/267. cbomkit-theia issue. Title: x509 plugin: a certificate Go cannot parse is left out of the CBOM, including a valid P-256 certificate with a compressed point "AI use" section added by edit. -->

### What happens

`cbomkit-theia dir` (`bf314b9`) on certificates whose public key Go's `crypto/x509` refuses leaves them out of the CBOM. The log says `Skipping PEM certificate block`, but the CBOM has no entry for the file:

| Certificate | Log message |
| --- | --- |
| P-256 key, sound, written as a compressed point (`02` + x) | `ecdsa: invalid uncompressed public key` |
| P-384 key, sound, compressed | `ecdsa: invalid uncompressed public key` |
| P-256 key with y + 1 (off the curve) | `P256 point not on curve` |
| ML-DSA-65 key one byte short | `ML-DSA-65 public key is 1951 bytes, expected 1952` |

The same key in a `.pub` file is kept, as `pem-public-key`.

### Why it matters

The first two certificates are valid: SEC 1 (section 2.3.3) defines the compressed form, and OpenSSL, pyca/cryptography, Node.js and BouncyCastle read them. The others are malformed. In both cases, someone reading the CBOM can't tell that the file holds a certificate at all.

### Would you consider

Keeping an entry for the certificate, with what can be read without the key (subject, issuer, validity, signature algorithm), and the parse error. Or is leaving it out the intended behavior?

All keys were written for the run, not taken from real certificates. Each certificate is signed by an issuer key made for the run. No private key was written.


### AI use

The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
