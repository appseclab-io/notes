# Lab 026: weak and malformed keys beyond RSA

Note: [026 Weak keys beyond RSA: 44 keys, 8 libraries](https://www.appseclab.io/blog/026-weak-keys-beyond-rsa/). The scripts, the certificate names and the CBOMs still say 029, the lab's working name before publication; changing them would break the match between `read-results.py` and the CBOMs of the run.

[Note 019](../019-weak-rsa-2048-keys/) and [note 020](../020-weak-and-malformed-rsa-keys/) asked whether a CBOM sees a weak or badly written RSA key. This lab asks the same of the other families a CBOM lists today: **X25519, Ed25519, P-256, P-384, ML-KEM-768 and ML-DSA-65**. For each one we wrote public keys that are sound, keys of small order, points off the curve, encodings that are not reduced, keys whose private key is published in an RFC, and ML-KEM and ML-DSA keys that are the wrong size, out of range, or all zero. Then we asked three layers what they make of them:

1. **The library that loads and uses the key:** pyca/cryptography, OpenSSL 4.1, LibreSSL, Node.js 22 and 26, the JDK 27, BouncyCastle 1.87 and Go 1.27. Does it refuse the key when it loads it, refuse it when it uses it, or use it? When it uses it, is the result what the standard says, and can a third party predict it?
2. **badkeys**, the key checker of note 020.
3. **The CBOM**, from cdxgen 13.9.0, the cdxgen master of 4 December 2026 and CBOMkit-theia: is the key recorded, under what name, and does the CBOM say anything is wrong with it?

The question came from a message by Gideon Samid on the PKI Consortium PQC list on 7 December 2026, who argued that an adversary could find a subclass of keys for which cryptanalysis succeeds even when the algorithm as a whole holds. **This lab does not test that thesis, and it does not claim that weak classes of keys exist in ML-KEM or ML-DSA.** Every key here is ours, written for the run; none of them is what an honest key generator outputs. The lab measures something narrower: what the tools that receive a public key accept, and what they say about it.

## What the standards say about checking a public key

Each quote comes from the standard itself, with its page.

- **ML-KEM (FIPS 203, section 7.2, p. 45).** Before encapsulating, check the encapsulation key: a type check (it is 384k + 32 bytes) and a modulus check (every coefficient is in [0, q − 1]). FIPS 203 adds that "this checking process does not guarantee that ek is a properly produced output of ML-KEM.KeyGen", and that "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above."
- **ML-DSA (FIPS 204, Algorithm 23 and p. 43).** `pkDecode` has no check to make: "SimpleBitUnpack always returns values in the correct range." Any 1,952 bytes are a public key of ML-DSA-65.
- **P-256 and P-384 (SP 800-186, Appendix D.1.1.1 and D.1.1.2, p. 53; SP 800-56A Rev. 3, 5.6.2.3.3, p. 55).** Partial validation rejects the point at infinity, a coordinate outside [0, p − 1] and a point that does not satisfy the curve equation; full validation also checks n Q = ∅.
- **X25519 (RFC 7748, section 6.1, p. 14).** No point is refused. The parties "MAY check" whether the shared secret is all zero, which happens when the peer's point has small order, "and abort if so".
- **Ed25519 (RFC 8032, section 5.1.3, p. 11).** Decoding fails when y ≥ p and when x has no square root. Nothing refuses a point of small order.

## The 44 keys

| Family | Keys |
| --- | --- |
| X25519 | `x01` control; `x02`–`x06` the five points of small order (u = 0, 1, two points of order 8, p − 1); `x07`, `x08` the same as 0 and 1 written as p and p + 1; `x09` a point on the twist; `x10` Alice's public key in RFC 7748 6.1 |
| Ed25519 | `e01` control; `e02`–`e05` the identity and points of order 2, 4 and 8; `e06` the identity written with y = p + 1; `e07` a y with no x; `e08` the control plus a point of order 8; `e09` the TEST 1 key of RFC 8032 7.1 |
| P-256, P-384 | `c01` control; `c02` y + 1, off the curve; `c03` x + p, not reduced; `c04` (Gx, 0), a point of order 2 on another curve with the same a (the invalid-curve attack); `c05` the point at infinity; `c06` a compressed x with no y; `c07` the control, compressed |
| ML-KEM-768 | `k01` control; `k02` t = 0 with the control's ρ; `k03` the control with one coefficient 4,095 ≥ q; `k04`, `k05` one byte short or long; `k06` 1,184 zero bytes |
| ML-DSA-65 | `d01` control; `d02` t1 = 0 with the control's ρ; `d03`, `d04` one byte short or long; `d05` 1,952 zero bytes |

Each key is written as a `.pub.pem` (SPKI) and as an X.509 certificate signed by an issuer key made for the run (`make-files.py`), the two kinds of file note 020 found most often in a repository.

## The oracles

`oracle.py` holds the math, written from the standards with no crypto library, and checks itself against the published vectors of RFC 7748 and RFC 8032 and the order of the NIST generators. It predicts, for each key:

- **X25519 and EC:** the shared secret a library must compute with the run's private scalar, by the RFC 7748 ladder or by affine arithmetic. The affine formulas never use b, so for an off-curve point they give what a library that skips the curve check would give.
- **Ed25519:** whether the signature R = identity, S = 0 verifies for a fixed message, with the strict equation of RFC 8032 5.1.7, with the cofactored one, and with y reduced mod p.
- **ML-KEM:** with t = 0, v = e2 + Decompress₁(m), so anyone who sees the ciphertext reads m from c2 and computes K = G(m ‖ H(ek)). `read-results.py` does this on each library's ciphertext and compares it with the library's K.
- **ML-DSA:** with t1 = 0, the verifier computes w = A z − c t1 2^d = A z for every c. Then z = 0, h = 0 and c̃ = H(μ ‖ w1Encode(0)) is a valid signature on any message. `mldsa_forge_t1_zero()` writes it without ExpandA.

The private scalars of the run come from a seed `run.sh` draws and never writes. No private key reaches the disk; the two published ones stay in their RFCs.

## What we found

Legend of the tables in `results.txt`: **R** refused when loading, **E** loaded and refused when used, **F!** the forged signature verifies, **K!** the shared key reads off the ciphertext alone.

**The libraries.**

- **X25519:** all seven libraries that read X25519 refuse to finish an exchange with each of the seven small-order encodings, and give the RFC 7748 result for the control, the twist point and the RFC key. LibreSSL 3.3.6 does not read X25519 keys.
- **Ed25519:** with the identity as public key (`e02`), the forged signature verifies in pyca/cryptography (OpenSSL 4.1.1), OpenSSL 4.1.1, Node.js 22 (OpenSSL 3.5.9), the JDK 27 and Go 1.27; Node.js 26 rejects it, and BouncyCastle refuses the key. That is what the strict equation of RFC 8032 gives: the RFC does not ask for a small-order check. With the identity written as y = p + 1 (`e06`), pyca, OpenSSL 4.1.1, Node.js 22 and Go accept the key and the forgery, though RFC 8032 5.1.3 says decoding fails when y ≥ p; Node.js 26 rejects the signature, the JDK refuses the key when verifying, and BouncyCastle when loading. Node.js 22 and 26 bundle the same OpenSSL 3.5.9 and still differ, by Node.js version: see "Node.js 22 vs 26" below.
- **P-256 and P-384:** no library computed a secret on an invalid point. pyca, OpenSSL, LibreSSL, Node.js, Go and BouncyCastle refuse the off-curve, unreduced and invalid-curve points when loading; the JDK loads them and refuses them in the exchange. The point at infinity is refused when loading or when used. The JDK and Go do not read compressed points, not even the control's.
- **ML-KEM-768:** the coefficient 4,095 and the wrong lengths are refused by every library that reads ML-KEM (the JDK at encapsulation, the others when loading), as FIPS 203 7.2 asks. The keys with t = 0 pass both checks, as the standard says they would, and every library that encapsulates (pyca, OpenSSL 4.1, Node.js 26, JDK 27, BouncyCastle, Go) produced a shared key that `oracle.py` read off the ciphertext alone. Node.js 22 reads the key but has no `crypto.encapsulate`.
- **ML-DSA-65:** the wrong lengths are refused. The keys with t1 = 0 load everywhere, and the signature `oracle.py` forged verifies in all seven libraries that read ML-DSA. FIPS 204 has no check that would refuse them.

**badkeys 0.0.23**, with every check and the blocklist: it flags the two keys whose private key is published in an RFC (`x10`, `e09`, by its blocklist) and nothing else. It reads the X25519, Ed25519 and sound EC keys and finds nothing in the small-order, non-canonical and off-curve ones; it cannot parse the off-curve and infinity EC points, the ML-KEM key that fails the modulus check, and the wrong lengths. On every ML-KEM and ML-DSA key it can read, its JSON output (`-j`) crashes ("when serializing dict item 'pub'"); without `-j` it prints "mlkem768 key ok".

**The CBOMs.**

- **cdxgen 13.9.0** records every key as a `.pub.pem` entry with no algorithm. From a certificate it names the key (Ed25519, ML-KEM-768, ML-DSA-65, ECDSA-P256/P384, and X25519 by its OID 1.3.101.110), but the certificates with an invalid or compressed EC point and the ML-DSA keys of the wrong length leave the CBOM without a word: 14 of 44 certificates are missing. Nothing is flagged.
- **The cdxgen master of 4 December** lists all 44 certificates and adds `cdx:crypto:parseIssues`: `ec-invalid-point` for c02–c05, `ec-compressed-point` for c06 and for the sound compressed control c07, and `invalid-public-key` for the ML-DSA keys of the wrong length. It flags nothing for the ML-KEM key that fails the modulus check of FIPS 203 or for the ML-KEM keys of the wrong length, and nothing for the small-order X25519 and Ed25519 keys.
- **CBOMkit-theia** leaves the same 14 certificates out of the CBOM as 13.9.0 (its log warns). It names the X25519 key of a `.pub.pem` `ECDH` with the OID 1.2.840.10045.2.1, which is `id-ecPublicKey`, not X25519. Nothing is flagged.
- No CBOM can say anything about the t = 0 and t1 = 0 keys: they are valid encodings.

## Upstream (posted 8 December 2026, UTC)

1. **cdxgen Q&A discussion [5018](https://github.com/cdxgen/cdxgen/discussions/5018):** `parseIssues` on master follows what Go's parser refuses. We asked whether ML-KEM keys that fail FIPS 203 7.2 and small-order X25519/Ed25519 keys are in scope.
2. **CBOMkit-theia issue [267](https://github.com/cbomkit/cbomkit-theia/issues/267):** a certificate whose key Go's `crypto/x509` refuses is left out of the CBOM. The log warns ("Skipping PEM certificate block"). This includes a sound P-256 or P-384 certificate with a compressed point. Closed on 23 December 2026: CBOMkit-theia is in maintenance mode, and its maintainers follow the open part, how to flag a malformed key, in CBOMkit 3.x ([cbomkit/cbomkit#438](https://github.com/cbomkit/cbomkit/issues/438)). We have not run 3.x.
3. **A comment on CBOMkit-theia issue [265](https://github.com/cbomkit/cbomkit-theia/issues/265):** the X25519 `.pub` entry carries the OID of `id-ecPublicKey`. Closed on 23 December 2026, with no answer on the OID: a new issue in cbomkit/cbomkit was asked for if it is still off in 3.x.
4. **badkeys issue [69](https://github.com/badkeys/badkeys/issues/69):** `-j` crashes on ML-KEM and ML-DSA keys. Confirmed by Hanno Böck on 8/12/2026 and fixed in [34b809317](https://github.com/badkeys/badkeys/commit/34b809317) for the next release.

Not reported: Ed25519 decoding with y ≥ p in OpenSSL 4.1.1, OpenSSL 3.5.9 as Node.js 22 uses it on macOS, pyca/cryptography and Go 1.27. This differs from RFC 8032 5.1.3, but it is known in the literature on EdDSA validation, and the forgery only works for a key nobody generates honestly. The texts as posted are in `upstream/`.

**Node.js 22 vs 26: the Node.js version, not the platform.** With the identity key, the forged signature verifies in Node.js 22.23.4 on macOS arm64 and on Linux arm64 (the official binary, checksum checked against nodejs.org's SHASUMS256.txt, run in an Ubuntu 24.04 container with the network off). It is rejected in Node.js 24.23.0, 26.12.1 and 26.14.0 on Linux arm64. All of them bundle OpenSSL 3.5.9, so the check that refuses it is in Node.js, not in OpenSSL. On Linux x64 (the lab VM, official binaries, checksums checked) a bisection over the 24 line gives the same split: 24.13.0 and 24.18.0 accept, 24.19.0, 24.20.0 and 24.23.0 reject, and 24.18.0 and 24.19.0 both bundle OpenSSL 3.5.7. The change is "crypto: reject small-order EdDSA points during verify" by Filip Skokan ([nodejs/node#64026](https://github.com/nodejs/node/pull/64026)), shipped in 24.19.0 on 3 August 2026 and in the 26 line. It is not in the Node.js 22 changelog, and 22 stays supported until 30 April 2027 ([Node.js release schedule](https://github.com/nodejs/Release/blob/main/schedule.json)). **Recommendation:** if Node.js verifies Ed25519 signatures from keys you do not control, run 24.19.0 or later, or refuse small-order public keys yourself before calling `crypto.verify`.

## Run it

```sh
BADKEYS=/path/to/venv/bin/badkeys sh run.sh /path/to/cdxgen > results.txt 2>&1
```

- `BADKEYS` is badkeys 0.0.23 in a virtual environment, with its blocklist (`badkeys --update-bl`).
- The path is a checkout of cdxgen at commit `cdb9f7ae7` (4 December 2026) with its dependencies installed. Without it, the master is left out.
- It also needs Docker, Python 3 with `cryptography` 51, OpenSSL 4.1 at `/opt/homebrew/bin/openssl`, LibreSSL at `/usr/bin/openssl`, Node.js 22, a JDK 27, the BouncyCastle 1.87 jar, Go 1.27 (`BC=`, default in `~/.m2`), and the images `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64` and CBOMkit-theia at the digest in `run.sh`.
- Every container runs with the network off. A run takes about fifteen seconds.
- `cases/`, `files/` and `work/` are made on every run and git ignores them. The control keys are new on every run, so the CBOMs point to files that are not in the repository.

## What is in the folder

| File | What it does |
| --- | --- |
| `der.py` | Writes and reads DER (X.690), for the certificates of `make-files.py`. |
| `oracle.py` | The math of the oracles, checked against RFC 7748 and RFC 8032 vectors. |
| `make-cases.py` | The 44 public keys, in `cases/`, built on the AlgorithmIdentifier of a control key that pyca/cryptography made (no OID is typed). |
| `make-files.py` | Each key as `.pub.pem` and as a certificate, in `files/`. |
| `run-keys.py` | The run's private scalars, to stdout only. |
| `readers.py`, `readers-node.mjs`, `Readers.java`, `reader-go/` | The eight libraries: load, then exchange, verify or encapsulate. |
| `badkeys-run.py` | badkeys on the 44 keys, verdicts only. |
| `read-results.py` | Checks every verdict against the oracles, reads the CBOMs, prints the tables, writes `verdicts.csv`. |
| `cboms/` | The three CBOMs of the run. |
| `retest-13.12.0/` | The same 44 cases on cdxgen 13.10.1, 13.11.0 and 13.12.0, on 30 December 2026: 44 of 44 certificates listed, 14 cases with an issue. |

## Credits

- Gideon Samid, for the question on the PKI Consortium PQC list.
- Filip Skokan, for the Node.js fix ([nodejs/node#64026](https://github.com/nodejs/node/pull/64026)).
- [badkeys](https://badkeys.info/), by Hanno Böck (MIT), who fixed issue 69 the same day (commit 34b8093).
- [cdxgen](https://github.com/cdxgen/cdxgen) (OWASP Foundation, Apache-2.0) and [CBOMkit](https://github.com/cbomkit) (Linux Foundation PQCA, Apache-2.0).
- pyca/cryptography, OpenSSL, LibreSSL, Node.js, OpenJDK, Go and the Legion of the Bouncy Castle.
- The test vectors of RFC 7748 (A. Langley, M. Hamburg, S. Turner) and RFC 8032 (S. Josefsson, I. Liusvaara).
