# Lab 024: Which curve is it?

The lab behind [note 024 of AppSecLab](https://www.appseclab.io/blog/024-which-curve-is-it/).

On 2 December 2026 the NSA published an advisory that asks for post-quantum algorithms now, and in the days after, several people read it as a sign that 256-bit elliptic curves are weaker than thought. Nobody has shown an attack in public, and this lab does not take a side. It asks a question that comes first whichever way that goes: **if you had to find every use of a 256-bit curve (P-256, secp256k1, X25519, Ed25519), could a CBOM tell them apart from P-384, P-521, X448 and Ed448?**

The question comes from a comment by Stanimir Tenev ([quantumreadiness.eu](https://quantumreadiness.eu)), who counted with his own scanner that about 40% of the elliptic-curve lines of OpenSSH and HashiCorp Vault, and 60% of certbot's, name no curve.

The lab does not test the curves. It tests an inventory.

## What it does

It takes the Node.js calls that take a curve name (`generateKeyPairSync('ec', { namedCurve })`, `createECDH`, `generateKeyPairSync('x25519')` and its kin, and WebCrypto's `generateKey`), and writes the name of each curve 16 ways: the same 16 ways as the labs of notes 018 and 021, from the literal in the call to the name in a JSON file. Eight curves, five calls, 16 ways: 304 files. Every file is run before the scan, and the oracle reads the curve from the key it made, never from the code. Around the grid:

- 6 files with the other spellings Node.js accepts (`P-256` beside `prime256v1`);
- 15 files that reach WebCrypto three ways (`crypto.webcrypto.subtle`, `crypto.subtle`, `globalThis.crypto.subtle`);
- 24 files whose curve is in no line of code: they read a PEM key, a certificate or a JWK, or take the curve name from the caller;
- 6 negatives that name curves without making a key;
- 30 files that are not code: for each curve a private key, a public key and a JWK, and a certificate for the six that sign.

**Nothing is named after its curve.** Folders are `curve-a` to `curve-d`, files are `f1` to `f8`, and every certificate has the subject `CN=lab`. A first run with files named `p-256.key` gave cdxgen 13.9.0 21 right files of 30; with neutral names it gets 5. cdxgen did not read the curve from the name: it names the entry of a key file after the file (`p-256.key`), and a reader that takes curves from names, as one must for X25519 and Ed25519 (point 3 below), then gets what the author called the file, not what the key holds. The lab of note 021 named its files after their ML-KEM and ML-DSA sets; scanned again with neutral file names and subjects on 7 December 2026, the entries of every set were the same, because there the set comes from the key's bytes.

Node.js 26 refuses some spellings, so they are not cases: `secp256r1` in `generateKeyPairSync`, `P-256` and `P-384` in `createECDH`, and any upper-case name in `generateKeyPairSync('x25519')`.

## How a case is scored

For each case, the scorer takes the algorithm entries the CBOM ties to the file: those whose `cdx:crypto:sourceLocation` is in it, and those a key entry of the file links to. Each entry gets a curve from its `ellipticCurve` field (any alias of the [CycloneDX cryptography registry](https://github.com/CycloneDX/specification/blob/master/schema/cryptography-defs.json), where `nist/P-256`, `secg/secp256r1` and `x962/prime256v1` are one curve) or, when the field is empty, from its name. Then:

| Verdict | Meaning |
| --- | --- |
| right | an entry names the curve the run used |
| wrong | entries name curves, none of them the one the run used |
| unnamed | an elliptic-curve entry (ECDSA, ECDH, ecPublicKey) that names no curve |
| none | no elliptic-curve entry for the file at all |

## What we found (run of 7 December 2026)

The `results.txt`, `verdicts.csv` and `cboms/` kept here are a rerun of 12 December 2026, when the lab took its public number: new keys, the same verdicts, byte for byte.

Scanners: cdxgen 13.9.0 (image), cdxgen `master` at `cdb9f7a` (4 December 2026, in no release), and CBOMkit-theia `edge` at `bf314b9` (6 December 2026) for the files that are not code. CBOMkit-theia does not read source code, by design.

**The grid, 304 files:**

| Scanner | right | wrong | unnamed | none |
| --- | ---: | ---: | ---: | ---: |
| cdxgen 13.9.0 | 73 | 12 | 72 | 147 |
| cdxgen `cdb9f7a` | 133 | 19 | 88 | 64 |

About the same counts hold for the 256-bit curves and for the larger ones: the size of the curve makes no difference. What decides is how the name is written.

1. **Eight of the 16 ways lose the curve in both versions:** a template with the size as a number, one name of two by a flag, a parameter default, a function's return, a JSON file, another module, a class field and a list index (13.9.0 also loses `+`). For P-256, P-384, P-521 and secp256k1 the CBOM still says "ECDSA" or "ECDH", with no curve. For X25519, X448, Ed25519 and Ed448 the use leaves the CBOM: no entry at all, because for those calls the name of the curve is the name of the algorithm.
2. **An environment variable with a default lists the default.** When the run sets the variable to another curve, the CBOM names the curve the code does not use, with nothing that marks it (19 of 19 on master). The same was found for ML-KEM in note 021.
3. **X25519, X448, Ed25519 and Ed448 never have an `ellipticCurve` field,** in either version, though the registry has `other/Curve25519`, `other/Curve448`, `other/Ed25519` and `other/Ed448`. A policy that reads the field finds none of them; it has to parse names (`x25519`, `curveX448`, `Ed25519`).
4. **13.9.0 writes P-256 two ways** in the field, `nist/P-256` or `x962/prime256v1`, as the code spelled it. The registry makes them one curve, so this is right, but a policy that matches one string misses half. Master writes `nist/` for all three NIST curves.
5. **13.9.0 reads WebCrypto only as `crypto.subtle`**: 1 of 117 files through `crypto.webcrypto.subtle` gets its curve, and that one (Ed448 in a constant) is tied to the line of the constant `'Ed448'`, not to the call; 0 of 5 through `globalThis.crypto.subtle`. Master reads all three.
6. **No line of code, no curve:** 0 of 20 files that read a key, a certificate or a JWK are tied to a curve; 4 of 4 that take the name from the caller get "ECDH" with no curve.

**Files that are not code, 30 files** (key, public key, certificate, JWK):

| Scanner | right | unnamed | no algorithm | none |
| --- | ---: | ---: | ---: | ---: |
| cdxgen 13.9.0 | 5 | 0 | 16 | 9 |
| cdxgen `cdb9f7a` | 14 | 0 | 8 | 8 |
| CBOMkit-theia `bf314b9` | 4 | 11 | 6 | 9 |

- No scanner reads a JWK: 8 of 8 `none` everywhere, though `crv` is a field of the file.
- cdxgen master names the curve of every public key and certificate, and of no private key: the private-key entries link to no algorithm.
- CBOMkit-theia records P-256, P-384 and P-521 keys and certificates as "ECDSA" with no curve, and X25519 as "ECDH" with no curve. Its log shows why the rest fall: Go's `crypto/x509` does not parse secp256k1, X448 or Ed448, so those keys become generic secrets, and the secp256k1 certificate is skipped.

Every number is in `results.txt`, every verdict in `verdicts.csv`. Two full runs gave the same verdicts, byte for byte.

## Part 2: OpenSSH, Vault and certbot

The same three scanners on the three projects of Stanimir Tenev's count, each a shallow clone of its default branch (OpenSSH portable `0b7ebf7`, Vault `1dbd3f2`, certbot `2054463`). `real.sh` runs them; `real.mjs` counts the elliptic-curve entries; `results-real.txt` has the run.

**Not one elliptic-curve entry comes from code.** In all nine CBOMs, every elliptic-curve entry comes from a key or certificate file, nearly all of them test data (`regress/` in OpenSSH, `testdata/` and `test-fixtures/` in certbot and Vault); the 14 that CBOMkit-theia places in `.go` files are PEM blocks written into Go source. None of the uses in C, Go or Python is in a CBOM, so the CBOMs cannot answer Stanimir's question of the code. Two examples: certbot's `crypto_util.py` makes its key with `getattr(ec, name)()`, where the curve comes from the user's setting, which is the unnamed case of the grid; and cdxgen 13.9.0 lists nothing at all for OpenSSH.

Of the entries there are, the share with no curve:

| Project | cdxgen 13.9.0 | cdxgen `cdb9f7a` | CBOMkit-theia |
| --- | --- | --- | --- |
| OpenSSH | no entry | 0 of 37 | 13 of 15 |
| Vault | 3 of 4 | 2 of 4 | 135 of 136 |
| certbot | 7 of 12 | 6 of 11 | 32 of 32 |

The same trap as in part 1: certbot's test files are named `ec_secp384r1_key.pem` and OpenSSH's `ecdsa521_openssh.pub`, and cdxgen names the entry after the file. `real.mjs` takes no curve from a name that is a file name; with those names counted as curves, cdxgen 13.9.0 would seem to name the curve of 10 of 12 certbot entries instead of 5.

## Reported

- [cdxgen issue 5015](https://github.com/cdxgen/cdxgen/issues/5015), 7 December 2026: X25519 and Ed25519 uses lost when the name is not a literal, and no `ellipticCurve` for them (points 1 and 3), with the JWK and private-key gaps.
- [CBOMkit-theia issue 265](https://github.com/cbomkit/cbomkit-theia/issues/265), 7 December 2026: P-256 and P-384 keys and certificates recorded as "ECDSA" with no curve.

The drafts are in `upstream/`. They were measured on cdxgen `cdb9f7a` and CBOMkit-theia `bf314b9`.

On 9 December 2026 cdxgen merged a fix for most of issue 5015 (pull request 5035). The whole grid ran again on its last commit, `5bec219`, on 10 December 2026: on the grid, 242 of 304 files right (was 133); with the 45 code files around it, 263 of 349 (was 154); all 30 key, certificate and JWK files right. A class field set in a constructor, a parameter default passed to WebCrypto, and one of two names chosen by a flag that is a parameter still lose the curve. The run is `upstream/cdxgen/retest-5bec219.txt`, and the reply posted on the issue is `upstream/cdxgen/reply-5015-retest.md`.

## What the lab does not claim

It does not claim that any curve is broken. For context only: the generic cost of a discrete logarithm on P-256 with a free precomputation is about 2^86 group operations per key, after a precomputation on the scale of 2^170 ([Bernstein and Lange, Non-uniform cracks in the concrete, 2013](https://cr.yp.to/nonuniform/nonuniform-20130914.pdf), section 3.2); in a model that also counts memory, the precomputation buys nothing. None of that is about how to find the curves, which is all this lab measures.

## What is in the folder

| File | What it is |
| --- | --- |
| `generate.mjs` | Writes `cases/` and `manifest.json`: for each case, the curve it must make and what a CBOM should say of it |
| `make-files.sh` | Makes `files/` with OpenSSL (3 or later; our run used 4.1.1) and Node.js, and copies beside each case of `cases/unnamed/` the file it reads. `run.sh` runs it first: the private keys are new on every run and are not in the repository (`.gitignore`). Two runs with new keys gave the same verdicts, byte for byte |
| `oracle.mjs` | Runs every case once and reads the curve from the key it made; `--mutate` swaps every expected curve and must catch them all (349 of 349) |
| `curves.mjs` | The curve an entry names, from its field or its name |
| `score.mjs`, `score-files.mjs` | Score the CBOMs of `cases/` and of `files/` |
| `run.sh`, `results.txt` | Every step, and our run |
| `verdicts.csv` | One line per code file and scan |
| `cboms/` | The five CBOMs of the run |
| `real.sh`, `real.mjs`, `results-real.txt` | Part 2: the three projects, scanned and counted (their CBOMs are not kept here) |

Run it with Docker, jq, OpenSSL and Node.js:

```sh
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

## Credits

- Stanimir Tenev ([quantumreadiness.eu](https://quantumreadiness.eu)): the question of the unnamed share, in a public comment of 7 December 2026.
- [cdxgen](https://github.com/cdxgen/cdxgen) (Apache-2.0), by AppThreat and its contributors.
- [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) (Apache-2.0), part of CBOMkit, a project of the Post-Quantum Cryptography Alliance.
- The [CycloneDX cryptography registry](https://github.com/CycloneDX/specification) (Apache-2.0), for the curve names and their aliases.
- Daniel J. Bernstein and Tanja Lange, for the cost figures cited above.
