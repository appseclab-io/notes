# Note 019: weak RSA-2048 keys in a CBOM

Lab for the note [Can a CBOM tell a weak RSA key? Six keys, one record](https://www.appseclab.io/blog/019-weak-rsa-2048-keys/).

[Note 017](https://www.appseclab.io/blog/017-where-do-we-use-rsa/) asked a CBOM where a code base uses RSA. This lab asks the next question: **when a CBOM lists an RSA key, can it tell a weak key from a sound one?**

We made six RSA-2048 public keys. One is a key as OpenSSL makes it. The other five are weak, in four ways that have been public for years: two primes too close to each other, two keys that share a prime, a private exponent that is too short, and a public exponent of 3. Each key sits in the scanned folder twice, as a public key in a file of its own and inside a certificate, and each is used by the same line of Node.js. Then [cdxgen](https://github.com/cdxgen/cdxgen) writes the CBOM, once with the release, 13.9.0, and once with the source of the fix merged after it, as in notes 017 and 018.

The lab does not test RSA, and it does not test any rumour about RSA. The four properties are about how a key was made or used, and the key as OpenSSL makes it stays shut.

## What is in the folder

| File | What it does |
| --- | --- |
| `make-keys.py` | Builds the six keys, checks each weak property on the values the key was built from, and writes each public key as `uses/keys/<key>.pub` and inside `uses/keys/<key>.crt`. No private key is written: the certificates are signed by a key made for the run and kept in memory. |
| `opens.py` | Builds one key of each kind in memory. Three kinds open from the public key alone; for an exponent of 3, a secret sealed with no padding opens without the key. A key as OpenSSL makes it is the control. It writes nothing. |
| `uses/seal-<key>.js` | Six files, one per key, each with the same call: `publicEncrypt` with OAEP and SHA-256. The key is the only thing that changes. |
| `run-uses.js` | Runs each use once and checks that it seals a secret, then prints what Node.js reads from each key. |
| `read-cbom.mjs` | Reads a CBOM key by key, says whether any record sets one key apart from another, and what names each key. |
| `make-exponents.py` | Writes twelve certificates, each with a fresh key and a public exponent of a chosen size, from 17 to 2,045 bits. None of these keys is weak. |
| `activities.awk` | Joins the wrapped cells of the table at the end of cdxgen's debug output, one activity per line. |
| `js-parser.mjs` | Gives the twelve certificates to the JavaScript reader that ships in cdxgen. |
| `schema.mjs` | Prints what the CycloneDX 1.7 schema gives a key entry. |
| `run.sh` | Runs all of it. Its output is `results.txt`. |
| `cbom-release.json`, `cbom-merged.json` | The CBOMs of `uses/`, from the release and from the merged fix. |
| `cbom-exponents-release.json`, `cbom-exponents-merged.json` | The CBOMs of the twelve certificates. |
| `exponents-csv.sh`, `exponents.csv` | The twelve certificates as a table, one row each: the size of the public exponent, whether NIST SP 800-56B Rev. 2 allows it, and whether each CBOM lists the certificate. The script reads only the two CBOMs above; `run.sh` calls it after step 8. |

`uses/keys/` and `exponents/certs/` are made on every run and git ignores them, so the CBOMs here point to files that are not in the repository. Their hashes change on every run.

## Run it

```sh
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

The path is a checkout of [cdxgen](https://github.com/cdxgen/cdxgen) at commit `da62d8c` (pull request 4922, merged on 29 November 2026). Without it, the run skips the merged fix. It needs Docker, jq, Python 3 with the package `cryptography`, and the lab of note 011 beside this folder (`../011-what-is-a-cbom`), whose `merged-fix/run.sh` runs that source inside the image of 13.9.0. Every container runs with the network off, and the scanned folders are mounted read-only. The image is `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`; we did not run the `amd64` one.

## The keys

| Key | What is wrong with it | What shows it in the public key | How `opens.py` opens it |
| --- | --- | --- | --- |
| `control` | Nothing: a key as OpenSSL makes it | | It stays shut: all four methods, with 200,000 steps of Fermat's, in under a second |
| `close` | Its two primes, of 1,024 bits each, differ by a number of 500 bits | A test of the modulus: the modulus itself looks like any other | Fermat's method, in one step |
| `shared-a`, `shared-b` | The two keys have one prime in common | The other key's modulus | One greatest common divisor of the two moduli, which opens both |
| `small-d` | Its private exponent has 500 bits, under n^(1/4)/3 | Its public exponent, which comes out as long as the modulus | Wiener's continued fraction, in about 300 tries |
| `e3` | Its public exponent is 3 | Its public exponent | With no padding, a short secret opens with a cube root and no key at all |

Each weak key takes a few milliseconds or less (`results.txt`, step 2). With OAEP, the padding every use here has, the cube root does not apply to `e3`: it needs a call with no padding, and note 017 found that the merged fix lists `publicEncrypt` with `RSA_NO_PADDING` as `id-RSAES-OAEP`. An exponent of 3 is also below the least that NIST allows (see below), so a policy that could read the exponent would flag `e3` whatever the padding.

`opens.py` opens keys it builds itself, one of each kind. The keys the scanner reads are made by `make-keys.py`, which checks that each has its property, and the property is what each method needs: a difference between the primes that Fermat's method closes in one step, a prime in common, a private exponent under the bound of Wiener's method. That the control stays shut means only that these four methods do not open it.

## Reading the output

### Every use runs

Step 3 runs the six uses on the Node.js of the scanner's image, 26.12.1 with OpenSSL 3.5.9. All six seal a secret into one 256-byte block. Node.js reads the public exponent of each key: 65537, 65537, 65537, 65537, a number as long as the modulus, and 3. The exponent is in the public key for anyone who looks.

### What the CBOM records about a key

Steps 5 and 7. Both versions write the same records for the keys:

| Where the key is | What the CBOM has | Size | Algorithm |
| --- | --- | --- | --- |
| A file of its own (`.pub`) | `public-key`, format `SPKI` | none | none |
| Inside a certificate (`.crt`) | `RSA-2048`, and the certificate's `cdx:crypto:keyStrength` is `2048` | 2048 | linked to `RSA` |

Taken file by file, the six `.pub` entries are one record: they differ only in what names the file, its hash and its place. The five certificates are one record, and so are their five keys. What tells the five decoded keys apart is a fingerprint, the SHA-256 of the key: five different of five. It names a key and says nothing about how it was made. No key entry carries the key itself in `value` (0 of 11). The numbers 3 and 65537 appear nowhere in either CBOM.

So of the four weaknesses, two show in one number of the key, its public exponent, and the CBOM records neither. `e3` is `RSA-2048` with a strength of `2048`, like the control. The other two take a test: `close` of its modulus, and `shared-a` of its modulus beside the other key's.

Note 017 found the `.pub` row for one key, and cdxgen's documentation says that private keys "[are classified from their PEM header only and never decoded](https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/CBOM_CERTIFICATES.md)". We found no line there about a public key in a file of its own. The certificate's key is decoded.

The merged fix adds two entries, because it reads `publicEncrypt`: `id-RSAES-OAEP` and `sha-256`. Each is one entry that points to all six files, with no size and no link to the key the call uses.

### What CycloneDX 1.7 has room for

Step 11 reads the schema that ships in the image. A key entry has a field `size` ("The size of the cryptographic asset (in bits)") and two that can link the algorithm: `algorithmRef`, which 1.7 marks as deprecated, and `relatedCryptographicAssets`, which replaces it. The word "exponent" is nowhere in the schema. A key entry does have `value` ("The associated value of the cryptographic material"), where a tool could write the key itself, for a reader to compute the exponent or test the modulus. cdxgen leaves it empty (steps 5 and 7).

### A certificate that leaves the CBOM

In both versions the certificate of `small-d` has no entry, and neither has its key. Only its `.pub` file is listed, as the same record as the other five.

Step 8 finds why with twelve certificates whose keys are sound: each is a fresh key with a private exponent of more than 2,000 bits, and a public exponent of a chosen size. That size is the one thing that changes on purpose.

| Public exponent | 17 to 63 bits | 64 bits and more |
| --- | --- | --- |
| The certificate, in both versions | listed | not listed |

The test sizes are 17, 31, 32, 33, 62, 63, 64, 65, 66, 128, 512 and 2,045 bits. The certificates are read by a plugin, `trustinspector`, a Go binary (`go1.27.4`) from the package `@cdxgen/cdxgen-plugins-bin-linux-arm64` 4.4.0. Its source, at tag `v4.4.0`, gives each certificate to Go's `x509.ParseCertificate` and skips any certificate that call refuses, with no `else` ([`formats.go` L178](https://github.com/cdxgen/cdxgen-plugins-bin/blob/v4.4.0/thirdparty/trustinspector/formats.go#L178)). Go 1.27.4 reads the public exponent into an `int` ([`parser.go` L329](https://go.googlesource.com/go/+/refs/tags/go1.27.4/src/crypto/x509/parser.go#329)), a signed 64-bit integer on this machine, and refuses a value that does not fit ([`cryptobyte`, `asn1.go` L277](https://go.googlesource.com/go/+/refs/tags/go1.27.4/src/vendor/golang.org/x/crypto/cryptobyte/asn1.go#277)). The largest positive number that fits has 63 bits, which is where the line falls. The cause is read in the two sources; the line is what the run measured.

[NIST SP 800-56B Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf), for RSA keys that encrypt or carry a key, as these do, allows a public exponent with 65,537 ≤ e < 2^256. Four of the certificates left out are in that range: 64, 65, 66 and 128 bits.

Step 9 runs the release in debug mode on the twelve certificates. The search for key and certificate files matched 12 paths. The plugin's run is an activity marked `completed`. The two activities that failed are the readers of Dart and C packages, for a folder that has neither. No line of the output names any of the twelve files, listed or not. Nothing tells a certificate the scan could not read from a certificate that is not there.

Step 10 gives the same twelve files to the JavaScript reader that ships in cdxgen, `classifyCryptoFile` and `certRecordFromDer`. It reads all twelve as certificates of 2,048 bits. A scan does not use it for a certificate the plugin was given: [`managedBom.js`](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/cli/managedBom.js#L2900) skips those files, and leaves them to the plugin ([the comment above it](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/cli/managedBom.js#L2879)). The two files are the same in 13.9.0 and in the merged fix.

How we got there. We first suspected a cap on the size of the files read, because a longer exponent makes a longer certificate. The cap is [16 MiB](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/cli/managedBom.js#L3072), far above any certificate here, and step 8 put the line at 64 bits.

## Limits

- One scanner, in one image, `arm64`, and one version of its certificate plugin.
- `opens.py` opens keys of its own; the keys scanned are checked for their property, not opened.
- The five weak keys are ours. We did not look for weak keys in real code or in real certificates.
- The reason for the line at 64 bits comes from reading the source of the plugin and of Go. We did not build either one.
- The second column is one commit of cdxgen's main branch, run with the dependencies of the 13.9.0 image, not a release.
- The certificate left out over its exponent went to cdxgen in [issue 4929](https://github.com/cdxgen/cdxgen/issues/4929), with the lab of note 020. Prabhu Subramanian merged fixes on 2 December 2026, in cdxgen ([pull request 4931](https://github.com/cdxgen/cdxgen/pull/4931)) and in its certificate plugin ([cdxgen-plugins-bin pull request 257](https://github.com/cdxgen/cdxgen-plugins-bin/pull/257)), and closed the issue. No release had them that day, and this lab did not run them.

## Credits

The four weaknesses repeat results of others. Close primes opened by Fermat's method were found in printers by [Hanno Böck](https://fermatattack.secvuln.info/) ([IACR ePrint 2023/026](https://eprint.iacr.org/2023/026)). Keys that share a prime were found at scale by Nadia Heninger, Zakir Durumeric, Eric Wustrow and J. Alex Halderman, in ["Mining Your Ps and Qs: Detection of Widespread Weak Keys in Network Devices"](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger) (USENIX Security 2012). The attack on a short private exponent is Michael J. Wiener's (1990). It and the attacks on a small public exponent are in Dan Boneh's ["Twenty Years of Attacks on the RSA Cryptosystem"](https://crypto.stanford.edu/~dabo/abstracts/RSAattack-survey.html) (Notices of the AMS, 1999), whose statement of Wiener's bound `make-keys.py` checks.

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license. Pull request 4922, the merged fix this lab runs, is his. Its certificate plugin comes from [cdxgen-plugins-bin](https://github.com/cdxgen/cdxgen-plugins-bin), by Team AppThreat, under the MIT license, and is written in [Go](https://github.com/golang/go), by the Go Authors, under a BSD license. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. The keys and certificates are made with [pyca/cryptography](https://github.com/pyca/cryptography), by the Python Cryptographic Authority and its contributors, under the Apache 2.0 or BSD license.
