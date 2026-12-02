# Upstream: cdxgen

What the lab of note 021 found in [cdxgen](https://github.com/cdxgen/cdxgen), reduced to the smallest files that show it, and the report written from it, posted on 1 December 2026 as [cdxgen issue 4930](https://github.com/cdxgen/cdxgen/issues/4930).

## What is in the folder

| File | What it is |
| --- | --- |
| `run.sh`, `results.txt` | Makes seven small folders, scans each alone with 13.9.0 and with the master at `2547b2e`, and prints every algorithm entry, its fields, its places and, on the master, where the key entries of each call point |
| `fixtures/ml-kem-768.crt` | A certificate whose key is ML-KEM-768, copied from the lab's `files/` two folders up. openssl cannot make it in one command, because an ML-KEM key cannot sign: it is signed by the lab's ML-DSA-65 certificate, `files/ml-dsa-65.crt`, against which it verifies |
| `reproduce.sh` | The commands printed in the report. `run.sh` runs them as printed (step 4) |
| `cboms/` | The 14 CBOMs of the run: seven folders, two versions |
| `issue-pq-level-fields.md` | The report, posted as [cdxgen issue 4930](https://github.com/cdxgen/cdxgen/issues/4930): the title and the body as posted |

No private key is in the folder or written by the run: every `openssl req` sends its key to `/dev/null`, and the fixture was signed in memory by the lab's `make-files.mjs`.

## Run it

```sh
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

The path is a checkout of cdxgen at commit `2547b2e` (the head of `master` on 1 December 2026, the merge of pull request 4927). Without it, the run leaves the master out. It needs Docker, jq, OpenSSL 3.5 or later at `/opt/homebrew/bin/openssl` (for ML-DSA), and the lab of note 011 beside the lab of note 021. Every container runs with the network off and the scanned folder read-only. A run takes about half a minute.

## Reading the output

Each folder is scanned alone (step 2). `dsa.js` is `crypto.generateKeyPairSync('ml-dsa-65')`, `kem.js` the same with `'ml-kem-768'`.

| Folder | What is in it | The entry of the code, 13.9.0 and the master |
| --- | --- | --- |
| `a-code` | `dsa.js`, `kem.js` | `ml-dsa-65` and `ml-kem-768`: `algorithmFamily`, no `parameterSetIdentifier`, no `nistQuantumSecurityLevel` |
| `b-code-and-its-certificate` | the same, and an ML-DSA-65 certificate | `ML-DSA-65`: `parameterSetIdentifier` 65, `nistQuantumSecurityLevel` 3, **no `algorithmFamily`**. `ml-kem-768` as in `a` |
| `c-code-and-another-certificate` | the same, and an ML-DSA-44 certificate | as in `a`. The certificate gets its own entry, `ML-DSA-44` |
| `d-certificate` | the ML-DSA-65 certificate alone | `ML-DSA-65`, with both fields (no code) |
| `e-kem-code-and-its-certificate` | `kem.js` and the fixture | `ML-KEM-768`: 768, 3, no `algorithmFamily` |
| `f-tls` | `tls.createServer` with `ecdhCurve: 'X25519MLKEM768'`, `tls.connect` with `'SecP384r1MLKEM1024'` | no entry |
| `g-default` | `'ml-kem-1024'` written in the call, and as the default of `process.env.KEM_ALGORITHM` | one entry, `ml-kem-1024`, for both files. Scanned alone, each file gets the same entry (step 3) |

- **On the master, a link to nothing.** In `b` and `e`, the two key entries the master writes at the call link to the lower-case reference (`crypto/algorithm/ml-dsa-65@…`, `crypto/algorithm/ml-kem-768@…`), and the CBOM holds only the upper-case one. In `a` and `c` they resolve.
- **The printed reproduction works as printed** (step 4): one line for the code alone, `ml-dsa-65` with `algorithmFamily` only, and one for the code with the certificate, `ML-DSA-65` with `primitive`, `parameterSetIdentifier` and `nistQuantumSecurityLevel`.
- **Every CBOM passes the scanner's own check** (step 5).
- **The master of the lab, `bf8361d`, gives the same.** On the lab's own 955 code files, `2547b2e` and `bf8361d` give the same verdict for every file, and the same 578 of 582 links to nothing when the certificates are scanned with the code (checked on 1 December 2026, not kept in this folder).

## Where it is in the source

At `2547b2e`, the lines the report cites:

- `lib/inventory/cbomutils.js`: `cryptoAlgorithmBomRef` (L489; L365 in 13.9.0) names the entry as the code writes the algorithm. `usageParameterSet` (L529; L405 in 13.9.0) gives the parameter set of an entry from code: a modulus length, a Diffie-Hellman group or a curve.
- `lib/inventory/certificates.js`: `algorithmBomRef` (L747) names the entry as the standard writes it, and `algorithmComponentMetadata` (L724) gives the primitive, the parameter set and the NIST level from `PQ_ALGORITHM_BY_OID` (L23), a table no other file uses.
- `lib/inventory/depsUtils.js`: `trimComponents` (L764) keys each component by its purl or its `bom-ref` in lower case (L796-L800), keeps the first, and does not merge the `cryptoProperties` of the next into it.

The order of the merge is read, not tested by changing the source. The scans fit it.

## Status

Posted on 1 December 2026 at 16:44 UTC as [cdxgen issue 4930](https://github.com/cdxgen/cdxgen/issues/4930), with the text of `issue-pq-level-fields.md`. On 2 December 2026, when note 021 was published, the issue was open, with no comment and no label, and 13.9.0 was still cdxgen's latest release.

## Credits

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project by Prabhu Subramanian and its contributors, under the Apache 2.0 license. The certificates are made with [OpenSSL](https://www.openssl.org/), under the Apache 2.0 license. The recommendation behind the question is the [statement of the Cryptography Incident Review Group](https://cirg.org/statements/1/) of 30 November 2026.
