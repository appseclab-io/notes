# Note 015: what a CBOM says about keys

Lab for the note [What does a CBOM say about keys? Twenty keys, none listed](https://www.appseclab.io/blog/015-what-a-cbom-says-about-keys/).

Note 011 gave a CBOM generator, cdxgen, a Node.js app with eight uses of cryptography. The fix that followed shipped in cdxgen 13.9.0 on 27 November 2026, and that release lists the key agreement of the app: the algorithm, the curve and the line. A reader of the note then asked what the file says about the key behind that line. Is it made for one exchange or kept for years? Where does its value come from? Can the file tie a key to the operation that uses it? This lab turns those questions into tests. It runs cdxgen 13.9.0 on twenty small files, each one a different way for a private key to get its value, and then tries the change the reader proposed: one key entry per key, written at the call that makes or loads it.

## What is in the folder

| File | What it is |
| --- | --- |
| `keys/01-…js` to `keys/20-…js` | Twenty ways a private key gets its value in Node.js, one per file. `keys/keystore.js` is the other file that case 08 reads |
| `keys/package.json`, `keys/package-lock.json` | Their one dependency, `jsonwebtoken` 9.0.3, with a fixed version |
| `cases.json` | What each of the twenty files does: its use, where the key comes from and how long the key lives |
| `pairs/` | The key agreement written four times: this side's key new or loaded, the other side's key loaded or passed in |
| `migration/` | Four files that run: ECDH and ML-KEM-768, each with new keys per session and with long-lived keys. `run.js` runs two sessions of each |
| `run.sh`, `results.txt` | Every step below except the trace, and our run |
| `cbom-app.json`, `cbom-probe.json` | The scanner's CBOMs of the app and the probe of note 011, read from the folder beside this one |
| `cbom-keys.json`, `cbom-pairs.json`, `cbom-migration.json` | The scanner's CBOMs of the three folders above |
| `clocks.mjs` | Sorts the twenty cases into signatures and key agreements, using only the `primitive` field of the scanner's entries |
| `key-entries.mjs` | Our trial, not part of cdxgen: it adds one key entry per key to a CBOM the scanner wrote |
| `cbom-keys-with-key-entries.json`, `cbom-app-with-key-entries.json`, `cbom-pairs-with-key-entries.json` | The same CBOMs with our key entries added |
| `control-origin-as-field.json` | A control: the origin written as a field of the key entry. It fails the schema check, as it should |
| `runtime/sessions.js`, `runtime/peers.json`, `runtime/make-peers.js` | A program that makes five key agreements, the five public keys of the other side, and the script that made them |
| `runtime/control.py` | The control of the trace: MD5 and SHA-256 through the OpenSSL library that Python loads |
| `runtime/trace.sh`, `results-runtime.txt` | The traced runs, and our run of them |
| `traces/` | The five files the tracer wrote, and five empty files, one per program that reached its last line |
| `cyclonedx-2.0/` | Added on 29 November 2026: the keys of cases 01 and 03 written in the CycloneDX 2.0 draft, three ways that tell them apart and a control, with the script that writes them, the validator and our run |
| `upstream/cdxgen/` | What is worth telling the project, reduced to 14 small files, their scan, and the two reports written from it: [cdxgen issue 4917](https://github.com/cdxgen/cdxgen/issues/4917) and [cdxgen issue 4918](https://github.com/cdxgen/cdxgen/issues/4918). Its own README says how to run it |

Nothing in `keys/` or `pairs/` is installed or started: the scanner reads the files, and paths such as `/etc/app/ecdh.key` exist nowhere. The files of `migration/` and `runtime/` do run, inside the container, with the network off.

## Run it

It needs Docker, `jq` and the image of cdxgen 13.9.0, about 16.5 GB on disk. The tag in the scripts is for Apple silicon and other ARM machines; on Intel or AMD use `v13.9.0-amd64`, which we did not run. Pulling the image needs the network. Nothing else does: every container runs with the network off, and the scanned folders are mounted read-only. The script also reads the labs of notes 011 and 013, from the folders beside this one.

```bash
sh run.sh > results.txt 2>&1
```

It takes under a minute. One scan by hand, and the count of key entries in what it wrote:

```bash
docker run --rm --network none \
  -v "$PWD/keys:/app:ro" -v "$PWD:/out" \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
  --include-crypto --spec-version 1.7 \
  -o /out/cbom-keys.json /app
```

```bash
jq '[.components[] | select(.cryptoProperties.assetType == "related-crypto-material")] | length' cbom-keys.json
```

Our two scripts need `@babel/parser` and `@babel/traverse`. `run.sh` runs them inside the image, which has both at 8.0.10, so nothing is installed.

The trace is a step apart, because it asks for more than the rest: a container started with `--privileged` and running as root, so that the tracer can attach its probes. The network stays off.

```bash
sh runtime/trace.sh > results-runtime.txt 2>&1
```

## Reading the output

### The curve, or the shape of the call too?

The curve. For the twenty files the scanner reports `15 npm, 8 cryptographic-asset`, all eight of type `algorithm`. No file the scanner wrote in this lab has an entry of type `related-crypto-material`, which is where CycloneDX puts a key. The image's `cbom` shortcut, which adds `--evidence --deep`, writes the same eight.

Cases 01 to 10 call `crypto.createECDH('prime256v1')` and then give the object its private key in ten different ways. They are one entry, `id-ecDH`, with the curve and ten source locations, one per file. Each location is the line of `createECDH`. The call on the next line, `generateKeys()` or `setPrivateKey(…)`, is in no entry.

The scanner does see that call. Its working file `js-usages.slices.json`, which it leaves beside the output, holds this for case 03:

```text
privateKey: defined by fs.readFileSync at line 5; then setPrivateKey at line 9
ecdh: defined by crypto.createECDH at line 8; then setPrivateKey at line 9, computeSecret at line 10
```

Two more things about the entries. Where the scanner fills `evidence.occurrences`, an entry keeps the file and no line, for at most four files (`MAX_DECLARATION_OCCURRENCES` in `lib/inventory/evidenceUtils.js`); the lines are only in the property `cdx:crypto:sourceLocation`. And no item of `dependencies` refers to a cryptographic asset, as in note 011.

### Does `primitive` say which clock applies?

The reader's point: a signature and a key agreement age differently. A signature matters for as long as the key and what it signed must be trusted. A key agreement matters for as long as the data it protected must stay secret, because traffic can be recorded today and decrypted later. The `primitive` field of an entry is where a CBOM says which of the two an entry is.

`clocks.mjs` sorts the twenty cases with that field alone. A case is placed when one of its entries says `signature`, for a file that signs, or `key-agree`, `kem` or `pke`, for a file that agrees on a key.

| What the file does | Cases | Placed by `primitive` |
| --- | --- | --- |
| Signature | 15 to 18 | 4 of 4 |
| Key agreement | 01 to 14, 19, 20 | 10 of 16 |

The six that are not placed:

| Cases | What the scanner wrote | Why it does not place them |
| --- | --- | --- |
| 11, 14 | `ecPublicKey` and `x25519`, from `generateKeyPairSync`, with no `primitive` | The scanner's label for that call is `key-generation`, which is not a value of the schema, so it leaves the field out and keeps the label in a property, `cdx:crypto:primitive` (`lib/inventory/cryptoAlgorithmFamily.js`). Its documentation says so, and tells a consumer who needs every use to read the properties. The agreement itself is `crypto.diffieHellman(…)`, a call the scanner does not read |
| 12, 13 | No entry | The only cryptography in the file is `crypto.diffieHellman(…)`, which the documentation lists as skipped: its algorithm comes from the key objects |
| 19, 20 | `id-ecDH` with no `primitive`, and `id-ecDH` with `kdf` | WebCrypto's `generateKey` and `importKey` are labelled `key-generation` and `key-management`. `deriveBits` is labelled `kdf` for any algorithm (`WEBCRYPTO_METHOD_PRIMITIVES` in `lib/inventory/analyzer.js`); here it is given ECDH |

The same counts on the files of note 011: in the app, 2 of the 6 entries have no `primitive` (`aes256-GCM` and `rsa`); in the probe, 10 of 19 (the ciphers and every key pair). Two entries of the probe are placed on the wrong side:

- `crypto.sign('sha256', …)` is filed under the entry `sha-256`. In case 18, where nothing else uses SHA-256, that entry says `signature`. In the probe, where the same name is also a hash, an HMAC and two key derivations, it says `hash`.
- `jwt.sign(data, k)` with the library's default, HS256, is `hmacWithSHA256` with `primitive` `signature`. HS256 is an HMAC with a shared secret.

The `kdf` label of `deriveBits`, the HS256 entry and the entries with no `primitive` were reported to the project on 28 November 2026, as [cdxgen issue 4917](https://github.com/cdxgen/cdxgen/issues/4917). The files behind that report are in `upstream/cdxgen/`.

### Can the origin of the key be read at each source line?

`key-entries.mjs` is our trial of that. It reads the files with a JavaScript parser, finds each place where a private key is used, and walks back to where the key gets its value. It follows names inside one file only: a variable to its declaration, a call to a function of the same file. It runs nothing. The column "names" counts what it had to follow to reach the origin.

| Case | How the key gets its value | The scanner's entries | Our trial: origin | Names | Our trial: lifetime |
| --- | --- | --- | --- | --- | --- |
| 01 | A new pair inside the function, on every call | `id-ecDH` | Generated | 0 | One call |
| 02 | One pair made when the module loads | `id-ecDH` | Generated | 0 | The process |
| 03 | Read from disk when the module loads | `id-ecDH` | File | 1 | Longer than the process |
| 04 | Read from disk inside the call that sets it | `id-ecDH` | File | 0 | Longer than the process |
| 05 | An environment variable | `id-ecDH` | Environment | 0 | Longer than the process |
| 06 | Written in the source | `id-ecDH` | Source | 0 | Longer than the process |
| 07 | Passed in by the caller | `id-ecDH` | Argument | 1 | Not in the code |
| 08 | Read from disk by another file of the app | `id-ecDH` | Another file | 1 | Longer than the process |
| 09 | Returned by a function of the same file, which reads it from disk | `id-ecDH` | File | 1, a function | Longer than the process |
| 10 | Fetched from a key service when the function runs | `id-ecDH` | Network | 2 | Not in the code |
| 11 | A new key pair object on every call | `ecPublicKey` | Generated | 1 | One call |
| 12 | A key object made from a PEM file | None | File | 1 | Longer than the process |
| 13 | Key objects passed in by the caller | None | Argument | 1 | Not in the code |
| 14 | One X25519 pair made when the module loads | `x25519` | Generated | 1 | The process |
| 15 | An RSA signing pair made when the module loads | `rsa`, `sha256WithRSAEncryption` | Generated | 1 | The process |
| 16 | A signing key read from a PEM file | `sha256WithRSAEncryption` | File | 1 | Longer than the process |
| 17 | A signing key from an environment variable | `sha256WithRSAEncryption` | Environment | 0 | Longer than the process |
| 18 | Node's own signature, key from a PEM file | `sha-256` | File | 1 | Longer than the process |
| 19 | WebCrypto: a new pair on every call | `id-ecDH`, twice | Generated | 1 | One call |
| 20 | WebCrypto: a key imported from a file | `id-ecDH`, twice | File | 2 | Longer than the process |

The origin matches what each file does in all twenty. In six cases it is on the call itself (01, 02, 04, 05, 06, 17). In ten it takes one name (03, 07, 11 to 16, 18, 19), in one a function of the same file (09), and in two it takes two names (10, 20). In case 08 the trial stops at the `require`: it says the value comes from another file and does not open that file.

Three things the count leaves out:

- **The algorithm takes one more name.** In cases 01 to 10 the call that sets the key, `ecdh.setPrivateKey(…)`, does not name the algorithm. To point the key at the scanner's entry, the trial follows `ecdh` back to `crypto.createECDH(…)`.
- **Generated is not the same as short-lived.** Six keys are generated. Three are made inside a function, on every call (01, 11, 19). Three are made once, when the module loads, and serve every call for as long as the process runs (02, 14, 15). The call is the same; what differs is where it sits.
- **Two origins put the answer outside the code.** A key that arrives as an argument (07, 13) or from a key service (10) can be either kind.

### Is the other side's key ephemeral or static?

`pairs/` writes the same agreement four times. The scanner writes one entry, `id-ecDH`, with four source locations. With `--peers` the trial also walks back from the argument of `computeSecret(…)`:

| File | This side | The other side | The trial reads |
| --- | --- | --- | --- |
| `ephemeral-static.js` | Generated on every call | A public key the app reads from disk | Ephemeral, static |
| `ephemeral-unknown.js` | Generated on every call | Passed in by the caller | Ephemeral, unknown |
| `static-static.js` | Read from disk | A public key the app reads from disk | Static, static |
| `static-unknown.js` | Read from disk | Passed in by the caller | Static, unknown |

When the app keeps the other side's key, the code says so. When the key is passed in, the code does not say, and that is the shape of use 4 in the app of note 011: the trial reads it as ephemeral on this side and unknown on the other.

### Can runtime evidence say it?

Not with the tracer of this image, as we ran it. `runtime/sessions.js` makes five key agreements in one process; this side's key and the other side's key are each new per session or the same for all. Run alone, the four programs count what they saw:

```text
ephemeral here, ephemeral there, 5 sessions: 5 keys here, 5 keys there, 5 secrets
ephemeral here, static there, 5 sessions: 5 keys here, 1 keys there, 5 secrets
static here, ephemeral there, 5 sessions: 1 keys here, 5 keys there, 5 secrets
static here, static there, 5 sessions: 1 keys here, 1 keys there, 1 secrets
```

The answer is in the second number: five different keys from the other side, or one. Then `runtime/trace.sh` runs the same four under `tracebom --trace-crypto --crypto-probe-mode operations`. Each trace holds four shared libraries (glibc, libatomic, libstdc++, libgcc) and no cryptographic entry. The four files do not differ in what they list.

Two reasons can be read without guessing. The Node.js of the image carries its own OpenSSL, so no cryptographic library shows as loaded. And the probes compiled into the tracer (`@cdxgen/safer-exec` 1.3.0) are for AES, MD5 and the SHA family, and for what a TLS connection negotiates and writes. None is for key generation, key agreement, signatures or key encapsulation. The list is in `results-runtime.txt`.

The control did not settle the rest. `runtime/control.py` computes MD5 and SHA-256 through the OpenSSL library of the system, which the probes name. Its trace lists `openssl-libs` as loaded and still has no cryptographic entry. So we cannot tell "these probes do not fire in this container" from "no probe covers a key agreement": both would give the files we got.

Added on 30 November 2026. For a key whose share crosses the network there is a way without a tracer, which Riaan Gouws pointed out after the note was published: in TLS 1.3 a packet capture answers it without probes, because the key shares travel in the clear, in the ClientHello and the ServerHello (Figure 1 of [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846)). Comparing the shares of different handshakes shows whether a key is reused. RFC 9846, published in July 2026, replaces RFC 8446 as the TLS 1.3 standard, and its section 4.3.8 adds a rule RFC 8446 did not have: "Clients and Servers MUST NOT reuse a key share for multiple connections." The same section tells a receiver to accept reuse anyway, because RFC 8446 permitted it, so a reused share never fails a handshake and shows only when shares are compared. This lab could not try it: the five agreements of `runtime/sessions.js` happen inside one process, with nothing on the wire. The check is now in the proposal to OWASP QS04 ([issue 66](https://github.com/OWASP/quantum-security-project/issues/66)), next to the key's scope.

### Does the schema have a place to link a key to an operation?

It has two, and neither says what the key does there.

- `relatedCryptographicAssets`, new in CycloneDX 1.7: a list of `{ type, ref }` on an entry of key material, a certificate or a protocol. It replaces `algorithmRef`, which pointed to the algorithm that generated the key and is now deprecated. An algorithm entry has no such list: a key can name its algorithm, and an algorithm cannot name its key.
- `dependencies`, at the top of the file: `ref`, `dependsOn` and `provides`.

Both name another entry. Neither says whether the key signs, is the one generated, or is only checked.

On how long a key lives, the key entry has `state`, six values the schema takes from NIST SP 800-57 (`pre-activation`, `active`, `suspended`, `deactivated`, `compromised`, `destroyed`), and four dates. It has no word for ephemeral or static and no field for where the value comes from. The object is closed: `control-origin-as-field.json` writes `origin` inside the key entry, and the validator answers `must NOT have additional properties`.

### What CycloneDX can say outside the key entry

Added on 29 November 2026. We looked for a gap to report to the specification and found none: the key entry has no field for it, in 1.7 and in the 2.0 draft, but the standard has three other places.

- **The name of the algorithm.** The registry of algorithm names, [`schema/cryptography-defs.json`](https://github.com/CycloneDX/specification/blob/1.7/schema/cryptography-defs.json#L197), has the pattern `ECDH[E][-{ellipticCurve}]` since the 1.7 tag, and the project reads that E as ephemeral ([issue 1147](https://github.com/CycloneDX/specification/issues/1147) of the specification). A producer that knows the key is made on every call can write `ECDHE-prime256v1` for case 01 and `ECDH-prime256v1` for case 03. cdxgen 13.9.0 writes `id-ecDH` for both. The E says nothing about where a value comes from.
- **Behaviors, in the 2.0 draft.** A blueprint lists what the software does. The taxonomy has `security:cryptography:generatesKey`, `security:cryptography:retrievesKey`, `file:operations:readsFile` and `system:configuration:readsEnvironmentVariable`, and each instance has a trigger (`api-call`, `startup`), its actors and its targets.
- **The rotation of the key, in the 2.0 draft.** `rotation.mechanism` is free text.

`cyclonedx-2.0/` holds the two keys of cases 01 and 03 written each way, against the branch `2.0-dev` at commit af522c0 (27 November 2026). CycloneDX 2.0 was not released on that day: the latest release was 1.7.2.

| File | What it says | The 2.0 draft schema |
| --- | --- | --- |
| `0-same-entry.json` | One algorithm entry and two key entries that differ in name and source location only | Valid |
| `a-algorithm-name.json` | The key of case 01 points to `ECDHE-prime256v1`, the key of case 03 to `ECDH-prime256v1` | Valid |
| `b-behaviors.json` | Case 01 generates its key on every call; case 03 reads a file at start-up and retrieves a stored key | Valid |
| `c-rotation-mechanism.json` | The same, in the free text of `rotation.mechanism` | Valid |
| `control-fields-on-the-key.json` | `ephemeral` and `origin` as fields of the key entry | Refused: `must NOT have additional properties` |

`make-trial.py` writes the five files. `validate20.mjs` is built like the project's own test (Ajv 2020, every module added by its `$id`); as a control it judges the project's own examples, 319 of 319 as their file names say. `validation.txt` is our run. To repeat it, with a checkout of the specification and a `node_modules` folder that has `ajv` 8 and `ajv-formats`:

```bash
python3 cyclonedx-2.0/make-trial.py cyclonedx-2.0
node cyclonedx-2.0/validate20.mjs /path/to/node_modules /path/to/specification --control cyclonedx-2.0/*.json
```

What these three places leave open:

- In the behaviors, ephemeral is read from the trigger (a key generated on every call); no value names it.
- None of the 319 example files of the 2.0 draft uses a `security:cryptography` behavior, so two tools may write the same fact in different ways.
- The free text of `rotation.mechanism` is for a person: two tools will not write the same words.

### Does a key entry at the call give the link a target, and the origin a place?

Yes to both, with the origin as a property. The trial adds one entry per key, at the call that makes or loads it:

```json
{
  "type": "cryptographic-asset",
  "name": "private-key@03-ecdh-file.js:9:2",
  "bom-ref": "crypto/key/private-key@03-ecdh-file.js:9:2",
  "cryptoProperties": {
    "assetType": "related-crypto-material",
    "relatedCryptoMaterialProperties": {
      "type": "private-key",
      "relatedCryptographicAssets": [
        { "type": "algorithm", "ref": "crypto/algorithm/id-ecDH@1.3.132.1.12-prime256v1" }
      ]
    }
  },
  "evidence": {
    "occurrences": [{ "location": "03-ecdh-file.js", "line": 9, "offset": 2, "symbol": "setPrivateKey" }]
  },
  "properties": [
    { "name": "lab:crypto:keyOrigin", "value": "file" },
    { "name": "lab:crypto:keyOriginAt", "value": "03-ecdh-file.js:5:19" },
    { "name": "lab:crypto:keyLifetime", "value": "longer than the process" },
    { "name": "lab:crypto:lookups", "value": "1" },
    { "name": "cdx:crypto:sourceLocation", "value": "03-ecdh-file.js:9:2" }
  ]
}
```

The three files with these entries pass the 1.7 schema check of the image's validator (`schemaValid=true`). 18 of the 20 keys point to at least one entry of the scanner. The two that point to nothing are cases 12 and 13, where the scanner wrote no entry to point to.

In the app of note 011 the trial writes one key for the RSA pair of use 3. It points to two entries: `rsa`, from the line that generates the pair, and `sha256WithRSAEncryption`, from the line of use 6 that signs with it. That is the link the scanner's file does not have.

The key entry at the call was sent to the project on 28 November 2026 as a feature request, [cdxgen issue 4918](https://github.com/cdxgen/cdxgen/issues/4918), with five small files and the output of the trial on them. The files behind that request are in `upstream/cdxgen/`.

The gap behind that request is not specific to one tool: an inventory that records the algorithm and not the key behind it. On the same day it was proposed to the OWASP Quantum Security Project, as a change to entry QS04 (Incomplete Cryptographic Discovery and Inventory) of its Top 10 for Quantum Security Risks: [issue 66](https://github.com/OWASP/quantum-security-project/issues/66). The proposal asks for a record per key on the critical path, with a lifecycle state and an origin.

A scanner that already writes key entries: the SonarQube plugin of note 013. Its CBOM of that note's probe (CycloneDX 1.6) has 39 entries of key material, each at the call that makes the key:

- 36 are typed `secret-key`, key pairs included. The other three are a `public-key`, a `password` and a `salt`.
- 30 have `type` alone, and 9 have `type` and `size`.
- The links are in `dependencies`: 37 from key material to an algorithm, and 3 from an algorithm to key material (two keys and a salt).
- None says where the value comes from. The call is in the occurrence (`KeyPairGenerator#getInstance`, `SecretKeySpec#<init>`), so a reader can tell a generator from a constructor.

### ECDH and ML-KEM, run

The reader's claim: an exchange with new keys on both sides moves to ML-KEM directly, and an agreement between two long-lived keys, which also tells each side who the other is, has no like-for-like replacement. `migration/run.js` runs two sessions of each shape on Node.js 26.12.1 with OpenSSL 3.5.9:

| File | Messages | Bytes sent | Same secret in the next session | Someone without the private keys |
| --- | --- | --- | --- | --- |
| `ecdh-ephemeral.js` | 2 | 130 | No | Nobody to pass for |
| `mlkem-ephemeral.js` | 2 | 2,294 | No | Nobody to pass for |
| `ecdh-static-static.js` | 0 | 0 | Yes | Does not get the secret |
| `mlkem-static.js` | 1 | 1,088 | No | Shares a secret with the key's owner, who cannot tell the sender |

With new keys per session the two are the same exchange, two messages, larger with ML-KEM-768. With long-lived keys they are not. ECDH needs no message, and only the holders of the two private keys reach the secret. ML-KEM has no call that takes "my private key and your public key": the sender encapsulates to a public key, a ciphertext has to travel, and anyone who has the public key can send one.

Scanned, the four files are two entries: `id-ecDH`, with `primitive` `key-agree`, and `ml-kem-768`, with none. The calls `crypto.encapsulate` and `crypto.decapsulate` are in no entry.

## Limits

- One version of one tool, on small files written for this test, on 28 November 2026 (UTC). The version is cdxgen 13.9.0, the first release with the fix of note 011.
- `key-entries.mjs` is a trial, not a scanner. It knows the calls these files use (`createECDH`, `generateKeys`, `setPrivateKey`, `computeSecret`, `diffieHellman`, `decapsulate`, `generateKeyPairSync`, `createPrivateKey`, WebCrypto's `generateKey`, `importKey` and `deriveBits`, `jwt.sign`, `crypto.sign`), and it was written by the people who wrote the files. Twenty of twenty here is not a detection rate. It was not run on real code.
- The trial's lifetime is a reading of the code: "one call" when the key is generated inside a function, "the process" when it is generated at the top of the module, "longer than the process" for a file, the environment or the source. A function called once makes a key that lives as long as the process, and the trial cannot tell. For case 08 it says "longer than the process" without opening the other file.
- In the table of pairs, "ephemeral" stands for "one call", "static" for "the process" and "longer than the process", and "unknown" for "not in the code".
- The properties named `lab:crypto:…` are ours. They are not part of CycloneDX or of cdxgen's property names.
- The trace ran in the Linux virtual machine of Docker Desktop on macOS (kernel 7.0.14-linuxkit), in a privileged container. The control recorded no operation either, so the trace shows what this tracer wrote here, not what its probes can see elsewhere. The TLS probes were not tried: the network was off.
- A traced run keeps none of the program's output and does not report its exit code. Each program is asked to write a file under `traces/`; inside the tracer's sandbox the file comes out empty, and its existence is what shows that the program reached its last line.
- The list of libraries in a trace of Node.js varied between runs: four in the run kept here, six in another, with `openssl-libs` and `gnutls`. The count of cryptographic entries was zero every time.
- The numbers of the Java plugin come from the file of note 013, written by version 1.7.0 of the plugin in CycloneDX 1.6. Nothing was scanned again.
- The sessions of `migration/` happen inside one process, and "bytes sent" is the size of what one side would send. The ML-KEM public key is counted in its DER encoding, 1,206 bytes for a key of 1,184.
- The private key written in case 06 is made up for that file: the bytes 01 to 20 in hexadecimal.
- The scanner's working files (`js-app.atom` and three `js-*.slices.json`) and the output of the `cbom` shortcut are not kept: `run.sh` deletes them after reading them.
- At the top of its output cdxgen prints an environment audit that names a variable of its own image. It is not about this lab.

## Credits

The questions this lab answers came from a reader of note 011, [Riaan Gouws](https://www.linkedin.com/in/riaangouws/), in public comments on the post about its fix, and so did the packet capture added on 30 November 2026. The tests are ours; the questions are theirs.

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license; `tracebom` and the tracer it runs are part of it. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography), whose file from note 013 is read here, is part of the CBOMkit project and is written by its contributors, under the Apache 2.0 license. [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) is by Auth0, under the MIT license. [Babel](https://babeljs.io/), whose parser our trial uses, is by its contributors, under the MIT license. None of them is ours. The files of `keys/`, `pairs/`, `migration/` and `runtime/`, the scripts and the tables above are.
