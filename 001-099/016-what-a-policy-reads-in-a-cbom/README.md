# Note 016: what a policy reads in a CBOM

Lab for the note [What does a policy read in a CBOM? 26 entries, 6 right](https://www.appseclab.io/blog/016-what-a-policy-reads-in-a-cbom/).

Note 015 gave a CBOM generator, cdxgen 13.9.0, small files that use cryptography and read the `primitive` field of what it wrote. A key agreement made through WebCrypto came out as `kdf`, a token authenticated with a shared secret came out as `signature`, and half the entries had no `primitive` at all. That went to the project as [cdxgen issue 4917](https://github.com/cdxgen/cdxgen/issues/4917). This lab asks what happens next: what does a tool that judges a CBOM do with those entries? It gives the two CBOMs of that lab to [CBOMkit](https://github.com/cbomkit/cbomkit), which checks a CBOM against a "quantum-safe" policy, and reads the verdict each entry gets. CBOMkit has three implementations of that check, and the lab runs all three.

## What is in the folder

| File | What it is |
| --- | --- |
| `run.sh`, `results.txt` | Every step below, and our run |
| `make-inputs.py` | Writes `inputs/` from the two CBOMs of note 015, read from the folder beside this one |
| `inputs/crypto-only/` | The two CBOMs with their cryptographic components only, 18 and 8 |
| `inputs/min/` | 26 files, one entry each, cut to the fields the checks read |
| `inputs/twin/` | 18 files: each entry whose label is empty or says something else, with the `primitive` its algorithm has |
| `inputs/control/` | Ten components written by hand, with no OID |
| `inputs/manifest.tsv` | One line per entry: the call it comes from, its label, and the verdict that follows from its algorithm |
| `tables.py` | Prints the tables of `results.txt` from the answers |
| `frontend-local.mjs` | Runs the local check of the CBOMkit frontend under Node.js |
| `upstream/cbomkit/` | What is CBOMkit's own in this test, reduced to eight small files, their run, and the two reports written from it: [CBOMkit issue 387](https://github.com/cbomkit/cbomkit/issues/387) and [CBOMkit issue 388](https://github.com/cbomkit/cbomkit/issues/388). Its own README says how to run it |

No file of CBOMkit is copied here. The policy and the frontend's check are read from a clone of the project, at two fixed commits: release 2.3.0 (`feace38c`, 9 September 2026) and `main` (`b1bef145`, 20 November 2026).

## Run it

It needs Docker, `jq`, `git`, Python 3, Node.js 22 or newer, a clone of CBOMkit and the lab of note 015 beside this folder. Three images: Open Policy Agent 1.15.1 (113 MB on disk), the CBOMkit backend 2.3.0 (1.07 GB) and PostgreSQL 16. The script names them by digest. Cloning and pulling need the network; nothing else does. The policy runs in containers with the network off. The backend, its database and its policy server run on a Docker network with no route out and no published port, and the script removes them when it ends.

```bash
git clone https://github.com/cbomkit/cbomkit /tmp/cbomkit
```

```bash
sh run.sh /tmp/cbomkit > results.txt 2>&1
```

It takes a few minutes. One check by hand, the policy on one component, with the command of [CBOMkit issue 378](https://github.com/cbomkit/cbomkit/issues/378):

```bash
docker run --rm --network none \
  -v /tmp/cbomkit:/w:ro -v "$PWD/inputs:/in:ro" -w /w \
  openpolicyagent/opa:1.15.1 \
  eval -d opa/ -i /in/control/08-ecdh-kdf.json 'data' --format pretty
```

## Reading the output

### Three checks, one field

| Check | Where it runs | When CBOMkit uses it |
| --- | --- | --- |
| The backend's own check, `BasicQuantumSafeComplianceService` | In the backend | By default. `make production` starts no policy server, and the backend logs `Using internal basic compliance service` |
| The sample policy, `opa/quantum_safe.rego` | On Open Policy Agent, asked by the backend | With `make ext-compliance`, or when the backend is pointed at a policy server that answers |
| The frontend's local check, `compliance-local.js` | In the browser | When the request to the backend fails, and in the viewer-only build |

The project's README says the sample policy "replicates the behavior of the internal compliance service". All three start from the same field, `cryptoProperties.algorithmProperties.primitive`. An entry labelled `signature`, `key-agree`, `kem` or `pke` is asymmetric, and a list of names and a list of OIDs then decide between quantum-safe and not. `unknown` and `other` are unknown. Any other label is "not applicable": the checks sort asymmetric algorithms only.

The column "what follows from the algorithm" in `results.txt` is ours, with the checks' own three answers: an asymmetric algorithm that is not post-quantum is quantum-vulnerable, a post-quantum one is quantum-safe, and the rest is not applicable.

### What the entries of note 015 get

| What cdxgen 13.9.0 wrote | Sample policy | Backend's own check | Frontend's local check | What follows from the algorithm |
| --- | --- | --- | --- | --- |
| ECDH and X25519 through WebCrypto, `primitive` `kdf` | `symmetric_na`: NA | Not Applicable | Not Applicable | Quantum-vulnerable |
| `hmacWithSHA256` and `hmacWithSHA384`, `primitive` `signature` | `asymmetric_quantum_safe`: quantum-vulnerable | Not Quantum Safe | Not Quantum Safe | Not applicable |
| No `primitive`: three ciphers, an HMAC, key pairs of RSA, EC, Ed25519, X25519, ML-KEM and ML-DSA, and the ECDH key that WebCrypto makes or imports | No finding | Unknown | Unknown | Depends on the algorithm |

Counted per entry, on the policy of `main` and on the backend of release 2.3.0:

| File | Entries | Sample policy | Backend's own check |
| --- | --- | --- | --- |
| `cbom-primitive.json`, nine small files | 18 | 4 right, 4 wrong, 9 with no finding | 4 right, 4 wrong, 9 Unknown |
| `cbom-keys.json`, the twenty files of note 015 | 8 | 2 right, 1 wrong, 4 with no finding | 2 right, 1 wrong, 4 Unknown |

One entry of each file is left out of the count: `sha-512` and `sha-256` with `primitive` `signature`, which come from `crypto.sign('sha512', …)`. The key decides the algorithm of that signature, and the CBOM does not have the key.

The wrong ones are the same in both checks: the two HMACs, and the `id-ecDH` and `x25519` entries labelled `kdf`. In the policy of release 2.3.0 there is one more per file: `id-ecDH` with `key-agree` comes out as NA. That is [CBOMkit issue 378](https://github.com/cbomkit/cbomkit/issues/378), fixed on `main` on 12 October 2026 and in no release on the day of our run.

Each entry gets the same answer alone, cut to the fields the checks read, as it gets inside its file (column "cut", `same` in all 26).

### The CBOM as written does not get through the backend's own check

Both files, as cdxgen wrote them, get HTTP 500 from the backend's own check. The log names the cause three times, once per request that failed:

```text
Caused by: java.lang.NullPointerException: Cannot invoke "org.cyclonedx.model.component.crypto.CryptoProperties.getAlgorithmProperties()" because "cryptoProperties" is null
at com.ibm.infrastructure.compliance.service.BasicQuantumSafeComplianceService.evaluate(BasicQuantumSafeComplianceService.java:168)
```

The check asks every component for its `cryptoProperties`, and a cdxgen CBOM also lists the packages of the project: 15 components of type `library` in each file. One `library` component alone gives the same answer (`inputs/control/05-library.json`). The counts of the backend in the table above are from the same two files with their cryptographic components only.

The other two checks read the files as written. The frontend's local check skips what is not a `cryptographic-asset` and gives every entry the level the backend gives it: 0 of 18 and 0 of 8 differ. With the policy on a policy server, the backend answers HTTP 200 for both files.

The failure was reported to the project on 29 November 2026, as [CBOMkit issue 387](https://github.com/cbomkit/cbomkit/issues/387). The files behind that report are in `upstream/cbomkit/`.

### An entry with no `primitive`

The backend's own check and the frontend say Unknown, with the message `The asset primitive was not set, which does not allow further categorization`. The sample policy says nothing: no rule produces a finding. Step 4 of `results.txt` shows why, on an RSA entry with an empty `algorithmProperties`:

```text
data.policies.is_algorithm(input.components[0])  =>  true
not data.policies.is_asymmetric(input.components[0])  =>  true
{"value": input.components[0].cryptoProperties.algorithmProperties.primitive}  =>  undefined
```

The entry is an algorithm and is not asymmetric, so the rule for the rest, `symmetric_na`, applies. That rule builds its finding with the value of `primitive`, and with no value it builds nothing.

For the whole file the two paths then part. One component per file, sent to the backend of release 2.3.0:

| The only component of the CBOM | Backend's own check | `globalComplianceStatus` | Backend with the sample policy | `globalComplianceStatus` |
| --- | --- | --- | --- | --- |
| RSA, no `primitive` | Unknown | false | No finding | true |
| ECDH, `primitive` `kdf` | Not Applicable | true | Not Applicable | true |
| ECDH, `primitive` `key-agree` | Not Quantum Safe | false | Not Applicable | true |
| HMAC-SHA256, `primitive` `signature` | Not Quantum Safe | false | Not Quantum Safe | false |
| A `library` | HTTP 500 | | No finding | true |

The project's README describes the first row: a component that matches no rule gets no finding and is shown as unknown, and a CBOM with no finding is taken as quantum-safe. [Issue 342](https://github.com/cbomkit/cbomkit/issues/342) of the project asks to change that. The third row is issue 378 again, this time through the product.

The missing finding was reported the same day, as [CBOMkit issue 388](https://github.com/cbomkit/cbomkit/issues/388). Its files are in `upstream/cbomkit/` too.

### Does the right label fix it?

`inputs/twin/` holds the 18 entries whose label is empty or says something else, each with the `primitive` its algorithm has: `key-agree` for ECDH and X25519, `mac` for the HMACs, `pke` for the RSA pair, `signature` for the EC, Ed25519 and ML-DSA pairs, `kem` for ML-KEM, `ae` and `block-cipher` for the ciphers.

| Check | Right, of 18 | The ones that stay wrong |
| --- | --- | --- |
| Backend's own check, release 2.3.0 | 18 | |
| Frontend's local check, release 2.3.0 | 18 | |
| Sample policy, `main` | 16 | `ml-kem-768` and `ml-dsa-65`: quantum-vulnerable |
| Sample policy, release 2.3.0 | 11 | The same two, and the five with `key-agree`: NA |

The label is what decides. The two that stay wrong on `main` are a known difference between the policy and the backend's own check, [issue 380](https://github.com/cbomkit/cbomkit/issues/380) of the project: the policy compares the name with a list by equality, and an entry with an OID is judged by a list of OIDs that does not have the ones NIST assigned. cdxgen writes `ml-kem-768` with the OID `2.16.840.1.101.3.4.4.2`.

### What the project's tracker already has

Read on 29 November 2026: the 386 issues and pull requests of `cbomkit/cbomkit`, open and closed, and twelve searches that include comments.

- [Issue 378](https://github.com/cbomkit/cbomkit/issues/378), closed: `keyagree` in the policy where the schema says `key-agree`. Fixed on `main` by pull request 379.
- [Issue 380](https://github.com/cbomkit/cbomkit/issues/380), open: post-quantum names with a parameter set come out as quantum-vulnerable in the policy. A comment of 10 November 2026 adds the path through the list of OIDs. Pull request 382 is open.
- [Issue 342](https://github.com/cbomkit/cbomkit/issues/342), open, with pull request 375: a result with no findings should not read as quantum-safe.
- [Issue 260](https://github.com/cbomkit/cbomkit/issues/260), closed in August 2025: the same request failed with a `NullPointerException` when the CBOM had no list of components.
- Before our two reports, no issue on an entry whose `primitive` is missing or says something else, and none on a component without `cryptoProperties`.

## Limits

- One release of CBOMkit, 2.3.0, and the policy of `main` at one commit, on 29 November 2026 (UTC). The backend was not built from `main`; between the two commits the files of the compliance checks differ in `opa/` only, as the top of `results.txt` shows.
- Two small CBOMs, written by one version of one generator from files made for a test. The counts are not rates.
- The sample policy is a sample: the project's README calls it that, and the default is the backend's own check.
- The column "what follows from the algorithm" is our reading of each entry. For a key pair of EC or RSA the schema has no single `primitive`; the twins use `signature` and `pke`, and any asymmetric label gives the same answer.
- The frontend's check ran under Node.js, as a function, on the file of release 2.3.0. No browser was opened: what the screen shows after an HTTP 500 was read in the code (`frontend/src/helpers/api.js` calls the local check when the request fails) and not seen.
- The backend ran with the settings of the `prod` profile of the project's `docker-compose.yaml` and a database that keeps its data in memory. The user and the password of that database are the ones of the project's Makefile, and exist only while the script runs.
- Requests were made from inside the backend's container, with the `curl` the image has.
- We ran on Apple silicon. The digests in `run.sh` are of multi-platform images; the amd64 ones were not run.
- `run.sh` rewrites `inputs/` on every run and deletes its working folder, `work/`, at the end. The answers are kept only as `results.txt` prints them.

## Credits

[CBOMkit](https://github.com/cbomkit/cbomkit) is written by IBM Research Europe–Zurich and its contributors, under the Apache 2.0 license; its files carry the copyright of the Post-Quantum Cryptography Alliance. The policy, the backend and the frontend's check are theirs, and are read or run here, not copied. The command that runs the policy is the one of issue 378, by yechuri-github64. Issue 380 is by san-zrl, and the path through the list of OIDs was described in its comments by 10XAnalytics. Issue 342 is by AAH20.

[Open Policy Agent](https://www.openpolicyagent.org/) is a project of the Cloud Native Computing Foundation, under the Apache 2.0 license. [cdxgen](https://github.com/cdxgen/cdxgen), which wrote the two CBOMs, is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. [PostgreSQL](https://www.postgresql.org/) is by the PostgreSQL Global Development Group, under the PostgreSQL License. None of them is ours. The scripts, the inputs and the tables above are.
