# Note 017: where do we use RSA

Lab for the note [Where do we use RSA? 31 uses, 15 in the CBOM](https://www.appseclab.io/blog/017-where-do-we-use-rsa/).

When a rumour says an algorithm is broken, the first question a team gets is where it uses that algorithm. A CBOM is the file meant to answer. This lab plants 31 uses of RSA in Node.js, runs each one, has a CBOM generator, cdxgen, write the CBOM, and reads it case by case for four things: is the use listed as RSA, with which key size, in which role, and with which key. Then it gives the CBOM to the three compliance checks of [CBOMkit](https://github.com/cbomkit/cbomkit) and reads which uses get a verdict.

It does all of that twice: with the release, cdxgen 13.9.0, and with the source of a fix that was merged on the day of our run and is in no release yet.

Whether the answer changes with the way the code is written is another lab: [note 018](https://www.appseclab.io/blog/018-rsa-written-2048-ways/) (`../018-rsa-written-2048-ways/`) takes eight uses and writes each one 256 ways.

The role matters because RSA does two jobs. When it signs, a break lets someone forge from that day on, and a new key and a new algorithm end the exposure. When it hides a secret, by encrypting data or the key that encrypts the data, a break also opens what was recorded before it.

## What is in the folder

| File | What it is |
| --- | --- |
| `uses/` | 31 files, one use of RSA each, with the `package.json` and the lock file of the three libraries they call |
| `cases.json` | One line per case: what RSA does there, the scheme, the key size of our run, where that size is written, and the key or certificate file the case reads |
| `make-fixtures.js` | Makes the keys and the certificate the cases read, in `uses/fixtures/`. The folder is ignored by git and every run makes new ones: no private key is in the repository |
| `run-uses.js` | Runs every case once and checks its result with code of our own |
| `variants/` | One call with RSA written eight ways. Read by the scanner and never run |
| `upstream/cdxgen/` | What is still open after the merged fix, in 17 small files that run, and the report written from it for the project, posted as [cdxgen issue 4923](https://github.com/cdxgen/cdxgen/issues/4923). It has its own README |
| `read-cbom.mjs` | Reads a CBOM case by case |
| `verdicts.mjs` | Prints what the checks of CBOMkit answered, entry by entry and case by case |
| `run.sh`, `results.txt` | Every step below, and our run |
| `cbom-uses.json` | The CBOM the release wrote, with the keys and the certificate in the folder |
| `cbom-uses-no-keys.json` | The same scan with `uses/fixtures/` hidden, as when keys are kept out of the repository |
| `cbom-uses-merged.json` | The CBOM the merged fix wrote for the same folder |

## The release and the merged fix

cdxgen 13.9.0 came out on 27 November 2026. Note 015 was tested on it, and two reports went to the project the next day: [issue 4917](https://github.com/cdxgen/cdxgen/issues/4917), on the `primitive` field, and [issue 4918](https://github.com/cdxgen/cdxgen/issues/4918), asking for an entry for each key. [Pull request 4922](https://github.com/cdxgen/cdxgen/pull/4922) closes both. It was merged on 29 November 2026 at 16:49 UTC, half an hour after our first run of this lab, and it goes well beyond the two reports.

No release had it on that day. So the second column of every table below is that source, commit `da62d8c`, run inside the image of 13.9.0 with the dependencies the image has. The script that does it is the one of note 011's lab (`../011-what-is-a-cbom/merged-fix/run.sh`): it checks first that the source asks for no dependency the image lacks.

## Run it

It needs Docker, `jq`, `git`, `npm`, a clone of CBOMkit, a checkout of cdxgen at the merge commit, and the labs of notes 011 and 016 beside this folder. Four images: cdxgen 13.9.0 (16.5 GB on disk; the script names the `arm64` tag), Open Policy Agent 1.15.1, the CBOMkit backend 2.3.0 and PostgreSQL 16, the last three by digest. Installing the libraries, cloning and pulling need the network; nothing else does. Every container runs with the network off, and the scanned folder is mounted read-only. The backend of CBOMkit, its database and its policy server share a Docker network with no route out and no published port, and the script removes them when it ends.

```bash
npm ci --ignore-scripts --prefix uses
```

```bash
git clone https://github.com/cbomkit/cbomkit /tmp/cbomkit
```

```bash
git clone https://github.com/cdxgen/cdxgen /tmp/cdxgen
```

```bash
git -C /tmp/cdxgen checkout da62d8ccc6765a4a9ba16ed25313689506b00397
```

```bash
sh run.sh /tmp/cbomkit /tmp/cdxgen > results.txt 2>&1
```

It takes about two minutes. Without the second path the merged fix is left out, and without the first the script stops after the scans.

## The 31 uses

| Cases | What RSA does | Through |
| --- | --- | --- |
| 01 to 11 | Signs, or checks a signature | `createSign`, `createVerify`, `crypto.sign`, `crypto.verify`, WebCrypto, `jsonwebtoken` with RS256 and PS256, `node-forge`, the signature of a certificate |
| 12 to 19 | Hides a secret | `publicEncrypt` with three paddings, `privateDecrypt`, an envelope with AES-256-GCM, WebCrypto `encrypt` and `wrapKey`, an encrypted token (JWE) through `jose` |
| 20 to 28 | Key pairs | `generateKeyPair` with 1,024, 2,048, 3,072 and 4,096 bits, the size written in the call, in a constant and in the environment; `rsa-pss`; WebCrypto; a private key read from a file; a public key read from a key set (JWKS) |
| 29 to 31 | TLS | An HTTPS server with the defaults, a TLS server limited to a suite with RSA key exchange, an HTTPS client |

Each file has one use, and its first comment says which. In cases 01 to 19 the key arrives as an argument, so the only RSA call of the file is the use itself.

## Reading the output

### Every case runs

`run-uses.js` verifies each signature, opens each ciphertext, measures each key pair and makes a handshake with each server: 31 cases, 31 ran as `cases.json` says. Three things the run shows and the code does not say:

- `crypto.publicEncrypt(publicKey, secret)`, with no options, encrypts with OAEP and SHA-1 (case 14).
- The HTTPS server of case 29, with the defaults of Node.js 26.12.1 and OpenSSL 3.5.9, agrees on TLS 1.3 with the group `X25519MLKEM768` when our client uses its defaults too. There RSA only signs. The same server, given a client that offers only TLS 1.2 with `AES256-GCM-SHA384`, agrees on `TLS_RSA_WITH_AES_256_GCM_SHA384`, with no ephemeral key: the client encrypts the secret of the session to the key of the certificate. Which job RSA does on that server is the client's choice.
- The client of case 31 gets both, from two servers, with the same code.

### Is the use listed as RSA?

An entry "says RSA" here when its name contains `rsa`, or its OID is under PKCS #1 (`1.2.840.113549.1.1`) or is `2.5.8.1.1`, or its `algorithmFamily` starts with `RSA`. A case is listed as RSA when an algorithm entry of that kind points to its file.

| Group | Cases | Listed as RSA, release | Listed as RSA, merged fix |
| --- | --- | --- | --- |
| Signature | 11 | 6 | 7 |
| Encryption | 8 | 2 | 7 |
| Key pairs | 9 | 7 | 7 |
| TLS | 3 | 0 | 0 |
| All | 31 | 15 | 21 |

The other cases, by column:

| | Release | Merged fix |
| --- | --- | --- |
| Listed under another name | 4: cases 02, 04, 16, 19 | 2: cases 02, 04 |
| Not listed | 12 | 8: cases 10, 11, 14, 27, 28, 29, 30, 31 |

What the release leaves out, and the merged fix reads:

- `publicEncrypt` and `privateDecrypt` (12, 13, 15, 16). The release's list of the `node:crypto` calls it reads, [`NODE_CRYPTO_CALL_PRIMITIVES`](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/inventory/analyzer.js#L4159), has neither. With the release the envelope (16) is `aes256-GCM` alone.
- `PS256` (06) and the `RSA-OAEP-256` of an encrypted token (19). The release detects both names and leaves them out, and says so only in debug mode: `Skipped 2 detected algorithm name(s) without an OID mapping: PS256, RSA-OAEP-256.` The project's [documentation](https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/ADVANCED.md) describes the rule: a name with no OID in any registry is skipped rather than written without one. The merged fix maps them to `rsassa-pss` and `id-RSAES-OAEP`.

What neither lists:

- `crypto.publicEncrypt(publicKey, secret)`, the key passed as it is (14). The merged fix reads the call when its first argument is an object. `variants/` has one call written eight ways:

| The call | Release | Merged fix |
| --- | --- | --- |
| `publicEncrypt(key, data)` | Nothing | Nothing |
| `publicEncrypt({ key }, data)` | Nothing | `id-RSAES-OAEP`, `pke` |
| `publicEncrypt({ key, oaepHash: 'sha256' }, data)` | Nothing | `id-RSAES-OAEP`, `pke`, and `sha-256`, `hash` |
| `publicEncrypt({ key, padding: RSA_PKCS1_OAEP_PADDING }, data)` | Nothing | `id-RSAES-OAEP`, `pke` |
| `publicEncrypt({ key, padding: RSA_PKCS1_PADDING }, data)` | Nothing | `rsaEncryption`, `pke` |
| `privateDecrypt(key, data)` | Nothing | Nothing |
| `sign('sha256', data, { key, padding: RSA_PKCS1_PSS_PADDING })` | `sha-256`, `signature` | `sha-256`, `hash` |
| `privateEncrypt(key, data)` | Nothing | Nothing |

  `upstream/cdxgen/` takes these calls further, each one run and checked. Three more results from it, all with the merged fix: `publicEncrypt` with `padding: RSA_NO_PADDING` is listed as `id-RSAES-OAEP`; a signature with PSS padding, made with an RSA key the scanner follows, is listed as `sha256WithRSAEncryption`; and a key pair made one line above `publicEncrypt(publicKey, …)` is listed with nothing that says it encrypts.

- `crypto.sign('sha256', …)` and `crypto.verify('sha256', …)` (02, 04): an entry named `sha-256`. The key decides the algorithm of that signature, and the key is not in the call. In case 02 the call names a padding only RSA has, and the entry is the same. Node.js takes that option with an EC key too, and signs with ECDSA (`upstream/cdxgen/check-calls.js`): the option is a hint, not proof.
- `node-forge` (10) is listed as a library, with the file that imports it. Its RSA is not an entry.
- The certificate check (11), the two key loads (27, 28) and the three TLS cases have no algorithm entry. The merged fix writes a key entry for 27 and 28, with no algorithm.

With the libraries installed in `uses/node_modules` the release gives the same algorithm entries, at the same places (step 6). With a project type, `-t js`, the release writes the 17 packages and no cryptographic entry at all; the merged fix writes the same 41 either way. That is [issue 4920](https://github.com/cdxgen/cdxgen/issues/4920), which the maintainer opened and the same pull request closes. We did not pass `-t`.

### Which field says RSA?

| | Release | Merged fix |
| --- | --- | --- |
| Entries that say RSA | 14 | 13 |
| Names | 8 | 7 |
| OIDs | 5 | 4 |
| Families | 3 | 3 |

In the release a key pair from `generateKeyPair` is `rsa`, with the OID `2.5.8.1.1` and no family, while the key of the certificate is `RSA` and a WebCrypto signature is `rsaEncryption`, both with the OID `1.2.840.113549.1.1.1`. The merged fix writes the key pair as `rsaEncryption`. Counted on the cases each search reaches through an algorithm entry at the call:

| Search | Release, of 31 | Merged fix, of 31 |
| --- | --- | --- |
| Name is `rsa`, in any case | 5 | 0 |
| OID under PKCS #1 | 10 | 21 |
| `algorithmFamily` starts with `RSA` | 10 | 15 |
| Any of the three fields | 15 | 21 |

In the release no single field reaches every listed case, and the five key pairs, the 1,024-bit one included, are found by the name alone. After the fix the OID reaches all 21. The family still misses the six cases whose entry is `rsaEncryption`.

### Key size

The size is in the CBOM where the code has it in the call or in a constant of the file: six of six (20, 21, 22, 23, 25, 26), all right, in both columns. For the size taken from the environment (24) the entry has no size, and not the default written in the code, which our run did not use. No entry has a wrong size.

In the other cases the size belongs to the key, and the key is an argument, a file or a certificate. The only size the CBOM has for those is the one of the certificate's public key, `RSA-2048`.

### Role

The schema's field for the role is `primitive`. Asked only where the case has one role and the CBOM has an entry that says RSA at its call:

| | Release | Merged fix |
| --- | --- | --- |
| Cases asked | 10 | 16 |
| `primitive` says the role | 6 | 15 |
| `primitive` empty | 4 | 1 |
| `primitive` says another role | 0 | 0 |
| `algorithmFamily` says the role | 10 | 15 |

In the release every entry of a signature call has `signature`, and no entry has `pke`: the scanner's own labels, `cipher`, `key-management` and `key-generation`, are in the property `cdx:crypto:primitive`. That is issue 4917. The merged fix takes the `primitive` from the algorithm, and the encryption cases get `pke`.

The one left empty after the fix is case 15, encryption with PKCS #1 v1.5 padding. Its entry is `rsaEncryption`, the same component as the signature of case 08 and the key pair of case 24, with `cryptoFunctions` `keygen`, `encrypt` and `sign` and no `primitive`. Alone in a folder, the same call gets `pke` (the fifth row of the variants).

The plain RSA key pairs have no `primitive` in either column: what they are for is in the code that uses them later.

In the release the `sha-256` entry has `primitive` `signature`. The pull request explains it: the label of an entry several calls share was the one of the first call to reach it, so it depended on the order of the files. Here `02-sign-oneshot-pss.js` comes first. After the fix it is `hash`.

### Keys and certificates

| | Release | Merged fix |
| --- | --- | --- |
| Key entries written at a call | 0 | 21, in 13 cases |
| Of those, private, public, secret | | 9, 11, 1 |
| Origin: generated, unknown, file | | 15, 5, 1 |
| That point to an algorithm that says RSA | | 18, and 12 of them have a size |

With the release no entry of key material is written at a call: that is note 015's result again, and the request of issue 4918. With the merged fix each `generateKeyPair`, `importKey`, `createPrivateKey` and `createPublicKey` gets one, per half of a pair. The 1,024-bit key of case 21 now has an entry of its own: `private-key`, size 1024, origin `generated`, pointing to `rsaEncryption` 1024 and to its public half.

Two key entries point to no algorithm: the private key read from a file (27, origin `file`) and the public key taken from a key set (28, origin unknown). Nothing in the code says what they are.

The files are the same in both columns. With `uses/fixtures/` in the scanned folder, the CBOM has an entry for each PEM file and for the certificate:

| File | Entry | Size | Algorithm |
| --- | --- | --- | --- |
| `server.key`, `service.key`, `signing.key` | `private-key`, format PKCS8 | none | none |
| `signing.pub` | `public-key`, format SPKI | none | none |
| `server.crt` | `certificate`, with subject, validity, key usage and fingerprint | | Linked to `SHA256-RSA` |
| `server.crt` | `public-key` `RSA-2048` | 2048 | Linked to `RSA` |

So the three private keys are listed, and none says that it is RSA or how long it is; `service.key` has 3,072 bits. That is a choice the project documents: "[private keys are classified from their PEM header only and never decoded](https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/CBOM_CERTIFICATES.md)". The certificate says both. The key set of case 28 (`partner-jwks.json`) has no entry. Nothing links the entry of a file to the code that reads it: in case 27 the path is an argument, and the key entry of the call and the entry of `service.key` are two entries.

With the folder hidden (step 7) the release's CBOM has 13 entries, all algorithms. For the three TLS cases and the certificate check of case 11, that file has nothing. For a TLS connection the project has another tool: `tracebom` with `--proxy-egress` reads the version, the cipher suite and the group from the handshake at run time ([`docs/TRACEBOM.md`](https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/TRACEBOM.md)). This lab scans source and did not run it.

### What the three checks of CBOMkit answer

Note 016 describes the three checks. Every case here is RSA, so the answer that follows from the algorithm is the same for all 31: not quantum-safe. A case is reported when an algorithm entry at its call that says RSA is called Not Quantum Safe.

| Group | Cases | Reported, release | Reported, merged fix |
| --- | --- | --- | --- |
| Signature | 11 | 6 | 7 |
| Encryption | 8 | 0 | 6 |
| Key pairs | 9 | 0 | 2 |
| TLS | 3 | 0 | 0 |
| All | 31 | 6 | 15 |

| The other cases | Release | Merged fix |
| --- | --- | --- |
| Only an entry that does not say RSA is reported | 5: cases 02, 04, 17, 18, 26 | 0 |
| Algorithm entries, and no verdict | 8 | 8: cases 02, 04, 15, 20 to 24 |
| No algorithm entry | 12 | 8 |

The five answers (the sample policy at two commits, the backend's own check, the backend with the policy, the frontend's local check) are the same for every case, in both columns.

- With the release, no use where RSA hides a secret is reported through an entry that says RSA. With the merged fix six of the eight are: their entry has `pke`.
- The five reported "through another entry" with the release are the `sha-256` entry labelled `signature`. After the fix that entry is `hash`, Not Applicable, and cases 02 and 04 have no verdict.
- The five plain RSA key pairs get no finding from the policy and Unknown from the other two checks in both columns, the 1,024-bit one included: `rsaEncryption` has no `primitive`. The new key entries are not algorithms, and get the same.
- The backend's own check answers HTTP 500 to both CBOMs as written, because of their 17 `library` components. That is [CBOMkit issue 387](https://github.com/cbomkit/cbomkit/issues/387), from note 016. The entry-by-entry answers of that check are from the same files with their cryptographic components only.
- The sample policy reports `RSA` and `SHA256-RSA`, the two algorithms of the certificate, through another rule, `nist_qs_level`: those two entries carry `nistQuantumSecurityLevel: 0`. No entry that comes from a call has that field. The backend's own check and the frontend say Unknown for both.

## Limits

- The lab does not test whether RSA is broken, and says nothing about any claim that it is. It tests what an inventory answers when the question is asked.
- The second column is not a release. It is the source of one commit of cdxgen's main branch, run with the dependencies of the 13.9.0 image. A release that has the fix can give other numbers.
- One generator, on files made for a test, in one language. The counts are not rates. The SonarQube plugin of note 013 was not run on these roles.
- "Says RSA" is our reading of three fields, written at the top of `read-cbom.mjs`.
- The role of a case is ours, in `cases.json`. Key pairs that can do both jobs, and the TLS cases where the other side decides, are not asked for a role.
- CBOMkit's checks answer one question, quantum-safe or not. They have no verdict for "broken by a classical attack", and would say the same of ECDH. Same versions as in note 016: release 2.3.0 and `main` at `b1bef145`.
- `uses/fixtures/` is made on every run, so the fingerprints, the serial number and the dates in the three CBOMs change from run to run. The counts do not depend on them.
- The TLS handshakes are on the loopback address of one container, with a self-signed certificate, on one version of Node.js and OpenSSL. `getEphemeralKeyInfo()` is what says there is no ephemeral key; the lab does not decrypt a recorded session.
- What is still open after the merged fix went to the project on 29 November 2026 as [cdxgen issue 4923](https://github.com/cdxgen/cdxgen/issues/4923), with the text of `upstream/cdxgen/issue-rsa-calls.md`: the key passed directly to `publicEncrypt` and `privateDecrypt`, `privateEncrypt` and `publicDecrypt`, and the `padding` option. Before that the project's tracker had no issue on these points. The TLS calls, the certificate check and the key files are not in the report: the first has a run-time tool we did not run, and the last is a documented choice.
- We ran on Apple silicon. `run.sh` deletes its working folder, `work/`, at the end.

## Credits

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license. Pull request 4922, the merged fix this lab runs, is his. [CBOMkit](https://github.com/cbomkit/cbomkit) is written by IBM Research Europe–Zurich and its contributors, under the Apache 2.0 license; its files carry the copyright of the Post-Quantum Cryptography Alliance. Its policy, its backend and its frontend's check are read or run here, not copied. [Open Policy Agent](https://www.openpolicyagent.org/) is a project of the Cloud Native Computing Foundation, under the Apache 2.0 license. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. [PostgreSQL](https://www.postgresql.org/) is by the PostgreSQL Global Development Group, under the PostgreSQL License.

The three libraries the cases call are installed from npm and not copied here: [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) by Auth0 (MIT), [jose](https://github.com/panva/jose) by Filip Skokan (MIT) and [node-forge](https://github.com/digitalbazaar/forge) by Digital Bazaar (BSD-3-Clause or GPL-2.0).

None of them is ours. The cases, the scripts and the tables above are.
