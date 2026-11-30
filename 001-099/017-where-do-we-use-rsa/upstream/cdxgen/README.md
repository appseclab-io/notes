# Upstream: cdxgen

What the lab of note 017 still shows after the fix cdxgen merged on 29 November 2026 ([pull request 4922](https://github.com/cdxgen/cdxgen/pull/4922)), reduced to the smallest code that shows it, and the report written from it for [cdxgen/cdxgen](https://github.com/cdxgen/cdxgen).

## What is in the folder

| File | What it is |
| --- | --- |
| `encryption/` | Seven files, one call of `publicEncrypt` or `privateDecrypt` each: the key as the first argument, inside an options object, behind a name, and with no padding. Two of them are controls |
| `signature/` | Ten files: `privateEncrypt`, `publicDecrypt`, and signatures with a `padding` option. Three of them are controls |
| `encryption/package.json`, `signature/package.json` and their lock files | No dependency. They give the scanner a project to read |
| `check-calls.js` | Runs every file once and checks what each call does: the padding, the digest, and whether the call takes a key that is not RSA |
| `run.sh`, `results.txt` | The run of the calls, the four scans, and our run |
| `cbom-encryption-release.json`, `cbom-signature-release.json` | The CBOMs cdxgen 13.9.0 wrote |
| `cbom-encryption-merged.json`, `cbom-signature-merged.json` | The CBOMs the source at commit `da62d8c` wrote |
| `issue-rsa-calls.md` | The report, on calls and paddings the scanner does not read. Posted as [cdxgen issue 4923](https://github.com/cdxgen/cdxgen/issues/4923); the title and the body as posted |

No key is in the folder. `check-calls.js` makes the keys it needs and writes none to disk.

## Run it

It needs Docker, `jq`, `git`, the image of cdxgen 13.9.0 and a checkout of cdxgen at commit `da62d8c`, as the lab does, and the lab of note 011 beside the lab of note 017. Every container runs with the network off.

```bash
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

## Reading the output

Everything below is the source at `da62d8c`. The release, 13.9.0, is beside it in steps 3 and 4.

**What the calls do (step 1).** Every check passed.

- `publicEncrypt(publicKey, secret)` uses OAEP with SHA-1: its output opens with `oaepHash: 'sha1'` and not with `'sha256'`.
- `publicEncrypt`, `privateDecrypt`, `privateEncrypt` and `publicDecrypt` refuse every key type but `rsa`. Eight others were tried: `rsa-pss`, EC with P-256, EC with SM2, `ed25519`, `x25519`, `dsa`, `ml-kem-768` and `ml-dsa-65`.
- `privateEncrypt` on a DigestInfo block gives the same bytes as `crypto.sign('sha256', …)` with the same key and data.
- With `RSA_NO_PADDING` the same block gives the same output twice, and the output does not open as OAEP.
- A signature made with `padding: RSA_PKCS1_PSS_PADDING` verifies as PSS and not as PKCS #1 v1.5.
- `crypto.sign` takes that `padding` option with an EC key too, and signs with ECDSA. The option alone does not prove the key is RSA.

**`encryption/` (step 3): three of seven files have no entry, and one has the wrong one.**

| File | The call | Entries |
| --- | --- | --- |
| `a-options.js`, a control | `publicEncrypt({ key, oaepHash: 'sha256' }, …)` | `id-RSAES-OAEP` with `pke`, and `sha-256` |
| `b-key.js` | `publicEncrypt(publicKey, …)` | None |
| `c-decrypt-key.js` | `privateDecrypt(privateKey, …)` | None |
| `d-options-name.js` | The options object of `a` behind a name | None |
| `e-own-key.js` | A pair made one line above, then `publicEncrypt(publicKey, …)` | The pair and `rsaEncryption` with `keygen`. Nothing says the key encrypts |
| `f-own-key-options.js`, a control | The same with `{ key: publicKey }` | `id-RSAES-OAEP` with `pke`, linked from the public key |
| `g-no-padding.js` | `publicEncrypt({ key, padding: RSA_NO_PADDING }, …)` | `id-RSAES-OAEP` with `pke`: the entry names a padding the call does not use |

**`signature/` (step 4): two of ten files have no entry, and two name the other scheme.**

| File | The call | Entries |
| --- | --- | --- |
| `a-private-encrypt.js` | `privateEncrypt(privateKey, …)` | None |
| `b-public-decrypt.js` | `publicDecrypt(publicKey, …)` | None |
| `c-sign-own-key.js`, a control | A pair made one line above, then `sign('sha256', data, privateKey)` | `sha256WithRSAEncryption` with `signature` |
| `d-sign-own-key-pss.js` | The same with `{ key: privateKey, padding: RSA_PKCS1_PSS_PADDING }` | `sha256WithRSAEncryption`, family `RSASSA-PKCS1`. The signature is PSS |
| `e-sign-own-pss-key.js`, a control | A pair of type `rsa-pss`, then `sign('sha256', data, privateKey)` | `rsassa-pss` with `signature` |
| `f-sign-pss.js`, `g-verify-pss.js`, `h-sign-pkcs1.js` | A key from outside the file, with a `padding` option | `sha-256` with `hash` |
| `i-createsign-pss.js` | `createSign('RSA-SHA256')`, then `.sign({ key, padding: RSA_PKCS1_PSS_PADDING })` | `sha256WithRSAEncryption`, family `RSASSA-PKCS1`. The signature is PSS |
| `j-sign-key.js`, a control | A key from outside the file, `sign('sha256', data, privateKey)` | `sha-256` with `hash` |

With the release every file of `encryption/` but the two key pairs has no entry, and every `sha-256` of `signature/` is labelled `signature`.

## Where it is in the source

At commit `da62d8c`:

- `lib/inventory/analyzer.js`, line 7448: `publicEncrypt` and `privateDecrypt` are read only when the first argument is an object literal (line 7452).
- `NODE_CRYPTO_CALL_OPERATIONS`, line 4174 of the same file, has no `privateEncrypt` and no `publicDecrypt`.
- `rsaPaddingOf`, line 5321, answers `pkcs1` for `RSA_PKCS1_PADDING` and `oaep` for anything else.
- The options object of a signature is read for `key` only (`resolveKeyDescriptors`, line 5969). `keyUseAlgorithmName`, line 986 of `lib/inventory/cbomutils.js`, names the scheme from the key type and the digest.

## What the project already says

The report leaves out what the project's documentation describes as a choice, or covers another way:

- The digest passed to `crypto.sign` is recorded as a hash, and the key decides the scheme ([`docs/ADVANCED.md`](https://github.com/cdxgen/cdxgen/blob/da62d8ccc6765a4a9ba16ed25313689506b00397/docs/ADVANCED.md), "`primitive` comes from the algorithm, not the call"). So `f`, `g`, `h` and `j` of `signature/` are in the report under "Also seen", with the fact that Node.js takes the option with an EC key, and nothing is asked for them.
- A private key file has no algorithm and no size because "private keys are classified from their PEM header only and never decoded" ([`docs/CBOM_CERTIFICATES.md`](https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/CBOM_CERTIFICATES.md)). The key files of the lab are not in the report.
- The TLS version, the cipher suite and the group of a connection are read from the handshake at run time, by `tracebom` with `--proxy-egress` ([`docs/TRACEBOM.md`](https://github.com/cdxgen/cdxgen/blob/v13.9.0/docs/TRACEBOM.md)). The lab of note 017 scans source and did not run it, so its three TLS cases are not in the report.

Also not in the report: the certificate check of case 11, the key loaded from a key set in case 28, and `node-forge`, a library the scanner does not read.

## Status

Written and posted on 29 November 2026: [cdxgen issue 4923](https://github.com/cdxgen/cdxgen/issues/4923), with the text of `issue-rsa-calls.md`. A second report, on the same calls written other ways, is in the lab of note 018 (`../../../018-rsa-written-2048-ways/upstream/cdxgen/`), not posted.

- On that day, at 19:17 UTC, the tracker had no issue on these points (searched: `publicEncrypt`, `privateEncrypt`, `RSA_PKCS1_PSS_PADDING`, `X509Certificate`, `tls cipher suite`, `private key file algorithm`, `node-forge`, `crypto.sign padding`). `master` was still at `da62d8c`, and 13.9.0 was the latest release. The same held at 22:22 UTC, five minutes before the report was posted.
- The project's guide sends bugs and feature requests to issues and asks that material use of AI be disclosed, with a level. The text ends with an "AI use" section, level `ai-copilot`, as issues 4896, 4917 and 4918 did.
- It has a "Write-up" section before "AI use", with the link to note 017. The note was published later that day, after the text was written.
- Outside code the text writes RSASSA-PKCS1-v1_5 and never "PKCS" followed by the number sign and 1: on GitHub that would link to issue 1 of the repository.
