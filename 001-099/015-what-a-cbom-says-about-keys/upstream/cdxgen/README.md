# Upstream: cdxgen

What the lab of note 015 found in cdxgen 13.9.0 that is worth telling the project, reduced to the smallest code that shows it, and the two reports written from it for [cdxgen/cdxgen](https://github.com/cdxgen/cdxgen).

## What is in the folder

| File | What it is |
| --- | --- |
| `primitive/` | Nine files, one kind of call each: key agreement, key derivation, tokens, a MAC, ciphers, key pairs and a one-call signature. Controls included |
| `key-origin/` | Five files, one key each, with the call that uses it |
| `primitive/package.json`, `key-origin/package.json` and their lock files | The one dependency, `jsonwebtoken` 9.0.3, with a fixed version |
| `run.sh`, `results.txt` | The two scans, the trial on the second, and our run |
| `cbom-primitive.json`, `cbom-key-origin.json` | The CBOMs cdxgen 13.9.0 wrote |
| `cbom-key-origin-with-key-entries.json` | The second one with the key entries of `../../key-entries.mjs` added |
| `issue-1-primitive.md` | The first report: the `primitive` field. Posted as [cdxgen issue 4917](https://github.com/cdxgen/cdxgen/issues/4917); the title and the body as posted |
| `issue-2-key-entries.md` | The second report: a key entry at the call that generates or loads a key. Posted as [cdxgen issue 4918](https://github.com/cdxgen/cdxgen/issues/4918); the title and the body as posted |

Nothing here is installed or started. The scanner reads the files.

## Run it

It needs Docker, `jq` and the image of cdxgen 13.9.0, as the lab does. Every container runs with the network off.

```bash
sh run.sh > results.txt 2>&1
```

## Reading the output

**`primitive/`: 18 entries.**

- A key agreement through WebCrypto is `kdf`. `deriveBits` and `deriveKey` with `{ name: 'ECDH' }` give `id-ecDH` with `primitive` `kdf`, and `deriveBits` with `X25519` gives `x25519` with `kdf`. The control, `crypto.createECDH`, is `id-ecDH` with `key-agree`, so the project has two `id-ecDH` entries.
- A token authenticated with a shared secret is a `signature`: `hmacWithSHA256` for the default of `jwt.sign`, `hmacWithSHA384` for `HS384` by name. The control, `ES256`, is `ecdsaWithSHA256` with `signature`.
- 9 of the 18 have no `primitive`: the HMAC of `createHmac`, the three ciphers and five of the six key pairs. The sixth, `x25519`, shares its entry with the `deriveBits` call and says `kdf`.
- `crypto.sign('sha512', …)` is the entry `sha-512` with `signature`.
- No entry has `cryptoFunctions`.

**`key-origin/`: 5 entries, all algorithms.** No entry of type `related-crypto-material`, and no item of `dependencies` names a cryptographic asset. `generate.js` and `load.js` are one `id-ecDH` entry. `crypto.diffieHellman`, `crypto.encapsulate` and `crypto.decapsulate` have no entry. The trial adds five key entries, one per file, and the result passes the 1.7 schema check.

## What the project already says

The documentation of 13.9.0 (`docs/ADVANCED.md`, "The shape of a cryptographic-asset component") describes part of this as a choice:

- A label the `primitive` enum cannot express is dropped from the field and kept in the property `cdx:crypto:primitive`.
- The field holds one value, so a consumer that needs every use should read the properties.
- `diffieHellman({ privateKey, publicKey })` is skipped, because its algorithm comes from the key objects.

The reports are written with that in mind. The first one separates a value that says something else (`kdf`, `signature`) from a field left empty where the name of the algorithm decides it. The second is a feature request.

## Status

Both reports were written and posted on 28 November 2026.

- The first is [cdxgen issue 4917](https://github.com/cdxgen/cdxgen/issues/4917), with the text of `issue-1-primitive.md`.
- The second is [cdxgen issue 4918](https://github.com/cdxgen/cdxgen/issues/4918), with the text of `issue-2-key-entries.md`.
- The project's guide sends bugs and feature requests to issues and asks that material use of AI be disclosed, with a level. Both texts end with an "AI use" section, level `ai-copilot`, as issue 4896 did. The repository accepts blank issues and has no bug template.
- On 28 November 2026 the tracker had no issue on these points (searched: `deriveBits`, `HS256 primitive`, `hmacWithSHA256`, `cryptoFunctions`, `key-generation primitive`, `related-crypto-material`, `relatedCryptographicAssets`, `ephemeral static key`, `key origin CBOM`), and `lib/inventory/analyzer.js` on `master` was the same file as at tag v13.9.0.
- Both have a "Write-up" section before "AI use", with the link to note 015, as issue 4896 had for note 011.
- The second report first credited "a reader" for the idea. The reader, Riaan Gouws, agreed to be named, and on 30 November 2026 the issue was edited to put their name and link there.
- Not in the reports: the traced runs of the lab. The control recorded nothing there either, so that result needs one more run to say what it shows.
