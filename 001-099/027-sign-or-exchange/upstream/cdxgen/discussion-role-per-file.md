<!-- Posted 7 Dec 2026 as cdxgen Q&A discussion 5017 (https://github.com/cdxgen/cdxgen/discussions/5017). Repro: upstream/repro/merge and split. -->

**Title:** CBOM (JavaScript): how should a reader tell a P-256 signing key from a P-256 ECDH key?

I am trying to answer one question from a CBOM: which uses of a 256-bit curve sign, and which only exchange keys. Hybrid key exchange covers the second group and not the first, so the answer decides what has to be replaced. On master `cdb9f7a` I see two things and I am not sure which are by design.

**1. One file that signs.**

```js
// sign.js
const crypto = require('node:crypto');
const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
crypto.sign('sha256', Buffer.from('release'), privateKey);
```

| Entry | primitive | cryptoFunctions | ellipticCurve |
| --- | --- | --- | --- |
| `ECDSA-P256` | none | keygen | `nist/P-256` |
| `ECDSA-SHA256` | signature | sign | none |

The curve is in one entry and the signing in another, and nothing links them.

**2. The same file beside a file that runs ECDH with P-256** (`a2/ecdh.js`: two `generateKeyPairSync('ec', { namedCurve: 'prime256v1' })` and `crypto.diffieHellman`):

| Entry | primitive | cryptoFunctions | Locations |
| --- | --- | --- | --- |
| `ECDH-P256` | key-agree | keygen, keyderive | a1/sign.js, a2/ecdh.js |
| `ECDSA-SHA256` | signature | sign | a1/sign.js |

The P-256 entry of `sign.js` is now `ECDH-P256`, `key-agree`, in either order of the folders. In a larger tree the entry is named `ECDSA-P256`, `signature`, and has `keygen, keyderive, sign, verify` for all the files that use P-256.

My questions:

- Is one entry per curve, with the functions of every file added together, the intended shape?
- If so, is there a field I am missing that says, per occurrence, what that file does with the key?
- Should the `ECDSA-SHA256` entry link to the key's curve entry?

### AI use

`ai-copilot`. The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
