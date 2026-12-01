<!--
Posted on 28 Nov 2026 as https://github.com/cdxgen/cdxgen/issues/4918. The title and the body below the line are
the issue as posted, with the one edit of 30 Nov 2026 described below.
Every entry quoted below comes from results.txt of this folder (scan of 28 Nov 2026, cdxgen 13.9.0). The count on
twenty cases and the refused origin field come from ../../results.txt.
The second paragraph first credited "a reader". The reader, Riaan Gouws, agreed to be named, and on 30 Nov 2026
(19:19:52 UTC) the issue was edited to put their name and link in place of those two words. The project credits ideas with a Helped-by line when it merges work that builds on them.
The body ends with a "Write-up" section that links to note 015, as issue 4896 did for note 011 and issue 4917, the
first report of this folder, does for this note.
-->

**Title:** CBOM (JS): a key entry (`related-crypto-material`) at the call that generates or loads a key

---

### What this asks for

For JavaScript and TypeScript source: one `related-crypto-material` component per key, written at the call that generates or loads it, linked to the algorithm entries through `relatedCryptographicAssets`, and saying where the value of the key comes from.

The idea is not mine. [Riaan Gouws](https://www.linkedin.com/in/riaangouws/) proposed it in public comments on a post about #4896, as the smallest change that gives the link between a key and its algorithm a target, and the origin of a key a place. I tried it on the output of 13.9.0, and this is what I found.

### What 13.9.0 writes

cdxgen 13.9.0, image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`, `--include-crypto --spec-version 1.7`, network off. Five files, one key in each (files and output at the end):

| File | The key | Entries |
| --- | --- | --- |
| `generate.js` | `createECDH`, then `generateKeys()` on every call | `id-ecDH` at 5:15 |
| `load.js` | `createECDH`, then `setPrivateKey(…)` with a key read from disk | `id-ecDH` at 8:15, the same entry |
| `sign.js` | `generateKeyPairSync('rsa', …)` when the module loads, then `jwt.sign` with it | `rsa` at 5:16 and `sha256WithRSAEncryption` at 8:9 |
| `one-call.js` | `generateKeyPairSync('x25519')`, then `crypto.diffieHellman({ privateKey, publicKey })` | `x25519` at 4:14, and nothing for `diffieHellman`, as documented |
| `kem.js` | `generateKeyPairSync('ml-kem-768')`, then `crypto.encapsulate` and `crypto.decapsulate` | `ml-kem-768` at 4:14, and nothing for the two calls |

Five algorithm entries and no `related-crypto-material`. So:

- `generate.js` and `load.js` are one entry with two source locations. One key lives for a call and the other for as long as a file on disk, and the entry cannot tell them apart.
- Nothing ties the `rsa` key to the signature made with it: no item of `dependencies` names a cryptographic asset.
- The agreement and the encapsulation have no entry, because their algorithm is in a key object.

### Why it matters

In a post-quantum migration the key says what the algorithm cannot. An exchange with a new key on each side can move to ML-KEM as it is. An agreement between two long-lived keys cannot: FIPS 203 gives ML-KEM key generation, encapsulation and decapsulation, and no operation that takes "my private key and your public key", so that one is a change of protocol. Telling the two apart starts with knowing whether a key is generated at the call or loaded.

### A trial

A script of mine, about 300 lines on `@babel/parser` and `@babel/traverse`, adds key entries to the file 13.9.0 wrote. It follows names inside one file and runs nothing. For the five files:

| File | Key entry at | Origin | Lifetime, read from the code | Points to |
| --- | --- | --- | --- | --- |
| `generate.js` | `generateKeys` 6:2 | Generated | One call | `id-ecDH` |
| `load.js` | `setPrivateKey` 9:2 | A file, `readFileSync` at 5:19 | Longer than the process | `id-ecDH` |
| `sign.js` | `generateKeyPairSync` 5:16 | Generated | The process | `rsa` and `sha256WithRSAEncryption` |
| `one-call.js` | `generateKeyPairSync` 4:14 | Generated | The process | `x25519` |
| `kem.js` | `generateKeyPairSync` 4:14 | Generated | The process | `ml-kem-768` |

The entry of `sign.js`, trimmed:

```json
{
  "type": "cryptographic-asset",
  "name": "private-key@sign.js:5:16",
  "bom-ref": "crypto/key/private-key@sign.js:5:16",
  "cryptoProperties": {
    "assetType": "related-crypto-material",
    "relatedCryptoMaterialProperties": {
      "type": "private-key",
      "relatedCryptographicAssets": [
        { "type": "algorithm", "ref": "crypto/algorithm/rsa@2.5.8.1.1-2048" },
        { "type": "algorithm", "ref": "crypto/algorithm/sha256WithRSAEncryption@1.2.840.113549.1.1.11" }
      ]
    }
  },
  "properties": [
    { "name": "lab:crypto:keyOrigin", "value": "generated" },
    { "name": "lab:crypto:keyOriginAt", "value": "sign.js:5:16" },
    { "name": "lab:crypto:keyLifetime", "value": "the process" }
  ]
}
```

What the trial showed:

- The file with the five key entries passes `cdx-validate` for 1.7 (`schemaValid=true`).
- 1.7 has no field for the origin. Written inside `relatedCryptoMaterialProperties`, it fails with `must NOT have additional properties`, so it went into properties. Their names are mine.
- Generated is not the same as short-lived. The same call makes a key per call inside a function, and a key for the life of the process at the top of a module. The entry needs that second fact.
- On twenty ways of giving a private key its value, the origin was on the call itself in 6, one name away in 11, two names away in 2, and in another file in 1.
- The scan already holds the two ends. For `load.js`, `js-usages.slices.json` says that `privateKey` is defined by `fs.readFileSync` at line 5 and then goes to `setPrivateKey` at line 9.
- cdxgen writes `related-crypto-material` components elsewhere already (`lib/inventory/certificates.js`). This asks for the same from the source analysis.

### What it would also give

`diffieHellman()`, `crypto.sign()`, `encapsulate()` and `decapsulate()` take their algorithm from a key object. With a key entry at the call that makes that object, they have something to resolve it from, and could be listed.

### What I can do

Adapt the cases, test a branch, or send the script. If the shape or the property names should be different, tell me and I will run it again.

### Reproduce

From the folder that holds `key-origin/`:

```bash
docker run --rm --network none -v "$PWD/key-origin:/app:ro" -v "$PWD:/out" ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 --include-crypto --spec-version 1.7 -o /out/cbom-key-origin.json /app
```

```bash
jq '[.components[] | select(.cryptoProperties.assetType == "related-crypto-material")] | length' cbom-key-origin.json
```

`key-origin/package.json` lists `jsonwebtoken` 9.0.3, with its lock file. Nothing is installed or run.

<details>
<summary>The five files</summary>

```js
// ---- key-origin/generate.js
const crypto = require('node:crypto');

// A new key pair inside the function, on every call
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };

// ---- key-origin/kem.js
const crypto = require('node:crypto');

// Key encapsulation, with a key pair made when the module loads
const local = crypto.generateKeyPairSync('ml-kem-768');

function send() {
  return crypto.encapsulate(local.publicKey);
}

function receive(ciphertext) {
  return crypto.decapsulate(local.privateKey, ciphertext);
}

module.exports = { send, receive };

// ---- key-origin/load.js
const crypto = require('node:crypto');
const fs = require('node:fs');

// A private key read from disk when the module loads
const privateKey = fs.readFileSync('/etc/app/ecdh.key');

function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.setPrivateKey(privateKey);
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };

// ---- key-origin/one-call.js
const crypto = require('node:crypto');

// The one-call key agreement, with a key pair made when the module loads
const local = crypto.generateKeyPairSync('x25519');

function agree(peerPublicKey) {
  return crypto.diffieHellman({ privateKey: local.privateKey, publicKey: peerPublicKey });
}

module.exports = { agree };

// ---- key-origin/sign.js
const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

// A signing key pair made when the module loads, and the token it signs
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function token(user) {
  return jwt.sign({ sub: user.id }, signing.privateKey, { algorithm: 'RS256' });
}

module.exports = { token };
```

</details>

<details>
<summary>Output of the scan: source location, name, primitive, cdx:crypto:primitive, cdx:crypto:sourceType</summary>

```text
generate.js:5:15  id-ecDH                  key-agree  key-agree       js-ast:node:crypto.createECDH
kem.js:4:14       ml-kem-768               none       key-generation  js-ast:node:crypto.generateKeyPairSync
load.js:8:15      id-ecDH                  key-agree  key-agree       js-ast:node:crypto.createECDH
one-call.js:4:14  x25519                   none       key-generation  js-ast:node:crypto.generateKeyPairSync
sign.js:5:16      rsa                      none       key-generation  js-ast:node:crypto.generateKeyPairSync
sign.js:8:9       sha256WithRSAEncryption  signature  signature       js-ast:jsonwebtoken.sign
asset types: algorithm 5; with no primitive: 3 of 5; with cryptoFunctions: 0
items of dependencies that name a cryptographic asset: 0
schema check: schemaValid=true
privateKey: defined by fs.readFileSync at line 5; then setPrivateKey at line 9
ecdh: defined by crypto.createECDH at line 8; then setPrivateKey at line 9, computeSecret at line 10
```

</details>

<details>
<summary>Output of the trial</summary>

```text
file         key made or loaded at     origin     origin at  names looked up  lifetime                 points to                                                 what the file does
generate.js  generateKeys 6:2          generated  6:2        0                one call                 id-ecDH (key-agree)
kem.js       generateKeyPairSync 4:14  generated  4:14       1                the process              ml-kem-768 (no primitive)
load.js      setPrivateKey 9:2         file       5:19       1                longer than the process  id-ecDH (key-agree)
one-call.js  generateKeyPairSync 4:14  generated  4:14       1                the process              x25519 (no primitive)
sign.js      generateKeyPairSync 5:16  generated  5:16       1                the process              rsa (no primitive) + sha256WithRSAEncryption (signature)
5 key entries added to the 20 components of the scanner; written to cbom-key-origin-with-key-entries.json
schema check: schemaValid=true
```

</details>

### Write-up

The write-up of the lab this request comes from, with twenty private keys, the trial and the key entry it writes, is published: https://www.appseclab.io/blog/015-what-a-cbom-says-about-keys/

### AI use

`ai-copilot`. The cases, the script and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
