<!--
Posted on 28 Nov 2026 as https://github.com/cdxgen/cdxgen/issues/4917. The title and the body below the line are
the issue as posted.
Every entry quoted below comes from results.txt of this folder (scan of 28 Nov 2026, cdxgen 13.9.0), and the
line numbers from lib/inventory/analyzer.js and lib/inventory/cryptoAlgorithmFamily.js at tag v13.9.0.
The body ends with a "Write-up" section that links to note 015, as issue 4896 did for note 011.
-->

**Title:** CBOM (JS): `primitive` says `kdf` for WebCrypto ECDH and `signature` for JWT HS256; empty for HMAC, ciphers and key pairs

---

### Versions

cdxgen 13.9.0, image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`, run with `--include-crypto --spec-version 1.7`, the network off and the source mounted read-only. `lib/inventory/analyzer.js` on `master` is the same file as at the tag (compared on 28 November 2026).

This follows #4896. Thank you for #4904: on 13.9.0 the app in the write-up of that report goes from four entries to six.

### What happens

Nine small files give 18 entries (files and full output at the end). Two things about `algorithmProperties.primitive`.

**1. A value that says something else**

| Call | Entry | `primitive` |
| --- | --- | --- |
| `subtle.deriveBits({ name: 'ECDH', public }, privateKey, 256)` | `id-ecDH` | `kdf` |
| `subtle.deriveKey({ name: 'ECDH', public }, privateKey, { name: 'AES-GCM', length: 256 }, …)` | `id-ecDH` | `kdf` |
| `subtle.deriveBits({ name: 'X25519', public }, privateKey, 256)` | `x25519` | `kdf` |
| `jwt.sign(payload, secret)`, the library's default | `hmacWithSHA256` | `signature` |
| `jwt.sign(payload, secret, { algorithm: 'HS384' })` | `hmacWithSHA384` | `signature` |

The controls come out right: `crypto.createECDH('prime256v1')` is `id-ecDH` with `key-agree`, `deriveBits` with `{ name: 'HKDF', hash: 'SHA-256' }` is `hkdfWithSha256` with `kdf`, and `jwt.sign` with `ES256` is `ecdsaWithSHA256` with `signature`. So one project has two `id-ecDH` components: the key agreement made through `node:crypto` is `key-agree`, and the one made through WebCrypto is `kdf`.

The `x25519` entry is shared with `generateKeyPairSync('x25519')` in another file, so that key pair is `kdf` too. Alone in a project, the key pair has no `primitive`.

In these five rows the `cdx:crypto:primitive` properties say `kdf` and `signature` too. `docs/ADVANCED.md` says to query the properties when every usage is needed; here they do not recover it.

**2. Empty, where the enum has a value and the name decides it**

| Call | Entry | `primitive` | `cdx:crypto:primitive` | A value of the 1.7 enum |
| --- | --- | --- | --- | --- |
| `createHmac('sha3-256', key)` | `sha3-256` | none | `hmac` | `mac` |
| `createCipheriv('aes-256-gcm', …)` | `aes256-GCM` | none | `cipher` | `ae` |
| `createCipheriv('chacha20-poly1305', …)` | `chaCha20Poly1305` | none | `cipher` | `ae` |
| `createCipheriv('aes-256-cbc', …)` | `aes256-CBC` | none | `cipher` | `block-cipher` |
| `generateKeyPairSync('ed25519')` | `ed25519` | none | `key-generation` | `signature` |
| `generateKeyPairSync('ml-dsa-65')` | `ml-dsa-65` | none | `key-generation` | `signature` |
| `generateKeyPairSync('ml-kem-768')` | `ml-kem-768` | none | `key-generation` | `kem` |
| `generateKeyPairSync('rsa', …)`, `generateKeyPairSync('ec', …)` | `rsa`, `ecPublicKey` | none | `key-generation` | The name does not decide |

9 of the 18 entries have no `primitive`, and none has `cryptoFunctions`. In the 32-call probe of the write-up linked from #4896 it is 10 of 19 on 13.9.0. I read in `docs/ADVANCED.md` that a label the enum cannot express is dropped on purpose. The rows above are the ones where the name alone seems to settle it.

### Why it matters

A post-quantum migration list is sorted by this field. A key agreement is the urgent kind, because traffic recorded today can be decrypted later: with `kdf`, a WebCrypto ECDH exchange drops out of that list. An HMAC with a shared secret does not belong on it: with `signature`, HS256 tokens sit next to the RSA and ECDSA ones. And a consumer that reads the standard field cannot sort an entry that has none.

### What I found in the sources

At tag v13.9.0:

- `WEBCRYPTO_METHOD_PRIMITIVES` (`lib/inventory/analyzer.js`, line 4183) gives one primitive per method, `kdf` for `deriveBits` and `deriveKey`. Line 5090 uses it whatever the algorithm object names.
- The default of `jwt.sign` is recorded with `recordCryptoAlgorithm(algorithms, "HS256", "signature", …)` (lines 4876 and 4916). For a named algorithm, `CRYPTO_OBJECT_PROPERTY_KEYS` (line 4212) maps `alg`, `algorithm` and `algorithms` to `signature` for any name.
- `NODE_CRYPTO_CALL_PRIMITIVES` (line 4159) has `hmac`, `cipher` and `key-generation`. `lib/inventory/cryptoAlgorithmFamily.js` (line 263) then removes a value that is not in the enum.

### What would help

- For `deriveBits` and `deriveKey`, the primitive of the algorithm the object names: `key-agree` for `ECDH` and `X25519`, `kdf` for `HKDF` and `PBKDF2`.
- For JWT, `mac` for `HS256`, `HS384` and `HS512`.
- `mac` for the `hmac` label, and `ae` or `block-cipher` for a cipher, by its mode.
- For a key pair, the primitive its name decides (`signature` for `ed25519` and `ml-dsa-65`, `kem` for `ml-kem-768`, `key-agree` for `x25519`), and nothing for RSA and EC.
- `cryptoFunctions` has `keygen`, `sign`, `encapsulate` and `keyderive`: it looks like the place for what the `key-generation` label wants to say.

### Also seen

`crypto.sign('sha512', data, privateKey)` is the entry `sha-512` with `primitive` `signature`: the digest is recorded as a signature. The scheme comes from the key object, which is the reason the docs give for skipping `diffieHellman()`.

### Reproduce

From the folder that holds `primitive/`:

```bash
docker run --rm --network none -v "$PWD/primitive:/app:ro" -v "$PWD:/out" ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 --include-crypto --spec-version 1.7 -o /out/cbom-primitive.json /app
```

```bash
jq -r '.components[] | select(.type == "cryptographic-asset") | . as $c | .properties[] | select(.name == "cdx:crypto:sourceLocation") | "\(.value)\t\($c.name)\t\($c.cryptoProperties.algorithmProperties.primitive // "none")\t\([$c.properties[] | select(.name == "cdx:crypto:primitive") | .value] | join(", "))\t\([$c.properties[] | select(.name == "cdx:crypto:sourceType") | .value] | join(", "))"' cbom-primitive.json | sort
```

`primitive/package.json` lists `jsonwebtoken` 9.0.3, with its lock file. Nothing is installed or run.

<details>
<summary>The nine files</summary>

```js
// ---- primitive/a-webcrypto-key-agreement.js
const crypto = require('node:crypto');

// WebCrypto key agreement. deriveBits and deriveKey are the calls that agree on the key.
async function ecdhBits(privateKey, publicKey) {
  return crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
}

async function ecdhKey(privateKey, publicKey) {
  return crypto.subtle.deriveKey({ name: 'ECDH', public: publicKey }, privateKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
}

async function x25519Bits(privateKey, publicKey) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: publicKey }, privateKey, 256);
}

module.exports = { ecdhBits, ecdhKey, x25519Bits };

// ---- primitive/b-webcrypto-hkdf.js
const crypto = require('node:crypto');

// Control: the same call with a key derivation function.
async function derive(keyMaterial, salt, info) {
  return crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, keyMaterial, 256);
}

module.exports = { derive };

// ---- primitive/c-node-ecdh.js
const crypto = require('node:crypto');

// Control: the same key agreement through node:crypto.
function agree(peerPublicKey) {
  const ecdh = crypto.createECDH('prime256v1');
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}

module.exports = { agree };

// ---- primitive/d-jwt-hmac.js
const jwt = require('jsonwebtoken');

// Tokens authenticated with a shared secret: HS256 by default, HS384 by name.
function byDefault(payload, secret) {
  return jwt.sign(payload, secret);
}

function byName(payload, secret) {
  return jwt.sign(payload, secret, { algorithm: 'HS384' });
}

module.exports = { byDefault, byName };

// ---- primitive/e-jwt-signature.js
const jwt = require('jsonwebtoken');

// Control: a token signed with a private key.
function token(payload, privateKey) {
  return jwt.sign(payload, privateKey, { algorithm: 'ES256' });
}

module.exports = { token };

// ---- primitive/f-hmac.js
const crypto = require('node:crypto');

// A MAC through node:crypto.
function tag(key, data) {
  return crypto.createHmac('sha3-256', key).update(data).digest();
}

module.exports = { tag };

// ---- primitive/g-ciphers.js
const crypto = require('node:crypto');

// Three ciphers: two that authenticate the data and one that does not.
function gcm(key, iv) {
  return crypto.createCipheriv('aes-256-gcm', key, iv);
}

function chacha(key, iv) {
  return crypto.createCipheriv('chacha20-poly1305', key, iv);
}

function cbc(key, iv) {
  return crypto.createCipheriv('aes-256-cbc', key, iv);
}

module.exports = { gcm, chacha, cbc };

// ---- primitive/h-key-pairs.js
const crypto = require('node:crypto');

// Six key pairs. For four of them the name says what the key is for.
const pairs = {
  x25519: () => crypto.generateKeyPairSync('x25519'),
  ed25519: () => crypto.generateKeyPairSync('ed25519'),
  mlKem: () => crypto.generateKeyPairSync('ml-kem-768'),
  mlDsa: () => crypto.generateKeyPairSync('ml-dsa-65'),
  rsa: () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }),
  ec: () => crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }),
};

module.exports = { pairs };

// ---- primitive/i-sign-one-call.js
const crypto = require('node:crypto');

// Node's one-call signature: the first argument is the digest, the key decides the rest.
function sign(data, privateKey) {
  return crypto.sign('sha512', data, privateKey);
}

module.exports = { sign };
```

</details>

<details>
<summary>Output: source location, name, primitive, cdx:crypto:primitive, cdx:crypto:sourceType</summary>

```text
a-webcrypto-key-agreement.js:13:9  x25519            kdf        kdf, key-generation     js-ast:node:crypto.generateKeyPairSync, js-ast:webcrypto.deriveBits
a-webcrypto-key-agreement.js:5:9   id-ecDH           kdf        kdf                     js-ast:webcrypto.deriveBits, js-ast:webcrypto.deriveKey
a-webcrypto-key-agreement.js:9:9   aes256-GCM        none       cipher, key-generation  js-ast:node:crypto.createCipheriv, js-ast:webcrypto.deriveKey:derived
a-webcrypto-key-agreement.js:9:9   id-ecDH           kdf        kdf                     js-ast:webcrypto.deriveBits, js-ast:webcrypto.deriveKey
b-webcrypto-hkdf.js:5:9            hkdfWithSha256    kdf        kdf                     js-ast:webcrypto.deriveBits
b-webcrypto-hkdf.js:5:9            sha-256           hash       hash                    js-ast:webcrypto.deriveBits:hash
c-node-ecdh.js:5:15                id-ecDH           key-agree  key-agree               js-ast:node:crypto.createECDH
d-jwt-hmac.js:5:9                  hmacWithSHA256    signature  signature               js-ast:jsonwebtoken.sign:default
d-jwt-hmac.js:9:9                  hmacWithSHA384    signature  signature               js-ast:jsonwebtoken.sign
e-jwt-signature.js:5:9             ecdsaWithSHA256   signature  signature               js-ast:jsonwebtoken.sign
f-hmac.js:5:9                      sha3-256          none       hmac                    js-ast:node:crypto.createHmac
g-ciphers.js:13:9                  aes256-CBC        none       cipher                  js-ast:node:crypto.createCipheriv
g-ciphers.js:5:9                   aes256-GCM        none       cipher, key-generation  js-ast:node:crypto.createCipheriv, js-ast:webcrypto.deriveKey:derived
g-ciphers.js:9:9                   chaCha20Poly1305  none       cipher                  js-ast:node:crypto.createCipheriv
h-key-pairs.js:10:12               ecPublicKey       none       key-generation          js-ast:node:crypto.generateKeyPairSync
h-key-pairs.js:5:16                x25519            kdf        kdf, key-generation     js-ast:node:crypto.generateKeyPairSync, js-ast:webcrypto.deriveBits
h-key-pairs.js:6:17                ed25519           none       key-generation          js-ast:node:crypto.generateKeyPairSync
h-key-pairs.js:7:15                ml-kem-768        none       key-generation          js-ast:node:crypto.generateKeyPairSync
h-key-pairs.js:8:15                ml-dsa-65         none       key-generation          js-ast:node:crypto.generateKeyPairSync
h-key-pairs.js:9:13                rsa               none       key-generation          js-ast:node:crypto.generateKeyPairSync
i-sign-one-call.js:5:9             sha-512           signature  signature               js-ast:node:crypto.sign
asset types: algorithm 18; with no primitive: 9 of 18; with cryptoFunctions: 0
schema check: schemaValid=true
```

</details>

### Write-up

The write-up of the lab this report comes from, with twenty private keys and what the CBOM of 13.9.0 says about them, is published: https://www.appseclab.io/blog/015-what-a-cbom-says-about-keys/

### AI use

`ai-copilot`. The cases, the reading of the sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
