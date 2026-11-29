<!--
Draft, not posted. The title and the body below the line are the text to paste.
Every entry quoted below comes from results.txt of this folder (run of 29 Nov 2026: the cdxgen source at commit
da62d8c inside the image of 13.9.0), and the line numbers from lib/inventory/analyzer.js and
lib/inventory/cbomutils.js at that commit.
The body ends with a "Write-up" section that links to note 017, as the earlier reports did. The note is a draft:
on 29 Nov 2026 the link answered 404. The section says "is published", so the note goes out first, or the section
goes in by an edit of the issue.
Outside code the signature scheme is written RSASSA-PKCS1-v1_5, never with the number sign: on GitHub a bare
number sign followed by 1 links to issue 1 of the repository.
-->

**Title:** CBOM (JS): `publicEncrypt(key, …)` and `privateEncrypt` give no entry, and the RSA `padding` option is misread

---

### Versions

The cdxgen source at commit `da62d8c` (the merge of #4922, the head of `master` on 29 November 2026), run inside the image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64` with the dependencies that image has. Flags `--include-crypto --spec-version 1.7`, the network off, the code mounted read-only. Node.js 26.12.1, OpenSSL 3.5.9.

This follows #4917 and #4918. Thank you for #4922. I ran it on a lab of 31 uses of RSA in Node.js: the uses listed under an entry that says RSA go from 15 to 21, encryption from 2 of 8 to 7 of 8, and 13 of the 31 files get key entries. Below is what that lab still shows after the merge, reduced to 17 small files. The files and the full output are at the end.

### What happens

**1. No entry**

| File | Call | Entries |
| --- | --- | --- |
| `encryption/a-options.js`, the control | `crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret)` | `id-RSAES-OAEP` with `pke`, `sha-256` with `hash` |
| `encryption/b-key.js` | `crypto.publicEncrypt(publicKey, secret)` | none |
| `encryption/c-decrypt-key.js` | `crypto.privateDecrypt(privateKey, sealed)` | none |
| `encryption/d-options-name.js` | `const options = { key: publicKey, oaepHash: 'sha256' };` then `crypto.publicEncrypt(options, secret)` | none |
| `signature/a-private-encrypt.js` | `crypto.privateEncrypt(privateKey, block)` | none |
| `signature/b-public-decrypt.js` | `crypto.publicDecrypt(publicKey, signature)` | none |

Three things from running the calls:

- With the key as the first argument, `publicEncrypt` uses OAEP with SHA-1. The output opens with `oaepHash: 'sha1'` and does not open with `'sha256'`. So the form with no entry is also the one that leaves the digest to the default.
- The four calls refuse every key type but `rsa`. I tried eight others: `rsa-pss`, EC with P-256, EC with SM2, `ed25519`, `x25519`, `dsa`, `ml-kem-768` and `ml-dsa-65`. The call alone says RSA, whatever the key argument is.
- `privateEncrypt` on a DigestInfo block gives, byte for byte, the signature that `crypto.sign('sha256', …)` gives for the same key and data. It is the private-key step of RSASSA-PKCS1-v1_5.

A key the scanner already follows does not change this. In `encryption/e-own-key.js` the pair comes from `generateKeyPairSync('rsa', { modulusLength: 3072 })`, one line above `crypto.publicEncrypt(publicKey, secret)`. The pair is listed, `rsaEncryption` has `cryptoFunctions` `keygen` and no `primitive`, and the public key links to `rsaEncryption` only. Nothing says this key encrypts. The control, `f-own-key-options.js`, passes `{ key: publicKey }`: it gets `id-RSAES-OAEP` with `pke`, and the public key links to it.

**2. An entry that names another scheme**

| File | Call | Entry | What running it shows |
| --- | --- | --- | --- |
| `encryption/g-no-padding.js` | `crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, block)` | `id-RSAES-OAEP`, family `RSAES-OAEP`, `pke` | No padding: the same block gives the same output twice, and the output does not open as OAEP |
| `signature/d-sign-own-key-pss.js` | `crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING })`, the key from `generateKeyPairSync('rsa', …)` in the same function | `sha256WithRSAEncryption`, family `RSASSA-PKCS1`, and the private key links to it | The signature verifies as PSS and not as RSASSA-PKCS1-v1_5 |
| `signature/i-createsign-pss.js` | `crypto.createSign('RSA-SHA256').update(data).sign({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING })` | `sha256WithRSAEncryption`, family `RSASSA-PKCS1` | The same |

The controls come out right. `crypto.sign('sha256', data, privateKey)` with an `rsa` key made in the same function is `sha256WithRSAEncryption`, and that signature verifies as RSASSA-PKCS1-v1_5 (`c-sign-own-key.js`). With an `rsa-pss` key it is `rsassa-pss` (`e-sign-own-pss-key.js`).

### Why it matters

RSA encryption is the use where data recorded today is opened the day RSA falls, so it is the first list a post-quantum migration asks for. `crypto.publicEncrypt(key, buffer)` is how Node's documentation writes the function, and a project that calls it that way has an RSA encryption with SHA-1 that no entry mentions. `RSA_NO_PADDING` is the call a reviewer most wants to find, and here it sits under the padding one would recommend. The two PSS rows are smaller: the entry still says RSA, under the name of the other signature scheme.

### What I found in the sources

At `da62d8c`:

- `lib/inventory/analyzer.js`, line 7448: the branch for `publicEncrypt` and `privateDecrypt` records the algorithm and the key use only inside `if (optionsNode?.type === "ObjectExpression")` (line 7452). With a name, a call or a member expression as the first argument, neither is recorded. `keyUseAlgorithmName` (`lib/inventory/cbomutils.js`, line 1005) already turns an `encrypt` use of an `rsa` key into `id-RSAES-OAEP`. For `e-own-key.js` the use never reaches it.
- `NODE_CRYPTO_CALL_OPERATIONS` (`analyzer.js`, line 4174) has no `privateEncrypt` and no `publicDecrypt`.
- `rsaPaddingOf` (`analyzer.js`, line 5321) answers `pkcs1` for `RSA_PKCS1_PADDING` or the number 1, and `oaep` for anything else. `RSA_NO_PADDING` is 3.
- For `crypto.sign` and `crypto.verify` (`analyzer.js`, line 7407), and for the `.sign()` or `.verify()` that ends a `createSign` or `createVerify` chain (line 7059), the options object is read for `key` only (`resolveKeyDescriptors`, line 5969). `keyUseAlgorithmName` (`cbomutils.js`, line 1023) picks `rsassa-pss` for a key of type `rsa-pss` and `sha…WithRSAEncryption` for `rsa`. The use carries no padding.

### What would help

- For `publicEncrypt` and `privateDecrypt` with a first argument that is not an object literal: the entry `{ key }` gets today, `id-RSAES-OAEP`, and that argument followed as the key.
- For an options object behind a name that has one assignment: its `key`, `padding` and `oaepHash`, as when it is written in the call.
- For `privateEncrypt` and `publicDecrypt`: `rsaEncryption`, with `sign` and `verify`.
- For `RSA_NO_PADDING`: `rsaEncryption` instead of `id-RSAES-OAEP`.
- For `padding: RSA_PKCS1_PSS_PADDING` on a signature whose key is an `rsa` key the scanner follows, or whose `createSign` name says RSA: `rsassa-pss`.

### Also seen

`crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING })` with a key that comes from outside the file is `sha-256` with `hash` and nothing else (`signature/f-sign-pss.js`). `crypto.verify` in `g-verify-pss.js` and `RSA_PKCS1_PADDING` in `h-sign-pkcs1.js` are the same. I do not ask for this one. The constant is named after RSA, but Node.js accepts the option with an EC key and signs with ECDSA, as the run shows, so the option is a hint and not proof. And `docs/ADVANCED.md` says the digest of `crypto.sign` is a hash and the key decides the scheme, which is what `j-sign-key.js` shows.

### Reproduce

The scan is the one below, on the source at `da62d8c`, once per folder. I ran it inside the 13.9.0 image, from a copy of `bin`, `lib`, `data` and `package.json` with the image's `node_modules`.

```bash
node bin/cdxgen.js --include-crypto --spec-version 1.7 -o cbom-encryption.json encryption
```

```bash
jq -r '.components[] | select(.type == "cryptographic-asset" and .cryptoProperties.assetType == "algorithm") | . as $c | .properties[] | select(.name == "cdx:crypto:sourceLocation") | "\(.value)\t\($c.name)\t\($c.cryptoProperties.algorithmProperties.primitive // "none")\t\(($c.cryptoProperties.algorithmProperties.cryptoFunctions // []) | join(", "))"' cbom-encryption.json | sort
```

Each folder has a `package.json` with no dependency, and its lock file. Nothing is installed. `check-calls.js` sits beside the two folders, runs every file once on Node.js 26 and makes the checks quoted above.

<details>
<summary>The 17 files</summary>

```js
// ---- encryption/a-options.js
const crypto = require('node:crypto');

// Control: the key inside an options object written in the call.
function seal(publicKey, secret) {
  return crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret);
}

module.exports = { seal };

// ---- encryption/b-key.js
const crypto = require('node:crypto');

// The key as the first argument. Node.js then uses OAEP with SHA-1.
function seal(publicKey, secret) {
  return crypto.publicEncrypt(publicKey, secret);
}

module.exports = { seal };

// ---- encryption/c-decrypt-key.js
const crypto = require('node:crypto');

// The other side of b: the key as the first argument of privateDecrypt.
function open(privateKey, sealed) {
  return crypto.privateDecrypt(privateKey, sealed);
}

module.exports = { open };

// ---- encryption/d-options-name.js
const crypto = require('node:crypto');

// The options object of a, under a name.
function seal(publicKey, secret) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}

module.exports = { seal };

// ---- encryption/e-own-key.js
const crypto = require('node:crypto');

// A key pair made here, then the public key as the first argument.
function sealForNewKey(secret) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  return { sealed: crypto.publicEncrypt(publicKey, secret), privateKey };
}

module.exports = { sealForNewKey };

// ---- encryption/f-own-key-options.js
const crypto = require('node:crypto');

// Control for e: the same, with the key inside an options object.
function sealForNewKey(secret) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });
  return { sealed: crypto.publicEncrypt({ key: publicKey }, secret), privateKey };
}

module.exports = { sealForNewKey };

// ---- encryption/g-no-padding.js
const crypto = require('node:crypto');

// RSA with no padding: the call says so.
function raw(publicKey, block) {
  return crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, block);
}

module.exports = { raw };

// ---- signature/a-private-encrypt.js
const crypto = require('node:crypto');

// The private-key operation of an RSA signature, on a block the caller prepares.
function signBlock(privateKey, block) {
  return crypto.privateEncrypt(privateKey, block);
}

module.exports = { signBlock };

// ---- signature/b-public-decrypt.js
const crypto = require('node:crypto');

// The other side of a: the block comes back with the public key.
function openBlock(publicKey, signature) {
  return crypto.publicDecrypt(publicKey, signature);
}

module.exports = { openBlock };

// ---- signature/c-sign-own-key.js
const crypto = require('node:crypto');

// Control: a key pair made here, then a one-call signature. PKCS #1 v1.5 by default.
function signWithNewKey(data) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { signature: crypto.sign('sha256', data, privateKey), publicKey };
}

module.exports = { signWithNewKey };

// ---- signature/d-sign-own-key-pss.js
const crypto = require('node:crypto');

// The same as c, with PSS padding in the call.
function signWithNewKey(data) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
  const signature = crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
  return { signature, publicKey };
}

module.exports = { signWithNewKey };

// ---- signature/e-sign-own-pss-key.js
const crypto = require('node:crypto');

// Control: the key type says PSS.
function signWithNewKey(data) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa-pss', { modulusLength: 4096 });
  return { signature: crypto.sign('sha256', data, privateKey), publicKey };
}

module.exports = { signWithNewKey };

// ---- signature/f-sign-pss.js
const crypto = require('node:crypto');

// A key that comes from outside the file, and PSS padding in the call.
function sign(privateKey, data) {
  return crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}

module.exports = { sign };

// ---- signature/g-verify-pss.js
const crypto = require('node:crypto');

// The other side of f.
function verify(publicKey, data, signature) {
  return crypto.verify('sha256', data, { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING }, signature);
}

module.exports = { verify };

// ---- signature/h-sign-pkcs1.js
const crypto = require('node:crypto');

// A key that comes from outside the file, and PKCS #1 v1.5 padding in the call.
function sign(privateKey, data) {
  return crypto.sign('sha256', data, { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING });
}

module.exports = { sign };

// ---- signature/i-createsign-pss.js
const crypto = require('node:crypto');

// createSign with an RSA name, and PSS padding where the key is given.
function sign(privateKey, data) {
  return crypto
    .createSign('RSA-SHA256')
    .update(data)
    .sign({ key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING });
}

module.exports = { sign };

// ---- signature/j-sign-key.js
const crypto = require('node:crypto');

// Control: a key that comes from outside the file and nothing else. Only the key says RSA.
function sign(privateKey, data) {
  return crypto.sign('sha256', data, privateKey);
}

module.exports = { sign };
```

</details>

<details>
<summary>check-calls.js</summary>

```js
// Runs every file of encryption/ and signature/ once and checks, with code of our
// own, what each call does: which padding, which digest, and whether the call
// accepts a key that is not RSA. Keys are made here and never written to disk.
//
// Run it from this folder: node check-calls.js
const crypto = require('node:crypto');

const { RSA_NO_PADDING, RSA_PKCS1_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_PSS_PADDING } = crypto.constants;
const encryption = (name) => require(`./encryption/${name}.js`);
const signature = (name) => require(`./signature/${name}.js`);

const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const secret = crypto.randomBytes(32);
const data = Buffer.from('a release to sign');

let failed = 0;
function check(file, claim, test) {
  let answer;
  try {
    answer = test() ? 'yes' : 'NO';
  } catch (error) {
    answer = `NO (${error.code || error.message})`;
  }
  if (answer !== 'yes') failed += 1;
  console.log(`${file.padEnd(22)} ${claim}: ${answer}`);
}

// What a call answers to a key that is not RSA: the error, or "accepted".
function refusal(test) {
  try {
    test();
    return 'accepted';
  } catch (error) {
    return error.code || error.message;
  }
}

function opens(sealed, options) {
  try {
    return crypto.privateDecrypt(options, sealed).equals(secret);
  } catch {
    return false;
  }
}

console.log('-- encryption/');
check('a-options.js', 'opens as OAEP with SHA-256', () =>
  opens(encryption('a-options').seal(rsa.publicKey, secret), { key: rsa.privateKey, oaepHash: 'sha256' }));
{
  const sealed = encryption('b-key').seal(rsa.publicKey, secret);
  check('b-key.js', 'opens as OAEP with SHA-1', () =>
    opens(sealed, { key: rsa.privateKey, padding: RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }));
  check('b-key.js', 'does not open as OAEP with SHA-256', () => !opens(sealed, { key: rsa.privateKey, oaepHash: 'sha256' }));
  check('c-decrypt-key.js', 'opens what b sealed', () => encryption('c-decrypt-key').open(rsa.privateKey, sealed).equals(secret));
}
check('d-options-name.js', 'opens as OAEP with SHA-256', () =>
  opens(encryption('d-options-name').seal(rsa.publicKey, secret), { key: rsa.privateKey, oaepHash: 'sha256' }));
for (const name of ['e-own-key', 'f-own-key-options']) {
  const { sealed, privateKey } = encryption(name).sealForNewKey(secret);
  check(`${name}.js`, `opens as OAEP with SHA-1, with a new ${privateKey.asymmetricKeyDetails.modulusLength}-bit key`, () =>
    crypto.privateDecrypt({ key: privateKey, oaepHash: 'sha1' }, sealed).equals(secret));
}
{
  // With no padding the block has the size of the modulus and must be below it.
  const block = Buffer.concat([Buffer.alloc(1), crypto.randomBytes(255)]);
  const raw = encryption('g-no-padding').raw;
  const first = raw(rsa.publicKey, block);
  check('g-no-padding.js', 'the same block gives the same output twice', () => first.equals(raw(rsa.publicKey, block)));
  check('g-no-padding.js', 'opens with no padding', () =>
    crypto.privateDecrypt({ key: rsa.privateKey, padding: RSA_NO_PADDING }, first).equals(block));
  check('g-no-padding.js', 'does not open as OAEP', () => {
    try {
      crypto.privateDecrypt({ key: rsa.privateKey, padding: RSA_PKCS1_OAEP_PADDING }, first);
      return false;
    } catch {
      return true;
    }
  });
  check('a-options.js', 'for comparison, OAEP gives a different output each time', () =>
    !encryption('a-options').seal(rsa.publicKey, secret).equals(encryption('a-options').seal(rsa.publicKey, secret)));
}

console.log('-- signature/');
{
  // The block of a PKCS #1 v1.5 signature with SHA-256: the DigestInfo of RFC 8017, section 9.2.
  const digestInfo = Buffer.concat([
    Buffer.from('3031300d060960864801650304020105000420', 'hex'),
    crypto.createHash('sha256').update(data).digest(),
  ]);
  const signed = signature('a-private-encrypt').signBlock(rsa.privateKey, digestInfo);
  check('a-private-encrypt.js', 'the output verifies as a PKCS #1 v1.5 signature with SHA-256', () =>
    crypto.verify('sha256', data, rsa.publicKey, signed));
  check('a-private-encrypt.js', 'equals what crypto.sign gives for the same data and key', () =>
    signed.equals(crypto.sign('sha256', data, rsa.privateKey)));
  check('b-public-decrypt.js', 'gives the block back from a signature made by crypto.sign', () =>
    signature('b-public-decrypt').openBlock(rsa.publicKey, crypto.sign('sha256', data, rsa.privateKey)).equals(digestInfo));
}
const pss = (key) => ({ key, padding: RSA_PKCS1_PSS_PADDING });
{
  const made = signature('c-sign-own-key').signWithNewKey(data);
  check('c-sign-own-key.js', 'verifies as PKCS #1 v1.5', () => crypto.verify('sha256', data, made.publicKey, made.signature));
  check('c-sign-own-key.js', 'does not verify as PSS', () => !crypto.verify('sha256', data, pss(made.publicKey), made.signature));
}
{
  const made = signature('d-sign-own-key-pss').signWithNewKey(data);
  check('d-sign-own-key-pss.js', 'verifies as PSS', () => crypto.verify('sha256', data, pss(made.publicKey), made.signature));
  check('d-sign-own-key-pss.js', 'does not verify as PKCS #1 v1.5', () => !crypto.verify('sha256', data, made.publicKey, made.signature));
}
{
  const made = signature('e-sign-own-pss-key').signWithNewKey(data);
  check('e-sign-own-pss-key.js', 'verifies with the key alone, of type rsa-pss', () =>
    made.publicKey.asymmetricKeyType === 'rsa-pss' && crypto.verify('sha256', data, made.publicKey, made.signature));
}
{
  const signed = signature('f-sign-pss').sign(rsa.privateKey, data);
  check('f-sign-pss.js', 'does not verify as PKCS #1 v1.5', () => !crypto.verify('sha256', data, rsa.publicKey, signed));
  check('g-verify-pss.js', 'verifies what f signed', () => signature('g-verify-pss').verify(rsa.publicKey, data, signed));
}
check('h-sign-pkcs1.js', 'verifies as PKCS #1 v1.5', () =>
  crypto.verify('sha256', data, rsa.publicKey, signature('h-sign-pkcs1').sign(rsa.privateKey, data)));
{
  const signed = signature('i-createsign-pss').sign(rsa.privateKey, data);
  check('i-createsign-pss.js', 'verifies as PSS', () => crypto.verify('sha256', data, pss(rsa.publicKey), signed));
  check('i-createsign-pss.js', 'does not verify as PKCS #1 v1.5', () => !crypto.verify('sha256', data, rsa.publicKey, signed));
}
check('j-sign-key.js', 'verifies as PKCS #1 v1.5 with an RSA key', () =>
  crypto.verify('sha256', data, rsa.publicKey, signature('j-sign-key').sign(rsa.privateKey, data)));
check('j-sign-key.js', 'the same file signs with an EC key', () =>
  crypto.verify('sha256', data, ec.publicKey, signature('j-sign-key').sign(ec.privateKey, data)));

// Node.js gives these four calls any key. Only a key of type rsa gets through.
console.log('-- the four calls with a key of another type');
const others = {
  'rsa-pss': () => crypto.generateKeyPairSync('rsa-pss', { modulusLength: 2048 }),
  'ec (P-256)': () => ec,
  'ec (SM2)': () => crypto.generateKeyPairSync('ec', { namedCurve: 'SM2' }),
  ed25519: () => crypto.generateKeyPairSync('ed25519'),
  x25519: () => crypto.generateKeyPairSync('x25519'),
  dsa: () => crypto.generateKeyPairSync('dsa', { modulusLength: 2048, divisorLength: 256 }),
  'ml-kem-768': () => crypto.generateKeyPairSync('ml-kem-768'),
  'ml-dsa-65': () => crypto.generateKeyPairSync('ml-dsa-65'),
};
const pairs = Object.entries(others).map(([type, make]) => [type, make()]);
const calls = {
  'publicEncrypt(key, data)': (pair) => crypto.publicEncrypt(pair.publicKey, secret),
  'privateDecrypt(key, data)': (pair) => crypto.privateDecrypt(pair.privateKey, crypto.randomBytes(256)),
  'privateEncrypt(key, data)': (pair) => crypto.privateEncrypt(pair.privateKey, secret),
  'publicDecrypt(key, data)': (pair) => crypto.publicDecrypt(pair.publicKey, crypto.randomBytes(256)),
};
for (const [call, run] of Object.entries(calls)) {
  const accepted = pairs.filter(([, pair]) => refusal(() => run(pair)) === 'accepted').map(([type]) => type);
  check(call, `refuses the ${pairs.length} other key types (${pairs.map(([type]) => type).join(', ')})`, () => accepted.length === 0);
}

// The padding option of a signature is another matter: Node.js takes it with an EC key.
console.log('-- the padding option of crypto.sign with an EC key');
for (const [name, padding] of [['RSA_PKCS1_PSS_PADDING', RSA_PKCS1_PSS_PADDING], ['RSA_PKCS1_PADDING', RSA_PKCS1_PADDING]]) {
  check(`sign('sha256', data, { key, padding: ${name} })`, 'is accepted, and the result verifies as ECDSA', () =>
    crypto.verify('sha256', data, ec.publicKey, crypto.sign('sha256', data, { key: ec.privateKey, padding })));
}

console.log(`-- ${failed === 0 ? 'every check passed' : `${failed} check(s) failed`}`);
process.exitCode = failed === 0 ? 0 : 1;
```

</details>

<details>
<summary>Output: the run of the calls, then what each file gets from 13.9.0 and from the source at da62d8c</summary>

```text
== 1. What each call does, run once and checked with code of our own
$ node check-calls.js
-- encryption/
a-options.js           opens as OAEP with SHA-256: yes
b-key.js               opens as OAEP with SHA-1: yes
b-key.js               does not open as OAEP with SHA-256: yes
c-decrypt-key.js       opens what b sealed: yes
d-options-name.js      opens as OAEP with SHA-256: yes
e-own-key.js           opens as OAEP with SHA-1, with a new 3072-bit key: yes
f-own-key-options.js   opens as OAEP with SHA-1, with a new 4096-bit key: yes
g-no-padding.js        the same block gives the same output twice: yes
g-no-padding.js        opens with no padding: yes
g-no-padding.js        does not open as OAEP: yes
a-options.js           for comparison, OAEP gives a different output each time: yes
-- signature/
a-private-encrypt.js   the output verifies as a PKCS #1 v1.5 signature with SHA-256: yes
a-private-encrypt.js   equals what crypto.sign gives for the same data and key: yes
b-public-decrypt.js    gives the block back from a signature made by crypto.sign: yes
c-sign-own-key.js      verifies as PKCS #1 v1.5: yes
c-sign-own-key.js      does not verify as PSS: yes
d-sign-own-key-pss.js  verifies as PSS: yes
d-sign-own-key-pss.js  does not verify as PKCS #1 v1.5: yes
e-sign-own-pss-key.js  verifies with the key alone, of type rsa-pss: yes
f-sign-pss.js          does not verify as PKCS #1 v1.5: yes
g-verify-pss.js        verifies what f signed: yes
h-sign-pkcs1.js        verifies as PKCS #1 v1.5: yes
i-createsign-pss.js    verifies as PSS: yes
i-createsign-pss.js    does not verify as PKCS #1 v1.5: yes
j-sign-key.js          verifies as PKCS #1 v1.5 with an RSA key: yes
j-sign-key.js          the same file signs with an EC key: yes
-- the four calls with a key of another type
publicEncrypt(key, data) refuses the 8 other key types (rsa-pss, ec (P-256), ec (SM2), ed25519, x25519, dsa, ml-kem-768, ml-dsa-65): yes
privateDecrypt(key, data) refuses the 8 other key types (rsa-pss, ec (P-256), ec (SM2), ed25519, x25519, dsa, ml-kem-768, ml-dsa-65): yes
privateEncrypt(key, data) refuses the 8 other key types (rsa-pss, ec (P-256), ec (SM2), ed25519, x25519, dsa, ml-kem-768, ml-dsa-65): yes
publicDecrypt(key, data) refuses the 8 other key types (rsa-pss, ec (P-256), ec (SM2), ed25519, x25519, dsa, ml-kem-768, ml-dsa-65): yes
-- the padding option of crypto.sign with an EC key
sign('sha256', data, { key, padding: RSA_PKCS1_PSS_PADDING }) is accepted, and the result verifies as ECDSA: yes
sign('sha256', data, { key, padding: RSA_PKCS1_PADDING }) is accepted, and the result verifies as ECDSA: yes
-- every check passed

== 3. encryption/: what each file gets
file                  cdxgen 13.9.0       the source at da62d8c
a-options.js          nothing             id-RSAES-OAEP [pke: encrypt]; sha-256 [hash]
b-key.js              nothing             nothing
c-decrypt-key.js      nothing             nothing
d-options-name.js     nothing             nothing
e-own-key.js          rsa [no primitive]  private-key; public-key; rsaEncryption [no primitive: keygen]
f-own-key-options.js  rsa [no primitive]  id-RSAES-OAEP [pke: encrypt]; private-key; public-key; rsaEncryption [no primitive: keygen]
g-no-padding.js       nothing             id-RSAES-OAEP [pke: encrypt]

== 4. signature/: what each file gets
file                   cdxgen 13.9.0                                   the source at da62d8c
a-private-encrypt.js   nothing                                         nothing
b-public-decrypt.js    nothing                                         nothing
c-sign-own-key.js      rsa [no primitive]; sha-256 [signature]         private-key; public-key; rsaEncryption [no primitive: keygen]; sha-256 [hash]; sha256WithRSAEncryption [signature: sign]
d-sign-own-key-pss.js  rsa [no primitive]; sha-256 [signature]         private-key; public-key; rsaEncryption [no primitive: keygen]; sha-256 [hash]; sha256WithRSAEncryption [signature: sign]
e-sign-own-pss-key.js  rsassa-pss [no primitive]; sha-256 [signature]  private-key; public-key; rsassa-pss [signature: keygen, sign]; sha-256 [hash]
f-sign-pss.js          sha-256 [signature]                             sha-256 [hash]
g-verify-pss.js        sha-256 [signature]                             sha-256 [hash]
h-sign-pkcs1.js        sha-256 [signature]                             sha-256 [hash]
i-createsign-pss.js    sha256WithRSAEncryption [signature]             sha256WithRSAEncryption [signature: sign]
j-sign-key.js          sha-256 [signature]                             sha-256 [hash]

== 5. encryption/ with the source at da62d8c: every algorithm entry, by place in the code
place in the code          entry          its primitive  its cryptoFunctions  its cdx:crypto:sourceType
a-options.js:5:9           id-RSAES-OAEP  pke            encrypt              node:crypto.publicEncrypt
a-options.js:5:9           sha-256        hash           none                 node:crypto.publicEncrypt:hash
e-own-key.js:5:36          rsaEncryption  none           keygen               node:crypto.generateKeyPairSync
f-own-key-options.js:5:36  rsaEncryption  none           keygen               node:crypto.generateKeyPairSync
f-own-key-options.js:6:19  id-RSAES-OAEP  pke            encrypt              node:crypto.publicEncrypt
g-no-padding.js:5:9        id-RSAES-OAEP  pke            encrypt              node:crypto.publicEncrypt

key entry                              size  links to
private-key@e-own-key.js:5:36          3072  rsaEncryption
private-key@f-own-key-options.js:5:36  4096  rsaEncryption
public-key@e-own-key.js:5:36           3072  rsaEncryption
public-key@f-own-key-options.js:5:36   4096  rsaEncryption, id-RSAES-OAEP

== 6. signature/ with the source at da62d8c: every algorithm entry, by place in the code
place in the code           entry                    its primitive  its cryptoFunctions  its cdx:crypto:sourceType
c-sign-own-key.js:5:36      rsaEncryption            none           keygen               node:crypto.generateKeyPairSync
c-sign-own-key.js:6:22      sha-256                  hash           none                 node:crypto.sign, node:crypto.verify
c-sign-own-key.js:6:22      sha256WithRSAEncryption  signature      sign                 node:crypto.createSign, node:crypto.sign
d-sign-own-key-pss.js:5:36  rsaEncryption            none           keygen               node:crypto.generateKeyPairSync
d-sign-own-key-pss.js:6:20  sha-256                  hash           none                 node:crypto.sign, node:crypto.verify
d-sign-own-key-pss.js:6:20  sha256WithRSAEncryption  signature      sign                 node:crypto.createSign, node:crypto.sign
e-sign-own-pss-key.js:5:36  rsassa-pss               signature      keygen, sign         node:crypto.generateKeyPairSync, node:crypto.sign
e-sign-own-pss-key.js:6:22  rsassa-pss               signature      keygen, sign         node:crypto.generateKeyPairSync, node:crypto.sign
e-sign-own-pss-key.js:6:22  sha-256                  hash           none                 node:crypto.sign, node:crypto.verify
f-sign-pss.js:5:9           sha-256                  hash           none                 node:crypto.sign, node:crypto.verify
g-verify-pss.js:5:9         sha-256                  hash           none                 node:crypto.sign, node:crypto.verify
h-sign-pkcs1.js:5:9         sha-256                  hash           none                 node:crypto.sign, node:crypto.verify
i-createsign-pss.js:5:9     sha256WithRSAEncryption  signature      sign                 node:crypto.createSign, node:crypto.sign
j-sign-key.js:5:9           sha-256                  hash           none                 node:crypto.sign, node:crypto.verify

key entry                               size  links to
private-key@c-sign-own-key.js:5:36      2048  rsaEncryption, sha256WithRSAEncryption
private-key@d-sign-own-key-pss.js:5:36  3072  rsaEncryption, sha256WithRSAEncryption
private-key@e-sign-own-pss-key.js:5:36  4096  rsassa-pss
public-key@c-sign-own-key.js:5:36       2048  rsaEncryption
public-key@d-sign-own-key-pss.js:5:36   3072  rsaEncryption
public-key@e-sign-own-pss-key.js:5:36   4096  rsassa-pss
```

</details>

### Write-up

The write-up of the lab this report comes from, 31 uses of RSA in Node.js read by cdxgen 13.9.0 and by the merge of #4922, is published: https://www.appseclab.io/blog/017-where-do-we-use-rsa/

### AI use

`ai-copilot`. The cases, the reading of the sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan and every run quoted here ran on my machine.
