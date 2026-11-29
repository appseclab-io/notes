<!--
Draft, not posted. The title and the body below the line are the text to paste.
Every count below comes from results.txt of this lab, two folders up (run of 29 Nov 2026: cdxgen 13.9.0, and the cdxgen
source at commit da62d8c inside the image of 13.9.0). The line numbers are from lib/inventory/analyzer.js at
that commit.
The body says the cases are in the lab of the write-up and links to note 018 in "Write-up". Both are unpublished:
on 29 Nov 2026 the note was a draft and the lab was not on the main branch of the notes repository. This
report has 2,156 files behind it and prints 28 of them, so it should go out after the note and its lab.
The last paragraph of "What would help" offers the cases as test fixtures. That offer is the founder's to make.
Outside code the signature scheme is written RSASSA-PKCS1-v1_5, never with the number sign.
-->

**Title:** CBOM (JS): eight RSA calls written 2,048 ways: 712 are read, compiled CommonJS gives no entry, and a refused `RS256` is listed

---

### Versions

cdxgen 13.9.0 (image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`), and the cdxgen source at commit `da62d8c` (the merge of #4922, the head of `master` on 29 November 2026) run inside that image with the dependencies it has. Flags `--include-crypto --spec-version 1.7`, the network off, the code mounted read-only. Node.js 26.12.1, OpenSSL 3.5.9.

### What I did

I took eight uses of RSA that cdxgen reads when they are written the plain way: three of `node:crypto` (`publicEncrypt`, `createSign`, `generateKeyPairSync`), three of WebCrypto (`sign`, `encrypt`, `generateKey`), `jwt.sign` of `jsonwebtoken` and `CompactEncrypt` of `jose`. I wrote each one with 16 ways to reach the function and 16 ways to write the name of the algorithm or the options, in every combination: 8 × 16 × 16 = 2,048 files, one use each.

Every file is run and checked before the scan. A file that says "OAEP with SHA-256" has to give a block that opens as OAEP with SHA-256 and not with SHA-1, and a file that makes a key pair has to give a 3,072-bit RSA key. All of them pass. So when two files get different entries, the code does the same and the difference is in the reading.

A file is "right" when one of its algorithm entries says RSA, with the scheme, the size and the digest the file has. Around the grid there are 91 more files that use RSA, and 17 that name RSA and do not use it.

### Result

| Use | Right, 13.9.0 | Right, `da62d8c` | No entry that says RSA, `da62d8c` |
| --- | --- | --- | --- |
| `node:crypto`, encrypt | 0 | 60 | 126 |
| `node:crypto`, sign | 80 | 80 | 176 |
| `node:crypto`, key pair | 70 | 70 | 156 |
| WebCrypto, sign | 88 | 112 | 144 |
| WebCrypto, encrypt | 88 | 112 | 144 |
| WebCrypto, key pair | 88 | 112 | 144 |
| `jsonwebtoken`, sign | 89 | 89 | 167 |
| `jose`, encrypt | 0 | 77 | 179 |
| All, of 2,048 | 503 | 712 | 1,236 |

**The two ways multiply.** This is the grid of `createSign` with `da62d8c`: a line is a way to reach the function, a column a way to write the name, `#` is right and `.` is no entry.

```text
                                                        abcdefghijklmnop
The control: const crypto = require('node:crypto')      #####....#.#..#.
require('crypto'), without the node: prefix             #####....#.#..#.
The function taken by name from the module              #####....#.#..#.
The function taken by name on a later line              ................
The function as a property of the require call          ................
The function kept in a variable                         ................
No name for the module: the require call used in place  ................
require inside the function                             #####....#.#..#.
Inside a method of a class                              #####....#.#..#.
The module re-exported by a file of the project         ................
ES module, default import                               #####....#.#..#.
ES module, the function imported by name                #####....#.#..#.
ES module, namespace import                             #####....#.#..#.
ES module, await import inside the function             ................
TypeScript, the function imported by name, with types   #####....#.#..#.
TypeScript, default import, with types                  #####....#.#..#.
```

Ten ways to reach are read and eight ways to write: 10 × 8 = 80 of 256. Every grid has that shape, and 2,038 of the 2,048 files are exactly what the first line and the first column of their grid say. So this is not 1,236 problems. It is a short list of ways that are not read, which combine with no surprise. The sections below are that list.

Two things came out right, and I want to say them first.

- **#4922 moved a lot.** Encryption with `node:crypto` goes from 0 of 256 to 60 right and 70 more that say RSA, `jose` from 0 to 77, and WebCrypto through `globalThis.crypto` is read.
- **Of 17 files that name RSA and do not use it, 13 are clean** on both versions: a comment, the text of an error, a list of refused algorithms, a table of labels, code inside a string, a function of the project named `createSign`, an object of the project named `crypto`, `createSign('sha256')` with an EC key. The other four are section 6.

### 1. Compiled CommonJS: 0 of 27

| What wrote the file | Encrypt | Sign | Key pair |
| --- | --- | --- | --- |
| TypeScript 6.0.3 to ES modules, three kinds of import | right | right | right |
| TypeScript 6.0.3 to CommonJS, three kinds of import | none | none | none |
| esbuild 0.28.2 bundle to CommonJS, three kinds of import | none | none | none |
| The same bundles, minified | none | none | none |

Six files written by hand take the output apart, one thing at a time:

| File | The line | Entry |
| --- | --- | --- |
| `interop/sig-i01-control.js` | `node_crypto_1.createSign('RSA-SHA256')`, after `const node_crypto_1 = require('node:crypto')` | `sha256WithRSAEncryption` |
| `sig-i02-indirect-call.js` | `(0, node_crypto_1.createSign)('RSA-SHA256')` | none |
| `sig-i03-import-star.js` | `const crypto = __importStar(require('node:crypto'))` | none |
| `sig-i04-import-default.js` | `__importDefault(require('node:crypto'))`, then `node_crypto_1.default.createSign(…)` | none |
| `sig-i05-to-esm.js` | `const crypto = __toESM(require('node:crypto'), 1)` | none |
| `sig-i06-interop-require-default.js` | `_interopRequireDefault(require('node:crypto'))`, then `_nodeCrypto.default.createSign(…)` | none |

So there are two causes. The call `(0, module.fn)(…)`, which both tools write for an import by name, is not read. And a `require` wrapped in the helper a tool adds is not the module any more.

This is what a TypeScript project writes to its build folder when it compiles to CommonJS, and what a bundler writes. A scan of a build output, or of a container image that has no source, reads only this.

### 2. Ways to reach the function, in the same file

Read on neither version, for the three uses of `node:crypto`:

| How it is written | Example |
| --- | --- |
| The function taken by name on a later line | `const crypto = require('node:crypto');` then `const { createSign } = crypto;` |
| A property of the `require` call | `const createSign = require('node:crypto').createSign;` |
| The function kept in a variable | `const makeSigner = crypto.createSign;` |
| No name for the module | `require('node:crypto').createSign(…)` |
| `await import` inside the function | `const crypto = await import('node:crypto');` |
| `process.getBuiltinModule` | `const crypto = process.getBuiltinModule('node:crypto');` |
| The asynchronous key pair, promisified | `promisify(crypto.generateKeyPair)('rsa', …)` |

`jsonwebtoken` and `jose` lose the same lines. For WebCrypto two are not read: `const { subtle } = require('node:crypto').webcrypto;` and `const { subtle } = crypto;` inside the function.

### 3. Where the name comes from

With `da62d8c`, in the lines that are read:

| The name or the object is | `createSign` | `generateKeyPairSync` | WebCrypto | `jwt.sign` | `jose` |
| --- | --- | --- | --- | --- | --- |
| Written in the call, in a constant, in a variable | read | read | read | read | read |
| In an environment variable with a default | read | read | read | read | read |
| One of two values | read | not read | | read | not read |
| In a parameter with a default value | not read | not read | not read | read | not read |
| In a frozen object: `Object.freeze({ … })` | not read | not read | not read | not read | not read |
| The first item of a list: `ALLOWED[0]` | not read | not read | not read | not read | not read |
| In a template literal with a constant inside | not read | | | not read | not read |
| Two strings joined with `+` | not read | | not read | | |
| In a field of the class, set in the constructor | not read | | not read | not read | not read |
| An object spread from a base | | no size | not read | not read | not read |

An empty cell is a combination that grid does not have. For `publicEncrypt` the call alone says RSA, and the same rows decide whether the digest is listed: it is lost in 7 of the 16 columns.

When the `alg` of an encrypted token is not read, the file keeps one entry, `aes256-GCM`. The cipher of the content is listed, and the RSA that carries its key is not. That is 88 of the 256 files of the `jose` grid.

### 4. The same rewrite, read in one call and not in another

| Rewrite | Read | Not read |
| --- | --- | --- |
| The options under a name | `generateKeyPairSync('rsa', options)` | `publicEncrypt(options, …)`: no entry |
| One of two values | `createSign(…)`, `jwt.sign(…)` | `generateKeyPairSync(…)`, the header of `jose` |
| A parameter with a default value | `jwt.sign(…)` | `createSign(…)`, `generateKeyPairSync(…)`, WebCrypto, `CompactEncrypt` |
| The size as a number | `0xc00` | `3 * 1024`: `rsaEncryption` with no size |

### 5. A padding under a name is read as OAEP

`const padding = crypto.constants.RSA_PKCS1_PADDING;` then `crypto.publicEncrypt({ key: publicKey, padding }, secret)` is `id-RSAES-OAEP`. The block opens with the padding of RSAES-PKCS1-v1_5 and not as OAEP. Written in the call, by name, from `node:constants` or as the number 1, the same padding is `rsaEncryption`. The cause is the one #4923 names: `rsaPaddingOf` (line 5321) answers `pkcs1` only when the call itself says `RSA_PKCS1_PADDING` or 1, and `oaep` for anything else, a name included. `RSA_NO_PADDING` is in #4923 too.

### 6. A token name in a variable, or in a comparison, is listed as a use

Ten files of the grid are not what their line and column say, all with `jsonwebtoken`. In nine of them the way to reach is one that is not read (`const { sign } = jwt;` on a later line, or the function kept in a variable), and the file is right all the same when the name sits in a constant or in a parameter default. With the name written in the call, the same lines have no entry. So the entry does not come from the call. It comes from the string.

Four of the files that do not use RSA show the same rule from the other side:

| File | What the code does | Entries |
| --- | --- | --- |
| `negative/n12-old-name-in-a-variable.js` | `const previous = 'RS256';` for a sentence. The token it accepts is ES256 | `ecdsaWithSHA256`, and `sha256WithRSAEncryption` |
| `n13-default-of-another-function.js` | `function describe(algorithm = 'RS256')` writes a sentence. The token is signed with HS256 | `hmacWithSHA256`, and `sha256WithRSAEncryption` |
| `n16-refused-by-comparison.js` | `if (alg === 'RS256') throw new Error('refused');` before `jwt.verify(…, { algorithms: ['ES256'] })` | `ecdsaWithSHA256`, and `sha256WithRSAEncryption` |
| `n17-token-name-beside-a-hash.js` | `const previous = 'RS256';` in a file that imports `node:crypto` and only hashes | `sha-256`, and `sha256WithRSAEncryption` |

Both versions do this. The third file is the one that matters to a migration: the code that refuses RS256 is listed as using it. The entry carries `cdx:crypto:sourceType` `js-ast:source-literal:jws-algorithm`, so it can be told apart, until the same component is also used by a real call in another file.

### 7. Another file, a JSON file, what a function returns

A name read from `require('./settings.js')`, from a JSON file, or from the result of a function of the same file is not read, and the module re-exported by a file of the project (`require('./lib/crypto.js')`) is not the module. I list these to be complete. They ask for more than a pass over one file, and I do not ask for them here.

### A call that is not read leaves no trace

I scanned three of the files that get no entry with `CDXGEN_DEBUG_MODE=debug`. The CBOM has no cryptographic entry, and the debug output names none of the three files, nor `createSign`, nor `generateKeyPairSync`. Then a file whose call is read beside one whose call is not: the CBOM lists the first, and the debug output names neither file, nor `createSign`, with 13.9.0 or with `da62d8c`. It names no file it reads. Someone who reads the CBOM, or the log, cannot tell "no RSA here" from "a call I could not read".

### What I found in the sources

At `da62d8c`, in `lib/inventory/analyzer.js`:

- The name of the module is registered in the `VariableDeclarator` visitor (line 6684) when the initialiser is the `require` call itself (line 6743) and the left side is a name or an object pattern. `require(…).createSign`, `__importStar(require(…))`, `const { createSign } = crypto`, `const makeSigner = crypto.createSign` and `await import(…)` have another kind of initialiser.
- The string `SequenceExpression` does not occur in the file, so `(0, module.fn)(…)` has no reader.
- For `publicEncrypt` the options are read from the node of the call (line 7452), and for `generateKeyPairSync` through `resolveScopedValue` (line 7343). That is the first row of section 4.
- Section 6 is the `StringLiteral` visitor (line 7722). In a file that imports `node:crypto`, `jose` or `jsonwebtoken`, a string that matches `JWS_ALGORITHM_LITERAL_PATTERN` is recorded when it initialises a variable, is the default of a parameter, or is one side of `==` or `===`, with no link to a call.

### What would help

In the order I would take them:

1. Read `(0, module.fn)(…)` as `module.fn(…)`, and see through `__importStar`, `__importDefault`, `__toESM` and `_interopRequireDefault` when their argument is a `require`. With `.default` on the default forms.
2. Register the module and its functions from the other initialisers of section 2.
3. One resolver for the options of every call, so a rewrite that is read for one call is read for the next.
4. In that resolver: `Object.freeze(…)`, an item of a list literal, `+` on two strings, a template literal whose expressions resolve, a parameter default, and `this.x` set once in the constructor.
5. For the string rule of section 6: leave out a comparison, and keep a variable or a default only when it reaches a call. Or keep the rule and give its entries a mark a policy can read, since today a refusal and a use look the same.
6. When a cryptographic call is found and its algorithm is not, say so: a line in the log, or an entry with the call and no algorithm. An inventory that says where it could not read is worth more than one that is silent there.

The 2,156 files come from one generator, with a list of what each file must do when run and what a CBOM should say of it, and a runner that checks both. If cases like these are useful as fixtures under `test/data`, I can open a pull request with the part you want.

### Reproduce

The scan is the one below. I ran the source inside the 13.9.0 image, from a copy of `bin`, `lib`, `data` and `package.json` with the image's `node_modules`. It takes about 40 seconds for the whole folder.

```bash
node bin/cdxgen.js --include-crypto --spec-version 1.7 -o cbom.json cases
```

The whole set (the generator, the files, the runner, the reader, both CBOMs and one line per file in `verdicts.csv`) is in the lab of the write-up below. Here are 28 of the files, enough to see each section: put them in one folder with a `package.json` that lists `jsonwebtoken`.

<details>
<summary>28 of the files</summary>

```js
// ---- interop/sig-i01-control.js
const node_crypto_1 = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: the module in a variable, the call written plain.
function run({ privateKey, data }) {
  return node_crypto_1.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- interop/sig-i02-indirect-call.js
const node_crypto_1 = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The call as TypeScript and esbuild write an import by name: (0, module.fn)(…).
function run({ privateKey, data }) {
  return (0, node_crypto_1.createSign)('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- interop/sig-i03-import-star.js
const __importStar = (mod) => (mod && mod.__esModule ? mod : { ...mod, default: mod });
const crypto = __importStar(require('node:crypto'));

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through __importStar, as TypeScript writes a namespace import.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- interop/sig-i04-import-default.js
const __importDefault = (mod) => (mod && mod.__esModule ? mod : { default: mod });
const node_crypto_1 = __importDefault(require('node:crypto'));

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through __importDefault, as TypeScript writes a default import.
function run({ privateKey, data }) {
  return node_crypto_1.default.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- interop/sig-i05-to-esm.js
const __toESM = (mod) => ({ ...mod, default: mod });
const crypto = __toESM(require('node:crypto'), 1);

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through __toESM, as esbuild writes a namespace import.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- interop/sig-i06-interop-require-default.js
function _interopRequireDefault(e) {
  return e && e.__esModule ? e : { default: e };
}
const _nodeCrypto = _interopRequireDefault(require('node:crypto'));

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The module through _interopRequireDefault, as Babel writes a default import.
function run({ privateKey, data }) {
  return _nodeCrypto.default.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/control--literal.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The control: written in the call.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/by-name-later--literal.js
const crypto = require('node:crypto');

const { createSign } = crypto;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function taken by name on a later line. The control: written in the call.
function run({ privateKey, data }) {
  return createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/require-property--literal.js
const createSign = require('node:crypto').createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function as a property of the require call. The control: written in the call.
function run({ privateKey, data }) {
  return createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/kept--literal.js
const crypto = require('node:crypto');

const makeSigner = crypto.createSign;

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The function kept in a variable. The control: written in the call.
function run({ privateKey, data }) {
  return makeSigner('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/in-place--literal.js
// Sign with RSA: PKCS #1 v1.5 and SHA-256. No name for the module: the require call used in place. The control: written in the call.
function run({ privateKey, data }) {
  return require('node:crypto').createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/esm-dynamic--literal.mjs
// Sign with RSA: PKCS #1 v1.5 and SHA-256. ES module, await import inside the function. The control: written in the call.
export async function run({ privateKey, data }) {
  const crypto = await import('node:crypto');
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

// ---- more/sign--builtin.js
const crypto = process.getBuiltinModule('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. process.getBuiltinModule('node:crypto'). The control: written in the call.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- more/key-pair--promisified.js
const crypto = require('node:crypto');
const { promisify } = require('node:util');

const generateKeyPair = promisify(crypto.generateKeyPair);

// Make an RSA key pair of 3,072 bits. The asynchronous call, promisified.
function run() {
  return generateKeyPair('rsa', { modulusLength: 3072 });
}

module.exports = { run };

// ---- grid/sign/control--frozen-object.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a property of a frozen object.
const settings = Object.freeze({ signature: 'RSA-SHA256' });

function run({ privateKey, data }) {
  return crypto.createSign(settings.signature).update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/control--list-item.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name as the first item of a list.
const ALLOWED = ['RSA-SHA256', 'RSA-SHA512'];

function run({ privateKey, data }) {
  return crypto.createSign(ALLOWED[0]).update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/control--parameter-default.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a parameter with a default value.
function run({ privateKey, data }, algorithm = 'RSA-SHA256') {
  return crypto.createSign(algorithm).update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/control--template-constant.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a template literal with a constant inside.
function run({ privateKey, data }) {
  const bits = 256;
  return crypto.createSign(`RSA-SHA${bits}`).update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/control--joined.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name as two strings joined with +.
function run({ privateKey, data }) {
  return crypto.createSign('RSA-' + 'SHA256').update(data).sign(privateKey);
}

module.exports = { run };

// ---- grid/sign/control--class-field.js
const crypto = require('node:crypto');

// Sign with RSA: PKCS #1 v1.5 and SHA-256. The control: const crypto = require('node:crypto'). The name in a field of the class.
class Signer {
  constructor() {
    this.algorithm = 'RSA-SHA256';
  }

  run({ privateKey, data }) {
    return crypto.createSign(this.algorithm).update(data).sign(privateKey);
  }
}

module.exports = { run: (...args) => new Signer().run(...args) };

// ---- grid/encrypt/control--options-name.js
const crypto = require('node:crypto');

// Encrypt with RSA: OAEP and SHA-256. The control: const crypto = require('node:crypto'). The options under a name.
function run({ publicKey, secret }) {
  const options = { key: publicKey, oaepHash: 'sha256' };
  return crypto.publicEncrypt(options, secret);
}

module.exports = { run };

// ---- grid/key-pair/control--options-name.js
const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The options under a name.
function run() {
  const options = { modulusLength: 3072 };
  return crypto.generateKeyPairSync('rsa', options);
}

module.exports = { run };

// ---- grid/key-pair/control--options-spread.js
const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). The options spread from defaults.
const BASE = { modulusLength: 3072 };

function run() {
  return crypto.generateKeyPairSync('rsa', { ...BASE });
}

module.exports = { run };

// ---- grid/key-pair/control--one-of-two.js
const crypto = require('node:crypto');

// Make an RSA key pair of 3,072 bits. The control: const crypto = require('node:crypto'). One of two names, both RSA.
function run(_input, other) {
  return crypto.generateKeyPairSync(other ? 'rsa-pss' : 'rsa', { modulusLength: 3072 });
}

module.exports = { run };

// ---- padding/pkcs1-p06-under-a-name.js
const crypto = require('node:crypto');

// Encrypt with RSA: PKCS #1 v1.5 padding. The constant under a name.
function run({ publicKey, secret }) {
  const padding = crypto.constants.RSA_PKCS1_PADDING;
  return crypto.publicEncrypt({ key: publicKey, padding }, secret);
}

module.exports = { run };

// ---- negative/n12-old-name-in-a-variable.js
const jwt = require('jsonwebtoken');

// What this service accepted before. Kept for a sentence in the answer.
const previous = 'RS256';

function run({ ecPublicKeyPem, ecToken }) {
  const payload = jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });
  return { payload, note: `tokens signed with ${previous} are refused` };
}

module.exports = { run };

// ---- negative/n13-default-of-another-function.js
const jwt = require('jsonwebtoken');

// Writes a sentence for the audit page. It signs nothing.
function describe(algorithm = 'RS256') {
  return `until 2025 the tokens were ${algorithm}`;
}

function run({ sharedSecret }) {
  return { note: describe(), token: jwt.sign({ sub: 'user-1' }, sharedSecret, { algorithm: 'HS256' }) };
}

module.exports = { run };

// ---- negative/n16-refused-by-comparison.js
const jwt = require('jsonwebtoken');

// RS256 is refused before the token is checked. The only algorithm accepted is ES256.
function run({ ecPublicKeyPem, ecToken }) {
  const { alg } = jwt.decode(ecToken, { complete: true }).header;
  if (alg === 'RS256') throw new Error('refused');
  return jwt.verify(ecToken, ecPublicKeyPem, { algorithms: ['ES256'] });
}

module.exports = { run };
```

</details>

<details>
<summary>Output: the grid of createSign, the totals, the files around the grid and the files that do not use RSA, 13.9.0 / da62d8c</summary>

```text
== The grid: 8 uses, each with 16 ways to reach the function by 16 ways to write the name, 2048 files
Each line is one way to reach the function. The first block of 16 is 13.9.0, the second is da62d8c, one letter per way to write.
#  right: an entry of the file says RSA, with the scheme, the size and the digest of the case
+  partly: an entry says RSA, and the scheme, the size or the digest is another or is missing
o  other: the file has entries, and none says RSA
.  none: the file has no algorithm entry

-- node:crypto, sign: createSign with RSA-SHA256
                                                        abcdefghijklmnop  abcdefghijklmnop  right, of 16
The control: const crypto = require('node:crypto')      #####....#.#..#.  #####....#.#..#.  8 / 8
require('crypto'), without the node: prefix             #####....#.#..#.  #####....#.#..#.  8 / 8
The function taken by name from the module              #####....#.#..#.  #####....#.#..#.  8 / 8
The function taken by name on a later line              ................  ................  0 / 0
The function as a property of the require call          ................  ................  0 / 0
The function kept in a variable                         ................  ................  0 / 0
No name for the module: the require call used in place  ................  ................  0 / 0
require inside the function                             #####....#.#..#.  #####....#.#..#.  8 / 8
Inside a method of a class                              #####....#.#..#.  #####....#.#..#.  8 / 8
The module re-exported by a file of the project         ................  ................  0 / 0
ES module, default import                               #####....#.#..#.  #####....#.#..#.  8 / 8
ES module, the function imported by name                #####....#.#..#.  #####....#.#..#.  8 / 8
ES module, namespace import                             #####....#.#..#.  #####....#.#..#.  8 / 8
ES module, await import inside the function             ................  ................  0 / 0
TypeScript, the function imported by name, with types   #####....#.#..#.  #####....#.#..#.  8 / 8
TypeScript, default import, with types                  #####....#.#..#.  #####....#.#..#.  8 / 8
right, of 16, by way to write                           aaaaa0000a0a00a0  aaaaa0000a0a00a0  (g is 16)
the ways to write:
  a  The control: written in the call
  b  The name in a constant of the file
  c  The name in a constant inside the function
  d  The name in a variable set on another line
  e  The name in a property of an object of the file
  f  The name in a property of a frozen object
  g  The name as the first item of a list
  h  The name from another file of the project
  i  The name from a JSON file of the project
  j  The name from an environment variable, with a default
  k  The name in a parameter with a default value
  l  One of two names, both RSA
  m  The name in a template literal with a constant inside
  n  The name as two strings joined with +
  o  The name turned to lower case in the call
  p  The name in a field of the class

-- The grid by use
use                                                                 files  13.9.0: right  partly  other  none  da62d8c: right  partly  other  none
node:crypto, encrypt: publicEncrypt with OAEP and SHA-256           256    0              0       0      256   60              70      0      126
node:crypto, sign: createSign with RSA-SHA256                       256    80             0       0      176   80              0       0      176
node:crypto, key pair: generateKeyPairSync with rsa and 3,072 bits  256    70             30      0      156   70              30      0      156
WebCrypto, sign: subtle.sign with RSA-PSS                           256    88             0       0      168   112             0       0      144
WebCrypto, encrypt: subtle.encrypt with RSA-OAEP                    256    88             0       0      168   112             0       0      144
WebCrypto, key pair: subtle.generateKey with 3,072 bits             256    88             0       11     157   112             0       14     130
jsonwebtoken, sign: jwt.sign with RS256                             256    89             0       0      167   89              0       0      167
jose, encrypt: CompactEncrypt with RSA-OAEP-256                     256    0              0       240    16    77              0       88     91
all                                                                 2048   503            30      251    1264  712             100     102    1134

-- The grid by its two control lines, da62d8c
A file is expected right when its way to reach is read with the name written in the call, and its way to write is read with the control way to reach.
files that are what the two control lines say: 2038 of 2048
right, where one of the two control lines is not: 9
  jsonwebtoken, sign: jwt.sign with RS256 | constant: by-name-later (right), kept (right), esm-default-by-name (right)
  jsonwebtoken, sign: jwt.sign with RS256 | local-constant: by-name-later (right), kept (right), esm-default-by-name (right)
  jsonwebtoken, sign: jwt.sign with RS256 | parameter-default: by-name-later (right), kept (right), esm-default-by-name (right)
not right, where both control lines are: 1
  jsonwebtoken, sign: jwt.sign with RS256 | parameter-default: inside (none)

== Around the grid: 91 more files that use RSA
Each cell: what 13.9.0 says / what da62d8c says. A dash: the row does not apply to that use.

-- publicEncrypt, by how the padding is written (14 cases)
row  how the code is written                      PKCS #1 v1.5   OAEP          no padding
p01  The control: crypto.constants.NAME           none / right   none / right  none / partly
p02  constants taken by name from the module      none / right   none / right  -
p03  The constant taken by name                   none / right   none / right  -
p04  The constant from require('node:constants')  none / right   none / right  -
p05  The number                                   none / right   none / right  none / partly
p06  The constant under a name                    none / partly  none / right  -

-- What build tools do to a require, one thing at a time (6 cases)
row  how the code is written                                                        sign
i01  The control: the module in a variable, the call written plain                  right / right
i02  The call as TypeScript and esbuild write an import by name: (0, module.fn)(…)  none / none
i03  The module through __importStar, as TypeScript writes a namespace import       none / none
i04  The module through __importDefault, as TypeScript writes a default import      none / none
i05  The module through __toESM, as esbuild writes a namespace import               none / none
i06  The module through _interopRequireDefault, as Babel writes a default import    none / none

-- node:crypto, as two build tools write it (36 cases)
row  how the code is written                                            encrypt       sign           key pair
b01  TypeScript 6.0.3 to CommonJS, from the namespace import            none / none   none / none    none / none
b02  TypeScript 6.0.3 to CommonJS, from the import by name              none / none   none / none    none / none
b03  TypeScript 6.0.3 to CommonJS, from the default import              none / none   none / none    none / none
b04  TypeScript 6.0.3 to ES modules, from the namespace import          none / right  right / right  right / right
b05  TypeScript 6.0.3 to ES modules, from the import by name            none / right  right / right  right / right
b06  TypeScript 6.0.3 to ES modules, from the default import            none / right  right / right  right / right
b07  esbuild 0.28.2 bundle, from the ES module with a default import    none / none   none / none    none / none
b08  esbuild 0.28.2 bundle, from the ES module with an import by name   none / none   none / none    none / none
b09  esbuild 0.28.2 bundle, from the ES module with a namespace import  none / none   none / none    none / none
b10  The bundle of b07, minified                                        none / none   none / none    none / none
b11  The bundle of b08, minified                                        none / none   none / none    none / none
b12  The bundle of b09, minified                                        none / none   none / none    none / none

-- Totals: every file that uses RSA
group    files  13.9.0: right  partly  other  none  da62d8c: right  partly  other  none
grid     2048   503            30      251    1264  712             100     102    1134
more     35     21             1       0      13    27              1       0      7
padding  14     0              0       0      14    11              3       0      0
interop  6      1              0       0      5     1               0       0      5
built    36     6              0       0      30    9               0       0      27
all      2139   531            31      251    1326  760             104     102    1173

== Code that names RSA and does not use it (17 cases)
clean: no entry of the file says RSA.  RSA: an entry of the file says RSA
file                                          what the file does                                                                                           13.9.0  da62d8c  entries of the file, da62d8c
negative/n01-comment.js                       The name is in a comment. The code only hashes                                                               clean   clean    sha-256 (SHA-2)
negative/n02-message.js                       The name is in the text of an error. Nothing is signed                                                       clean   clean    -
negative/n03-refused-list.js                  The names are in a list of what the code refuses. The token it accepts is ES256                              clean   clean    ecdsaWithSHA256 (ECDSA)
negative/n04-own-function.js                  A function of the project has the name of the API. No library is imported                                    clean   clean    -
negative/n05-own-object.js                    An object of the project is named crypto. It is not the module                                               clean   clean    -
negative/n06-ec-key.js                        createSign with a digest name, and an EC key made in the same function                                       clean   clean    ecPublicKey; sha-256 (SHA-2)
negative/n07-hs256.js                         A token signed with HS256. RS256 is only in a comment                                                        clean   clean    hmacWithSHA256 (HMAC)
negative/n08-code-in-a-string.js              A call with RSA is inside a string: an example shown to users                                                clean   clean    -
negative/n09-labels.js                        The names are keys of a table of labels for a screen                                                         clean   clean    -
negative/n10-ed25519.js                       A key pair and a signature with Ed25519                                                                      clean   clean    ed25519 (EdDSA)
negative/n11-allow-list.js                    A list of accepted algorithms with no RSA in it. RS256 is in a comment                                       clean   clean    ecdsaWithSHA256 (ECDSA); ed25519 (EdDSA)
negative/n12-old-name-in-a-variable.js        The name of a token algorithm sits in a variable, for a sentence. The token the code accepts is ES256        RSA     RSA      ecdsaWithSHA256 (ECDSA); sha256WithRSAEncryption (RSASSA-PKCS1)
negative/n13-default-of-another-function.js   The name is the default of a parameter of a function that writes a sentence. The token is signed with HS256  RSA     RSA      hmacWithSHA256 (HMAC); sha256WithRSAEncryption (RSASSA-PKCS1)
negative/n14-old-name-no-library.js           The variable of n12 in a file that imports no library                                                        clean   clean    -
negative/n15-signature-name-in-a-variable.js  The name of a signature sits in a variable, for a record. The code only hashes                               clean   clean    sha-256 (SHA-2)
negative/n16-refused-by-comparison.js         RS256 is refused by a comparison before the token is checked. The token the code accepts is ES256            RSA     RSA      ecdsaWithSHA256 (ECDSA); sha256WithRSAEncryption (RSASSA-PKCS1)
negative/n17-token-name-beside-a-hash.js      The name of a token algorithm sits in a variable of a file that imports node:crypto. The code only hashes    RSA     RSA      sha-256 (SHA-2); sha256WithRSAEncryption (RSASSA-PKCS1)

13.9.0: 13 of 17 clean.  da62d8c: 13 of 17 clean.

== 5. A call whose name the scanner cannot read: what the debug output says of it
$ CDXGEN_DEBUG_MODE=debug node bin/cdxgen.js --include-crypto --spec-version 1.7 <three cases of step 3 that have no entry>
cryptographic entries in the CBOM: 0
lines of the debug output that have "kept--literal.js": 0
lines of the debug output that have "control--joined.js": 0
lines of the debug output that have "control--parameter-default.js": 0
lines of the debug output that have "createSign": 0
lines of the debug output that have "generateKeyPairSync": 0
lines of the debug output about a skipped or unresolved name: 0
```

</details>

### Write-up

The write-up of the lab this report comes from, eight uses of RSA written 2,048 ways and read by cdxgen 13.9.0 and by the merge of #4922, is published: https://www.appseclab.io/blog/018-rsa-written-2048-ways/

### AI use

`ai-copilot`. The cases, the generator, the reading of the sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan and every run quoted here ran on my machine.
