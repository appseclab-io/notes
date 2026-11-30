# Note 018: RSA written 2,048 ways

Lab for the note [Does it matter how you write RSA? 2,048 files, 503 read](https://www.appseclab.io/blog/018-rsa-written-2048-ways/).

Note 017 planted 31 uses of RSA in Node.js and asked whether a CBOM lists them. This lab asks a second question: **does the answer depend on how the code is written?**

It takes eight uses of RSA that the scanner reads when they are written the plain way. Each one is written with 16 ways to reach the function and 16 ways to write the name of the algorithm or the options, in every combination: 8 × 16 × 16 = 2,048 files. Every file is run and checked before the scan. So when two files get different entries, the code does the same and the difference is in the scanner.

The number is a choice: 2,048, as in RSA-2048. The grid is complete at that size. No combination is left out.

Around the grid there are 91 more files that use RSA, for what did not fit it, and 17 files that name RSA and do not use it.

## What is in the folder

| File | What it is |
| --- | --- |
| `generate.mjs` | Writes the cases and `manifest.json`: for each case, what it must do when run and what a CBOM should say of it |
| `cases/grid/` | The grid: eight folders, one per use, 256 files each, plus the few files they read (`settings.js`, `settings.mjs`, `settings.json`, `lib/`) |
| `cases/more/` | 35 ways that did not fit the 16 of the grid, one at a time |
| `cases/padding/` | 14 files: the padding of `publicEncrypt`, by how the constant is written |
| `cases/interop/` | 6 files written by hand: what build tools do to a `require`, one thing at a time |
| `cases/built/`, `build.mjs`, `manifest-built.json` | 36 files written by TypeScript 6.0.3 and esbuild 0.28.2 from cases of the grid. The built files are in the repository |
| `cases/negative/` | 17 files that name RSA and do not use it |
| `cases/package.json` and its lock file | The two libraries the token cases call |
| `oracle.mjs` | Runs every case once and checks what it did: the padding, the digest, the key size, the algorithm in the header of a token |
| `read-matrix.mjs` | Reads two CBOMs against the list of cases and prints the grid and the tables |
| `run.sh`, `results.txt` | Every step below, and our run |
| `extra-checks.sh`, `results-extra-checks.txt` | Three checks added on review, on two or three files of `cases/` each: the file that refuses RS256 alone and beside a real RS256 signature, and what the debug output names when one call is read and one is not |
| `verdicts.csv` | One line per case: the file, the use, the two ways, and what each scan says |
| `cbom-stress-release.json` | The CBOM cdxgen 13.9.0 wrote for `cases/` |
| `cbom-stress-merged.json` | The CBOM the source at commit `da62d8c` wrote for `cases/` |
| `upstream/cdxgen/issue-rewrites.md` | The report written from this lab for the project: a title and a body to paste. A draft, not posted |

No key is in the folder. `oracle.mjs` makes the keys it needs and writes none to disk.

## The release and the merged fix

The scanner is [cdxgen](https://github.com/cdxgen/cdxgen), the CBOM generator of notes 011, 015 and 017. The first column of every table is its release, 13.9.0, of 27 November 2026. The second is the source of [pull request 4922](https://github.com/cdxgen/cdxgen/pull/4922), merged on 29 November 2026 after two reports from note 015. No release had it on the day of the run, so that column is commit `da62d8c`, run inside the image of 13.9.0 with the dependencies the image has. The script that does it is the one of note 011's lab (`../011-what-is-a-cbom/merged-fix/run.sh`): it checks first that the source asks for no dependency the image lacks.

## The grid

| Use | The plain way |
| --- | --- |
| `node:crypto`, encrypt | `crypto.publicEncrypt({ key: publicKey, oaepHash: 'sha256' }, secret)` |
| `node:crypto`, sign | `crypto.createSign('RSA-SHA256').update(data).sign(privateKey)` |
| `node:crypto`, key pair | `crypto.generateKeyPairSync('rsa', { modulusLength: 3072 })` |
| WebCrypto, sign | `crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, signingKey, data)` |
| WebCrypto, encrypt | `crypto.subtle.encrypt({ name: 'RSA-OAEP' }, encryptionKey, secret)` |
| WebCrypto, key pair | `crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 3072, … }, false, ['sign', 'verify'])` |
| `jsonwebtoken`, sign | `jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: 'RS256' })` |
| `jose`, encrypt | `new CompactEncrypt(secret).setProtectedHeader({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }).encrypt(publicKey)` |

**16 ways to reach the function.** For `node:crypto`: the module in a constant, `require('crypto')`, the function taken by name, taken by name on a later line, as a property of the `require` call, kept in a variable, the `require` call used in place, `require` inside the function, a method of a class, the module re-exported by a file of the project, three kinds of ES module import, `await import`, and two TypeScript files. The lists for WebCrypto and the two libraries follow the same idea, with what each one allows. `manifest.json` has the four lists.

**16 ways to write the name.** In the call, in a constant of the file or of the function, in a variable, in a property of an object, in a frozen object, in a list, in another file, in a JSON file, in an environment variable with a default, in a parameter with a default value, as one of two values, in a template literal, as two strings joined, in a field of the class, and for the calls that take options, the options under a name, spread, or returned by a function. Each use has its own 16, printed under its grid in `results.txt`.

A file is named after its two ways: `cases/grid/sign/by-name--frozen-object.js`.

## How a case is judged

Each case is one file that exports `run(input)`. Three things happen to it.

1. **It runs.** `oracle.mjs` calls it with a key and checks the result with code of our own. A file that says "OAEP with SHA-256" must give a block that opens as OAEP with SHA-256 and not with SHA-1. A file that says "PKCS #1 v1.5 signature" must give a signature that verifies that way and not as PSS. A file that makes a key pair must give a 3,072-bit RSA key. All 2,156 pass.
2. **It is scanned**, with the other cases, by cdxgen 13.9.0 and by the source of the merged fix. Each scan takes about 40 seconds.
3. **The entries of the file are read.** They are the algorithm entries whose `cdx:crypto:sourceLocation` starts with the file.

| Verdict | In the grid | What it means |
| --- | --- | --- |
| right | `#` | An entry of the file says RSA, with the scheme, the size and the digest the case has |
| partly | `+` | An entry says RSA, and the scheme, the size or the digest is another or is missing |
| other | `o` | The file has entries, and none says RSA |
| none | `.` | The file has no algorithm entry |

"Says RSA" is the reading of note 017's lab: the name has "rsa" in it, or the OID is under PKCS #1, or the family starts with RSA.

## Run it

It needs Docker, `jq`, `git`, the image of cdxgen 13.9.0 (about 16.5 GB), a checkout of cdxgen at commit `da62d8c`, and the lab of note 011 beside this one. Every container runs with the network off. Our run took five minutes.

```bash
npm ci --ignore-scripts --prefix cases
```

```bash
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

The cases are in the repository. To write them again, `node generate.mjs`. To build `cases/built/` again, on a machine that has the two packages: `node build.mjs /path/to/node_modules/typescript /path/to/node_modules/esbuild`.

## Reading the output

**Of the 2,048 files of the grid, the release gets 503 right and the merged fix 712.** With the merged fix 1,236 have no entry that says RSA, and with the release 1,515. Every one of the 2,048 does, when run, what the plain way of its use does.

| Use | Right, release | Right, merged fix | Partly, merged fix | No entry that says RSA, merged fix |
| --- | --- | --- | --- | --- |
| `node:crypto`, encrypt | 0 | 60 | 70 | 126 |
| `node:crypto`, sign | 80 | 80 | 0 | 176 |
| `node:crypto`, key pair | 70 | 70 | 30 | 156 |
| WebCrypto, sign | 88 | 112 | 0 | 144 |
| WebCrypto, encrypt | 88 | 112 | 0 | 144 |
| WebCrypto, key pair | 88 | 112 | 0 | 144 |
| `jsonwebtoken`, sign | 89 | 89 | 0 | 167 |
| `jose`, encrypt | 0 | 77 | 0 | 179 |
| All, of 2,048 | 503 | 712 | 100 | 1,236 |

With the 91 files around the grid, 2,139 files use RSA: the release gets 531 right and the merged fix 760.

### The two ways multiply

This is one grid of `results.txt`: `createSign`, with the merged fix. A line is a way to reach the function, a column a way to write the name.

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

Ten of the 16 ways to reach the function are read, and eight of the 16 ways to write the name. A file is read when both are: 10 × 8 = 80 of 256. Every grid has that shape.

| Use | Ways to reach that are read, of 16 | Ways to write that are right, of 16 | Right, of 256 |
| --- | --- | --- | --- |
| `node:crypto`, encrypt | 10 | 6, and 7 more partly | 60 |
| `node:crypto`, sign | 10 | 8 | 80 |
| `node:crypto`, key pair | 10 | 7, and 3 more partly | 70 |
| WebCrypto, each of the three | 14 (release: 11) | 8 | 112 (release: 88) |
| `jsonwebtoken`, sign | 9, and 3 more for some names | 9 | 89 |
| `jose`, encrypt | 11 | 7 | 77 |

So the grid does not find 1,236 separate problems. It finds a short list of ways that are not read, and shows that they combine with no surprise: **2,038 of the 2,048 files are exactly what the two control lines of their grid say**, the line of the plain way to reach and the column of the name written in the call. Code that changes both at once, as real code does, is read as often as the product says.

### The ten files that are not the product, and an RSA that is not there

All ten are in the `jsonwebtoken` grid. With `const { sign } = jwt;` on a later line, with `const signToken = jwt.sign;`, and with an ES module default import followed by `const { sign } = jwt;`, the call is not read: `sign(payload, key, { algorithm: 'RS256' })` has no entry. But in the same three lines, the files that put the name in a constant, in a constant of the function or in a parameter default are right. That is nine files. The tenth goes the other way.

The entry of those nine does not come from the call. In a file that imports `jsonwebtoken`, `jose` or `node:crypto`, a string that is the name of a token algorithm gets an entry when it sits in a variable, is the default of a parameter, or is one side of a comparison, whether or not it reaches a call. Four of the files that do not use RSA show it:

| File | What the code does | Entries |
| --- | --- | --- |
| `negative/n12-old-name-in-a-variable.js` | `const previous = 'RS256';` for a sentence. The token it accepts is ES256 | `ecdsaWithSHA256`, and `sha256WithRSAEncryption` |
| `negative/n13-default-of-another-function.js` | `function describe(algorithm = 'RS256')` writes a sentence. The token is signed with HS256 | `hmacWithSHA256`, and `sha256WithRSAEncryption` |
| `negative/n16-refused-by-comparison.js` | `if (alg === 'RS256') throw new Error('refused');` before a check that accepts ES256 only | `ecdsaWithSHA256`, and `sha256WithRSAEncryption` |
| `negative/n17-token-name-beside-a-hash.js` | `const previous = 'RS256';` in a file that imports `node:crypto` and only hashes | `sha-256`, and `sha256WithRSAEncryption` |

Both versions do this. The third is the one that matters to a migration: code that refuses RS256 is listed as using it. The same variable in a file that imports no library (`n14`) has no entry.

It is a rule of the scanner, not an accident: the `StringLiteral` visitor of `lib/inventory/analyzer.js` (line 7722 at `da62d8c`). An entry it writes carries `cdx:crypto:sourceType` `js-ast:source-literal:jws-algorithm`, so it can be told apart, until a real call in another file lands on the same component. `extra-checks.sh` shows both: `n16` scanned alone has an entry with that source type only; beside a file that signs a token with RS256, the two share one entry with two places and two source types, in two lists that do not say which goes with which. Only the place, line 6 of `n16`, leads back to the comparison.

### No other RSA that is not there

The other 13 of the 17 files that name RSA without using it are clean in both columns: a comment, the text of an error, a list of refused algorithms, a table of labels, code inside a string, a function of the project named `createSign`, an object of the project named `crypto`, a signature name in a variable of a file that only hashes. `createSign('sha256')` with an EC key made in the same function is listed as EC, and a token signed with HS256 as HMAC.

### How the code reaches the function

Read by neither version, in the grid and in `cases/more/`:

| How it is written | Example |
| --- | --- |
| The function taken by name on a later line | `const crypto = require('node:crypto');` then `const { createSign } = crypto;` |
| A property of the `require` call | `const createSign = require('node:crypto').createSign;` |
| The function kept in a variable | `const makeSigner = crypto.createSign;` |
| No name for the module | `require('node:crypto').createSign(…)` |
| The module re-exported by a file of the project | `const crypto = require('./lib/crypto.js');` |
| `await import` inside the function | `const crypto = await import('node:crypto');` |
| `process.getBuiltinModule` | `const crypto = process.getBuiltinModule('node:crypto');` |
| The asynchronous key pair, promisified | `promisify(crypto.generateKeyPair)('rsa', …)` |

The function taken by name in the `require` line itself is read, and so are the three static imports, `require` inside the function, a method of a class, a renamed function or module, brackets and `createRequire`. `jose` and `jsonwebtoken` lose the same lines. For WebCrypto two lines are not read: `const { subtle } = require('node:crypto').webcrypto;` and `const { subtle } = crypto;` inside the function. The release also misses `globalThis.crypto`, `const { subtle } = globalThis.crypto;` and the global under another name.

### The same file after a compiler

With the merged fix:

| What wrote the file | Encrypt | Sign | Key pair |
| --- | --- | --- | --- |
| TypeScript 6.0.3 to ES modules, three kinds of import | Right | Right | Right |
| TypeScript 6.0.3 to CommonJS, three kinds of import | None | None | None |
| esbuild 0.28.2 bundle, three kinds of import | None | None | None |
| The same bundles, minified | None | None | None |

27 of 27 files in CommonJS have no entry. `cases/interop/` shows why, one thing at a time, in files written by hand:

- The call. For an import by name both tools write the call as `(0, …)`: TypeScript `(0, node_crypto_1.createSign)('RSA-SHA256')`, esbuild `(0, import_node_crypto.createSign)("RSA-SHA256")`. That call is not read. The same line without `(0, …)` is.
- The module. TypeScript wraps the `require` in `__importStar` or `__importDefault`, esbuild in `__toESM`, Babel in `_interopRequireDefault`. Behind any of them the module is not recognised.

This is what a TypeScript project writes to its build folder when it compiles to CommonJS, and what a bundler writes. A scan of a built artefact, or of a container that has no source, reads only this.

### Where the name comes from

By use, with the merged fix. "Read" means right in every line that is read.

| The name or the object is | `createSign` | `generateKeyPairSync` | WebCrypto | `jwt.sign` | `jose` |
| --- | --- | --- | --- | --- | --- |
| Written in the call | Read | Read | Read | Read | Read |
| In a constant of the file or of the function | Read | Read | Read | Read | Read |
| In a variable set on another line | Read | Read | Read | Read | Read |
| In a property of an object of the file | Read | Read | Read | | |
| In an environment variable with a default | Read | Read | Read | Read | Read |
| One of two values | Read | Not read | | Read | Not read |
| In a parameter with a default value | Not read | Not read | Not read | Read | Not read |
| In a frozen object | Not read | Not read | Not read | Not read | Not read |
| The first item of a list | Not read | Not read | Not read | Not read | Not read |
| In another file, or a JSON file | Not read | Not read | Not read | Not read | Not read |
| In a template literal with a constant inside | Not read | | | Not read | Not read |
| Two strings joined with `+` | Not read | | Not read | | |
| In a field of the class | Not read | | Not read | Not read | Not read |
| An object spread from a base | | Partly: no size | Not read | Not read | Not read |
| An object returned by a function | | Partly: no size | Not read | | |

An empty cell is a combination the grid of that use does not have. For `publicEncrypt` the call alone says RSA, so the same rows decide whether the digest is listed: it is lost in seven of the 16 columns, and the options under a name, joined with `Object.assign` or returned by a function give no entry at all.

When the `alg` of an encrypted token is not read, the file keeps one entry, `aes256-GCM`. The cipher of the content is listed, and the RSA that carries its key is not: 88 files of the `jose` grid. With the release that is all 240 files that have an entry.

### The same rewrite, read in one call and not in another

| Rewrite | Where it is read | Where it is not |
| --- | --- | --- |
| The options under a name | `generateKeyPairSync('rsa', options)` | `publicEncrypt(options, …)`: no entry |
| One of two values | `createSign(…)`, `jwt.sign(…)` | `generateKeyPairSync(…)`, the header of `jose` |
| A parameter with a default value | `jwt.sign(…)` | `createSign(…)`, `generateKeyPairSync(…)`, WebCrypto, `jose` |
| The size written as `0xc00` | Right | As `3 * 1024`: RSA, no size |

### The padding

The padding is read from a member of `constants`, from the constant taken by name, from `node:constants` and from the number. Two cases name another padding:

- `const padding = crypto.constants.RSA_PKCS1_PADDING;` then `{ key, padding }`: the entry says OAEP. The block opens as PKCS #1 v1.5 and not as OAEP.
- `RSA_NO_PADDING`, by name or as the number 3: the entry says OAEP.

### A call the scanner cannot read leaves no trace

Step 5 scans three of the files that have no entry, in debug mode. The CBOM has no cryptographic entry, and the debug output names none of the three files, nor `createSign`, nor `generateKeyPairSync`. That alone would prove little, so check 3 of `extra-checks.sh` gives the debug run a file whose call is read beside one whose call is not: the CBOM lists the first, and the debug output names neither file, nor `createSign`, in either version. It names no file at all. Someone who reads the CBOM, or the log, cannot tell "no RSA here" from "a call I could not read".

## Limits

- The number 2,048 is ours, and so are the 16 ways of each list. Other lists give other counts. The counts are not rates: 1,236 of 2,048 says nothing about how much RSA a scan of your repository misses. What the grid shows is which ways of writing a call are read, and that they combine as a product.
- The 2,048 files are not 2,048 independent findings. Each grid has 31 control files, the first line and the first column. The other 225 test whether the two ways combine, and in all but ten files they do.
- Some ways ask more of a static scanner than others. Reading a name from another file, or from what a function returns, is harder than reading `const { createSign } = crypto`. The tables keep them apart.
- "The same thing when run" means: the check of `oracle.mjs` passes, with our key and our input, on Node.js 26.12.1.
- One generator, one language, on two versions. The second column is not a release: it is the source of one commit, run with the dependencies of the 13.9.0 image.
- `cases/built/` comes from two tools at one version each, with the options in `build.mjs`. Other tools and other options write other code. Babel was not run: its shape in `cases/interop/` is written by hand.
- Only the algorithm entries are read. The key entries the merged fix writes (457 in this folder) are not judged here.
- The 17 files that do not use RSA are few, and four of them, the four that are not clean, were written after the grid pointed at the rule they test. "13 of 17" is not a rate of anything.
- Step 4 scans eight cases alone and gets the same entries as in the scan of the whole folder: the number of files changes nothing.

## Credits

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license. [TypeScript](https://github.com/microsoft/TypeScript) is by Microsoft, under the Apache 2.0 license. [esbuild](https://github.com/evanw/esbuild) is by Evan Wallace, under the MIT license. The files of `cases/built/` are their output for our cases, with one comment line added on top. The two libraries are installed from npm and not copied here: [jsonwebtoken](https://github.com/auth0/node-jsonwebtoken) by Auth0 (MIT) and [jose](https://github.com/panva/jose) by Filip Skokan (MIT).

None of them is ours. The cases, the generator, the checks and the tables are.
