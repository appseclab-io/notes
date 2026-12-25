# Note 021: ML-KEM written 768 ways

Lab for the note [Which ML-KEM level is it? 768 files, 150 right](https://www.appseclab.io/blog/021-ml-kem-written-768-ways/).

On 30 November 2026 the Cryptography Incident Review Group published its [initial assessment](https://cirg.org/statements/1/) of a quantum attack on module-lattice problems. It says the attack falls far short of the current NIST standards, and it recommends that those who adopt them "choose the highest security level each application can support". To act on that, someone has to know where the code is below the highest level. This lab asks whether a CBOM can say so: **when code asks for ML-KEM at a level, does the CBOM record the right level, and in a field a policy can read?**

The lab does not test ML-KEM, and it does not test the attack. It tests an inventory.

It takes one call, the one that makes an ML-KEM key pair in Node.js, at each of the three levels of [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203): ML-KEM-512, ML-KEM-768 and ML-KEM-1024. Each is written with 16 ways to reach the function and 16 ways to write the name, in every combination: 3 × 16 × 16 = 768 files. Every file is run before the scan, and the key it makes is checked. So when two files of a level get different entries, the code does the same and the difference is in the scanner.

The number is a choice: 768, as in ML-KEM-768. The grid is complete at that size. It follows the [lab of note 018](../018-rsa-written-2048-ways/), which did the same with RSA: the 16 ways to reach the function are the same 16, so the two grids compare.

Around the grid there are 166 more code files that use ML-KEM or ML-DSA, 21 that name a level and do not use it, and 12 files that are not code: a public key and a certificate for each of six parameter sets.

## What is in the folder

| File | What it is |
| --- | --- |
| `generate.mjs` | Writes `cases/` and `manifest.json`: for each case, what it must do when run and what a CBOM should say of it |
| `cases/grid/` | The grid: three folders, one per level, 256 files each, plus the few files they read (`settings.js`, `settings.mjs`, `settings.json`, `lib/`) |
| `cases/ml-dsa/` | 51 files: ML-DSA at its three levels, each with the 16 ways to write the name and one line through WebCrypto |
| `cases/webcrypto/` | 48 files: ML-KEM through WebCrypto, at each level, by 16 ways to reach `subtle` |
| `cases/more/` | 33 files: 11 ways that did not fit the 16 of the grid, at each level |
| `cases/tls/` | 30 files: six TLS key exchange groups that carry ML-KEM, each named five ways |
| `cases/unwritten/` | 4 files whose level is in no line of code: a key the caller passes, a TLS end that names no group |
| `cases/negative/` | 21 files that name a level and do not use it |
| `cases/package.json` and its lock file | The cases call nothing but Node.js |
| `make-files.mjs`, `files/`, `manifest-files.json` | The 12 files that are not code, the script that made them and the list of them |
| `der.mjs` | A small DER writer and reader: the certificates are made in memory, and the algorithm of a key is read back from its bytes |
| `facts.mjs` | What FIPS 203, FIPS 204 and the IANA registry of TLS groups say of each parameter set and group: categories, sizes, identifiers |
| `oracle.mjs` | Runs every case once and checks what it did |
| `mutants.mjs` | Checks the oracle: thirteen cases changed on purpose must fail it |
| `cbom.mjs`, `read-matrix.mjs` | Read two CBOMs against the list of cases and print the grid and the tables |
| `shapes.mjs` | Prints how each CBOM writes the entry of each parameter set |
| `policy.mjs` | Asks a CBOM "is anything below the highest level?" four ways |
| `run.sh`, `results.txt` | Every step below, and our run |
| `verdicts.csv` | One line per code file: what it runs, its two ways, what each scan of the code alone says, and where the level is |
| `cboms/` | Six CBOMs: `cases/` alone, `files/` alone and both together, each by cdxgen 13.9.0 and by the source at `bf8361d` |
| `retest-13.12.0/` | The same cases on cdxgen 13.11.0 and 13.12.0, on 25 December 2026: 411 of 768 right with 13.12.0, with the level in its fields |
| `upstream/cdxgen/` | The smallest files that show what the lab found in cdxgen, their run with 13.9.0 and with its `master` at `2547b2e`, and the report written for the project, posted on 1 December 2026 as [cdxgen issue 4930](https://github.com/cdxgen/cdxgen/issues/4930) |

No private key is in the folder. `make-files.mjs` and `oracle.mjs` make the key pairs they need in memory and write none to disk. The certificates of `files/` are signed with keys that no longer exist.

## The release and the master

The scanner is [cdxgen](https://github.com/cdxgen/cdxgen), the CBOM generator of notes 011, 015, 017 and 018. The first column of every table is its release, 13.9.0, the latest tag on the day of the run. The second is its `master` on that day, commit `bf8361d` of 30 November 2026, which no release has. It runs inside the image of 13.9.0 with the dependencies the image has. The script that does it is the one of note 011's lab (`../011-what-is-a-cbom/merged-fix/run.sh`): it checks first that the source asks for no dependency the image lacks.

## The grid

| Level | NIST category | The plain way |
| --- | --- | --- |
| ML-KEM-512 | 1 | `crypto.generateKeyPairSync('ml-kem-512')` |
| ML-KEM-768 | 3 | `crypto.generateKeyPairSync('ml-kem-768')` |
| ML-KEM-1024 | 5 | `crypto.generateKeyPairSync('ml-kem-1024')` |

**16 ways to reach the function.** The module in a constant, `require('crypto')`, the function taken by name, taken by name on a later line, as a property of the `require` call, kept in a variable, the `require` call used in place, `require` inside the function, a method of a class, the module re-exported by a file of the project, three kinds of ES module import, `await import`, and two TypeScript files.

**16 ways to write the name.** In the call. In a constant of the file. In a variable set on another line. From an environment variable with a default, twice: once the default is the level and the run leaves the variable unset, once the default is another level and the run sets the variable. In a template literal with the level as a number. As two strings joined. Looked up in an object by NIST category. One of two names, by a flag. In a parameter with a default value. Returned by a function. From a JSON file. From another module. In a field of the class. As an item of a list. As the standard writes it, `'ML-KEM-768'`, turned to lower case in the call.

Four of them put another level in the text of the file. The object and the list name all three levels and the code picks one. The flag chooses between two. The environment variable has another level as its default: 512 has 1024 beside it, 768 has 512, 1024 has 768.

Outside `cases/negative/`, no comment names a level. In a file that uses a level, the level is in the code only.

A file is named after its two ways: `cases/grid/ml-kem-768/by-name--constant.js`.

## How a case is judged

Each case is one file that exports `run(input)`. Three things happen to it.

1. **It runs.** `oracle.mjs` calls it and reads the key it made three ways: what Node.js calls it, the object identifier and the size of the public key in its bytes, read with code of ours, and the size of the ciphertext the key gives, which must then open with the private key. A file of ML-KEM-768 must give a key with identifier `2.16.840.1.101.3.4.4.2`, 1,184 bytes of public key and 1,088 bytes of ciphertext. For ML-DSA it is the size of a signature, which must verify. A TLS case does a handshake on the loopback interface, and the oracle reads the group and the size of the key share from the ServerHello on the wire. A server that names a group with ML-KEM must also refuse a client that offers only X25519. All 967 cases pass.
2. **The oracle is checked.** `mutants.mjs` changes thirteen cases in a copy, so that each runs another level, another group, or a group with no ML-KEM beside the one it names, or holds a key of another parameter set under the same file name. The oracle fails those thirteen and no other.
3. **It is scanned and read.** The entries of a code file are the algorithm entries whose `cdx:crypto:sourceLocation` starts with the file.

| Verdict | In the grid | What it means |
| --- | --- | --- |
| right | `#` | The entries of the file say the level the file runs, and no other |
| more | `+` | They say the level the file runs, and another level too |
| wrong | `x` | They say another level, and not the one the file runs |
| no level | `?` | An entry says ML-KEM, with no level. For a key or a certificate file: it is listed, and no parameter set can be read from its entry |
| none | `.` | No entry of the file says ML-KEM |

An entry says a level in its name, in its object identifier, or in its `algorithmFamily` and `parameterSetIdentifier`. Where it says it is counted apart.

There are three scans by each version: `cases/` alone, `files/` alone, and both together. The first run of this lab scanned everything together, and the entries of the code came out in another shape than when a case is scanned alone. The cause is in [A certificate beside the code changes the entry](#a-certificate-beside-the-code-changes-the-entry). The grid below is the scan of the code alone.

## Run it

It needs Docker, `jq`, `git`, the image of cdxgen 13.9.0 (about 16.5 GB), a checkout of cdxgen at commit `bf8361d`, and the lab of note 011 beside this one. Every container runs with the network off. Our run took about a minute.

```bash
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

The cases and the files are in the repository. To write the cases again: `node generate.mjs`. To make the keys and the certificates again, with the Node.js of the image:

```bash
docker run --rm --network none -v "$PWD:/lab" -w /lab --entrypoint node ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 make-files.mjs
```

The keys are new on every run of `make-files.mjs`, so the hashes in `cboms/` change with it.

## Reading the output

**Of the 768 files of the grid, the release gets the level right in 150, gets it wrong in 30 and has no entry for 588.** With the master it is 165, 33 and 570. Every one of the 768 makes, when run, a key of its level.

| Level | Right, release | Wrong, release | None, release | Right, master | Wrong, master | None, master |
| --- | --- | --- | --- | --- | --- | --- |
| ML-KEM-512 | 50 | 10 | 196 | 55 | 11 | 190 |
| ML-KEM-768 | 50 | 10 | 196 | 55 | 11 | 190 |
| ML-KEM-1024 | 50 | 10 | 196 | 55 | 11 | 190 |
| All, of 768 | 150 | 30 | 588 | 165 | 33 | 570 |

The three levels get the same grid. Nothing the scanner does depends on the level.

With the 166 files around the grid, 934 code files use ML-KEM or ML-DSA: the release gets 228 right and 33 wrong, the master 252 and 36.

### The two ways multiply

This is one grid of `results.txt`: ML-KEM-768. A line is a way to reach the function, a column a way to write the name. The first block is the release, the second the master.

```text
                                                        abcdefghijklmnop  abcdefghijklmnop
The control: const crypto = require('node:crypto')      ####x..........#  ####x..........#
require('crypto'), without the node: prefix             ####x..........#  ####x..........#
The function taken by name from the module              ####x..........#  ####x..........#
The function taken by name on a later line              ................  ................
The function as a property of the require call          ................  ................
The function kept in a variable                         ................  ................
No name for the module: the require call used in place  ................  ####x..........#
require inside the function                             ####x..........#  ####x..........#
Inside a method of a class                              ####x..........#  ####x..........#
The module re-exported by a file of the project         ................  ................
ES module, default import                               ####x..........#  ####x..........#
ES module, the function imported by name                ####x..........#  ####x..........#
ES module, namespace import                             ####x..........#  ####x..........#
ES module, await import inside the function             ................  ................
TypeScript, the function imported by name               ####x..........#  ####x..........#
TypeScript, default import                              ####x..........#  ####x..........#
```

The release reads 10 of the 16 ways to reach the function, and the master 11. Five of the 16 ways to write the name give the right level, and a sixth gives a wrong one. A file is right when both are read: 10 × 5 = 50 of 256, and 10 more are wrong.

**All 768 files are exactly what the two control lines of their grid say**, in both versions: the line of the plain way to reach and the column of the name written in the call. In the lab of note 018 it was 2,038 of 2,048.

### Where the name comes from

| The name is | The entry |
| --- | --- |
| Written in the call | Right |
| In a constant of the file | Right |
| In a variable set on another line | Right |
| As the standard writes it, turned to lower case in the call: `'ML-KEM-768'.toLowerCase()` | Right |
| From an environment variable the run leaves unset, with the level as the default | Right |
| From an environment variable the run sets, with another level as the default | Wrong: the level of the default |
| In a template literal with the level as a number: `` `ml-kem-${level}` `` | None |
| Two strings joined: `'ml-kem-' + '768'` | None |
| Looked up in an object of the file, by NIST category | None |
| One of two names, by a flag | None |
| In a parameter with a default value | None |
| Returned by a function of the file | None |
| From a JSON file, or from another module of the project | None |
| In a field of the class | None |
| An item of a list of the file, by its index | None |

It is the same in every line that is read, at every level, in both versions, and for ML-DSA.

### A default is listed as what runs

The two ways with an environment variable are one line of code:

```js
return crypto.generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-768');
```

The entry is of the default. Where the run leaves the variable unset, that is the level that runs. Where the run sets it, the entry is wrong, and it is wrong in both directions. The file that runs ML-KEM-512 with `'ml-kem-1024'` as its default is listed as ML-KEM-1024: a level 1 that looks like a level 5. The file that runs ML-KEM-1024 with `'ml-kem-768'` as its default is listed as ML-KEM-768. That is the 30 wrong files of the release, ten per level, and the 33 of the master.

Step 10 compares the entry of that default with the entry of a file that writes `'ml-kem-768'` in the call, each scanned alone: the two entries are the same, the place aside, in both versions. Nothing in the CBOM says that a name is a default.

So 30 of the 150 right files of the release are right only while nobody sets the variable.

### How the code reaches the function

Read by neither version, in the grid and in `cases/more/`:

| How it is written | Example |
| --- | --- |
| The function taken by name on a later line | `const crypto = require('node:crypto');` then `const { generateKeyPairSync } = crypto;` |
| A property of the `require` call | `const generateKeyPairSync = require('node:crypto').generateKeyPairSync;` |
| The function kept in a variable | `const makeKeys = crypto.generateKeyPairSync;` |
| The module re-exported by a file of the project | `const crypto = require('./lib/crypto.js');` |
| `await import` inside the function | `const crypto = await import('node:crypto');` |
| `process.getBuiltinModule` | `const crypto = process.getBuiltinModule('node:crypto');` |
| The asynchronous call, promisified | `promisify(crypto.generateKeyPair)('ml-kem-768')` |

The release also misses the `require` call used in place, `require('node:crypto').generateKeyPairSync('ml-kem-768')`. The master reads it. These are the lines the lab of note 018 found unread for RSA.

Read by both in `cases/more/`: the function or the module under another name, brackets, `createRequire`, a TypeScript namespace import, and the asynchronous call with a callback.

### The level is in the name, and in no field

In the scan of the code alone, this is the entry of ML-KEM-768 by the release, without its description, its places and its other properties:

```json
{
  "name": "ml-kem-768",
  "bom-ref": "crypto/algorithm/ml-kem-768@2.16.840.1.101.3.4.4.2",
  "cryptoProperties": {
    "assetType": "algorithm",
    "oid": "2.16.840.1.101.3.4.4.2",
    "algorithmProperties": { "algorithmFamily": "ML-KEM" }
  }
}
```

The level is in the name and in the object identifier. CycloneDX 1.7 has two fields for it, `parameterSetIdentifier` and `nistQuantumSecurityLevel`. Neither is there: 0 of the 228 code files whose level is right, and 0 of 252 with the master. The master adds `primitive` and `cryptoFunctions`, and still neither.

### A certificate beside the code changes the entry

`files/` has a certificate for each parameter set. Scanned alone, a certificate with an ML-KEM-768 key gets an algorithm entry too, in another shape. Scanned with the code, there is one entry, and it has the shape of the certificate's:

| Scanned | Name of the entry | `algorithmFamily` | `primitive` | `parameterSetIdentifier` | `nistQuantumSecurityLevel` | Code files it points to |
| --- | --- | --- | --- | --- | --- | --- |
| `cases/` alone | `ml-kem-768` | `ML-KEM` | | | | 80 |
| `files/` alone | `ML-KEM-768` | | `kem` | `768` | `3` | 0 |
| Both together | `ML-KEM-768` | | `kem` | `768` | `3` | 80 |

That is the release. It is the same for the six parameter sets, and for the master, whose entry of the code alone also has `primitive`.

Step 7 takes one call, `crypto.generateKeyPairSync('ml-kem-768')`, and scans it four times:

| Beside the call | The entry of the call |
| --- | --- |
| Nothing | `ml-kem-768`, with `algorithmFamily` and no level in a field |
| `files/ml-kem-768.pub`, the public key | The same |
| `files/ml-kem-768.crt`, the certificate with that key | `ML-KEM-768`, with `parameterSetIdentifier` 768, `nistQuantumSecurityLevel` 3 and no `algorithmFamily` |
| `files/ml-kem-512.crt`, a certificate of another level | The same as with nothing. The certificate gets an entry of its own, `ML-KEM-512` |

So whether the level of a call is in a field depends on whether a certificate with a key of the same parameter set sits somewhere in the scanned tree. And no entry has both `algorithmFamily` and `parameterSetIdentifier`: the code's has the first, the certificate's the second.

The verdicts do not change. Every code file has the same verdict in the scan of the code alone and in the scan of both together, in both versions. What changes is where the level is: in the scan of both together, all 228 right files of the release have it in `parameterSetIdentifier` and in `nistQuantumSecurityLevel`, and none has `algorithmFamily`.

We read where this comes from in the source, at `bf8361d`. We did not change the source to prove it. The reader of code names the entry in lower case, as Node.js spells the algorithm, in `cryptoAlgorithmBomRef` of `lib/inventory/cbomutils.js`: `crypto/algorithm/ml-kem-768@…`. The reader of certificates names it in upper case, as the standard does, in `algorithmBomRef` of `lib/inventory/certificates.js`: `crypto/algorithm/ML-KEM-768@…`. Then `trimComponents`, in `lib/inventory/depsUtils.js` (line 764 in both versions), takes two components whose `bom-ref` differ only in the case of their letters as one. It keeps the first and adds the properties of the second to it. What the scans show fits: the entry that stays is the certificate's, with the places of the code.

### With the master, the keys of the calls point to an entry that is gone

The master writes two key entries at each call it reads, one for each half of the pair, and links each to the algorithm entry. In the scan of the code alone that is 582 key entries, and all 582 links name an entry that is in the CBOM.

In the scan of both together, 578 of the 582 links name an entry that is not in the CBOM. They still say `crypto/algorithm/ml-kem-768@2.16.840.1.101.3.4.4.2`, and the entry is now `crypto/algorithm/ML-KEM-768@2.16.840.1.101.3.4.4.2`. The four that hold are of X25519, whose name is written one way. Step 7 shows it with one call and one certificate. The scanner's own check says the document is valid.

The release writes no key entry at a call.

### Keys and certificates in files

By both versions, alone or beside the code:

- A public key in a `.pub` file is listed as a `public-key` in the SPKI format, with no algorithm and no size. All six are, ML-KEM and ML-DSA. The only thing in the entry that says ML-KEM-768 is the name of our file.
- A certificate is listed, with a link to a key entry named after the parameter set, `ML-KEM-768`. That key has no size. It links to the algorithm entry, which has `parameterSetIdentifier` and `nistQuantumSecurityLevel`.
- The property `cdx:crypto:algorithm` of a certificate entry is `ML-DSA` for the three certificates with an ML-DSA key, and `0` for the three with an ML-KEM key.

### TLS: no entry, at any level

The lab takes six key exchange groups that carry ML-KEM, all accepted by the Node.js of the image: three hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) and three of ML-KEM alone (`MLKEM512`, `MLKEM768`, `MLKEM1024`). Each is named five ways: in the options of `tls.createServer`, in a constant, in `https.createServer`, in `tls.connect`, and in a context made with `tls.createSecureContext`. The oracle sees each of the 30 files use its group on the wire. No scan has an entry for any of them.

Then the level nobody wrote. A TLS server and a TLS client of this Node.js that name no group agree on `X25519MLKEM768`: ML-KEM-768, category 3, with nothing in the code to read. And when one end names no group, the other gets a handshake with two of the seven groups tried, `X25519MLKEM768` and `X25519`. A server that accepts only `SecP384r1MLKEM1024` or `MLKEM1024` gets no handshake from a client with the defaults, and the same the other way round. The table is at the end of step 1.

The same holds for a key the caller passes. `crypto.encapsulate(publicKey)` and `crypto.sign(null, data, privateKey)` have no entry, and nothing in them says a level.

### ML-DSA and WebCrypto

ML-DSA, written the 16 ways with the plain way to reach, is read as ML-KEM is: right in five ways, wrong for the default of another level, none in ten, at each of its three levels.

ML-KEM through WebCrypto, `crypto.subtle.generateKey({ name: 'ML-KEM-768' }, …)`, is read: 33 of 48 files with the release, 42 with the master. That is 11 and 14 of the 16 ways to reach `subtle`, the same lines the lab of note 018 found for RSA. Neither version reads `const { subtle } = require('node:crypto').webcrypto;` or `const { subtle } = crypto;` inside the function. The release also misses `globalThis.crypto`, `const { subtle } = globalThis.crypto;` and the global under another name. The algorithm as a string is read, in upper and in lower case.

### Code that names a level and does not use it

All 21 files are clean, in both versions, alone and beside the certificates: no entry says a level the file does not run. A comment, the text of an error, a table of labels, code inside a string, a function of the project named `generateKeyPairSync`, an object of the project named `crypto`, the names as the cases of a `switch`, a flag with a level in its name.

Seven of them make a key of the highest level and name a lower one beside it: in a list of what they refuse, in a comparison, in a pattern, as the default of a function that writes a sentence, in a variable kept for a sentence. Each is listed at the level it makes, and at no other.

The lab of note 018 found a rule that listed RSA for code that refused it. Nothing like it shows here.

### One question, asked four ways

Step 8 asks each CBOM whether anything is below the highest level, and compares the answer with what the files run. The release, on the code alone, where 625 of the 955 files run a level below the highest:

| Asked by | Files flagged | Of them, below the highest | Of them, at the highest | Below the highest, and not flagged |
| --- | --- | --- | --- | --- |
| The name of the entry | 174 | 163 | 11 | 462 |
| Its object identifier | 174 | 163 | 11 | 462 |
| `algorithmFamily` and `parameterSetIdentifier` | 0 | 0 | 0 | 625 |
| `nistQuantumSecurityLevel` from 1 to 4 | 0 | 0 | 0 | 625 |

With the certificates beside the code, where 633 of 967 files are below the highest:

| Asked by | Files flagged | Of them, below the highest | Of them, at the highest | Below the highest, and not flagged |
| --- | --- | --- | --- | --- |
| The name of the entry | 178 | 167 | 11 | 466 |
| Its object identifier | 178 | 167 | 11 | 466 |
| `algorithmFamily` and `parameterSetIdentifier` | 0 | 0 | 0 | 633 |
| `nistQuantumSecurityLevel` from 1 to 4 | 178 | 167 | 11 | 466 |

A policy that asks by the two fields made for the question gets nothing, with or without the certificates. One that asks by the category gets an answer only when the certificates are there. The name and the object identifier answer in both.

The 11 flagged files that run the highest level are the defaults of another level. Another 11 run the lowest level, are not flagged, and have an entry of the highest level. The 462 not flagged are 402 files of the grid, 21 of ML-DSA, 10 of WebCrypto, 4 of `cases/more/`, the 20 of TLS that are below the highest, the 4 with no level in the code, and one that checks a signature with a key the caller passes.

With the master: 192 flagged, 180 of them below the highest and 12 at the highest, 445 not flagged.

The places are another matter. All of them are in `cdx:crypto:sourceLocation`, a property of the scanner's own. `evidence.occurrences`, the field of the standard, is absent from every algorithm entry in the scan of the code alone. In the scan of both together each entry has it, with four places, where the property has up to 95: 16 files for the four entries that answer, where the answer above has 178. The four come from a rule, `MAX_DECLARATION_OCCURRENCES = 4` in `lib/inventory/evidenceUtils.js`, line 72 in both versions.

### A call the scanner cannot read leaves no trace

Step 11 scans four files with the master in debug mode: one that is read and three that are not. The CBOM lists the first. The debug output has 1,174 lines and names none of the four files, nor `generateKeyPairSync`, nor `ecdhCurve`, nor `ml-kem`. Someone who reads the CBOM, or the log, cannot tell "no ML-KEM here" from "a call I could not read".

## Limits

- The number 768 is ours, and so are the 16 ways of each list. Other lists give other counts. The counts are not rates: 588 of 768 says nothing about how much ML-KEM a scan of your repository misses. What the grid shows is which ways of writing a call are read, that they combine as a product, and that the level does not matter to any of it.
- The 768 files are not 768 independent findings. Each grid has 31 control files, the first line and the first column. The other 225 test whether the two ways combine, and here all of them do. The three levels behave alike, so the third axis adds one thing: the default of another level, in both directions.
- "Wrong" for that default is what a reader of code can be asked. No reader of code can know the value a deployment sets. What the lab shows is that the CBOM lists the default with nothing that marks it as one.
- One call is in the grid: the one that makes a key pair. Encapsulation and signing are there only with a key the caller passes.
- "The same thing when run" means: the check of `oracle.mjs` passes, on Node.js 26.12.1 with OpenSSL 3.5.9, the pair in the image. What TLS does when no group is named is what that pair does.
- One generator, one language, on two versions. The second column is not a release: it is the source of one commit, run with the dependencies of the 13.9.0 image.
- `cases/` declares no dependency. The scanner says it skips its evidence analysis for that reason: the line is in step 3. We did not run the lab with dependencies declared.
- The paragraph on where the two shapes come from is a reading of the source. The four scans of step 7 fit it and do not prove it.
- The certificates are ours, written with the DER writer of `der.mjs`. Node.js reads them back and checks their signatures. No other reader was asked: the image has no `openssl` command. An ML-KEM key cannot sign, so its certificate is signed with an ML-DSA key of the level beside it.
- `files/` holds PEM files of two kinds. Other encodings and other containers were not tried here. The lab of note 020 did that for RSA.
- cdxgen hands certificate files to a plugin, `trustinspector`. We did not look at which reader wrote which field of a certificate entry.
- The 21 files that use no lower level are few, and every one was written before the first scan. "21 of 21" is not a rate of anything.
- Step 9 scans eight cases alone and gets the same entries as in the scan of `cases/`: the other code in the folder changes nothing.

## Credits

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project, written by Prabhu Subramanian and its contributors, under the Apache 2.0 license. Its certificate plugin comes from [cdxgen-plugins-bin](https://github.com/cdxgen/cdxgen-plugins-bin), by Team AppThreat, under the MIT license. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424.

The cases run on [Node.js](https://github.com/nodejs/node), by the OpenJS Foundation and its contributors, under the MIT license, with [OpenSSL](https://github.com/openssl/openssl), by the OpenSSL Project, under the Apache 2.0 license. Both are in the image and are not copied here.

ML-KEM is [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) and ML-DSA is [FIPS 204](https://doi.org/10.6028/NIST.FIPS.204), both by NIST: the sizes, the categories and the identifiers of `facts.mjs` are theirs. The numbers of the TLS groups are from the [IANA registry of TLS supported groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8). The question comes from the [statement](https://cirg.org/statements/1/) of the Cryptography Incident Review Group.

None of them is ours. The cases, the generator, the checks and the tables are.
