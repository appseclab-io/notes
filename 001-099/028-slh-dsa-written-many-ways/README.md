# Lab 028: SLH-DSA written many ways

The lab behind [note 028 of AppSecLab](https://www.appseclab.io/blog/028-slh-dsa-written-many-ways/).

[FIPS 205](https://doi.org/10.6028/NIST.FIPS.205) has twelve SLH-DSA parameter sets: two hash families (SHA2 and SHAKE), three levels (128, 192 and 256, NIST security categories 1, 3 and 5) and two profiles (`s`, small signatures, and `f`, fast signing). They are not interchangeable to a policy. The Brazilian intelligence agency ABIN, in its technical recommendations for post-quantum cryptography, recommends SLH-DSA at 192 or 256 bits (categories 3 and 5) and lists no 128 set. NSA's CNSA 2.0 FAQ (October 2026) says SLH-DSA "is not part of CNSA and is not approved for any use in NSS"; for firmware it points to LMS and XMSS instead.

So this lab asks: **when code or a file uses an SLH-DSA set, does the CBOM say which set, its category and its profile, in a field a policy can read? Can a policy find the sets of category 1?**

It follows the [lab of note 021](../021-ml-kem-written-768-ways/), which asked the same of ML-KEM. The 16 ways to reach the function and the 16 ways to write the name are the same, so the grids compare.

## What is in the folder

| File | What it is |
| --- | --- |
| `facts.mjs` | The twelve sets: hash, level, profile, category, n, sizes, the object identifiers of the pure and the pre-hash signature, and whether the ABIN recommends the set. Copied from the lab-standards base (FIPS 205 Table 2, NIST CSOR and RFC 9909, ABIN) |
| `generate.mjs` | Writes `cases/` and `manifest.json` |
| `cases/grid/` | The grid: 12 sets × 16 ways to reach `generateKeyPairSync` × 16 ways to write the name = **3,072 files** |
| `cases/more/` | 156 files: 13 more ways for each set, among them signing with a context string, as FIPS 205 allows |
| `cases/unwritten/` | 3 files whose set is only in the key the caller passes |
| `cases/negative/` | 12 files that name a set and do not use it |
| `cases/java/` | A Maven project: 84 programs, Bouncy Castle 1.87, seven ways for each set, among them the pre-hash HashSLH-DSA and round-3 SPHINCS+ of `pqc.legacy` |
| `cases/go/` | 60 programs, CIRCL v1.6.5, five ways for each set, among them pre-hash |
| `cases/python/` | 48 programs, liboqs-python 0.16.0.2 over liboqs 0.16.0, four ways for each set, among them pre-hash |
| `make-files.sh`, `make-files.mjs`, `files/`, `manifest-files.json` | 36 files that are not code: for each set, a public key and a self-signed certificate made by OpenSSL, and a certificate whose key carries the pre-hash identifier of RFC 9909 (`id-hash-slh-dsa-…`), issued by a separate CA key under the pure identifier, so no key is used under both (RFC 9909, section 8) |
| `der.mjs` | A small DER writer and reader |
| `run-langs.sh` | Runs the Java, Go and Python programs and saves what they printed |
| `oracle.mjs` | Runs every case and checks what it did |
| `mutants.mjs` | Checks the oracle: 13 cases changed on purpose must fail it, and no other |
| `scan.sh` | Scans `cases/` and `files/` with cdxgen 13.9.0, cdxgen master `cdb9f7a` and CBOMkit-theia |
| `sonar-scan.sh` | Scans `cases/java/` with SonarQube and sonar-cryptography; its CBOM is `cboms/java-sonar.json` |
| `rescan.sh`, `sonar-rescan.sh` | The same scans with later releases: cdxgen 13.12.0 and CBOMkit-theia 1.3.0, and sonar-cryptography 2.1.0 on a throwaway SonarQube in Docker |
| `deps-scan.sh`, `controls/` | Controls for Java, Go and Python: `--evidence`, the Java and Go dependencies at hand, a Go and a Python program whose algorithms cdxgen does list, and a Java program that names a set and does not use it |
| `cbom.mjs`, `read-matrix.mjs` | Read the CBOMs against the lists of cases and print every table, the policy reading included |
| `run.sh`, `results.txt` | Every step of the first scans, and our run; the later scans are run apart (see [Run it](#run-it)) |
| `verdicts.csv` | One line per case and per file, with the verdict of each scanner |
| `cboms/` | The CBOMs, one per scan |

No private key is in the folder. OpenSSL's keys live in a temporary folder that `make-files.sh` removes; the other programs make their keys in memory.

## How a case is judged

1. **It runs.** Every case is run once, and the key it made is read three ways against `facts.mjs`: what the library calls it; the object identifier and the size of the public key, read from its bytes by our own code (for Go and Python, the raw public key and the name the library gives the set); and the size of a signature it makes, which must verify. A pre-hash case must carry the pre-hash identifier of its set. A SPHINCS+ case must not carry an identifier of FIPS 205. **All 3,471 pass.**
2. **The oracle is checked.** `mutants.mjs` changes 13 cases in a copy: 192 to 128, a JSON file not read (a category-1 set in its place), `s` to `f`, SHAKE to SHA2, the default of an environment variable left to run, a lookup by another category, the context dropped, a negative case that makes a refused set, a Java pre-hash key under the pure identifier, a Go signature one byte short, a Go pre-hash signature that verifies as pure, a Python run with the other hash, a public key file holding another set. The oracle fails those 13 and no other. The Java, Go and Python mutants change what the programs printed, not the programs.

   Where the oracle is weaker: for Go and Python the hash family rests on the name the library gives the set (the sizes of SHA2 and SHAKE sets are equal); for SPHINCS+ it checks the sizes and that the identifier is not one of FIPS 205, not the hash.
3. **It is scanned and read.** The entries of a code file are the algorithm entries that point to it. A file of `files/` is read through its key entry (for a certificate, the subject key it links to) and the algorithm entry that key links to. A name the scanner copied from our file name never counts.

| Verdict | Symbol | What it means |
| --- | --- | --- |
| right | `#` | The entries say the set the file runs, and no other |
| more | `+` | They say it, and another set too |
| part | `~` | They say some of hash, level and profile, none wrong, and no full set |
| wrong | `x` | They say another set |
| family | `?` | SLH-DSA, nothing more |
| listed | `-` | For a file: a key entry, with nothing in it that says SLH-DSA |
| none | `.` | No SLH-DSA entry |

## Run it

```bash
TOOLS=/path/to/tools CDXGEN=/path/to/cdxgen-checkout sh run.sh > results.txt 2>&1
```

It needs Docker with `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`, the CBOMkit-theia image named in `scan.sh`, `jq`, Java 21 or later with `bcprov-jdk18on-1.87.jar` in the local Maven repository, and OpenSSL 3.5 or later. `TOOLS` holds what the Go and Python cases need, fetched once with the network on: the Go module cache with CIRCL v1.6.5 (`go mod download` in `cases/go`), liboqs 0.16.0 built as a shared library, and liboqs-python 0.16.0.2. Every scan of `scan.sh` runs with the network off; `sonar-scan.sh` talks to a SonarQube server. Node.js runs inside the image (26.12.1, OpenSSL 3.5.9): `node:crypto` has SLH-DSA since 24.8.0 ("Add support for SLH-DSA keys", Node.js `doc/api/crypto.md`). WebCrypto has none: `subtle.generateKey({ name: 'SLH-DSA-SHA2-128s' }, …)` throws "Unrecognized algorithm name" in that Node.js (measured, not in the docs we keep).

The later scans are three scripts of their own, and `node read-matrix.mjs` then prints the tables again. `rescan.sh` needs the cdxgen 13.12.0 and CBOMkit-theia 1.3.0 images it names. `deps-scan.sh` needs `TOOLS` and, in `M2_VOLUME`, a Docker volume with a warm Maven repository. `sonar-rescan.sh` needs a volume of that kind, a Maven folder in `MAVEN_DIST`, the SonarQube and Java images it names, and the plugin jar from the sonar-cryptography release. `rescan.sh` and `deps-scan.sh` run with the network off. In `sonar-rescan.sh` only the scanner is cut off from the network: the throwaway SonarQube server has a route out.

## Reading the output

All numbers are in `results.txt`. The scans of 7 and 8 December 2026 come first; [later releases](#later-releases-26-december-2026) has what changed in the releases of that month.

**The grid: of 3,072 files, cdxgen 13.9.0 gets the set right in 600, wrong in 120, and has no entry for 2,352. Master: 792, 132 and 2,148. CBOMkit-theia reads no code: 0.** Every one of the 3,072 makes, when run, a key of its set.

The 12 sets get the same grid, symbol for symbol, in both versions: nothing cdxgen does depends on the set. The 128 sets are found and missed exactly where the 256 sets are.

When an entry is there, master says everything a policy needs: the name and the object identifier of the set, `algorithmFamily` SLH-DSA, `parameterSetIdentifier` (`SHA2-128s`) and `nistQuantumSecurityLevel`, right in all 1,044 entries (`read-matrix.mjs` checks the fields against the name: none disagrees). 13.9.0 has the name, the object identifier and `algorithmFamily`, no parameter set field and no category. Scanning the Node.js cases without `java/`, `go/` and `python/` gives the same verdicts and the same fields, so these come from the JavaScript alone.

Which way to write the name decides it. Literal, constant, variable, environment variable with the same default, and the standard spelling turned to lower case are found; master adds two strings joined with `+`. A template literal, a lookup by category, one of two names, a parameter default, a function, a JSON file, another module, a class field and an item of a list are never found. Which way to reach the function also decides it: a function taken by name on a later line, a property of the `require` call, a function kept in a variable, a module re-exported by the project and `await import` are never found; the `require` call used in place is found by master only.

**Wrong is always the same way to write**: an environment variable whose default in the code is another set, while the run sets it. The CBOM lists the default. The default is the set of the same hash and profile at another level, turned round: a 128 file has the 256 set as its default, a 192 file the 128 set, a 256 file the 192 set. So of the wrong files (40 per level on 13.9.0, 44 on master), those that run 192 are listed as category 1, and those that run 128 are listed as category 5: a policy flags the first and misses the second.

**Java, Go, Python: no entry points to any of the 192 programs**, in either version of cdxgen. Scanned alone (`cboms/java-cdb9f7ae7.json`), the Java project gets from master 15 algorithm entries with no location and no fields: the 12 SLH-DSA sets, `DSA`, `SHAKE128` and `SHAKE256`. They look like what Bouncy Castle offers, not what the code uses; we did not trace where they come from. 13.9.0 gives none. The pre-hash and the SPHINCS+ ways are not told apart, because nothing is listed.

**sonar-cryptography 1.7.0 reads the Java programs, and never says the set by a field.** We scanned the 84 programs on SonarQube Community Build 26.4.0 with sonar-java 8.27, on a Java profile of Sonar way plus the plugin's rule *Cryptographic Inventory (CBOM)* (`cboms/java-sonar.json`, CycloneDX 1.6). The verdict hangs on the way the program is written:

| Way, shown for SLH-DSA-SHA2-128s (12 programs each) | sonar-cryptography 1.7.0 |
| --- | --- |
| `getInstance("SLH-DSA")`, set by `SLHDSAParameterSpec.slh_dsa_sha2_128s` | `SLH-DSA`, no set |
| `getInstance(ALGORITHM)`, a constant holding `"SLH-DSA-SHA2-128S"` | right: `SLH-DSA-SHA2-128S` |
| `getInstance("SLH-DSA")`, set by `SLHDSAParameterSpec.fromName(SET)` | `SLH-DSA`, no set |
| `getInstance("HASH-SLH-DSA")`, set by `slh_dsa_sha2_128s_with_sha256`, pre-hash | `HASH-SLH-DSA`, no set |
| `SLHDSASigner` (`org.bouncycastle.crypto.signers`) | nothing |
| `HashSLHDSASigner` | nothing |
| `SPHINCSPlusSigner`, round 3 (`org.bouncycastle.pqc.legacy.sphincsplus`) | nothing |

Of the 84, 12 are right, 36 say only the family and 36 have no entry. In the 48 programs that have an entry, no entry carries `parameterSetIdentifier` or `nistQuantumSecurityLevel`: where the set is known, it is only in the name. All 14 algorithm entries have `primitive: other` and `cryptoFunctions: [keygen]`, also where the program calls `Signature.getInstance`: none is typed as a signature. Every program with an entry also gets a key entry typed `secret-key`, for a key pair of a signature scheme (the pattern of sonar-cryptography issue 576).

The three ways with no entry are Bouncy Castle's own API. At tag 1.7.0 (`d1d1b8f`) the plugin has no rule for `SLHDSASigner` or `HashSLHDSASigner`: this is the case lab 013 reported as sonar-cryptography issue 573, now measured on all twelve sets. It does have one for `SPHINCSPlusSigner`, typed `org.bouncycastle.pqc.crypto.sphincsplus.`, while Bouncy Castle 1.87 has the class in `pqc.legacy.sphincsplus`. The package is not the only reason: that rule was not registered on its own either, as the plugin's pull request 639 says, so at 1.7.0 the class would not be listed alone in its old package.

**Files.** All three scanners name the set of all 12 certificates and all 12 pre-hash certificates. They differ in what they add:

| | cdxgen 13.9.0 | master `cdb9f7a` | CBOMkit-theia |
| --- | --- | --- | --- |
| Public key file (`.pub.pem`) | a key named after our file, no algorithm: nothing says SLH-DSA | right (the same key entry as the certificate's) | `pem-public-key`, no algorithm: nothing says SLH-DSA |
| Certificate | right, category 1/3/5 | right, category | right, no category |
| Pre-hash certificate | right by identifier, no algorithm entry | right, `HashSLH-DSA-…-SHA256`, category | right by identifier only |
| `parameterSetIdentifier` | `SHA2-128s` | `SHA2-128s` | `128s` (no hash) |

**Negative cases: no scanner lists a set that is only named.** Three files make a set beside the names they refuse (n03, n04, n12); all three are listed with that set and no other.

**Does a SHA2 set turn into SHA-256 hashing?** No. The only SHA-256 entries point to the two negative files that hash with SHA-256.

## Policy

`read-matrix.mjs` asks each CBOM which code files and files use a set of category 1, three ways: (a) `nistQuantumSecurityLevel` is 1; (b) `parameterSetIdentifier` says 128; (c) the name or object identifier names a 128 set. It counts apart the Node.js code (1,079 files with a category-1 set), the Java, Go and Python programs (60; the 12 SPHINCS+ programs are left out, they are not FIPS 205) and the files (12).

| Node.js code, 1,079 | cdxgen 13.9.0 | master | CBOMkit-theia |
| --- | --- | --- | --- |
| (a) category field | 0 | 304 found, 44 wrong | 0 |
| (b) parameter set field | 0 | 304 found, 44 wrong | 0 |
| (c) name or identifier | 240 found, 40 wrong | 304 found, 44 wrong | 0 |

| Files, 12 | cdxgen 13.9.0 | master | CBOMkit-theia |
| --- | --- | --- | --- |
| (a) category field | 4 | 12 | 0 |
| (b) parameter set field | 4 | 12 | 4 |
| (c) name or identifier | 8 | 12 | 8 |

No rule finds any of the 60 Java, Go and Python programs in the cdxgen and CBOMkit-theia CBOMs. sonar-cryptography, which scanned the Java project only, finds 4 of its 24 category-1 programs by name (the four 128 sets written in the name), none by a field, and flags none wrongly. "Wrong" are files that run a set of category 3 (192) and are flagged as category 1: the environment default above. The same default hides as many category-1 files, listed as 256 (40 and 44 of the "missed").

The CNSA 2.0 FAQ approves no SLH-DSA for NSS, so there the question is only whether SLH-DSA is listed at all. Of the 3,234 Node.js files that use it, 13.9.0 lists 843 and master 1,047; of the 180 Java, Go and Python programs, none (sonar-cryptography lists 48 of the 72 Java programs that run a FIPS 205 set); of the 36 files, 13.9.0 and theia 24, master 36.

## Later releases (26 December 2026)

The same cases, files and oracle; only the scanner is newer.

**cdxgen 13.12.0 finds about twice as much Node.js code as the master of 4 December.** Every entry has the name, the identifier, the parameter set and the category, and none disagrees.

| Grid, 3,072 files | 13.9.0 | master `cdb9f7a` | 13.12.0 |
| --- | --- | --- | --- |
| right | 600 | 792 | 1,644 |
| more: the set, and another | 0 | 0 | 132 |
| wrong | 120 | 132 | 132 |
| none | 2,352 | 2,148 | 1,164 |

- **New ways to write the name:** a template literal, a lookup by category, a parameter default, a function, a JSON file, an item of a list, and another module when it is reached with `require`. For one of two names it lists both ("more").
- **Never found:** a class field, and five ways to reach the function: by name on a later line, a property of the `require` call, a function kept in a variable, a module re-exported by the project, and `await import`.
- **Still wrong:** the default of an environment variable, in 132 files. A 192 file is listed as 128, and a 128 file as 256. The CBOM does leave a hint: the occurrence says `nameSource=default` and gives the variable, so a careful reader can tell. The three policy rules below read the entry, not that hint.
- **Files:** all 36 right, with the category, as on master.
- **Java:** 12 of 84 programs, only those whose constant holds the name as FIPS 205 writes it (`"SLH-DSA-SHA2-128f"`) and goes to `SLHDSAParameterSpec.fromName(SET)`. The entry points to the line of the constant. The programs whose constant ends in a capital letter (`"SLH-DSA-SHA2-128F"`, for `getInstance`) get none, and neither does a program that only prints the name (`controls/java-unused`). Scanned alone, the entries point to the file but have no `parameterSetIdentifier` and no category. In the scan of all cases they have both, because the entry is shared with the Node.js files.
- **Go and Python:** no entry for the 108 programs. The controls (`deps-scan.sh`) use `--evidence`. For Go, with the CIRCL module at hand, the result is the same, while a Go program that uses ECDSA and ML-DSA of the standard library gets both. For Python, liboqs-python was not installed for the scan; the result is the same, while a Python program that uses `hashlib` gets SHA-256. The Java result does not change either.

**sonar-cryptography 2.1.0 lists all 84 Java programs, and now has the parameter set field.** The work is in pull requests [639](https://github.com/cbomkit/sonar-cryptography/pull/639) (Bouncy Castle signers), [653](https://github.com/cbomkit/sonar-cryptography/pull/653) (pre-hash) and [699](https://github.com/cbomkit/sonar-cryptography/pull/699) (JCA names) by n1ckl0sk0rtge, and [583](https://github.com/cbomkit/sonar-cryptography/pull/583) (key entries) by ma7bor.

| Way (12 programs each) | 1.7.0 | 2.1.0 |
| --- | --- | --- |
| `SLHDSASigner` | nothing | right |
| `HashSLHDSASigner` | nothing | right, as `HashSLH-DSA-SHA2-128s-SHA-256` |
| `getInstance(ALGORITHM)`, the set in the name | right, by name only | right, with the field |
| `getInstance("SLH-DSA")` with `SLHDSAParameterSpec.slh_dsa_sha2_128s` | `SLH-DSA`, no set | the same |
| `getInstance("SLH-DSA")` with `SLHDSAParameterSpec.fromName(SET)` | `SLH-DSA`, no set | the same |
| `getInstance("HASH-SLH-DSA")` with `slh_dsa_sha2_128s_with_sha256` | `HASH-SLH-DSA`, no set | `HashSLH-DSA`, no set |
| `SPHINCSPlusSigner`, round 3 | nothing | `SLH-DSA`, no set |

That is 36 right and 48 with the family only. For the two signers, the set is on the entry of the key-pair generator; the entry of the signer itself has the family only. The algorithms are typed as signatures, and the key entries are now `key`, not `secret-key`. No entry has `nistQuantumSecurityLevel`. Round-3 SPHINCS+ is listed as `SLH-DSA`, although it is not the algorithm of FIPS 205: our oracle checks that its keys carry no FIPS 205 identifier. The policy counts leave these 12 programs out; a rule that looks for any SLH-DSA would flag them too.

**CBOMkit-theia 1.3.0 names the public key files.** The first scans used a build of 6 December (commit `bf314b9`). The 12 `.pub.pem` files were a generic `pem-public-key`; they are now a key with the name and the identifier of the set, so all 36 files say their set ([pull request 260](https://github.com/cbomkit/cbomkit-theia/pull/260) by Srimukh99). What did not change: a public key file has no algorithm entry; `parameterSetIdentifier` is `128s`, without the hash; a pre-hash key is named by its identifier only (`2.16.840.1.101.3.4.3.35`), with no family and no parameter set; no entry has a category. It reads no code.

**Can a policy find category 1 now?** In part.

| Category-1 uses found | First scans | Later release |
| --- | --- | --- |
| Node.js code, 1,079: cdxgen, by the category field | 0 (13.9.0), 304 (master) | 640 |
| Files, 12: cdxgen, by the category field | 4 (13.9.0), 12 (master) | 12 |
| Files, 12: CBOMkit-theia, by the name or identifier | 8 | 12 |
| Files, 12: CBOMkit-theia, by the parameter set field | 4 | 4 |
| Files, 12: CBOMkit-theia, by the category field | 0 | 0 |
| Java, 24: sonar-cryptography, by the parameter set field | 0 | 12 |
| Java, 24: sonar-cryptography, by the category field | 0 | 0 |

On 13.12.0, 88 Node.js files are flagged wrongly: 44 by the environment default, and 44 because both of two names are listed and only the other one runs. Of the 439 missed, 44 are listed as a 256 set.

## Not done yet

- The grids compare with note 021 on 13.9.0 only: 021's master was `bf8361d`.

## Credits

[cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project by Prabhu Subramanian and its contributors (Apache 2.0). [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) and [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) are part of CBOMkit, a PQCA project (Apache 2.0). [Bouncy Castle](https://www.bouncycastle.org/) is by the Legion of the Bouncy Castle ([Bouncy Castle Licence](https://www.bouncycastle.org/licence.html)). [CIRCL](https://github.com/cloudflare/circl) is by Cloudflare (BSD 3-Clause). [liboqs](https://github.com/open-quantum-safe/liboqs) and [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) are by the Open Quantum Safe project, part of PQCA (MIT). [OpenSSL](https://www.openssl.org/) is by the OpenSSL Project (Apache 2.0). [Node.js](https://nodejs.org/) is by the OpenJS Foundation (MIT). The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. None of them is ours. The cases, the scripts and the tables are.
