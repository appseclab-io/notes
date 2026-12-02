# Note 020: weak and malformed RSA keys in a CBOM, 1,024 files

Lab for the note [Does a CBOM see a malformed RSA key? 1,024 files](https://www.appseclab.io/blog/020-weak-and-malformed-rsa-keys/).

[Note 019](../019-weak-rsa-2048-keys/) found that a CBOM records a weak RSA key and a sound one as the same entry, and that a certificate whose public exponent has 64 bits or more leaves the CBOM without a word. This lab asks what else makes a key leave, and **whether the keys most worth flagging, the weak ones and the badly written ones, reach the CBOM at all**.

We made 16 RSA public keys: five sound, nine weak, two with no usable private key. Each key is written eight ways (DER, and seven ways to bend the bytes of the key) into eight kinds of file where a key sits in a repository. That makes 16 × 8 × 8 = 1,024 files. Before any scan, six readers take every file:

- OpenSSL 4.1;
- LibreSSL;
- pyca/cryptography;
- Node.js;
- the Go plugin that [cdxgen](https://github.com/cdxgen/cdxgen) hands certificate files to;
- cdxgen's own JavaScript reader.

[badkeys](https://badkeys.info/) checks every key. Then cdxgen writes the CBOM three times: with the release, 13.9.0; with its `master` of the day of the run; and with the release when its certificate plugin is not available. Last, three libraries use a key they read differently, and we look at who can open what they sealed.

The lab does not test RSA, and it does not test any rumour about RSA. Every key is ours, made for the run. The keys we factor are keys we built to be factored.

## What is in the folder

| File | What it does |
| --- | --- |
| `der.py` | A small DER writer, and the eight forms of a key. pyca/cryptography will not write a key it would not read, so the key, the certificate body, the PKCS #7 bundle, the PKCS #12 truststore and OpenSSL's `TRUSTED CERTIFICATE` are written byte by byte. |
| `make-grid.py` | Builds the 16 keys and checks each property on the values the key is built from. Writes the 1,024 files to `grid/` with `grid/manifest.json`, and 89 more to `extra/`. It also writes one tree of hard links per kind of file to `work/by-container/`. No private key is written: certificates are signed by an issuer key made for the run and kept in memory. |
| `proofs.py` | Reads each key back from its file and runs the same attempts to factor it on all sixteen. A key counts as factored only when the factors are prime and multiply back to the modulus. It also reads the eight forms of one key back, byte by byte. |
| `readers.py` | What OpenSSL 4.1, LibreSSL and pyca/cryptography read from each file. |
| `readers-node.mjs` | What Node.js reads from each file, inside the scanner's image. |
| `js-reader.mjs` | What cdxgen's own JavaScript reader (`lib/inventory/certificates.js`) makes of each file, inside the image. |
| `badkeys-run.py` | Runs badkeys on the keys. badkeys prints the factors of a key it breaks: this script checks them in memory and writes only the verdicts. |
| `in-use.py` | Has OpenSSL, LibreSSL and Node.js seal a secret with a key written five ways, then tries to open it with the private exponent, with no key, and with the factors. |
| `read-grid.py` | Reads every verdict and every CBOM, prints the tables of `results.txt`, and writes `verdicts.csv`. |
| `run.sh` | Runs all of it. Its output is `results.txt`. |
| `verdicts.csv` | One row per file: key, form, kind of file, the verdict of each reader, and what each CBOM lists. |
| `upstream/cdxgen/` | The smallest files that show what went to cdxgen, their run, and the report, posted as [cdxgen issue 4929](https://github.com/cdxgen/cdxgen/issues/4929). |
| `upstream/badkeys/` | The smallest inputs that show the crash in badkeys, their run, and the report, posted as [badkeys issue 56](https://github.com/badkeys/badkeys/issues/56). |
| `cboms/` | The 27 CBOMs: for each of the three scans (`release`, `merged`, `noplugin`), one per kind of file (`cbom-<scan>-c1.json` to `-c8.json`) and one for `extra/` (`cbom-extra-<scan>.json`). |

`grid/`, `extra/` and `work/` are made on every run and git ignores them. The keys are new on every run, so the CBOMs here point to files that are not in the repository, and their hashes change on every run. No private key, factor or private exponent is written anywhere, `work/` included.

## Run it

```sh
BADKEYS=/path/to/venv/bin/badkeys sh run.sh /path/to/cdxgen > results.txt 2>&1
```

- The path is a checkout of cdxgen at commit `bf8361d` (the merge of pull request 4926, 30 November 2026, `master` on the day of the run). Without it, the run leaves the master out.
- `BADKEYS` is the command of badkeys 0.0.22 (`pip install badkeys` in a virtual environment). Without it, the run leaves badkeys out. All its checks run except the blocklist, which needs a separate download.
- It also needs:
  - Docker and jq;
  - Python 3 with the package `cryptography`;
  - OpenSSL 4.1 at `/opt/homebrew/bin/openssl`;
  - LibreSSL at `/usr/bin/openssl` (macOS);
  - the lab of note 011 beside this folder, whose `merged-fix/run.sh` runs the master's source inside the image of 13.9.0.
- Every container runs with the network off, and the scanned folders are mounted read-only.
- The image is `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`.
- A run takes about six minutes.

Each kind of file is scanned alone, as in a repository that holds the key in that kind of file only. Scanned together, the certificate in a Kubernetes secret would keep each certificate in the CBOM even where its `.crt` is dropped.

## The grid

### Sixteen keys

The groups say what the public key gives away:

- **Sound:** nothing we tried opens the key or what it seals.
- **Weak:** the key factors from its public key, or what it seals can open without it, or it is smaller than NIST allows.
- **Unusable:** the key has no private exponent that works as one.

| Group | Key | What it is | What the public key alone gives (`proofs.py`) |
| --- | --- | --- | --- |
| sound | `k01-control` | As OpenSSL makes it: 2,048 bits, e = 65,537 | nothing |
| sound | `k02-e65bit` | e = 2^64 + 1, inside the range of SP 800-56B | nothing |
| sound | `k03-e257bit` | e = 2^256 + 1, just past that range | nothing |
| sound | `k04-three-primes` | Three primes of 682 or 683 bits, as RFC 8017 allows | nothing |
| sound | `k05-rsa4096` | 4,096 bits | nothing |
| weak | `k06-e3` | Public exponent 3, as OpenSSL makes it when asked | a secret sealed with no padding opens by a cube root |
| weak | `k07-rsa1024` | 1,024 bits | nothing: weak by its size |
| weak | `k08-close` | Primes that differ by a 500-bit number | factored by Fermat's method, 1 step |
| weak | `k09-shared-a`, `k10-shared-b` | One prime in common | both factored by one gcd of the two moduli |
| weak | `k11-small-d` | A private exponent of 500 bits, so e is as long as n | factored by Wiener's attack |
| weak | `k12-square` | The modulus is the square of one prime | factored: its square root |
| weak | `k13-prime` | The modulus is a prime | nothing to factor: phi(n) = n − 1 |
| weak | `k14-roca` | Primes of the form k·M + (65537^a mod M), M the product of the first 126 primes | flagged by ROCA's fingerprint, not factored |
| unusable | `k15-e1` | Public exponent 1 | sealing returns the block itself |
| unusable | `k16-e65536` | Public exponent 65,536 | e is even, so no private exponent exists |

Three keys are in a group for a reason the run does not show:

- **`k06-e3` is weak, as in note 019.** With padding, as in OAEP, nothing here opens it. [NIST SP 800-56B Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-56Br2.pdf) allows no exponent under 65,537.
- **`k07-rsa1024` is weak by size.** No attempt of ours factors it. NIST no longer allows RSA under 2,048 bits for new signatures or key establishment ([SP 800-131A Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-131Ar2.pdf)).
- **`k14-roca` is weak by its shape.** We did not factor it. The authors of the attack put a 2,048-bit key of this shape at 140.8 CPU-years ([their page](https://crocs.fi.muni.cz/public/papers/rsa_ccs17)).

`k03-e257bit` is outside the exponent range NIST allows, and nothing we know opens it: it stays with the sound keys.

### Eight ways to write a key

Each form changes one thing inside the key and leaves the rest of the file in DER. Step 2 reads the eight forms back, byte by byte.

| Form | What changes |
| --- | --- |
| `f1-der` | Nothing: DER, as every library writes it |
| `f2-padded` | The modulus has one zero byte too many in front (an INTEGER that is not minimal) |
| `f3-unsigned` | The modulus has no sign byte, so it reads as a negative number |
| `f4-no-null` | `rsaEncryption` with its NULL parameters left out |
| `f5-pss` | The identifier of RSASSA-PSS instead of `rsaEncryption`, with no parameters |
| `f6-trailing` | Two bytes left over after the key, inside the BIT STRING |
| `f7-ber-length` | The length of the key's SEQUENCE has one octet more than it needs, a leading zero (BER, not DER) |
| `f8-unused-bits` | The BIT STRING says its last bit is unused |

### Eight kinds of file

| | File | What it holds |
| --- | --- | --- |
| c1 | `public-key.pub` | The key as `PUBLIC KEY`, PEM |
| c2 | `certificate.crt` | A certificate with the key, PEM |
| c3 | `certificate.der` | The same certificate, DER |
| c4 | `chain.pem` | The certificate, then its issuer's, PEM |
| c5 | `bundle.p7b` | Both certificates in a PKCS #7 bundle |
| c6 | `trusted.pem` | OpenSSL's `TRUSTED CERTIFICATE`, the certificate and its trust settings |
| c7 | `truststore.p12` | Both certificates in a PKCS #12 truststore, each marked as a Java trust anchor, password `changeit` |
| c8 | `secret.yaml` | A Kubernetes secret of type `kubernetes.io/tls` with the certificate and no private key |

The issuer's certificate is the same in every file, and sound.

### Outside the grid

`extra/` holds 89 more files:

- **`more/` (64):** each key once more in four forms: PKCS #1 (`RSA PUBLIC KEY`), a bare SPKI in DER, OpenSSH and a JSON Web Key.
- **`negative/` (4):** files that are not RSA keys: a `PUBLIC KEY` PEM with random bytes inside, a P-256 certificate, an ML-DSA-65 certificate made by OpenSSL 4.1, and random bytes in a `.der`.
- **`written/` (18):** one sound certificate, its key in DER, written eighteen ordinary ways: line ends, columns, text before the PEM, a byte order mark, DER under three extensions.
- **`jks/` (3):** Java truststores with the issuer's certificate and one of ours, which the plugin reads (`j1`) or refuses (`j2`, `j3`).

## Reading the output

### Which keys factor (step 2)

`proofs.py` reads each public key from its file and makes the same attempts on all sixteen, in this order:

1. primality of the modulus;
2. Fermat's method, up to 200,000 steps;
3. a gcd with each of the other fifteen moduli;
4. Wiener's attack;
5. trial division by every prime under 1,000,000;
6. Pollard's p − 1, with every prime power up to 100,000.

Then it tries a cube root when e = 3, and ROCA's fingerprint.

- **Five keys factor:** `k08`, `k09`, `k10`, `k11` and `k12`. The factors found are prime and multiply back to the modulus, and the private exponent they give opens a secret sealed with the public key.
- **`k13` has nothing to factor:** its modulus is prime, which gives the private exponent at once, and it opens too.
- **The five sound keys and `k07-rsa1024` stay shut** under all six attempts.

The factors stay in memory. Only their sizes are printed.

### Six readers, one file (step 3, tables A to C)

No two readers agree on the eight forms:

| Form | OpenSSL 4.1 | LibreSSL 3.3.6 | pyca 50.0.2 | Node.js 26 (OpenSSL 3.5.9) | Go plugin | cdxgen JS |
| --- | --- | --- | --- | --- | --- | --- |
| f1 DER | reads | reads | reads | reads | lists, but not e ≥ 64 bits | lists |
| f2 padded | reads | reads | refuses | reads | drops | lists |
| f3 unsigned | refuses the key | reads | refuses | reads | drops | lists |
| f4 no NULL | reads | reads | reads | reads | **drops** | lists |
| f5 PSS | reads | reads | reads | reads | lists, with no key | lists |
| f6 trailing | reads | reads | refuses | reads | lists, but not e ≥ 64 bits | lists |
| f7 BER length | reads | reads | refuses | reads | drops | lists |
| f8 unused bit | **reads another key** | **reads another key** | refuses | **reads another key** | drops | lists, with no size |

- **The bytes do not have to be broken for the scanner to lose the key.** `f4`: the four libraries read the key exactly as written. The Go plugin drops all 96 of its files. The Go project has a report of this refusal from a user's TLS connection ([issue 30205](https://github.com/golang/go/issues/30205), 2019), so certificates written this way exist outside this lab.
- **`f8` is the only form where libraries read another key without an error.** OpenSSL 4.1 does it in 120 files, LibreSSL in 120 and Node.js in 90. Every one keeps the same modulus and clears the last bit of the exponent: 65,537 is read as 65,536, 3 as 2, and 1 as 0. Only `k16-e65536`, whose last bit is already 0, is read as written. pyca/cryptography reads no `f8` key. Step 7 shows what a library then does with such a key.
- **Two versions of OpenSSL disagree.** For `f3`, OpenSSL 4.1 reads the certificate and refuses its key. OpenSSL 3.5.9, under Node.js, and LibreSSL read the modulus as if the sign byte were there.
- **pyca/cryptography is the strictest library.** It refuses `f2`, `f3`, `f6`, `f7` and `f8`, and the keys with e = 1 or an even e ("e must be >= 3 and < n.", "e must be odd.").
- **cdxgen's JavaScript reader lists every form.** It reads every form of `c2`, `c3`, `c4` and `c8`. It classifies `c6` and `c7` as keystores it cannot read, and `c5`, the PKCS #7 bundle, as unknown.

### Why the Go plugin drops a certificate

The plugin is `trustinspector`, built with Go 1.27.4. In its source at tag `v4.4.0` (the same file on `main`), a certificate goes through Go's `x509.ParseCertificate`, and one that Go refuses is skipped with no `else`:

- **PEM:** [`formats.go` L178](https://github.com/cdxgen/cdxgen-plugins-bin/blob/v4.4.0/thirdparty/trustinspector/formats.go#L178).
- **DER, PKCS #7, TRUSTED CERTIFICATE:** the same pattern at L98 and L105, L413, and L253 (through L182).
- **A JKS truststore:** [`keystores.go` L158](https://github.com/cdxgen/cdxgen-plugins-bin/blob/v4.4.0/thirdparty/trustinspector/keystores.go#L158), one entry at a time.
- **A PKCS #12 truststore:** go-pkcs12's `DecodeTrustStore` (L354), which returns an error for the whole file when one certificate does not parse ([`pkcs12.go` L530](https://github.com/SSLMate/go-pkcs12/blob/v0.7.4/pkcs12.go#L530) at v0.7.4).

Go 1.27.4's [`crypto/x509/parser.go`](https://go.googlesource.com/go/+/refs/tags/go1.27.4/src/crypto/x509/parser.go#309) and the [`cryptobyte` it reads with](https://go.googlesource.com/go/+/refs/tags/go1.27.4/src/vendor/golang.org/x/crypto/cryptobyte/asn1.go) explain each form it refuses (read, not run):

| Form | Where Go refuses it |
| --- | --- |
| f4 | `parser.go` L317: "x509: RSA key missing NULL parameters" |
| f2 | `parser.go` L326 reads the modulus with `cryptobyte`, which refuses an integer that is not minimally encoded (`asn1.go` L306) |
| f7 | `parser.go` L323 reads the key's SEQUENCE. `cryptobyte` refuses a length whose leading octet is 0 (`asn1.go` L804) |
| f3 | `parser.go` L333: "x509: RSA modulus is not a positive number" |
| f8 | For 15 keys the bit marked unused is 1, which `cryptobyte` refuses in a BIT STRING (`parser.go` L1089, `asn1.go` L561). For `k16-e65536` that bit is 0. By our reading, Go then shifts the key right by one bit (`RightAlign`, L312), and its SEQUENCE no longer parses (L323). |
| e ≥ 64 bits | `parser.go` L329 reads the exponent into an `int`. `cryptobyte` refuses a value that does not fit in a signed 64-bit integer (`asn1.go` L277). This is the line note 019 measured. |

Two forms go through:
- **f6:** `parser.go` L323 reads the key's SEQUENCE and drops what follows it.
- **f5:** RSASSA-PSS is not among the public key algorithms Go knows ([`x509.go` L538](https://go.googlesource.com/go/+/refs/tags/go1.27.4/src/crypto/x509/x509.go#538)). The certificate is kept with no key at all (`parser.go` L1092). The CBOM then names the key by the identifier, `1.2.840.113549.1.1.10`, with no size.

### What the CBOM lists (step 5, tables D to F, K and L)

Each kind of file scanned alone. The release and the master write the same CBOMs: 0 of 1,024 files differ (table G). `lib/inventory/certificates.js` and `lib/cli/managedBom.js` are the same in both, both pin the plugin at 4.4.0, and pull request 4926, merged the day of the run, is about JavaScript calls.

| File | Keys listed of 16, by form f1 … f8 | All |
| --- | --- | --- |
| c1 `.pub` | 16 in every form | 128/128 |
| c2 to c7 (each) | 13, 0, 0, 0, 16, 13, 0, 0 | 42/128 |
| c8 Kubernetes secret | 16 in every form | 128/128 |

- **`.pub`: a public key entry for every file, never decoded.** The entry is the same whether the key is sound, weak or bent. The `PUBLIC KEY` file with random bytes inside gets the same entry (table J).
- **The six certificate files: 252 of 768 listed (33%).** Where the plugin keeps a DER certificate (f1, f6), 13 of 16 are listed. The three dropped are the keys with an exponent of 64 bits or more: `k02`, `k03` and `k11`.
- **The Kubernetes secret: 128 of 128.** It is read by cdxgen's JavaScript reader, which lists every form. The same certificate is listed from a `secret.yaml` and absent from a `.crt`.
- **One refused certificate takes a whole PKCS #12 truststore down** (table F). In each of the 86 `.p12` files whose certificate of ours the plugin refuses, the issuer's certificate, which is sound, is not listed either. The CBOM has one entry for the file, a keystore marked `cdx:crypto:keystoreReadable: false`. That is the one place where the CBOM says it could not read something.
- **In `chain.pem`, `.p7b` and a JKS truststore, the refused certificate goes and the rest stays.** The issuer is listed in 86 of 86 chains and bundles, and in the two JKS files (table J). Nothing marks that a certificate was skipped.

The hypothesis does not hold. In the six files the plugin reads, the sound keys are listed in 28%, the weak in 35% and the unusable in 38%. Written as DER, 48 of 54 weak files are listed, and 18 of 30 sound ones. Two sound keys are dropped against one weak key, because what decides is the size of the exponent and the form of the bytes. Whether the key is weak plays no part.

When the CBOM does list a key, it cannot tell it apart (table L). The key entry of each key's certificate has three shapes: `RSA-2048` (size 2048, SPKI), `RSA-4096` and `RSA-1024`. Fourteen keys share the first, which covers:
- the control;
- e = 3, e = 1 and e = 65,536;
- a prime modulus;
- a square modulus;
- the ROCA key.

Only the 1,024-bit key shows its weakness, through its size.

### One key, eight fingerprints (table M)

A key entry carries a fingerprint, the SHA-256 of the key as it is written in the file. It is a hash of the bytes, so each form of the same key gets its own:

| Where | Forms of a key that are listed | Different fingerprints for that one key |
| --- | --- | --- |
| The Kubernetes secret (c8) | 8 | 8, for every key |
| A certificate file (c2 to c7) | 1 to 3 | 1 to 3: as many as the forms listed, for every key |

Hashing the key as written is the usual definition of an SPKI fingerprint ([RFC 7469, section 2.4](https://www.rfc-editor.org/rfc/rfc7469#section-2.4)), so this is no defect of the tool. It is a limit of the fingerprint: an inventory that counts keys by it counts one key up to eight times, and a list of known bad keys by fingerprint misses a bad key that is written another way.

### The same scan without the plugin (table N)

cdxgen reads key files with its own JavaScript where the plugin does not run. We ran the release again with `TRUSTINSPECTOR_CMD` set to a path that does not exist:

| File | With the plugin | Without it |
| --- | --- | --- |
| c2 `.crt`, c3 `.der`, c4 `chain.pem` | 42/128 each | **128/128 each** |
| c5 `.p7b` | 42/128 | 0/128, and no entry at all for the file |
| c6 `TRUSTED CERTIFICATE`, c7 `.p12` | 42/128 each | 0/128: a keystore entry marked unreadable |
| c8 Kubernetes secret | 128/128 | 128/128 |

- **Each reader lists what the other cannot.** Without the plugin, 258 certificates appear that the plugin drops, and 126 that it reads are gone.
- **Neither covers for the other.** A file the plugin was given and returned nothing for is never offered to the JavaScript reader ([`managedBom.js` L2900](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/cli/managedBom.js#L2900)).
- **The output says nothing about it.** With the plugin unable to run, no line of the scan's output names it.

By our reading of the code, an install of cdxgen with no plugin takes the same path ([`managedBom.js` L3251](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/cli/managedBom.js#L3251)). We did not run one.

The `.p7b` with no entry is not what the project's documentation says: there, a container the JavaScript reader cannot read appears with `keystoreReadable=false`. The reader does not recognise a PKCS #7 file: `sniffDerContainer` ([`certificates.js` L2371](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/inventory/certificates.js#L2371)) expects a SEQUENCE where a PKCS #7 file has its OID. `upstream/cdxgen/` has the smallest files that show this and the rest of what goes to the project.

### What is in a CBOM to check a key with later (table H)

| What | In the CBOMs |
| --- | --- |
| The modulus, or any 32-hex piece of it | 0 of 16 keys |
| The exponent, in a key entry's `value` | 0 entries |
| badkeys' blocklist id: the first 15 bytes of the SHA-256 of the modulus ([`block.py`](https://github.com/badkeys/badkeys/blob/v0.0.22/badkeys/allkeys/block.py), read in 0.0.22) | 0 of 16 |
| The SHA-256 of the key's SPKI | 16 of 16 |

The fingerprint names one way to write a key. It cannot be matched against badkeys' blocklist, which identifies a key by its modulus. Nothing in a CBOM lets a later check test the modulus, look for a shared prime across an inventory, or read the exponent.

### badkeys (step 4, table I)

On each key's `PUBLIC KEY` file written as DER:

| Key | badkeys 0.0.22 | On the modulus alone |
| --- | --- | --- |
| `k08-close` | `fermat`: it recovers the factors, which multiply back | `fermat` |
| `k11-small-d` | `smalld`: it recovers the private exponent, which opens a sealed secret | nothing |
| `k12-square` | `fermat` (square): it recovers the factor | `fermat` (square) |
| `k14-roca` | `roca` | `roca` |
| `k06-e3` | warning `exponent_3` | nothing |
| `k07-rsa1024` | warning `too_small` | `too_small` |
| `k02-e65bit`, `k03-e257bit` | warning `exponent_not_65537` | nothing |
| `k09`, `k10`, `k13` | nothing | nothing |
| `k15-e1`, `k16-e65536` | cannot read it (pyca/cryptography refuses it) | nothing |

badkeys is a second judge for three of our factorings: its factors of `k08` and `k12` multiply back to the modulus, and its private exponent for `k11` opens a secret. Its ROCA detector, from the authors' tool, flags `k14-roca`, which confirms the key has the shape we built.

It says nothing about five keys:
- **The shared prime, `k09` and `k10`:** its `sharedprimes` check looks for primes from a list that ships with it, not across the keys it is given. Two keys of ours that share a new prime pass.
- **The prime modulus, `k13`:** no check looks at it.
- **e = 1 and an even e, `k15` and `k16`:** badkeys reads keys through pyca/cryptography, which refuses them.

How the key is written changes what badkeys sees. Of 16 keys per form, it can flag four as broken (`k08`, `k11`, `k12`, `k14`):

| Form | `PUBLIC KEY` file (c1) | Certificate (c2) |
| --- | --- | --- |
| f1, f4, f5 | reads 14, flags the 4, cannot read 2 | reads 14, flags the 4, crashes on 2 |
| f2, f6, f7 | cannot read any | reads 14, flags the 4, crashes on 2 |
| f3 | cannot read any | cannot read any |
| f8 | cannot read any | crashes on all 16 |

- **A bent `PUBLIC KEY` file hides a weak key from badkeys** in five of the eight forms. Node.js reads four of those five as written, and OpenSSL 4.1 three.
- **A certificate fares better.** When pyca/cryptography refuses a certificate's key, badkeys asks OpenSSL for it, which reads `f2`, `f6` and `f7`.
- **That second path crashes.** For a certificate whose key OpenSSL reads and pyca/cryptography refuses with a `ValueError`, badkeys ends in a Python traceback and exit code 1: "e must be odd." for 20 certificates, "e must be >= 3 and < n." for 8. The 28 are the fourteen certificates of `k15-e1` and `k16-e65536` outside `f3`, and the `f8` certificates of the other fourteen keys, where OpenSSL reads an even exponent. The call that fails is [`checks.py` L267](https://github.com/badkeys/badkeys/blob/v0.0.22/badkeys/checks.py#L267): the `except` under it does not name `ValueError`. That function is the same on `main`.
- **One such certificate ends a whole run.** Given two certificates in one call, the one it crashes on and then a sound one, badkeys answers for neither.

### The files outside the grid (table J)

| File | What the CBOM lists, with the plugin or without |
| --- | --- |
| PKCS #1 `RSA PUBLIC KEY` (`.pem`) | nothing, 16 of 16 |
| A bare SPKI in DER (`.der`) | nothing, 16 of 16 |
| An OpenSSH key (`.pub`) | nothing, 16 of 16 |
| A JSON Web Key (`.json`) | nothing, 16 of 16 |
| `PUBLIC KEY` with random bytes | a public key entry |
| P-256 certificate | the certificate and the key `ECDSA-P256` |
| ML-DSA-65 certificate | the certificate and the key `ML-DSA-65` |
| Random bytes in a `.der` | nothing |

No file that is not an RSA key is listed as one.

**One sound certificate written eighteen ordinary ways.** With the plugin, cdxgen lists exactly the files OpenSSL 4.1 reads, 18 of 18:

- **Listed, 14:** PEM with LF or CRLF line ends, on one line, in 76 columns, after the text `openssl pkcs12` prints, with no final newline, after a UTF-8 byte order mark, with trailing spaces, with a blank line after BEGIN, with OpenSSL's old label; and DER as `.crt`, `.cer` and `.der`, with a newline after it too.
- **Not listed, 4, which OpenSSL refuses too:** PEM indented four spaces, with CR line ends, saved as UTF-16, and base64 with no BEGIN and END lines.

So the plugin loses no certificate over the way the file is written. What it loses is in the key. Without the plugin the match is 16 of 18: the JavaScript reader lists the indented file, and misses the old label.

**Three Java truststores.** With the plugin, `j1` lists our certificate and the issuer's. `j2` and `j3`, whose certificate of ours has no NULL, list the issuer's only, whichever comes first in the file. Their keystore entry carries no mark. Without the plugin, all three are a keystore entry marked unreadable.

### A key read differently, in use (step 7)

Table A says three libraries read an `f8` key as another key. `in-use.py` shows what they do with it. It makes one key of its own, keeps the factors in memory, and writes the public key five ways. OpenSSL 4.1, LibreSSL and Node.js each seal a secret with each file, with OAEP. All three seal with all five files, with no error and no warning.

| Public key file | Sealed with | The owner's private exponent | No key | The factors |
| --- | --- | --- | --- | --- |
| e = 65,537, DER | 65,537 | opens | does not | open |
| e = 65,537, one bit marked unused (f8) | **65,536** | **does not open** | does not | open |
| e = 3, one bit marked unused (f8) | **2** | **does not open** | does not | open |
| e = 65,536, DER | 65,536 | none exists | does not | open |
| e = 1, DER | 1 | opens | **opens** | open |

- **A secret sealed with the misread key is lost to its owner's private key.** The library sealed with 65,536, and the private exponent was made for 65,537.
- **It is not open to anyone else.** Opening it takes roots modulo each prime, which takes the factors. With them, one of the 4 to 16 roots is the secret.
- **With e = 1 the sealed block opens with no key.** OAEP has no key of its own, so the block is the padded secret in the clear. Three libraries seal that way without complaint.

The second part of the step runs the factors the other way round. It takes a random number r, seals it with the exponent 65,536, and takes every root of the result. At least half of the roots give a prime of the modulus by one gcd with r. So whoever can open what the misread key seals can factor the modulus. That is Michael Rabin's 1979 argument for squares, shown here in numbers. It is a theorem about the problem, and our run illustrates it: it does not measure how hard the problem is.

### Debug mode (step 8)

The release in debug mode, on the 128 `.crt` files, lists 42 certificates. Its 1,134 lines name none of the 128 files, the 86 left out included.

### Four runs

The keys are new on every run. Four runs of `run.sh`, two before the lab was reviewed and two after, gave the same verdict for every file, by every reader and in the CBOMs of the release and of the master. The scan without the plugin was added in the review: the two runs that have it agree on it too.

## Limits

- One scanner, in one image (`arm64`), with one version of its certificate plugin.
- The keys and the bends are ours. We did not look for keys like these in real code or in real certificates, and we do not say how often each form occurs in the wild.
- The keys we factor are built to be factored. `k07-rsa1024` and `k14-roca` are not factored: the first for its size, the second for the cost the authors of the attack give.
- The reasons Go refuses a form come from reading its source. We did not build or run Go.
- "Without the plugin" is the release with the plugin made unable to run, through an environment variable. We did not install cdxgen without it.
- `in-use.py` uses a key of its own, and only seals. We did not test what a library does when it checks a signature with a key it read differently.
- `readers.py` and `in-use.py` use the command line of OpenSSL and LibreSSL. A program that calls the library directly may behave differently.
- The master is one commit, run with the dependencies of the 13.9.0 image, not a release.
- badkeys ran without its blocklist.
- The skipped certificates went to the project on 1 December 2026, as [cdxgen issue 4929](https://github.com/cdxgen/cdxgen/issues/4929). The crash in badkeys went to the project the same day, as [badkeys issue 56](https://github.com/badkeys/badkeys/issues/56). Both were closed on 2 December 2026 with fixes on the projects' main branches: Prabhu Subramanian's cdxgen pull request 4931 and cdxgen-plugins-bin pull request 257, and Hanno Böck's badkeys commit `5c0062bc`. No release had them that day, and this lab did not run them.

## Credits

- **Earlier work on these weaknesses.** Each weak key repeats a published result:
  - **Close primes:** [Hanno Böck](https://fermatattack.secvuln.info/) ([IACR ePrint 2023/026](https://eprint.iacr.org/2023/026)).
  - **Shared primes:** Nadia Heninger, Zakir Durumeric, Eric Wustrow and J. Alex Halderman, ["Mining Your Ps and Qs"](https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/heninger) (USENIX Security 2012).
  - **A short private exponent:** Michael J. Wiener (1990), as stated in Dan Boneh's ["Twenty Years of Attacks on the RSA Cryptosystem"](https://crypto.stanford.edu/~dabo/abstracts/RSAattack-survey.html) (1999).
  - **ROCA:** Matúš Nemec, Marek Sýs, Petr Švenda, Dušan Klinec and Vashek Matyáš, ["The Return of Coppersmith's Attack"](https://crocs.fi.muni.cz/public/papers/rsa_ccs17) (ACM CCS 2017), and their tool, [crocs-muni/roca](https://github.com/crocs-muni/roca).
  - **Roots and factoring:** Michael O. Rabin, ["Digitalized Signatures and Public-Key Functions as Intractable as Factorization"](https://publications.csail.mit.edu/lcs/pubs/pdf/MIT-LCS-TR-212.pdf) (MIT/LCS/TR-212, 1979).
- **[badkeys](https://github.com/badkeys/badkeys)** is by Hanno Böck, under the MIT license. Its ROCA check is reduced from crocs-muni/roca (CRoCS, EnigmaBridge).
- **[cdxgen](https://github.com/cdxgen/cdxgen)** is an OWASP Foundation project by Prabhu Subramanian and its contributors, under the Apache 2.0 license. Pull request 4926, in the master this lab runs, is his.
- **The certificate plugin** comes from [cdxgen-plugins-bin](https://github.com/cdxgen/cdxgen-plugins-bin), by Team AppThreat, under the MIT license. It reads PKCS #12 with [go-pkcs12](https://github.com/SSLMate/go-pkcs12) (SSLMate).
- **[Go](https://github.com/golang/go)** is by the Go Authors, under a BSD license.
- **The other readers:**
  - [OpenSSL](https://www.openssl.org/), under the Apache 2.0 license;
  - [LibreSSL](https://www.libressl.org/), by the OpenBSD project;
  - [pyca/cryptography](https://github.com/pyca/cryptography), by the Python Cryptographic Authority, under the Apache 2.0 or BSD license;
  - [Node.js](https://nodejs.org/), by the OpenJS Foundation and its contributors, under the MIT license.
- **The CBOM format** is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424.
