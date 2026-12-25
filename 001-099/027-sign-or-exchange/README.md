# Lab 027: Sign or exchange?

The lab behind [note 027 of AppSecLab](https://www.appseclab.io/blog/027-sign-or-exchange/).

Hybrid key exchange such as X25519MLKEM768 protects what a session carries; it does nothing for who signed it. So a team that turns on hybrid TLS has done half the work, and the other half (CA keys, certificate keys, code-signing keys, token-signing keys, SSH host keys) needs its own plan. To make that plan from an inventory, the inventory has to say, for each 256-bit curve (P-256, secp256k1, X25519, Ed25519), **what it is used for: authentication or key exchange.** This lab asks whether a CBOM says it.

The question comes from a comment by Puneet Singh on a LinkedIn post by Marin Ivezic (7 December 2026): which P-256 keys authenticate and which only exchange keys. It builds on the lab of note 024, which asked whether a CBOM names the curve at all, and reuses its oracle, its scanners and its file-name rule.

The lab does not test the curves. It tests an inventory.

## What it does

50 Node.js files (51 uses for authentication or key exchange: 30 and 21), each in a numbered folder (`c01` to `c50`), and 14 items that are not code (keys, certificates, SSH keys, JWKs) plus an `sshd_config`. No file or folder name says a curve or a role, and every certificate has the subject `CN=lab` (note 024 showed that cdxgen names a key entry after its file).

- **Authentication, 21 files:** `crypto.sign`, `createSign`, WebCrypto `sign`, a JSON Web Token signed by hand (ES256, ES256K, ES384, EdDSA), signing with a key read from a file, and checking a signature with a certificate's key.
- **Key exchange, 12 files:** `createECDH`, `crypto.diffieHellman`, WebCrypto `deriveBits`, and ECIES to a static key read from a file. The key exchange of a TLS 1.3 handshake (`ecdhCurve`) is in the files with both roles.
- **Both roles in one file, 9 files:** a TLS server and client on the loopback (the certificate authenticates, the group exchanges keys), Ed25519 with X25519, P-256 with X25519, and one P-256 or secp256k1 key pair used to sign and to run ECDH.
- **Controls:** a key made and never used (4), and 4 negatives that only write the names (`ES256`, `curve25519-sha256`, `ECDH-ES`) in strings.
- **Files:** a P-256 CA, a P-256 server certificate, a P-256 certificate with `keyAgreement` only, an Ed25519 CA, an X25519 certificate (`keyAgreement`), a secp256k1 code-signing certificate and the same certificate made with P-256 as its control, a P-384 CA, two SSH host keys (ECDSA P-256 and Ed25519), four JWKs (`"use": "sig"` and `"use": "enc"`), and an `sshd_config` with `KexAlgorithms` and `HostKeyAlgorithms`. The two code-signing certificates are self-signed, so OpenSSL marks them `CA:TRUE`; the TLS cases with Ed25519 and P-384 serve a CA certificate (`keyCertSign`, no `digitalSignature`), scored as authentication.

P-384 is the control curve: each signing and key-exchange call of the grid, and the TLS handshake, is also made with P-384 (not the certificate check, ECIES, the files with two roles in code or the unused keys). X25519 cannot sign and Ed25519 cannot exchange keys, so those pairs are not cases.

**The oracle** runs every case and reads the role and the curve from what the run made, never from the code: a signature it verifies with the returned public key is authentication, two equal shared secrets are key exchange, and a TLS handshake gives both (`getEphemeralKeyInfo()` for the group, the peer certificate's key for authentication). For the files it reads the key and the certificate's key usage. To show that the comparison is not empty, `--mutate` swaps one role of every case in the manifest: it must catch all 46, and does. Two limits: for key exchange the oracle checks that both sides got the same secret and takes the curve from the key the case returns, without tying that key to the secret; and the roles of the SSH keys and of the `sshd_config` lines are stated, not checked.

## How a use is scored

A use is a (curve, role) pair the run made. The scorer reads what each entry of the CBOM says:

- **role, by field** (and, for SSH protocol entries, `cdx:crypto:ssh:kexAlgorithms` as key exchange and `hostKeyAlgorithms` as authentication): an algorithm's `primitive` (`signature`, `key-agree`) and `cryptoFunctions` (`sign`, `verify`, `keyderive`); a TLS protocol entry's configured groups; a certificate's `keyUsage` extension;
- **role, by name only:** ECDSA, Ed25519, EdDSA mean authentication; ECDH, X25519 mean key exchange;
- **curve:** the `ellipticCurve` field or the name, as in note 024 (`curves.mjs`); a certificate gets the curve of the key it links to.

| Verdict | Meaning |
| --- | --- |
| right | one entry names the curve, and a field of it says the role |
| both | the entry that names the curve claims both roles, though the run used one |
| linked | the curve is in one entry, the role in another entry with no curve, and a key entry links both (`relatedCryptographicAssets`): a reader can join them through the key |
| split | the curve is in one entry, the role in another entry with no curve, and no key entry links them (in master's split uses, c20 and f6, the same certificate links its key to `ECDSA-SHA256`, but that is how the certificate was signed, not a statement of what the key is for) |
| name | an entry names the curve; only its name says the role |
| wrong | entries name the curve and say only the other role |
| no-role | entries name the curve; nothing says a role |
| no-curve | an entry says the role but names no curve |
| none | nothing |

An entry for a hash that a scanner marks `signature` (13.9.0 writes `sha-256` so) is not counted as a role. Code is scored twice: with one CBOM per case (each folder scanned alone), and with one CBOM of the whole of `cases/`, which is what a user gets. In the whole tree, when an entry's occurrences in a case's folder say what that call did (`cryptoFunction=…` or `primitive=…` in `additionalContext`), the scorer takes the role from those, in place of the entry's merged `primitive` and `cryptoFunctions`. Files are scored from one CBOM of `files/`.

## What we found (run of 9 December 2026)

The run in `results.txt` is of 25 December 2026 (UTC) and adds two scanners, below; for these three the scans give the same verdicts as the run of 9 December, except two, which come from the scorer: c08 and c09 (WebCrypto signing) in the whole tree on `cdb9f7a` are right, not both, because their occurrences there say `primitive=signature`.

Scanners: cdxgen 13.9.0 (image), cdxgen `master` at `cdb9f7a` (4 December 2026, in no release then), and CBOMkit-theia `edge` at `bf314b9` (6 December 2026). CBOMkit-theia reads keys and certificates, not code, so it is scored only on the cases that have a key or certificate beside them, and on the files.

**The four 256-bit curves, in code, one CBOM per case:**

| Use | cdxgen 13.9.0 | cdxgen `cdb9f7a` |
| --- | --- | --- |
| P-256, authentication (10) | right 3, split 1, no role 5, none 1 | right 4, linked 5, none 1 |
| P-256, key exchange (7) | right 1, name 1, no role 4, none 1 | right 7 |
| secp256k1, authentication (6) | no role 4, none 2 | linked 4, split 1, none 1 |
| secp256k1, key exchange (3) | right 1, no role 2 | right 3 |
| Ed25519, authentication (8) | right 4, name 3, none 1 | right 7, none 1 |
| X25519, key exchange (7) | name 5, none 2 | right 7 |

**The same code, one CBOM of the whole tree (cdxgen `cdb9f7a`):** P-256 authentication right 5, **both 4**, none 1; P-256 key exchange right 5, **both 2**; secp256k1 authentication linked 4, **wrong 1**, none 1, and in 3 of the 4 linked uses, which only sign, and in the wrong one, the curve's own entry is named `ECDH-secp256k1`, `key-agree`. P-384, the control, behaves as P-256 (both 3 of 6). The size of the curve makes no difference.

1. **Master records key exchange.** Every one of the 21 key exchanges in code is right in its own CBOM, X25519 included, and a TLS handshake's group is in a protocol entry (`cdx:crypto:tls:configuredGroups`). 13.9.0 gives a role field only to `createECDH`; X25519 has a role only by its name, and the TLS groups are not in its CBOM (0 of 5).
2. **For signing, the curve and the role are in two entries.** `crypto.sign`, `createSign` and a JWT give, in master, an entry `ECDSA-P256` (curve, `keygen` only) and an entry `ECDSA-SHA256` (`sign`, no curve). The two algorithm entries do not link to each other, but the private-key entry of the call links to both, so a reader can join them through the key: 12 of the 22 signing uses with P-256, secp256k1 and P-384 are found this way, and 1 (a secp256k1 key checked through its certificate) stays split. Only WebCrypto `sign` puts the curve and the role in one entry. secp256k1 signing is never right in one entry, in either version. (A first version of this lab did not follow the key's links and called these 12 split; Prabhu, the maintainer of cdxgen, pointed out the link in discussion 5017.)
3. **In one CBOM of a whole repository, an entry's role is the union of every file.** Master writes one entry per key OID and curve: `EC-P256` (OID `1.2.840.10045.2.1`) for keys made with `generateKeyPairSync('ec')` or WebCrypto ECDSA, or carried by a certificate, and a separate `ECDH-P256` for `createECDH` and WebCrypto ECDH; the same for P-384 and secp256k1. The files in one entry all add to it. In the tree, `EC-P256` is named `ECDSA-P256` and says `primitive: signature` and `keygen+keyderive+sign+verify`, for 12 of the 16 files that make or use a P-256 key, of which 2 only run ECDH. Step 4 of `results.txt` shows it with two files: a file that signs with P-256 has the entry `ECDSA-P256` alone, but beside a file that runs ECDH it becomes `ECDH-P256`, `key-agree`, for both, in either order. The same happens with secp256k1: in 5 of its 6 signing uses (4 of them in files that only sign) the curve's entry says `key-agree`; in 4 the key's link to `ECDSA-SHA256` still says the file signs. Whether a use reads as signing depends on the other files of the repository.
4. **A key read from a file has no role and no curve in code:** 0 of 4 signing uses with a key file are right in any of the three scanners (cdxgen's private-key entries link to no algorithm, as in note 024).
5. **Certificates carry the role.** Both cdxgen versions copy `keyUsage` into the certificate entry, so a CA, a server certificate and a `keyAgreement` certificate are right for P-256, Ed25519, X25519 and P-384. Two gaps: master drops `keyUsage` and `extendedKeyUsage` from the **secp256k1** code-signing certificate and keeps them for the same certificate made with P-256 (13.9.0 lists no secp256k1 certificate, as in note 024); and the key of the P-256 `keyAgreement` certificate is named `ECDSA-P256`, so the name says signing where the certificate says key agreement. CBOMkit-theia writes no certificate extensions, and its P-256 and P-384 keys are "ECDSA" with no curve (note 024).
6. **SSH and JOSE files carry no role** (for these three scanners). Master gives both SSH host keys an entry with the curve (`nist/P-256` in the field, Ed25519 by name) and the role only by the name; 13.9.0 lists their private-key files by file name, with no algorithm, curve or role, and not their public keys. None of the three reads the `sshd_config` (0 of 4 uses) or the `use` and `alg` of a JWK (0 of 4 files).
7. **A key that is never used gets a role from its name.** Master names an unused P-256 or secp256k1 key `ECDSA-…`; the code gave it no role. The 4 negatives are clean in both versions.

Every number is in `results.txt`, every verdict in `verdicts.csv`. Two full runs, with new keys, gave the same verdicts, byte for byte.

## The current release and CBOMkit 3 (run of 25 December 2026 UTC)

Two more scanners, in the same run: cdxgen 13.12.0 (image, released 24 December 2026; it carries the merges of pull requests 5035 and 5055, which fixed issues 5016 and 5033), and CBOMkit 3.0.0-beta.3 (the release bundle for Linux arm64, run inside the cdxgen 13.12.0 image for its Linux userland). CBOMkit-theia is in maintenance mode; its maintainers closed issue 266 pointing to CBOMkit 3. CBOMkit 3 reads keys and certificates with `cbomkit scan dir`, and wrote no entry for our .js files, so like CBOMkit-theia it is scored on the cases with files beside them and on the files.

**cdxgen 13.12.0, one CBOM per case:** P-256 authentication right 4, linked 5, name 1 (of 10); P-256 key exchange right 7; secp256k1 authentication right 1, linked 4, name 1; secp256k1 key exchange right 3; Ed25519 right 7, name 1; X25519 right 7. The key files read by signing code now have entries (name), and the secp256k1 certificate check (c20) is right.

**cdxgen 13.12.0, one CBOM of the whole tree.** Each occurrence of a key entry now carries the operation of its call in `additionalContext` (`cryptoFunction=keygen` on `generateKeyPairSync`, `cryptoFunction=keyderive` on `diffieHellman`), as asked in issue 5033. With them, every one of the 21 key exchanges in code is right in the whole tree too (P-256 was both 2 of 7 on `cdb9f7a`), and the four P-256 signing uses that read as both roles on `cdb9f7a` (c01, c05, c11, c42) now read as linked: the key's occurrence says `keygen`, and the signing is found through the key's link to `ECDSA-SHA256`. A fifth, c40 (one key that signs and runs ECDH), goes from right to linked: its occurrences say `keygen` and `keyderive`, and its signing too is found only through the link. On the P-256, secp256k1 and P-384 key entries no occurrence says `sign`: `cryptoFunction=sign` goes on the signature entries (`ECDSA-SHA256`, `ECDSA-SHA384`, `ECDSA`), which name no curve; only the `Ed25519` entry, where the curve is the algorithm, carries it. The two WebCrypto signing uses (c08, c09) stay right, because their key occurrence says `primitive=signature`; three key files read by signing code have no operation on their occurrence, so the merged fields stand (c15 and c17 both, c16 wrong). In the tree, P-256 authentication is right 4, linked 5, both 1; P-384 authentication right 2, linked 3, both 1; secp256k1 authentication right 1, linked 4, wrong 1.

**Files.** cdxgen 13.12.0 is right on 16 of the 18 uses of the files: all certificates, the keyAgreement certificate included, the Ed25519 SSH host key (right only because its `Ed25519` entry is shared with the `use: sig` JWK; scanned alone, its role is by name), three of four JWKs, and all four uses in the `sshd_config`, which it now reads as an SSH protocol entry (`cdx:crypto:ssh:kexAlgorithms`, `hostKeyAlgorithms`); the ECDSA P-256 SSH host key and the P-256 `use: sig` JWK have the role by name only. CBOMkit 3 is right on all eight certificates (their entries carry `keyUsage`, `extendedKeyUsage` and `basicConstraints`) and on the Ed25519 SSH host key. It records a P-256 key file as `EC-secp256r1` with `primitive: pke` (public-key encryption), so the P-256 SSH host key and the P-256, secp256k1 and P-384 key files read by code have no role (no-role); it reads no JWK and no `sshd_config` (8 none).

The controls are unchanged in 13.12.0 (an unused P-256 or secp256k1 key is named `ECDSA-…`), and the 4 negatives are clean.

## Retest

On 10 December 2026 the whole lab ran again on cdxgen master `b124debbf`, which carries the fix for issue 5016: the secp256k1 certificate keeps its key usages and JWKs are now read; three key files read by signing code, silent before, now read as key exchange or both roles in the whole tree. See `retest-b124debbf/README.md` and `retest-b124debbf/changes.diff`.

The retest of 10 December was scored with the scorer of that day; with the current one, which reads `primitive=` on occurrences, its c08 and c09 whole-tree rows would read right, not both. Nothing else differs.

## What the lab does not claim

It does not claim that any curve is broken, and it says nothing of how strong P-256 is; note 024 gives the generic cost of an elliptic-curve discrete logarithm as context. It measures only whether an inventory says what each curve is for.

## What is in the folder

| File | What it is |
| --- | --- |
| `generate.mjs` | Writes `cases/` and `manifest.json`: for each case, the (curve, role) pairs it must make |
| `make-files.sh` | Makes `files/` with OpenSSL (3 or later; our run used 4.1.1), `ssh-keygen` and Node.js, and copies beside each case the files it reads. The private keys are new on every run and are not in the repository (`.gitignore`) |
| `oracle.mjs` | Runs every case once and reads the curve and the role from what it made; `--mutate` must catch 46 of 46 |
| `curves.mjs` | The curve an entry names (from note 024) |
| `scan.sh` | The scans: the whole of `cases/` and of `files/`, and every case alone |
| `score.mjs` | The verdicts |
| `run.sh`, `results.txt` | Every step, and our run (25 December 2026 UTC, five scanners) |
| `verdicts.csv` | One line per use and scan |
| `cboms/` | The CBOMs of the run (`cboms/one/`: one per case) |

Run it with Docker, jq, OpenSSL, ssh-keygen, Node.js, a checkout of cdxgen at `cdb9f7a` and the CBOMkit 3.0.0-beta.3 bundle for Linux arm64 (`run.sh` checks its SHA-256):

```sh
sh run.sh /path/to/cdxgen /path/to/cbomkit-linux-arm64.tar.gz > results.txt 2>&1
```

## Credits

- Prabhu, maintainer of cdxgen, who showed in [discussion 5017](https://github.com/cdxgen/cdxgen/discussions/5017) that the key entry links the curve and the signature, which corrected this lab's scorer; doaibu0000000, for the first explanation there.
- Puneet Singh: the question of signing keys against key-exchange keys, in a public comment of 7 December 2026 on a [post by Marin Ivezic](https://www.linkedin.com/posts/marinivezic_256-bit-elliptic-curves-broken-what-to-do-activity-7535487442200596480-2Nhn).
- [cdxgen](https://github.com/cdxgen/cdxgen) (Apache-2.0), an OWASP Foundation project, by its contributors.
- [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) and [CBOMkit](https://github.com/cbomkit/cbomkit) (Apache-2.0), projects of the Post-Quantum Cryptography Alliance.
- The [CycloneDX cryptography registry](https://github.com/CycloneDX/specification) (Apache-2.0), for the curve names and their aliases.
