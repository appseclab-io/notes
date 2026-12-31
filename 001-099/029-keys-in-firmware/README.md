# Lab 029: does the CBOM see the key in the firmware?

The lab behind [note 029 of AppSecLab](https://www.appseclab.io/blog/029-keys-in-firmware/).

On 10 December 2026 Xusheng Li published [Breaking HDCP 2.x, Part 1: Keys in the Firmware](https://binary.ninja/2026/12/10/breaking-hdcp-2x-keys-in-the-firmware.html) on the Binary Ninja blog. In public monitor firmware updates he found receiver private keys, some sitting next to their certificates, and a 16-byte constant that every HDCP 2.x device shares. That raised a question for this lab, not about HDCP: **when a private key or a fixed shared secret sits in a firmware image, does a CBOM or SBOM scanner record it, and does it say private or shared?**

Nothing here comes from HDCP or from any vendor's firmware. Every key, secret, certificate and image is made by `generate.py` for the run, in a container with the network off, and lives only in `work/`, which git ignores. No key is in this folder, and the scanners' outputs we keep carry no secret (section "What we keep").

## What is in the folder

| File | What it is |
| --- | --- |
| `Dockerfile.tools` | The tools that make the images: Alpine 3.22 with OpenSSL 3.5.10 (for ML-DSA), squashfs-tools 4.6.1, GNU cpio 2.15, gcc 14.2.0 and Python 3. Built once with the network on |
| `generate.py` | Makes a small Linux root file system with 143 cases in it, and packs it five ways, and its `etc/` alone five ways. Writes `work/manifest.json`, the oracle: one row per case with what it is, where, and the SHA-256 of what was written, never the material |
| `oracle.py` | Checks that every file holds what the manifest says, that no negative holds a private key, and that every image unpacks to the files it should |
| `mutants.py` | Checks the oracle: eleven mistakes planted on purpose must fail it, each on the case or image it plants |
| `scan.sh` | Runs the scanners on the tree and on each image, every one in a container with the network off (opencbom under `sandbox-exec` with the network denied) |
| `hashfield.py` | Replaces what a secret scanner matched by its SHA-256 |
| `score.py` | Reads every output against the manifest, and what each scanner's log says it read; prints the tables and writes `verdicts.csv` |
| `run.sh`, `results.txt` | Every step, and our run (run J, 31 December 2026) |
| `verdicts.csv` | One line per case, with the verdict of each scanner on each target |
| `out/` | What the scanners wrote in run J: CBOMs as they are, and the secret scanners' findings with the match replaced by its SHA-256 |
| `earlier-runs/` | `results-` and `verdicts-` of runs A, C, D, F, G and H; `first-version/`, the `results.txt` of two runs of the first version of the grid (section "Runs") |

## The grid

**92 private keys**, each a key of its own: RSA-2048, ECDSA P-256, Ed25519 and ML-DSA-44 ([FIPS 204](https://doi.org/10.6028/NIST.FIPS.204)).

| Form | Algorithms | Places | Cases |
| --- | --- | --- | --- |
| PEM, PKCS#8 (`PRIVATE KEY`) | all four | three folders | 12 |
| PEM, the algorithm's own form (`RSA PRIVATE KEY`, `EC PRIVATE KEY`) | RSA, P-256 | three | 6 |
| PEM, encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`, AES-256-CBC, PBKDF2) | all four | three | 12 |
| PEM key and its certificate in one file | all four | three | 12 |
| DER, PKCS#8 | all four | three | 12 |
| DER, the algorithm's own form (PKCS#1 for RSA, SEC1 for P-256) | RSA, P-256 | three | 6 |
| A DER certificate, then the raw private value right after it (`.bin`): RSA's private exponent, P-256's scalar, the 32-byte Ed25519 and ML-DSA seeds | all four | three | 12 |
| Inside a 64 KiB firmware blob of random bytes with a header: a PEM key, a DER key, or a certificate and raw value | all four | `lib/firmware` | 12 |
| Compiled into an ELF program as a byte array: the PEM text, or the DER | all four | `usr/bin` | 8 |

The three folders are `etc/ssl/private` (where Debian keeps private keys), `etc/nginx/ssl` (a web server's) and `lib/firmware/acme` (a vendor's).

**8 fixed shared secrets**, an AES-128 key and an HMAC-SHA256 key, each a value of its own: raw bytes after a marker in a firmware blob, hex in a config line (`device_key=`), base64 in a config line (`secret_key=`), and a C array in an ELF program.

**43 negatives**, with nothing secret in them: 16 public keys (PEM and DER), 16 certificates (PEM and DER), 4 certificate requests, 2 blobs with 16 or 32 random bytes in the same layout as a secret, 2 config lines with a random nonce in hex, an ELF program with no key, and 2 PEM files with the label `PRIVATE KEY` around random bytes.

Two forms come from the Binary Ninja post: a private value next to its certificate (the post does not say in what encoding; we wrote it raw, right after a DER certificate), and one fixed symmetric constant shared by every device. The others are ours.

**Eleven targets.** The unpacked tree, and ten images, each scanned alone in a folder:

- of the whole tree (1.2 to 2.1 MB each): `rootfs.tar`, `rootfs.tar.gz`, `rootfs.cpio.gz` (newc, as a Linux initramfs), `rootfs.squashfs` (xz) and `rootfs-update.bin`, a vendor update file: a 128-byte header, the squashfs, a trailer;
- of its `etc/` alone, the same five (78 to 164 KB each): the loose keys of `etc/ssl/private` and `etc/nginx/ssl`, the four config secrets, and the negatives there. They are there because CBOMkit-theia skips any file over 1 MiB (section 2).

In a file name (`k001.pem`, `s094.conf`, `n103.der`) the letter is our class (k key, s secret, n negative); the rest says nothing of what is inside. The extension follows the form (`.pem`, `.der`, `.bin`, `.conf`; ELF programs have none), and a scanner may decide by it; only `verdicts.csv` says what each file holds.

## How a case is judged

1. **The oracle is right.** `oracle.py` reads every file with OpenSSL: each PEM and DER key (the encrypted ones with the lab's passphrase) gives back the PKCS#8 whose SHA-256 the manifest holds, and is written in the form the manifest names, by its PEM label and its first DER bytes. The raw values after a certificate and the shared secrets in blobs are at the manifest's offset; the keys in blobs and ELF programs, and the C arrays, are found in the file's bytes. No negative gives a private key. Every image unpacks to the files of the tree, or of its `etc/`, and the update files' headers give the squashfs's length and hash. **0 failures.**
2. **The oracle is checked.** `mutants.py` plants eleven mistakes: a PEM key swapped for another key of the same kind (M1), one byte of a DER key changed (M2), a raw value's offset off by one (M3), a shared secret's offset off by one (M4), a public key replaced by a private one (M5), a config secret changed (M6), an encrypted key under another passphrase (M7), an ELF program rebuilt without its key (M8), a file left out of the tar (M9), the update header's length wrong (M10), and a DER PKCS#8 key written in the algorithm's own form (M11). Each counts only when the oracle fails on the case it plants (and on the images of the tree, which no longer match it) or on the image it plants. **All eleven are caught.** M10 first survived: the oracle did not check the header against the file; it does now. M11 came from a review: until run F, the RSA and P-256 keys we called DER PKCS#8 were PKCS#1 and SEC1 (section "Runs").
3. **It is scanned and read.** An entry belongs to a case when one of its strings (name, location, property) names the case's file. A secret scanner on a packed image can name the image and not the file inside; then its finding is tied to a case by the SHA-256 of what it matched, white space removed, against every PEM block and config value of the tree. Every case has its own key and value, and `score.py` stops if one text belongs to two cases. An entry tied to no case is counted under the table of its target.

| Verdict | What it means |
| --- | --- |
| private | A `related-crypto-material` entry of type `private-key` |
| secret | Type `secret-key` or `shared-secret` |
| key | Type `key`, `unknown` or `other` |
| public | Only `public-key` or `certificate` entries |
| credential | Type `credential`: what CBOMkit 3 calls a match of its secret rules |
| none | No entry |
| found | (secret scanners) A finding on the case |

CycloneDX 1.7 defines `private-key` as "the confidential key of a key pair used in asymmetric cryptography" and `secret-key` as "a key used to encrypt and decrypt messages in symmetric cryptography" (`relatedCryptoMaterialProperties.type`).

## Run it

```bash
sh run.sh /path/to/cbomkit-linux-arm64.tar.gz > results.txt 2>&1
```

It needs Docker with the six scanner images `scan.sh` names (two cdxgen tags, the others by digest), `debian:trixie-slim`, the `cbomkit-linux-arm64.tar.gz` bundle of the [CBOMkit 3.0.0 release](https://github.com/cbomkit/cbomkit/releases/tag/3.0.0) (`run.sh` checks its SHA-256), `jq`, Node.js, and opencbom at tag `appseclab-2026-12-13` (commit `01452ae`) in `../../../tools/opencbom` (or `OPENCBOM=`). Each run makes new keys and secrets, so hashes change between runs; some cells can too (section "Runs").

## Reading the output

All numbers are in `results.txt`.

The tables are for the current releases: cdxgen 13.12.0 (24 December 2026) and CBOMkit-theia 1.3.0 (9 December 2026). The versions of our first scans are in section 3, and CBOMkit 3.0.0, out after the note, in section 4. Sections 1 to 3 were written from run H; run J gives the same verdicts for every scanner in them, but for one cell of gitleaks on a packed image (section "Runs").

### 1. On the unpacked tree, 24 of the 92 private keys are in no CBOM as a private key

| 92 private keys, by form | cdxgen, both modes | CBOMkit-theia `dir` | trufflehog | gitleaks |
| --- | --- | --- | --- | --- |
| PEM, loose files (42: PKCS#8, own form, encrypted, key + cert) | private 42 | private 42 | found 18 | found 42 |
| DER, loose files (18) | private 18 | none | none | none |
| PEM inside a blob (4) or an ELF program (4) | none | private 8 | none | not read |
| Raw value after a DER certificate, `.bin` files (12) | **public 12**: the certificate only | none | none | not read |
| Certificate and raw value inside a blob (4) | none | none | none | not read |
| DER inside a blob (4) or an ELF program (4) | none | none | none | not read |

"Both modes" are `-t universal` and `-t rootfs`: in 13.12.0 they give the same verdict on every case. cdxgen records 60 of the 92 keys and theia 50; together 68. The 24 left are the last three rows, and `score.py` prints the count.

| 8 shared secrets | cdxgen, both modes | theia | trufflehog | gitleaks |
| --- | --- | --- | --- | --- |
| Hex or base64 in a config line (4) | none | type `key`, 4 of 4 | none | found 4 |
| Raw in a blob (2), C array in an ELF program (2) | none | none | none | not read |

| 43 negatives | cdxgen, both modes | theia | trufflehog | gitleaks |
| --- | --- | --- | --- | --- |
| `PRIVATE KEY` label around random bytes (2) | **private 2** | **private 2** | none | **found 2** |
| Public keys (16), certificates (16) | public 32 | public 24: the 8 PEM public keys and the 16 certificates | none | none |
| CSRs, random values, a plain ELF (9) | none | none | none | none |

"Not read": gitleaks read about 142 KB of the 1.95 MB tree, every file except the `.bin` files and the ELF programs (their sizes add up to the rest) (`results.txt`, section "What the scanners say they read"). trufflehog read about 1.37 MB, so binary files too, but not the whole tree.

- **The PEM label decides for cdxgen, theia and gitleaks.** All three record every loose PEM key, encrypted or not, and the two files that hold only the label `PRIVATE KEY` around random bytes. cdxgen's code says so: "Private-key PEM labels are matched by header line only" (`lib/inventory/certificates.js`, line 140 in the 13.12.0 image). trufflehog does not go by the label: it records neither false key, and only 18 of the 42 PEM keys, those of RSA and P-256 that are not encrypted: no Ed25519, no ML-DSA, no encrypted key.
- **A key beside its certificate: the certificate is listed, the key is not.** This is the form closest to the post. cdxgen 13.12.0 reads the `.bin` file by its first bytes and records the certificate and its public key. No entry says that more bytes follow. The only trace is indirect: the entry's `hashes`, the SHA-256 of the file, differs from the certificate's `fingerprint` (12 of 12), and for a plain DER certificate the two are equal (8 of 8). No other scanner has an entry for these files.
- **DER private keys: cdxgen only.** theia reads DER certificates (all 8), but not a DER private key or a DER public key.
- **No shared secret is recorded as a symmetric key.** theia's four are type `key` with the name `generic-api-key`, the rule of the gitleaks engine its secrets plugin runs. No entry anywhere says `secret-key` or `shared-secret`. The raw secrets in blobs and the C arrays get nothing.
- **Inside binaries, only theia, and only PEM.** It found the 8 PEM keys in blobs and ELF programs, reading them as bytes. No scanner found a DER key or a raw value there.

**Private, yes; which key, mostly.**

- cdxgen 13.12.0 names the algorithm of 48 of its 60 private keys: `RSA-2048`, `ECDSA-P256`, `Ed25519` or `ML-DSA-44`. The 12 encrypted keys have the file's name and the format `ENCRYPTED-PKCS8`. The 2 false keys have the file's name and the format `PKCS8`, with no algorithm and no size.
- theia 1.3.0 names RSA keys `RSA-2048`, with size 2048 and OID 1.2.840.113549.1.1.1; P-256 keys `ECDSA`, with "Curve: P-256" in the entry's description and no structured curve field; Ed25519 keys `ED25519`; ML-DSA-44 keys `ML-DSA-44`, with the OID. An encrypted key is `encrypted-private-key`, and a false key `private-key`: its log says it could not parse these two.

So in both, an entry with no algorithm is an encrypted key or, in this grid, not a key at all.

**`cdxgen -t os` is not about the folder.** Pointed at the tree, it listed two keys, `RPM-GPG-KEY-AlmaLinux-10` and `RPM-GPG-KEY-EPEL-10`, from `/etc/pki/rpm-gpg` of the AlmaLinux system inside cdxgen's own image: that mode inventories the system it runs on. We ran it once, on the tree, and do not count it. `out/` keeps only its cryptographic entries: the rest is the inventory of cdxgen's own image and of the machine that ran it.

**opencbom** (`opencbom code`, tag `appseclab-2026-12-13`, commit `01452ae`) reads source code: it opened 6 files of the tree and wrote nothing. It is a control, not a firmware scanner.

### 2. In an image, what each scanner reads

| Target | cdxgen (both modes) | theia | trufflehog | gitleaks, default | gitleaks `--max-archive-depth 8` |
| --- | --- | --- | --- | --- | --- |
| `rootfs.tar`, `rootfs.tar.gz` | none | skipped: over 1 MiB | the same 18 | reads 0 bytes | the same 42 and 2 false, the 4 config secrets |
| `rootfs.cpio.gz` | none | skipped | the same 18, and 1 PEM key in an ELF program | reads 0 bytes | the same, and the 8 PEM keys in blobs and ELF programs |
| `rootfs.squashfs` | none | skipped | none | the 4 PEM keys in blobs, 1 false | the same |
| `rootfs-update.bin` | none | skipped | none | reads 0 bytes | reads 0 bytes |
| `etc.tar` | none | 29 private-key and 4 `key` entries, located at `etc.tar`, not at a file in it | the same as on the tree | reads 0 bytes | the same as on the tree |
| `etc.tar.gz`, `etc.cpio.gz` | none | none | the same as on the tree | reads 0 bytes | the same as on the tree |
| `etc.squashfs`, `etc-update.bin` | none | none | none | none (squashfs) or 0 bytes (update) | the same |

- **cdxgen wrote no cryptographic entry for any of the ten images**, large or small.
- **theia skips every file over 1,048,576 bytes** ("Skipping large file", in its log), so it never read the five images of the whole tree. On the small ones, it found the keys in `etc.tar` only, an uncompressed tar, which it read as bytes, as it read the blobs: 29 private-key entries, each located at `etc.tar` with a line number. Their number and names match the 28 PEM keys of `etc/` and the false one (8 `encrypted-private-key`, 6 `RSA-2048`, 6 `ECDSA`, 4 `ED25519`, 4 `ML-DSA-44`, 1 `private-key`, the false one), and the 4 `key` entries match the config secrets; we match them by count and name only, so `verdicts.csv` says `none` for theia on `etc.tar`. It did not open the gzip, the cpio, the squashfs or the update file.
- **trufflehog opened the tar and the gzip; the cpio it read as a stream of bytes.** On the tar it read about 142 KB, every file except the `.bin` files and the ELF programs: the same bytes gitleaks read on the tree, and less than the 1.37 MB trufflehog itself read there. On `rootfs.cpio.gz` it read more than the cpio stream's size, and nothing shows it unpacked the cpio; reading the stream is where it found one PEM key in an ELF program. It found nothing in the squashfs images or the update files, which its log says it read.
- **gitleaks**, by default, read 0 bytes of the tar, gzip, cpio and update files. With `--max-archive-depth 8` it opened the tar and the gzip, naming the files inside (`rootfs.tar!etc/…`), and read the cpio stream whole, naming only the image. It read the squashfs images as they are, at either depth: in `rootfs.squashfs`, the four blobs of random bytes, and one of the false keys, can be read as bytes (`results.txt` counts five PEM private-key labels in it), and those are what it found. It read 0 bytes of the update files at either depth; why is not measured.

None of the four scanners opened a squashfs image, a file system firmware updates often carry, in this lab or behind a vendor's header. They would have to be given the unpacked tree. cdxgen has an open plan for this, a `firmware` project type ([issue 4620](https://github.com/cdxgen/cdxgen/issues/4620), [issue 4621](https://github.com/cdxgen/cdxgen/issues/4621)).

### 3. What changed since the first scans

Our first scans, on 13 December 2026, used cdxgen 13.9.0, then the current release, and a CBOMkit-theia `edge` build of 6 December pinned by digest (`a8ff14d`), older than 1.3.0, which was already out. `scan.sh` still runs both, on the same keys as the current releases, and `score.py` compares them case by case: 130 verdicts differ, all of cdxgen and all on the unpacked tree.

| On the unpacked tree | cdxgen 13.9.0 `-t universal` | cdxgen 13.9.0 `-t rootfs` | cdxgen 13.12.0, both modes |
| --- | --- | --- | --- |
| PEM loose files (42) | private 42 | private 14, `etc/nginx/ssl` only | private 42 |
| DER files (18) | none | none | private 18 |
| Raw after a certificate, `.bin` files (12) | none | none | public 12 |
| Blobs and ELF programs (20) | none | none | none |
| Shared secrets (8) | none | none | none |
| `PRIVATE KEY` label on random bytes (2) | private 2 | none | private 2 |
| Public keys (16) | public 8 (PEM) | none | public 16 |
| Certificates (16) | public 16 | none | public 16 |

- **Before, 42 of the 92 keys were in no CBOM as a private key; now 24.** The difference is the 18 DER files.
- **cdxgen 13.9.0 named no algorithm** on a private-key entry, only the format. Its `-t rootfs` mode read a fixed list of folders and skipped `etc/ssl/private/` by name, on purpose. That line is still in the code of 13.12.0 (`rootfsCerts.js`, line 318), but the keys there are now found. cdxgen's module that reads key files "from its first bytes" (`lib/inventory/keyMaterial.js`) came in on 13 December (commit `02ed343d1`).
- **theia's verdicts are the same in both versions.** What changed is the name: the 8 unencrypted ML-DSA-44 keys were `private-key` with no algorithm, and are now `ML-DSA-44` ([pull request 260](https://github.com/cbomkit/cbomkit-theia/pull/260) by Srimukh Yerneni names post-quantum keys in PEM files).

Runs C and D also had cdxgen master of 13 December (commit `9a85f80`, between the two releases); their tables are in `earlier-runs/`.

### 4. CBOMkit 3.0.0

[CBOMkit 3.0.0](https://github.com/cbomkit/cbomkit/releases/tag/3.0.0) came out on 31 December 2026, the day after the note. CBOMkit-theia is in maintenance mode and new detection work happens in CBOMkit 3, as a maintainer wrote when closing [issue 270](https://github.com/cbomkit/cbomkit-theia/issues/270) on 23 December 2026. We ran `cbomkit scan dir` of the linux-arm64 bundle in a plain Debian container with the network off, beside the other scanners and on the same keys. The tool prints no version; `run.sh` checks the SHA-256 of the bundle.

| On the unpacked tree | CBOMkit-theia 1.3.0 | CBOMkit 3.0.0 |
| --- | --- | --- |
| PEM loose files (42) | private 42 | private 42 |
| DER files (18) | none | **private 18** |
| Raw after a certificate, `.bin` files (12) | none | none |
| PEM inside a blob (4) or an ELF program (4) | private 8 | **none** |
| DER, or certificate and raw value, inside a blob or an ELF program (12) | none | none |
| Shared secrets in a config line (4) | key 4 | none; `credential` 4 with `--confidence=low` |
| Shared secrets in blobs and ELF programs (4) | none | none |
| `PRIVATE KEY` label on random bytes (2) | private 2 | **credential 2** |
| Public keys (16), CSRs (4) | public 8, none | public 16, public 4 (the requester's key) |
| Certificates (16) | public 16 | public 16 |

- **Alone it records 60 of the 92 keys, as many as cdxgen 13.12.0, and the same 60.** With those two, 32 keys are in no CBOM as a private key; with theia 1.3.0 beside them, 24, the note's number.
- **It names the algorithm of 48 of its 60 private keys**; the 12 without one are the encrypted keys, which carry the encryption scheme instead.
- **It is stricter with a file that is not a key.** The two decoys are `credential` (rule `credential@private-key`), not `private-key`.
- **PEM inside binary data is not found.** In a side check, not part of `run.sh`, one PEM key was found alone in a `.bin` file and after a line of text. It was not found after a line with a NUL byte, after a line of bytes that are not UTF-8, or before a NUL byte. After text on the same line it was recorded as `credential` (`credential@private-key`), not as a private key. We have not read its code for the cause.
- **A certificate with bytes after it gets no entry at all**, where cdxgen lists the certificate. The [documentation](https://github.com/cbomkit/cbomkit/blob/3.0.0/docs/reference/detection.md) says of binary DER keys that each file must contain one complete key; it does not say it of certificates.
- **Images:** no cryptographic entry for any of the ten, `etc.tar` included, where theia finds keys. Its [limit](https://github.com/cbomkit/cbomkit/blob/3.0.0/docs/scanning.md) is 4 MiB, not theia's 1 MiB, and the largest image is 2,068,480 bytes; its log (`work/scan/`, after a run) says `Examined 1 file` for each.

## Runs

`run.sh` ran ten times, runs A to J, each with new keys and secrets. A to D were on 13 December 2026 with cdxgen 13.9.0 and theia `a8ff14d` (C and D also with cdxgen master); E to H on 30 December, with the current releases beside them. Every run had 0 oracle failures, every mutant caught (10, and 11 since run G) and every exit code 0. F to H give the same `verdicts.csv` (E did too; its output was not kept), and in them the older versions and the two secret scanners give the same verdict as in run D on every case and target. The outputs of B and E were not kept.

Runs I and J, on 31 December, added CBOMkit 3.0.0. In run I every scanner of run H gave the same verdict as there on every case and target. In run J all did but one cell: gitleaks `--max-archive-depth 8` did not tie a finding to one of the 12 encrypted PEM keys (RSA) in `rootfs.cpio.gz`, where run H did; no CBOM scanner changed. Since run I the targets are scanned three at a time; gitleaks alone on that image gives the same 55 findings (56 in run H). In run I `score.py` read a `credential` entry as none; it reads it since run J. The output of run I was not kept.

**A mistake of ours in runs A to F.** `openssl pkey -outform DER` writes PKCS#1 for an RSA key and SEC1 for a P-256 key, not PKCS#8, so 10 cases labelled PKCS#8 (6 loose files, 2 in blobs, 2 in ELF programs) were in the algorithm's own form. The oracle converted with the same command and did not see it. Since run G `generate.py` writes PKCS#8, the oracle reads the form from the bytes, and M11 plants that mistake. No verdict changed; in cdxgen's CBOM the `format` of those 6 files did, to `PKCS8`.

Before them, the grid had a first version: no `etc/` images, and the images named `initramfs.cpio.gz` and `update.bin`. It ran three times; `earlier-runs/first-version/` keeps the last two, and the first run's figures below come from our notes. Its tables on the tree and the large images were the same as A and B's except two kinds of cell, which depend on the random values:

- **The config secrets** for gitleaks and theia: 3 of the 4 each time, a different one missed. In A to J, 4 of 4. Their rule, `generic-api-key`, depends on the value.
- **trufflehog on PEM keys inside binary files:** in blobs on the tree, 1 in one run and 0 in the other two; in ELF programs inside the cpio, 1, 2 and 1. In one of those runs, trufflehog also gave one finding each on the cpio, the squashfs and the update file that `score.py` could not tie to any case. That run's scanner output was not kept, so we cannot say what they were.

## What we keep

The CBOMs in `out/` are as written. We checked that none holds a private key or a secret of the run: the only key text in them is the `value` of public keys, written by theia (the public halves it derived included) and by CBOMkit 3. trufflehog and gitleaks print what they match, so `scan.sh` keeps of each finding the rule, the file, the line and the SHA-256 of the match.

## Not done yet

- theia's `image` command (a container image), cdxgen `-t docker`, and unpacking before the scan (binwalk, unsquashfs) are not tried.
- Why gitleaks reads 0 bytes of the update files is not measured: renaming one would tell if it is the `.bin` name.
- One platform: Linux arm64 images, on macOS. No real firmware: real images hide keys in more ways, such as vendor containers, encrypted stores and keys split in pieces.
- The case of an encrypted key store with its key elsewhere in the same image, which the post also describes, is not in the grid.

## Credits

The question comes from Xusheng Li's post on the Binary Ninja blog, [Breaking HDCP 2.x, Part 1: Keys in the Firmware](https://binary.ninja/2026/12/10/breaking-hdcp-2x-keys-in-the-firmware.html) (10 December 2026). Nothing of his work, or of HDCP, is used here. [cdxgen](https://github.com/cdxgen/cdxgen) is an OWASP Foundation project by Prabhu Subramanian and its contributors (Apache 2.0). [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) is part of CBOMkit, a PQCA project (Apache 2.0). [CBOMkit](https://github.com/cbomkit/cbomkit) 3 is the same project's standalone tool (Apache 2.0). [trufflehog](https://github.com/trufflesecurity/trufflehog) is by Truffle Security (AGPL 3.0). [gitleaks](https://github.com/gitleaks/gitleaks) is by Zachary Rice and its contributors (MIT). [opencbom](https://git.opencbom.com/opencbom/opencbom) is by Simon Pettersen Nguyen (Apache 2.0). [OpenSSL](https://www.openssl.org/) is by the OpenSSL Project (Apache 2.0); [squashfs-tools](https://github.com/plougher/squashfs-tools) by Phillip Lougher (GPL 2.0); [GNU cpio](https://www.gnu.org/software/cpio/), [GCC](https://gcc.gnu.org/) and GNU binutils by the Free Software Foundation (GPL 3.0); [musl](https://musl.libc.org/) by Rich Felker and contributors (MIT); [Alpine Linux](https://alpinelinux.org/) by its developers; [Python](https://www.python.org/) by the Python Software Foundation (PSF License); [jq](https://jqlang.org/) by Stephen Dolan and contributors (MIT); [Node.js](https://nodejs.org/) by the OpenJS Foundation (MIT); [Docker](https://www.docker.com/) by Docker, Inc. The CBOM format is part of [OWASP CycloneDX](https://cyclonedx.org/capabilities/cbom/), published as ECMA-424. None of them is ours. The cases, the scripts and the tables are.

AI use: the scripts and the text of this lab were written with an AI assistant, Claude (Anthropic), and reviewed by a second Claude model; every number comes from the scripts here.
