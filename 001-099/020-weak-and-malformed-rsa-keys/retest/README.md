# Retest of 3 December 2026

The fixes for cdxgen issue 4929 were merged on 2 December 2026: cdxgen pull request 4931 (master bb02c6c) and cdxgen-plugins-bin pull request 257 (main 206a419). This folder holds the retest of the lab's 1,024 files on them. The result was posted on the issue: https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7399614186

## Sets

| Set | cdxgen | trustinspector |
| --- | --- | --- |
| release | 13.9.0, image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64` | 4.4.0 from the image |
| noplugin | 13.9.0 | none (`TRUSTINSPECTOR_CMD` points nowhere) |
| fixed | master bb02c6c, run from source inside the 13.9.0 image | built from main 206a419 (toolVersion 4.5.0) with Go 1.27.4, `GOFLAGS=-mod=readonly`, modules checked against `go.sum`, build with no network |
| fixedold | master bb02c6c | 4.4.0 from the image |
| fixednoplugin | master bb02c6c | none |

The grid is made again for each run, with fresh keys. The master runs use `merged-fix/run.sh` of lab 011.

## Result

With master and the new plugin, 1,024 of 1,024 files are listed and no value differs from the oracle (896 certificate fingerprints, 2,944 SPKI digests, 768 key sizes, 896 exponents). `parseIssues` matches Go 1.27.4: the 602 entries Go refuses are all marked, and none that Go reads is. Full tables: `retest-tables.txt`; one row per file and set: `retest-verdicts.csv`; badkeys main 5c0062b on the same certificates: `badkeys-main-results.txt`.

## Still missing

Each with the smallest file that shows it, in `fixtures/`:

1. `junk.pub`: a PEM PUBLIC KEY block whose body is not a key gets a plain public-key entry, format SPKI, no mark. `junk.crt`, the same bytes as a CERTIFICATE block, is marked unreadable.
2. `rsa-pss.crt`, `ed448.crt`, `SLH-DSA-SHA2-128s.crt`: with the plugin the certificate says `cdx:crypto:algorithm=0`, while its key entry names the key. `ed25519.crt` and `ML-DSA-44.crt` are named correctly.
3. The plugin and the JavaScript reader describe the same certificate with different properties.

The plan for them: https://github.com/cdxgen/.github/pull/33 (`plans/cdxgen-cbom-case-format.md`, deliverable D4).

## Scripts

`scripts/retest.sh <cdxgen checkout> <folder with the new plugin binary> <set...>` runs the scans; `scripts/retest-read.py` reads them into the tables; `scripts/cases.sh` and `scripts/scan-cases.sh` make and scan the extra cases. They expect Docker and the image above.
