# Retest of note 026 on cdxgen 13.10.1, 13.11.0 and 13.12.0

Run of 30 December 2026. The 44 cases of [this lab](../), written again by its own scripts as 88 files: a public-key PEM and a certificate for each. Four releases of [cdxgen](https://github.com/cdxgen/cdxgen) scan them: 13.9.0, the release of the note, 13.10.1 (16 December 2026), 13.11.0 (20 December 2026) and 13.12.0 (24 December 2026). 13.10.0 was not run. Only the CBOM part is run again: no library, no badkeys, no CBOMkit-theia.

## What changed

**What the note found in cdxgen's master of 4 December is now in a release: all 44 certificates are listed, against 30 with 13.9.0, and 14 of the 44 cases carry a `cdx:crypto:parseIssues`.** The three later releases give the same table, case by case.

Two things differ from that master. The X25519 key now has its name; master still gave the OID. And four certificate entries changed: on master the certificates of `c03` and `c05`, on both curves, said `ec-invalid-point`, as their keys do, and the releases say `rejected` and `ec-compressed-point`.

| | 13.9.0 | 13.10.1, 13.11.0 and 13.12.0 |
| --- | --- | --- |
| Certificates listed | 30 of 44 | 44 of 44 |
| Cases with an issue | 0 | 14 |
| Name of the X25519 key | `1.3.101.110`, its OID | `X25519` |

The 14 cases, with what the key entry and the certificate entry say:

| Case | On the key | On the certificate |
| --- | --- | --- |
| P-256, P-384: off the curve (`c02`), (Gx, 0) on another curve (`c04`) | `ec-invalid-point` | `ec-invalid-point` |
| P-256, P-384: x + p (`c03`) | `ec-invalid-point` | `rejected` |
| P-256, P-384: the point at infinity (`c05`) | `ec-invalid-point` | `ec-compressed-point` |
| P-256, P-384: compressed, with an x that has no y (`c06`) | `ec-compressed-point` | `ec-compressed-point` |
| P-256, P-384: compressed, sound (`c07`) | `ec-compressed-point` | `ec-compressed-point` |
| ML-DSA-65: one byte short or long (`d03`, `d04`) | `invalid-public-key` | `invalid-public-key` |

Three things to know when reading them. The point at infinity is not a compressed point, so read the key entry, which has the right issue. `rejected` gives no reason; the key entry does. And `ec-compressed-point` does not tell a bad key (`c06`) from a sound one (`c07`).

## What still has no issue

- The ML-KEM key with a coefficient of 4,095 and the two of the wrong length, which the input check of FIPS 203, section 7.2, refuses. Whether they are in scope is the question of [Q&A 5018](https://github.com/cdxgen/cdxgen/discussions/5018), still open on 30 December 2026.
- The small-order X25519 and Ed25519 keys, asked about in the same place, and the Ed25519 key whose y has no x (`e07`).
- The keys with t = 0 and t1 = 0. They are valid encodings, so no check of the encoding refuses them.

## What is in the folder

| File | What it is |
| --- | --- |
| `retest.sh`, `results.txt` | Every step, and our run |
| `tables.py` | Reads the CBOMs against the 44 cases, prints the tables and writes `verdicts.csv` |
| `verdicts.csv` | One line per release and case: the name of the key, whether the certificate is listed, and the issues on each entry |
| `cboms/` | The four CBOMs |

The control keys are new on every run, so the CBOMs point to files that are not in the repository. For 13.9.0 the names and the certificates listed are the same as in the lab's `verdicts.csv`, case by case (the 14 keys with no name are `(no algorithm)` there).

```bash
sh retest.sh > results.txt 2>&1
```

It needs Docker, the four images (`docker pull ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`, and the same for the other three) and Python 3 with `cryptography` 51. We ran it on macOS arm64, in about fifteen seconds with the images already pulled.
