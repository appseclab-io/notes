# Upstream: badkeys

What the lab of note 020 found in [badkeys](https://github.com/badkeys/badkeys), reduced to the smallest inputs that show it, and the report written from it, posted on 1 December 2026 as [badkeys issue 56](https://github.com/badkeys/badkeys/issues/56).

## What is in the folder

| File | What it is |
| --- | --- |
| `make-inputs.py` | Writes one RSA modulus as four keys into every kind of input badkeys reads from a file. With `--fixtures`, it writes the three certificates of `fixtures/`. Uses the lab's `der.py`. |
| `grid.py` | Gives each input to badkeys and prints what it answers. |
| `run.sh`, `results.txt` | The inputs, the grid, the printed reproduction, and the same grid with a one-line change on a copy of the package. |
| `reproduce.sh` | The commands printed in the report. `run.sh` runs them as printed (step 3). |
| `fixtures/` | The three certificates the report embeds: `even-exponent.crt`, `exponent-1.crt` and `unused-bit.crt`, valid until November 2036. The founder agreed to their use in the badkeys test suite. |
| `issue-certificate-valueerror.md` | The report. Posted as [badkeys issue 56](https://github.com/badkeys/badkeys/issues/56); the title and the body as posted. |

No private key is in the folder or written by the run. The certificates are signed by a key made for them and kept in memory: an exponent of 1 or an even exponent has no private key to sign with.

## Run it

```sh
BADKEYS=/path/to/venv/bin/badkeys sh run.sh > results.txt 2>&1
```

`BADKEYS` is the badkeys command of a virtual environment with badkeys 0.0.22 (`pip install badkeys`). It also needs Python 3 with the package `cryptography`, for the inputs, and openssl. Nothing is downloaded: every check runs but the blocklist. The package in the virtual environment is not changed. A run takes about half a minute.

## Reading the output

One sound 2,048-bit modulus, made for the run, as four keys:

- **`good`:** the exponent 65,537.
- **`e1`:** the exponent 1.
- **`e-even`:** the exponent 65,536.
- **`unused-bit`:** the exponent 65,537, with the last bit of the key's BIT STRING marked unused. OpenSSL reads that exponent as 65,536. This key exists only in the five kinds of input that hold a SubjectPublicKeyInfo.

What badkeys 0.0.22 answers (step 2):

| Input | e = 65,537 | e = 1 | e = 65,536 | one bit marked unused |
| --- | --- | --- | --- | --- |
| `PUBLIC KEY`, PEM | reads it | unparseable | unparseable | unparseable |
| `RSA PUBLIC KEY`, PEM | reads it | unparseable | unparseable | |
| Certificate, PEM | reads it | **traceback** | **traceback** | **traceback** |
| Certificate, `--crt-lines` | reads it | **traceback** | **traceback** | **traceback** |
| Certificate request | reads it | unsupported | unsupported | unparseable |
| OpenSSH public key, and `--ssh-lines` | reads it | unparseable | unparseable | |
| DKIM record | reads it | unparseable | unparseable | unparseable |
| DNSKEY record | reads it | `rsainvalid` | a warning only | |
| JSON Web Key | reads it | `rsainvalid` | a warning only | |

- **Six of 35 calls end in a Python traceback**, exit code 1. All six are certificates.
- **One such certificate ends the call.** Two files, or two lines of `--crt-lines`, with that certificate first: no answer for either.
- **The printed reproduction works as printed** (step 3), with `fixtures/even-exponent.crt`. The other two fixtures end the same way.
- **The even exponent is not flagged where cryptography is not in the way.** Through DNSKEY and JWK it passes `rsainvalid`. With every check but `rsawarnings`, the one `-w` turns on, nothing is found.
- **One changed line is enough** (step 4). With `ValueError` added to the `except` of the fallback parser, on a copy of the package, none of the 35 calls ends in a traceback, the certificates answer `unsupported`, and the certificate after them is checked.

## Where it is in the source

badkeys 0.0.22, the same files on `main` at `846e9b0`:

- [`checks.py` L259](https://github.com/badkeys/badkeys/blob/v0.0.22/badkeys/checks.py#L259) catches the `ValueError` cryptography raises for the certificate's key, and keeps `unsupported` as the answer.
- [L264 to L269](https://github.com/badkeys/badkeys/blob/v0.0.22/badkeys/checks.py#L264-L269): since pyOpenSSL is installed, the certificate is loaded again with OpenSSL, which accepts the key. `to_cryptography_key()` at L267 raises the same `ValueError`. The `except` at L268 names `OpenSSL.crypto.Error` and `UnsupportedAlgorithm`, not `ValueError`.
- [`scantls.py` L13](https://github.com/badkeys/badkeys/blob/v0.0.22/badkeys/scantls.py#L13) calls `checkcrt` with nothing around it. By reading, a TLS scan of a host that presents such a certificate ends the same way. Not tested.
- [`rsainvalid.py`](https://github.com/badkeys/badkeys/blob/v0.0.22/badkeys/rsakeys/rsainvalid.py) tests `e < 3` and `e >= n`, so an even exponent passes it.

## What the project already says

- **Its security policy covers this.** [`SECURITY.md`](https://github.com/badkeys/badkeys/blob/main/SECURITY.md) says a malformed input should cause a warning and no abnormal behaviour. It lists an unexpected exception among the denial of service issues that should be fixed, and sends low-impact issues to the public tracker. So the report goes there.
- **The fallback parser is recent.** Issue 48 (September 2026) proposed it, for certificates cryptography does not parse. Commit `a9f7fcd` (3 October 2026) added `UnsupportedAlgorithm` to the same `except`, for an unsupported curve. `ValueError` is the next case of the same kind.
- **Its tests already accept the answer the change gives.** `tests/test_fallback.py` accepts `unsupported` for a certificate whose key cryptography cannot extract. `tests/test_rsainvalid.py` has a key with the exponent 1 as a `PUBLIC KEY` file and expects `unparseable`. No test has such a key inside a certificate.
- **The maintainer files reports of this shape himself**: issue 49, a `ZeroDivisionError` in the Wiener check, has the lines, the cause and the fix.

Left out of the report on purpose:

- **The keys badkeys does not flag** (a prime shared by two keys given together, a prime modulus). They are choices of scope, and the lab's README has them.
- **The five forms of a `PUBLIC KEY` file badkeys cannot read.** That is cryptography's strictness, which the project knows (issue 47).

## Status

Written and posted on 1 December 2026, at 13:09 UTC: [badkeys issue 56](https://github.com/badkeys/badkeys/issues/56), with the text of `issue-certificate-valueerror.md`. The body on GitHub and the body of the file are the same, character for character.

- **Tracker.** On that day at 12:29 UTC, badkeys' tracker had no issue on this. Searched: `"must be odd"`, `ValueError certificate`, `to_cryptography_key`, `fallback ValueError`, `traceback certificate`, `even exponent`, `crt-lines`.
- **Versions.** 0.0.22 was the latest release on PyPI (1 November 2026), and `main` was at `846e9b0` (10 November 2026), with the same `checks.py`.
- **Form.** badkeys states no rule on AI use. The draft ends with a short section on how the crash was found and that an AI assistant was used, as the reports to other projects did.
- **Since.** Hanno Böck, the maintainer, answered 22 minutes later: "Report looks valid, will fix." He asked whether the three certificates may go into the badkeys test suite, under its MIT license, and the founder agreed at 14:04 UTC. At 15:42 UTC `main` was still at `846e9b0`: the fix was not in yet.
- **No pull request.** The report did not offer one, and the maintainer said he will make the fix.
- **Fixed on `main`.** On 2 December 2026 at 12:20 UTC he closed the issue as completed, with commit [`5c0062bc`](https://github.com/badkeys/badkeys/commit/5c0062bc9505924eb52e1dbaa83d58bc25a407a2), "Fix unexpected exception if fallback parser returns `ValueError`". No release had it that day (0.0.22 was still the latest), and this folder did not run it.
