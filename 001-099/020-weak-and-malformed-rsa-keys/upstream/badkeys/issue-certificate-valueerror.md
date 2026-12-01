<!--
Posted on 1 Dec 2026 as https://github.com/badkeys/badkeys/issues/56. The title and the body below the line are
the issue as posted.
Every result quoted below comes from results.txt of this folder (run of 1 Dec 2026: badkeys 0.0.22 from PyPI in a
virtual environment). The line numbers are from badkeys/checks.py and badkeys/scantls.py of 0.0.22, which are the
same files on main at 846e9b0.
The commands under "Reproduce" are reproduce.sh, which run.sh runs as printed (step 3), and the three
certificates are the files of fixtures/.
The one reference with a number sign, to issue 48 of badkeys, is meant. The text is ASCII only.
The last section says how it was found and that an AI assistant was used. badkeys states no rule on that; the
section is there because the earlier reports to other projects had it.
-->

**Title:** ValueError in checkcrt's fallback parser: a certificate with RSA exponent 1 or an even exponent ends the run

---

### Versions

badkeys 0.0.22 from PyPI, with cryptography 50.0.2 and pyOpenSSL 26.4.0, on Python 3.15.2, macOS arm64. `badkeys/checks.py` is the same file on `main` (846e9b0).

### What happens

A certificate whose RSA key has the public exponent 1, or an even exponent, ends badkeys in a traceback and exit code 1:

```text
  File ".../site-packages/badkeys/checks.py", line 267, in checkcrt
    pubkey = ocrt.get_pubkey().to_cryptography_key()
  File ".../site-packages/OpenSSL/crypto.py", line 268, in to_cryptography_key
    return typing.cast(_Key, load_der_public_key(der))
ValueError: e must be odd.
```

Nothing after that certificate is checked in the same call. With two files, or two lines of `--crt-lines`, where the first is such a certificate, there is no answer for the second.

It is only the certificate. The same modulus with the same exponents gets an answer in every other kind of input I tried, with every check but the blocklist and `-a -w -j`:

| Input | e = 65,537 | e = 1 | e = 65,536 |
| --- | --- | --- | --- |
| `PUBLIC KEY`, PEM | `rsa` | `unparseable` | `unparseable` |
| `RSA PUBLIC KEY`, PEM | `rsa` | `unparseable` | `unparseable` |
| certificate, PEM | `rsa` | **traceback** | **traceback** |
| certificate, `--crt-lines` | `rsa` | **traceback** | **traceback** |
| certificate request | `rsa` | `unsupported` | `unsupported` |
| OpenSSH public key, and `--ssh-lines` | `rsa` | `unparseable` | `unparseable` |
| DKIM record, `--dkim` | `rsa` | `unparseable` (`keyparseerror`) | `unparseable` (`keyparseerror`) |
| DNSKEY record, `--dnssec` | `rsa` | `rsainvalid` (`invalid_e`) | only the warning `exponent_not_65537` |
| JSON Web Key, `--jwk` | `rsa` | `rsainvalid` (`invalid_e`) | only the warning `exponent_not_65537` |

### Cause

In `checkcrt`, `crt.public_key()` raises the `ValueError` and line 259 catches it, as `unsupported`. Since pyOpenSSL is installed, the fallback parser of #48 then loads the certificate with OpenSSL, which accepts the key, and `to_cryptography_key()` at line 267 raises the same `ValueError` from cryptography. The `except` at line 268 names `OpenSSL.crypto.Error` and `UnsupportedAlgorithm`, which a9f7fcd added, and not `ValueError`.

By reading only: `scantls.py` line 13 calls `checkcrt` with nothing around it, so `-t` on a host that presents such a certificate would end the same way. I did not test that.

### What worked here

I added `ValueError` to the `except` at line 268, on a copy of the package:

```diff
-        except (OpenSSL.crypto.Error, cryptography.exceptions.UnsupportedAlgorithm):
+        except (OpenSSL.crypto.Error, cryptography.exceptions.UnsupportedAlgorithm, ValueError):
```

With it, all 35 calls of my grid get an answer. The certificate comes back as `unsupported` with "e must be odd.", which is what `tests/test_fallback.py` already accepts for a certificate whose key cryptography cannot extract, and the certificate after it is checked.

### Also seen

1. **A third way to the same line.** `unused-bit.crt`, below, has a sound key with e = 65,537, and a BIT STRING that marks its last bit as unused. cryptography refuses the certificate's key. OpenSSL reads it with that bit cleared, so the fallback gets the exponent 65,536, and badkeys ends with the same traceback. With the change above it is `unsupported` too.
2. **Not a crash.** Through DNSKEY and JWK the numbers do not pass through cryptography, and an even exponent passes `rsainvalid`, which tests `e < 3` and `e >= n`. The only check that mentions it is the warning `exponent_not_65537`, which `-w` turns on: with the other checks alone, nothing is found. No private exponent exists for an even exponent.

### Reproduce

It needs badkeys 0.0.22, openssl, and `even-exponent.crt`, below, in the current folder. No private key is written. `-c rsainvalid` only keeps the blocklist out: the traceback comes before any check runs.

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -subj /CN=good -days 30 -out good.crt
badkeys -c rsainvalid -a -j even-exponent.crt good.crt
echo "exit code $?"
badkeys -c rsainvalid -a -j good.crt even-exponent.crt
echo "exit code $?"
```

The first call prints the traceback and "exit code 1", and no line for `good.crt`. The second prints the JSON line of `good.crt`, then the same traceback and "exit code 1".

The three certificates are signed by a key made for them and thrown away. An exponent of 1 or an even exponent has no private key to sign with, so none is self-signed. `openssl x509 -noout -text` reads all three, and prints the exponents 65536, 1 and 65536.

<details>
<summary><code>even-exponent.crt</code>: an RSA-2048 key with the exponent 65,536</summary>

```text
-----BEGIN CERTIFICATE-----
MIICxzCCAa+gAwIBAgIIb2lZVgq0oGowDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UE
AwwVYmFka2V5cyByZXBvcnQgaXNzdWVyMB4XDTI2MTIwMTEyMzE0NFoXDTM2MTEy
ODEyMzE0NFowJzElMCMGA1UEAwwcYmFka2V5cyByZXBvcnQgZXZlbi1leHBvbmVu
dDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALhyTQ24ijn2yilXgYyH
84hRyg9UrTksFwlsTtHjwHdZBnfL9gbZLDuabPFNu/ARhVg2G/Ha6JahEEQ8wK3X
gsfZDOiMAK/aw1eZFJoRY0+tFNIuYxtO7j0T3bY1Ygh7Baftn5+4Bdxaf7CWmraH
5EdSQdG9+PN61Xpm2SY4EOqGvEJlk9CVTR3FfUOP6M/SukFAc97o+ZTKMXlsIJSZ
eco9kpy3oJudmXOi5/5eH2SPmKonGQHVm/3XLwal9A/l7L1/v2h6nXF2tBiKvV+y
XabMbPDDmnh0SK9uhRWJWZTnC/ephgVfBEcKEV1zTq90EJeKBDSsmF93C3Y7t9Ae
zpMCAwEAADANBgkqhkiG9w0BAQsFAAOCAQEATcUEpQPArri5NvYrHt82I7DLtXEK
tBNErG0m/r73vlDBUyVBGxiQXESw9KSSn38bP/C5bHCWyT69cLsViOueAVacnTcE
7yErpziBq2EmKahXbx18yo7ZQrbDYpYCk0J4B3tlNBJPWNky71mGxXdtYt+MTGuM
3tHsX42/WGcpLuCpw7eWplvMVXo7d39WxmpMTNvPaSc7zjisnXoRHGWdWqhe2ZVX
zC1mOm9jb5E2BKqKLATII7+Mm2uVGZbG0K9FGSvrFETz0D+zg6n+Lc66+z2ClvjS
5qS3hxASiRHMOAmubA9Tn4dIUqGRGwUXlETmGljOPKbdUPNBI5gHJIA84Q==
-----END CERTIFICATE-----
```

</details>

<details>
<summary><code>exponent-1.crt</code>: the same modulus with the exponent 1. The last line is "ValueError: e must be >= 3 and < n."</summary>

```text
-----BEGIN CERTIFICATE-----
MIICwjCCAaqgAwIBAgIIccS7hbk8AwUwDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UE
AwwVYmFka2V5cyByZXBvcnQgaXNzdWVyMB4XDTI2MTIwMTEyMzE0NFoXDTM2MTEy
ODEyMzE0NFowJDEiMCAGA1UEAwwZYmFka2V5cyByZXBvcnQgZXhwb25lbnQtMTCC
ASAwDQYJKoZIhvcNAQEBBQADggENADCCAQgCggEBALhyTQ24ijn2yilXgYyH84hR
yg9UrTksFwlsTtHjwHdZBnfL9gbZLDuabPFNu/ARhVg2G/Ha6JahEEQ8wK3XgsfZ
DOiMAK/aw1eZFJoRY0+tFNIuYxtO7j0T3bY1Ygh7Baftn5+4Bdxaf7CWmraH5EdS
QdG9+PN61Xpm2SY4EOqGvEJlk9CVTR3FfUOP6M/SukFAc97o+ZTKMXlsIJSZeco9
kpy3oJudmXOi5/5eH2SPmKonGQHVm/3XLwal9A/l7L1/v2h6nXF2tBiKvV+yXabM
bPDDmnh0SK9uhRWJWZTnC/ephgVfBEcKEV1zTq90EJeKBDSsmF93C3Y7t9AezpMC
AQEwDQYJKoZIhvcNAQELBQADggEBAA7emkOdgCfaPvyGJkK7+SH6c1mt69T8ns/k
OVEh4q/q7O03vTwMjmoKF3HMR0gCr+1IwNgQIdkfRc0+a8pxaj3Ye468eA0OevdV
+BXJn6wPkIYqfNpPEsRGoum5ypTGMjv8c4so3nwe6z7zixcV89c47Y7dGq7iClQC
rYSKIPkgHdHCo5mrjn08+tSf/8LSDTHhhxNTFGXbHCds/NdlIC8HSWcrp8ffdBad
rgSb1FDJLvjhtZ6nfPvw65Ci1aSP1t1oAl3fs6sN/oI7xOTzOPgRIACsLVwBLQJ3
P6LPo3N4IQuXLd2j/f89FO2fkFxfya2xgvLb1T13V3fs7W1lZqo=
-----END CERTIFICATE-----
```

</details>

<details>
<summary><code>unused-bit.crt</code>: the same modulus with the exponent 65,537, and one bit of the BIT STRING marked unused</summary>

```text
-----BEGIN CERTIFICATE-----
MIICxDCCAaygAwIBAgIIX/8BgnmLdFIwDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UE
AwwVYmFka2V5cyByZXBvcnQgaXNzdWVyMB4XDTI2MTIwMTEyMzE0NFoXDTM2MTEy
ODEyMzE0NFowJDEiMCAGA1UEAwwZYmFka2V5cyByZXBvcnQgdW51c2VkLWJpdDCC
ASIwDQYJKoZIhvcNAQEBBQADggEPATCCAQoCggEBALhyTQ24ijn2yilXgYyH84hR
yg9UrTksFwlsTtHjwHdZBnfL9gbZLDuabPFNu/ARhVg2G/Ha6JahEEQ8wK3XgsfZ
DOiMAK/aw1eZFJoRY0+tFNIuYxtO7j0T3bY1Ygh7Baftn5+4Bdxaf7CWmraH5EdS
QdG9+PN61Xpm2SY4EOqGvEJlk9CVTR3FfUOP6M/SukFAc97o+ZTKMXlsIJSZeco9
kpy3oJudmXOi5/5eH2SPmKonGQHVm/3XLwal9A/l7L1/v2h6nXF2tBiKvV+yXabM
bPDDmnh0SK9uhRWJWZTnC/ephgVfBEcKEV1zTq90EJeKBDSsmF93C3Y7t9AezpMC
AwEAATANBgkqhkiG9w0BAQsFAAOCAQEAkWA306nJA1m5ajw1h4f5BljDOH5S4J9O
wqTC9yM89N516sjvj8oNV0XELKgLxT2DQtae5TJFKqv2pZXnBxmjvA54J30pnmgS
1BYPkeFB5NNYvV6l1VXsIpLZ8umWGEHS0yRKfxNkEptorlVMi5NVJId3h0ro8psU
E4Yqnc/o7TiLd82JRoy07oTYp4UCW74bO2VWmKFmFrhn0MT7Dgb4E1RCoG3ImIM0
ydA26JkjeikmUKCGG2G/MlRpfC9zN9EPXsxccGhdpxQHKbQI0n9kTdhjBTnUKG59
mNgdN9hAttv7Bl/jids57QD2TaHTQksKnyoIFLnjVHxBdpwKDXWrxA==
-----END CERTIFICATE-----
```

</details>

### How I found it

In a lab on RSA keys that are weak or written in unusual ways, where badkeys is the second judge of the keys I factor. It agreed with my factors for the close primes and the square, and with the private exponent for the short one. Thank you for the tool.

The lab and its note are not published yet. I will add the link here when the note is out.

The files and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run quoted here ran on my machine.
