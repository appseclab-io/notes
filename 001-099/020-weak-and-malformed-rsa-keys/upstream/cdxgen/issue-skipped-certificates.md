<!--
Posted on 1 Dec 2026 as https://github.com/cdxgen/cdxgen/issues/4929. The title and the body below the line are
the issue as posted.
Every result quoted below comes from results.txt of this folder (run of 1 Dec 2026: the image of cdxgen 13.9.0,
and the source at commit bf8361d inside that image). The line numbers are from lib/cli/managedBom.js and
lib/inventory/certificates.js at v13.9.0, from thirdparty/trustinspector at tag v4.4.0 of cdxgen-plugins-bin, from
go-pkcs12 v0.7.4 and from Go 1.27.4. The two numbers of the grid come from results.txt of the lab, two folders up.
The commands under "Reproduce" are reproduce.sh, which run.sh runs as printed (step 6).
The text writes PKCS7 and PKCS12 with no number sign: on GitHub a number sign followed by 12 links to issue 12 of
the repository. The one reference with a number sign, to pull request 4926, is meant.
The "Write-up" section says the note is not published: on the day this was posted, it was not.
-->

**Title:** CBOM: a certificate Go's parser refuses is left out without a word, and takes its PKCS12 truststore with it

---

### Versions

The image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64` (cdxgen 13.9.0, with the certificate plugin `trustinspector` of `@cdxgen/cdxgen-plugins-bin-linux-arm64` 4.4.0, built with Go 1.27.4), and the source at commit `bf8361d` (the head of `master` on 1 December 2026) run inside that image with its dependencies. Flags `--include-crypto --spec-version 1.7`, the network off, the folder mounted read-only. The two write the same entries for every file below.

Thank you for #4926. This one is not about JavaScript: it is about certificate files, from a lab on RSA keys that are weak or written in unusual ways.

### What happens

**1. A certificate the plugin cannot parse has no entry, and nothing says so**

Each file is scanned alone. All three certificates are valid: `openssl verify` accepts each as its own issuer (OpenSSL 4.1.0).

| File | The key in the certificate | Certificates in the CBOM |
| --- | --- | --- |
| `good.crt`, the control | RSA-2048, exponent 65,537 | `a-good` |
| `refused.crt` | RSA-2048, exponent 2^64 + 1, made with `openssl req -pkeyopt rsa_keygen_pubexp:18446744073709551617` | none |
| `no-null.crt` | RSA-2048, exponent 65,537, `rsaEncryption` written with no NULL parameters | none |

- The CBOM of each of the two folders has no component, and passes `cdx-validate`.
- In debug mode (`CDXGEN_DEBUG_MODE=debug`) on a folder with the two files, the plugin's run is an activity marked `completed`, and none of the 1,130 lines of output names either file. A certificate the scan could not read looks the same as no certificate.
- The exponent is not exotic for a standard: NIST SP 800-56B Rev. 2 allows an exponent from 65,537 up to, but not including, 2^256. An earlier lab of mine put the line there: listed up to an exponent of 63 bits, left out from 64 bits on.
- A certificate with no NULL parameters is not only a lab file: https://github.com/golang/go/issues/30205 is a user who met Go's "RSA key missing NULL parameters" on a TLS connection.

**2. What a refused certificate does to the file it is in**

| File | What it holds | In the CBOM |
| --- | --- | --- |
| `chain.pem` | `d-refused`, then `d-good` | `d-good` |
| `bundle.p7b` (PKCS7) | `e-refused` and `e-good` | `e-good` |
| `truststore.p12` (PKCS12, password `changeit`) | `f-refused` and `f-good` | neither. One keystore entry, with `cdx:crypto:keystoreReadable` `false` |
| `truststore.p12`, the control | `g-good-1` and `g-good-2` | both, and the keystore entry |

In a chain or a bundle the other certificates stay and nothing marks the gap. In a PKCS12 truststore one refused certificate is enough to lose every certificate in the store, the good ones too.

**3. cdxgen's own reader reads these certificates, and is not asked**

With the plugin not available (`-e TRUSTINSPECTOR_CMD=/nonexistent`), the same image lists them:

| File | 13.9.0 | 13.9.0, plugin not available |
| --- | --- | --- |
| `refused.crt` | none | `b-refused-exponent` |
| `no-null.crt` | none | `no NULL parameters` |
| `chain.pem` | `d-good` | `d-good`, `d-refused` |

Called directly, `classifyCryptoFile` and `certRecordFromDer` of `lib/inventory/certificates.js` give a record for each of the four certificates.

### Why it matters

A CBOM is read as the list of what is there, so a missing entry reads as "no certificate here". The files this happens to are the unusual ones, which are the ones a reviewer most wants to see. For the truststore it is wider: a `.p12` is where a Java service keeps the CAs it trusts, and one certificate removes all of them from the inventory.

`keystoreReadable=false` is documented, and it is the one place where the CBOM says it could not read something. The single files and the bundles have no equivalent.

### What I found in the sources

In the plugin, `thirdparty/trustinspector` at tag `v4.4.0` of cdxgen-plugins-bin (the two files are the same on `main` at `188189f`):

- `formats.go` L178 keeps a PEM certificate when `x509.ParseCertificate` returns no error, and has no branch for an error. The same shape is at L98 and L105 (DER), L413 (PKCS7), L253 through L182 (`TRUSTED CERTIFICATE`) and `keystores.go` L158 (JKS, one entry at a time).
- `keystores.go` L354 reads a PKCS12 truststore with go-pkcs12's `DecodeTrustStore`, which returns an error for the whole store when one certificate does not parse (`pkcs12.go` L530 at v0.7.4).

In Go 1.27.4, `crypto/x509/parser.go` (read, not run): L329 reads the public exponent into an `int`, so 64 bits or more do not fit, and L317 refuses an RSA key whose parameters are not NULL.

In cdxgen 13.9.0, `lib/cli/managedBom.js`:

- L2885 puts every file the plugin was *given* into `pluginFiles`, and L2900 skips those files in the JavaScript loop unless they are a GPG key or a PEM public key. So a file the plugin was given and returned nothing for is read by nothing.
- The comment at L2879 says that loop exists so that no file name can hide a file from the inventory. Here the bytes of a key do.
- `runTrustInspectorCertsMode` (L3236) returns the materials the plugin found. Nothing comes back about a file it could not parse.

### What would help

Any of these would close the gap or make it visible. I list them as options:

- The plugin reporting a file, or an entry of a bundle, that it could not parse, so that cdxgen can record it, as the keystore entry does with `keystoreReadable=false`.
- cdxgen giving its JavaScript reader the certificate files the plugin was given and returned no material for.
- For a PKCS12 truststore, the certificates that do parse.
- At the least, a line of debug output that names a file which matched the pattern and gave no entry.

### Also seen

Smaller, and I can open a separate issue for it if you prefer.

With the plugin not available, a PKCS7 bundle gets no entry at all: the CBOM of the folder with `bundle.p7b` is empty. `docs/CBOM_CERTIFICATES.md` (at `bf8361d`) says that the Node fallback cannot read PKCS7, JKS or PKCS12 containers and that they appear with `keystoreReadable=false`. The PKCS12 files do.

`classifyCryptoFile` answers `unknown` for the bundle. `sniffDerContainer` (`lib/inventory/certificates.js` L2371) takes the first element of the outer SEQUENCE, after an INTEGER if there is one, and returns unless that element is a SEQUENCE (L2385). A PKCS7 file is a ContentInfo, whose first element is the OID. The file was made with `openssl crl2pkcs7 -nocrl -certfile both.pem -outform DER`.

### Reproduce

It needs OpenSSL 3.2 or later (for `-jdktrust`), Docker and jq, in an empty folder. No private key is written. On Intel or AMD the tag is `v13.9.0-amd64`, which I did not run.

```sh
mkdir certs
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -subj /CN=good -days 30 -out certs/good.crt
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -pkeyopt rsa_keygen_pubexp:18446744073709551617 \
  -subj /CN=refused -days 30 -out certs/refused.crt
openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null \
  -subj /CN=good-inside-p12 -days 30 -out inside.crt
cat certs/refused.crt inside.crt > both.pem
openssl pkcs12 -export -nokeys -jdktrust anyExtendedKeyUsage \
  -in both.pem -passout pass:changeit -out certs/truststore.p12
chmod 644 certs/truststore.p12

docker run --rm --network none -v "$PWD/certs:/app:ro" -v "$PWD:/out" \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
  --include-crypto --spec-version 1.7 -o /out/cbom.json /app
jq -r '.components[] | select(.cryptoProperties.assetType == "certificate") | .name' cbom.json
jq -c '.components[] | select(.name == "truststore.p12") | [.properties[] | select(.name == "cdx:crypto:keystoreReadable")]' cbom.json

docker run --rm --network none -e TRUSTINSPECTOR_CMD=/nonexistent \
  -v "$PWD/certs:/app:ro" -v "$PWD:/out" \
  ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
  --include-crypto --spec-version 1.7 -o /out/cbom-no-plugin.json /app
jq -r '.components[] | select(.cryptoProperties.assetType == "certificate") | .name' cbom-no-plugin.json
```

What the three `jq` commands print:

```text
good
[{"name":"cdx:crypto:keystoreReadable","value":"false"}]
good
refused
```

`refused` and `good-inside-p12` are missing from the first CBOM. Without the plugin `refused` is listed.

<details>
<summary><code>no-null.crt</code>: a self-signed certificate, valid until November 2036, whose key has no NULL parameters. <code>openssl verify -CAfile no-null.crt no-null.crt</code> answers OK. Put it in <code>certs/</code> to see it left out too.</summary>

```text
-----BEGIN CERTIFICATE-----
MIIC3TCCAcWgAwIBAgIIZTDEkRA99vAwDQYJKoZIhvcNAQELBQAwHTEbMBkGA1UE
AwwSbm8gTlVMTCBwYXJhbWV0ZXJzMB4XDTI2MTIwMTAyMzI1N1oXDTM2MTEyODAy
MzI1N1owHTEbMBkGA1UEAwwSbm8gTlVMTCBwYXJhbWV0ZXJzMIIBIDALBgkqhkiG
9w0BAQEDggEPADCCAQoCggEBAKlj9cI2yqirvtzT0Ff8fcIzIZQ5LYokHQecYvVt
DzcSH4Y7P/shIS5BXy2MsM6oN4QFeduG4J3PLJQVnIVjMxhIQFRwwMZyRB5k5+JH
cTsnGOlpdONXCYGoRGC3qG+9BqrQPPaOmz4CUuBBYL868VEjeKbTlFAFFsOEcEPw
AS6T9po1RJ8fQhHWUA7iEpRw8i6tVEp4GcGlvMiaM0dDJxodM6Z8lYxRtiHrRgVU
glfaP5Hj1+JpvcQXryDCBmWOZC5oMrtoX8dhZAEtDH+0/0goDmDA9Rwl+Q+TOqtp
OEiGaRTyIfM0TfeLhWUVlvGzKTDM1nOLU1YTkR9yH4SVBSUCAwEAAaMjMCEwDwYD
VR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwDQYJKoZIhvcNAQELBQADggEB
AKCle6pu0RJjlTLTd9lC2/8LWFSCPKhkfM2cI7UkScKyCzZEeXRdA4D3lC7BxmXh
6u8RID4/p+W3kQ6Tqh+l4SJTJWNrN+HsVxUwn0oO5nVzN+4BwKkhEMBsYaUh/he+
pgRxnrPdbktuyHGZJAjgGd/inVKwviEK7+mTUeJGssmVVoaOoCTJItn/je9q0D7Y
BdQqPua9tHrKn1+YhURT4IvUIpnrzwudIUu7F8uFaAboMKNuMXxny3fz1LCjEx4w
ZJ4WZagb8Lelotay29Mq8avNWkjuvnbURP8YERfrK/swfKlZBwH8iJ8ghzcpPEJM
+05gDsJYG14NeUmiOjkJgWU=
-----END CERTIFICATE-----
```

</details>

### Write-up

These come from a lab of 1,024 files: 16 RSA public keys, each written 8 ways, in 8 kinds of file. There, the six kinds of file the plugin reads list 252 of 768 certificates, and with the plugin not available `.crt`, `.der` and `chain.pem` list 384 of 384. The lab and its note are not published yet. I am reporting first, and I will add the link here when the note is out.

### AI use

`ai-copilot`. The files, the reading of the sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan and every run quoted here ran on my machine.
