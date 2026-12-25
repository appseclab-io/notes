<!-- Posted 7 Dec 2026 as cdxgen issue 5016 (https://github.com/cdxgen/cdxgen/issues/5016). Repro: upstream/repro/cert. -->

**Title:** CBOM: a secp256k1 certificate loses keyUsage and extendedKeyUsage; the same certificate with P-256 keeps them

### What happens

Two self-signed certificates, made with the same command, one with secp256k1 and one with P-256:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp256k1 -out k1.key
openssl req -new -x509 -key k1.key -subj /CN=lab -days 365 \
  -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=codeSigning -out secp256k1.crt
# the same with prime256v1 -> prime256v1.crt
```

`openssl x509 -noout -ext keyUsage,extendedKeyUsage` shows `Digital Signature` and `Code Signing` in both.

`cdxgen --include-crypto --spec-version 1.7` on master `cdb9f7a` writes these `certificateExtensions`:

| Certificate | certificateExtensions |
| --- | --- |
| `prime256v1.crt` | basicConstraints, keyUsage = digitalSignature, extendedKeyUsage = codeSigning, subjectKeyIdentifier |
| `secp256k1.crt` | basicConstraints, subjectKeyIdentifier |

The curve of the secp256k1 key is right (`ECDSA-secp256k1`, `secg/secp256k1`). Only the key usage and the extended key usage are gone. cdxgen 13.9.0 lists no secp256k1 certificate at all.

### Why it matters

Key usage is the one place in a CBOM that says what a certificate's key is for (signing, CA, key agreement). Teams planning to replace 256-bit curves need that to tell signing keys apart from key-exchange keys, since hybrid key exchange does not cover signatures. secp256k1 code-signing certificates are the ones that lose it.

### Also seen

The key of a P-256 certificate whose only key usage is `keyAgreement` is named `ECDSA-P256`, so the name says signing while the certificate says key agreement.

### AI use

`ai-copilot`. The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
