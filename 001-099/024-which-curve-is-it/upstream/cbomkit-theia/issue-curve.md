<!-- Posted 7 Dec 2026 as cbomkit-theia issue 265; "AI use" section added by edit. -->

**Title:** x509 and key plugins: P-256 and P-384 keys and certificates are both recorded as "ECDSA", with no curve

### What happens

`cbomkit-theia dir` on six files with neutral names (a public key and a self-signed certificate per curve, `CN=lab`):

| File | Curve | What the CBOM says |
| --- | --- | --- |
| k1.pub, k1.crt | P-256 | `ECDSA`, no `ellipticCurve` |
| k2.pub, k2.crt | P-384 | `ECDSA`, no `ellipticCurve` |
| k3.pub, k3.crt | secp256k1 | `pem-public-key` (generic); the certificate is skipped, with a warning: `x509: unsupported elliptic curve` |
| k4.pub | X25519 | `ECDH`, no curve |
| k5.pub, k5.crt | Ed25519 | `Ed25519` |
| k6.pub, k6.crt | Ed448 | `1.3.101.113` (the OID as the name); the public key is generic (`x509: unknown public key algorithm`) |

A P-256 certificate and a P-384 certificate give the same entries. Go's parser knows the curve (`(*ecdsa.PublicKey).Curve.Params().Name`), so it could go in `algorithmProperties.ellipticCurve` (`nist/P-256`, `nist/P-384`, `nist/P-521` in the CycloneDX registry) and in the name (`ECDSA-P256`).

### Why it matters

Since the NSA advisory of 2 December, and with Chrome distrusting P-256 CA keys from 15 March 2027, people are asked which keys and certificates use P-256. From this CBOM they cannot tell P-256 from P-384.

### Smaller points

- X25519 is named `ECDH`; the registry has `other/Curve25519`.
- Ed448 is named by its OID, `1.3.101.113`; a name like `Ed448` would match the Ed25519 entries.
- secp256k1, X448 and Ed448 public keys are kept as generic secrets because `crypto/x509` does not parse them. Is that intended, or would reading the SPKI algorithm OID (and the curve OID for EC keys) be welcome even when the key itself is not parsed?

### To reproduce

`upstream/cbomkit-theia/repro/` in the lab: `sh make.sh`, then
`docker run --rm --network none -v "$PWD/files:/scan:ro" ghcr.io/cbomkit/cbomkit-theia@sha256:a8ff14d704bee22b3b870555c9178ca82d2318320e5ed759ebfd8e30b6fa6981 dir /scan`.
Lab with the larger grid (8 curves, keys, public keys, certificates, JWKs): <link when public>. JWK is left out here: issue 221 covers JWK detection.
