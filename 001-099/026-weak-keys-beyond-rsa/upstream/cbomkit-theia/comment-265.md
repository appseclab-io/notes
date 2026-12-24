<!-- Posted 7/12/2026 (8/12 UTC) on https://github.com/cbomkit/cbomkit-theia/issues/265 -->

One more detail for the X25519 row, from `cbomkit-theia dir` at `bf314b9`: the `.pub` entry named `ECDH` also carries `"oid": "1.2.840.10045.2.1"`, which is `id-ecPublicKey`. The key's SPKI has the X25519 OID, `1.3.101.110`. The same key inside a certificate is recorded with `1.3.101.110`.
