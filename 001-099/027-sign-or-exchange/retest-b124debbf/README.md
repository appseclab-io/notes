# Retest on cdxgen master `b124debbf` (10 December 2026)

The whole lab, run again with `run.sh` on cdxgen master `b124debbf` (9 December 2026, the merge of PR 5035, which fixes issue 5016), with `SOURCE` set to that commit. New keys, same cases. The oracle passed every case and caught 46 of 46 swapped roles.

`changes.diff` lists every verdict of master that differs from the run on `cdb9f7a` (one line per use; `<` before, `>` after). What changed:

- Issue 5016 is fixed: the secp256k1 code-signing certificate keeps `keyUsage` and `extendedKeyUsage` (f6 split → right; the case that checks a signature with it, c20, split → right), and the key of the `keyAgreement` certificate is named `ECDH-P256`.
- The case Prabhu declared open on 5016 remains: with the private key beside the certificate, the algorithm entry stays `ECDSA-P256`. Here that entry also holds the other P-256 keys of the folder, since the identity is the key OID plus the curve (discussion 5017).
- JWKs are now read (f11 name, f12 to f14 right; all none before), the Ed25519 SSH host key reads right only because it shares its `Ed25519` entry with the `"use": "sig"` JWK (the c18 tree row is the same effect), and key files read by signing code now get entries: none → name per case; in the whole tree c16 (secp256k1) none → wrong and c15, c17 none → both, because those entries also hold keys used for ECDH. A CBOM that was silent now says key exchange for a signing key.
- Unchanged: signing in code is `linked`, one entry per key OID and curve, and no `sshd_config` use is read.
