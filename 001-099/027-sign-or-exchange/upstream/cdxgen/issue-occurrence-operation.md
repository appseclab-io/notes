<!-- Posted 9 Dec 2026 as cdxgen issue 5033 (https://github.com/cdxgen/cdxgen/issues/5033), asked for by Prabhu on discussion 5017. First line as posted: "As asked in https://github.com/cdxgen/cdxgen/discussions/5017." Repro: upstream/repro/merge. -->

**Title:** CBOM: record the operation of each call on the occurrences of a key entry (sign, verify, keyderive, keygen)

As asked in discussion 5017.

### What happens

Two files, `a1/sign.js` (makes a P-256 key pair and calls `crypto.sign`) and `a2/ecdh.js` (makes two P-256 key pairs and calls `crypto.diffieHellman`), scanned together with `--include-crypto --spec-version 1.7` on master `cdb9f7a`. The key entry `crypto/algorithm/EC-P256@1.2.840.10045.2.1-P256` has these occurrences:

| location | line | symbol | additionalContext |
| --- | --- | --- | --- |
| a1/sign.js | 2 | node:crypto.generateKeyPairSync | nameSource=literal |
| a2/ecdh.js | 2 | node:crypto.generateKeyPairSync | nameSource=literal |
| a2/ecdh.js | 3 | node:crypto.generateKeyPairSync | nameSource=literal |
| a2/ecdh.js | 4 | node:crypto.diffieHellman | none |

The entry's `cryptoFunctions` is the union over both files (`keygen, keyderive`), so it cannot say which file does what. The symbol helps for calls a reader knows by name, but it is not a CycloneDX value and it is absent for occurrences that come from a key or certificate file.

### What I am asking for

On the occurrences of a key entry, the operation of that call, in the same form the signature and digest entries already use (`primitive=signature`, `primitive=hash`): for example `cryptoFunction=keygen` on `generateKeyPairSync`, `cryptoFunction=keyderive` on `diffieHellman`, `cryptoFunction=sign` where the key is used to sign. A reader can then tell, per file, whether a P-256 key signs or only exchanges keys, whatever else the repository holds.

### Why it matters

Hybrid key exchange replaces the key-exchange uses of a 256-bit curve and leaves its signing uses as they are, so a migration plan needs the two apart. In a lab of 50 Node.js files, each run before the scan, the merged P-256 entry of the whole tree had `keygen, keyderive, sign, verify` for 12 files, 2 of which only run ECDH, and a secp256k1 key used only to sign was named `ECDH-secp256k1` in 4 of 6 files because other files in the tree run ECDH with that curve.

### AI use

`ai-copilot`. The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
