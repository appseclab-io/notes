<!--
Posted on 1 Dec 2026 as https://github.com/cdxgen/cdxgen/issues/4930 (16:44 UTC). The title and the body below
the line are the issue as posted: the body read back through the API is byte for byte this one.
Every result quoted below comes from results.txt of this folder (run of 1 Dec 2026: the image of cdxgen 13.9.0,
and the source at commit 2547b2e inside that image), except the numbers of the lab, which come from results.txt
two folders up (run of 1 Dec 2026, 01:53 UTC, with the source at bf8361d; 2547b2e gives the same verdicts on the
lab's code and the same 578 of 582). The line numbers are from 2547b2e; where 13.9.0 differs, the text says so.
The commands under "Reproduce" are reproduce.sh, which run.sh runs as printed (step 4).
The only number signs followed by digits are the references to pull requests 4926 and 4927 and to issue 4918,
which are meant.
-->

**Title:** CBOM: ML-KEM and ML-DSA found in code have no parameterSetIdentifier or nistQuantumSecurityLevel, unless a certificate of the same set is in the folder

---

### Versions

The image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64` (cdxgen 13.9.0), and the source at commit `2547b2e` (the head of `master` on 1 December 2026, with #4927) run inside that image with its dependencies. Flags `--include-crypto --spec-version 1.7`, the network off, the folder mounted read-only. The two write the same algorithm entries below, except that the master adds `primitive` to the entries from code and writes key entries.

Thank you for #4926 and #4927. This one comes from a lab on ML-KEM and ML-DSA levels, after the CIRG statement of 30 November recommended choosing the highest security level each application can support. To act on that, a CBOM has to say the level in a field a policy can read.

### What happens

**1. From code, the level is only in the name and the OID**

`keys.js` is one line, `crypto.generateKeyPairSync('ml-dsa-65')`, scanned alone:

| | `name` | `algorithmFamily` | `primitive` | `parameterSetIdentifier` | `nistQuantumSecurityLevel` |
| --- | --- | --- | --- | --- | --- |
| 13.9.0 | `ml-dsa-65` | `ML-DSA` | | | |
| master | `ml-dsa-65` | `ML-DSA` | `signature` | | |

The same for `generateKeyPairSync('ml-kem-768')`: `ml-kem-768`, `ML-KEM`, and `kem` on the master. The entry carries the OID of the set (`2.16.840.1.101.3.4.3.18`, `2.16.840.1.101.3.4.4.2`), so the level is known to the scanner.

**2. A certificate of the same set in the folder changes the entry of the code**

| Folder | The entry that points to `keys.js` |
| --- | --- |
| `keys.js` alone | `ml-dsa-65`: `algorithmFamily` `ML-DSA`, no parameter set, no level |
| `keys.js` and `ml-dsa-65.crt` (`openssl req -x509 -newkey ml-dsa-65`) | `ML-DSA-65`: `parameterSetIdentifier` `65`, `nistQuantumSecurityLevel` `3`, `primitive` `signature`, **no `algorithmFamily`** |
| `keys.js` and `ml-dsa-44.crt` | `ml-dsa-65`, as alone. The certificate gets its own entry, `ML-DSA-44` |

The same with ML-KEM: `kem.js` beside a certificate whose key is ML-KEM-768 gets `ML-KEM-768`, `768`, `3`, `kem`, and loses `ML-KEM`.

So the same line of code has its level in a field, or not, depending on whether a certificate of the same parameter set sits somewhere in the scanned tree. And in no case does one entry have both `algorithmFamily` and `parameterSetIdentifier`.

**3. On the master, the key entries of the call then point to an entry that is not there**

The master writes two key entries at the call (#4918), each linked to the algorithm entry. Alone, they link to `crypto/algorithm/ml-dsa-65@2.16.840.1.101.3.4.3.18`, which is in the CBOM. Beside `ml-dsa-65.crt` they still link there, and the CBOM's entry is `crypto/algorithm/ML-DSA-65@2.16.840.1.101.3.4.3.18`: the reference resolves to nothing. The scan's own check says the document is valid.

In the lab (below), 578 of the 582 key entries written at calls have such a link when the certificates are scanned with the code. With the code alone, all 582 resolve.

### Why it matters

A policy that asks "is anything below the highest level?" reads `parameterSetIdentifier` or `nistQuantumSecurityLevel`, the two fields the schema has for it. In the lab, on the code alone, 625 of 955 files run a set below the highest of its family. Asked by name or OID, 13.9.0 flags 174 files, 163 of them below the highest. Asked by `algorithmFamily` and `parameterSetIdentifier`, or by `nistQuantumSecurityLevel` from 1 to 4, it flags none. With the certificates in the folder, the category answers as the name does, and the parameter set still answers nothing, because the family is gone.

### What I found in the sources

At `2547b2e`:

- `lib/inventory/cbomutils.js` L489 (L365 in 13.9.0), `cryptoAlgorithmBomRef`, makes the reference from the name as the code wrote it: `crypto/algorithm/ml-dsa-65@...`. The parameter set of an entry from code comes from `usageParameterSet` (L529; L405 in 13.9.0), which knows a modulus length, a Diffie-Hellman group and a curve, and is applied at L1677-L1680. The table of post-quantum OIDs, `PQ_ALGORITHM_BY_OID`, is used only in `certificates.js`.
- `lib/inventory/certificates.js` L747, `algorithmBomRef`, makes it from the name of the standard: `crypto/algorithm/ML-DSA-65@...`. `algorithmComponentMetadata` (L724) gives `primitive`, `parameterSetIdentifier` and `nistQuantumSecurityLevel` from the OID.
- `lib/inventory/depsUtils.js`, `trimComponents` (L764): the key of a component is its purl, else its `bom-ref`, lowered (L796-L800). The first component with a key stays, and what is merged into it from the next does not include `cryptoProperties`. In the scans above, the entry that stays is the certificate's, with the place of the code among its properties.

I did not change the source to confirm the order of the merge. What the scans show fits it.

### What would help

I list them as options:

- The code path reading `parameterSetIdentifier` and `nistQuantumSecurityLevel` from the OID, as the certificate path does, for the six ML-KEM and ML-DSA sets.
- One spelling of the reference for an algorithm, whichever path finds it, or a merge that keeps the `algorithmProperties` of both.
- The key entries written at a call following the merge, so that their link resolves.

### Also seen

Smaller, and I can open separate issues if you prefer.

- **TLS groups named in code.** `tls.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768' })` and `tls.connect({ ..., ecdhCurve: 'SecP384r1MLKEM1024' })` give no entry on either version. #4927 reads groups from configuration files and library defaults; this is the Node.js option in source. In the lab, six groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `MLKEM512`, `MLKEM768`, `MLKEM1024`), each named in `tls.createServer`, in a constant, in `https.createServer`, in `tls.connect` and in `tls.createSecureContext`: 30 files, 0 entries.
- **A default listed as what runs.** `generateKeyPairSync(process.env.KEM_ALGORITHM || 'ml-kem-1024')` gets the same entry as `generateKeyPairSync('ml-kem-1024')`, the place aside. A static reader cannot know the value a deployment sets, but nothing in the entry says that the name came from a default. In the lab, a file run with the variable set to `ml-kem-512` is listed as ML-KEM-1024.

### Reproduce

It needs OpenSSL 3.5 or later (for ML-DSA), Docker and jq, in an empty folder. No private key is written. On Intel or AMD the tag is `v13.9.0-amd64`, which I did not run.

```sh
mkdir code both
printf "const crypto = require('node:crypto');\n\ncrypto.generateKeyPairSync('ml-dsa-65');\n" > code/keys.js
cp code/keys.js both/
openssl req -x509 -newkey ml-dsa-65 -nodes -keyout /dev/null \
  -subj /CN=ml-dsa-65 -days 30 -out both/ml-dsa-65.crt

for folder in code both; do
  docker run --rm --network none -v "$PWD/$folder:/app:ro" -v "$PWD:/out" \
    ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 \
    --include-crypto --spec-version 1.7 -o "/out/$folder.json" /app > /dev/null
  jq -c '.components[] | select(.cryptoProperties.assetType == "algorithm") | {name, algorithmProperties: .cryptoProperties.algorithmProperties}' "$folder.json"
done
```

What it prints:

```text
{"name":"ml-dsa-65","algorithmProperties":{"algorithmFamily":"ML-DSA"}}
{"name":"ML-DSA-65","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"65","nistQuantumSecurityLevel":3}}
```

The second entry is the one that points to `keys.js` in `both/`.

### Write-up

These come from a lab of 768 Node.js files: one call that makes an ML-KEM key pair, at the three levels, each written 16 ways to reach the function by 16 ways to write the name, every file run before the scan. 13.9.0 records the right level for 150 of the 768, and in a field only when certificates are scanned with the code. The lab and its note are not published yet. I am reporting first, and I will add the link here when the note is out.

### AI use

`ai-copilot`. The files, the reading of the sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan and every run quoted here ran on my machine.
