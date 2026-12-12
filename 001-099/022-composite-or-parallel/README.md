# Note 022: composite or parallel? What a CBOM says about two signatures over one document

Lab for the note [Composite or parallel? A CBOM saw 0 of 40 signatures](https://www.appseclab.io/blog/022-composite-or-parallel/).

A long-lived signed document can carry post-quantum protection in two ways:

1. **One composite signature.** A single algorithm, say `id-MLDSA65-ECDSA-P256-SHA512` (OID 1.3.6.1.5.5.7.6.45, RFC 10073), whose one signature value holds an ML-DSA-65 part and an ECDSA P-256 part. In CMS it is one `SignerInfo` (RFC 10082).
2. **Independent parallel signatures.** A classical signature, an ML-DSA signature and maybe an SLH-DSA signature over the same content, each a complete signature of its own: several `SignerInfo`s in one CMS `SignedData` (RFC 5652, with the downgrade protection RFC 5752 adds), or several incremental signatures in one PDF (PAdES, EN 319 142-1).

Which of the two a document uses changes how it fails. Strip one parallel `SignerInfo` from a CMS file and the rest still verify as before. In a PDF the parallel signatures are incremental: each later one covers the earlier ones, so only the last can be removed cleanly. Split a composite and neither half verifies as the composite any more: RFC 10073, section 9.2.3, says the classical half still verifies over the prefixed message M′, with the prefix left as evidence, while the ML-DSA half fails, because it was signed with the composite's label as its context. RFC 10073 claims weak non-separability (RFC 9955, section 1.3.3) for both parts and a limited strong form for the ML-DSA part. And the parallel signatures may still share the things that fail together: the CA that issued every signer's certificate, the digest of the content each one signs, the time-stamp authority.

This lab asks whether a CBOM can tell the two constructions apart, and whether it shows what parallel signatures share.

The question came from a discussion among PKI practitioners, about whether long-lived signed documents should carry composite signatures or independent parallel ones, what those signatures still share, and how a verifier knows which signatures to expect. The grid also varies the algorithm family of the time-stamp authority, to see whether an inventory shows it. This lab takes no side in that discussion; it measures what an inventory shows. ETSI TR 119 330-1 was not in the ETSI deliver folder on 8 December 2026, so this lab cites only published documents.

## What the standards say

All quotes come from the lab-standards skill.

- **RFC 10073** defines the composite ML-DSA algorithms for X.509. `id-MLDSA65-ECDSA-P256-SHA512` is 1.3.6.1.5.5.7.6.45 and `id-MLDSA87-ECDSA-P384-SHA512` is 1.3.6.1.5.5.7.6.49, each with SHA-512 as its pre-hash.
- **RFC 10082, section 3.2:** when signing with a composite algorithm, `SignedData.digestAlgorithms` "SHOULD include the corresponding digest algorithm" of its Table 1. Section 3.3: the context string "is set to the empty string".
- **RFC 5752** (Abstract, p. 1): if a signer attaches more than one `SignerInfo`, "an attacker could perform a downgrade attack by removing the SignerInfo(s) with the 'strong' algorithm(s)". Its `multiple-signatures` signed attribute, `id-aa-multipleSignatures` (section 3, p. 4; 1.2.840.113549.1.9.16.2.51 in the IANA S/MIME attributes registry; the two arcs printed in the RFC, in section 3 and in Appendix A, differ from each other and from the registry), lets each `SignerInfo` point to the others.
- **RFC 9955, section 1.3.3** defines weak non-separability: removing one component signature leaves evidence behind.
- **ETSI TS 119 312 V2.1.1** (2026-06), Annex A, clause A.2 "CAdES and PAdES", note to Table A.1, p. 28: "During the transition to Post-Quantum Cryptography, hybrid schemes may require two independent signatures or a composite signature structure. In such cases, the requirements apply to both components of the hybrid suite." The same TS lists ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) among its signature algorithms.
- **ETSI EN 319 142-1 V1.3.1** (2026-11) is PAdES. Clause 4.1 a), p. 9: "There shall only be a single signer (i.e. one single component of SignerInfo type within signerInfos element) in any PDF Signature." So in PAdES, parallel signatures cannot be several `SignerInfo`s in one CMS: they are separate PDF signatures, each an incremental update. Its clause 6.3, PAdES baseline signatures (p. 25), asks for a signature dictionary whose SubFilter is `ETSI.CAdES.detached` (item l), a ByteRange that covers "the entire document revision being signed" except `Contents` (item k), signing-certificate-v2 in preference to signing-certificate (items e and f), and the M entry, with no CMS signing-time attribute (item g: for a revision that conforms to ISO 32000-1, as these PDF 1.6 files do, the attribute "should not be present"; for ISO 32000-2 it "shall not"). Each later signature is an incremental update, so it covers the earlier signatures too.
- **EN 319 102-1 V1.4.1** (2024-06) is the validation procedure and **TS 119 172-1 V1.1.1** (2015-07) the signature policy, the place where "which signatures to expect" would be written down. They are in lab-standards, not quoted here.

## The grid

`Make.java` (BouncyCastle 1.87) builds, over one document `doc.txt`:

- two CAs: `ca-classic-p384` (ECDSA P-384) and `ca-pq-mldsa87` (ML-DSA-87);
- three time-stamp authorities, one per family: `tsa-p256` (ECDSA, issued by the classical CA), `tsa-mldsa65` (lattice) and `tsa-slhdsa-sha2-128s` (hash-based), both issued by the post-quantum CA. Every token carries the same time (2026-12-02T00:00:00Z);
- eleven end-entity certificates: two composite ones (RFC 10073), both from the post-quantum CA, two each of ECDSA P-256, ML-DSA-65 and SLH-DSA-SHA2-128s, one from each CA, and three more for the RFC 5752 files (ECDSA P-256, ML-DSA-65, SLH-DSA-SHA2-128s, from the post-quantum CA) that share one rfc822Name, so the three are one signer;
- fifteen detached CMS `SignedData` files, fourteen signed and one control, and six PDFs, five signed and one control (below):

| File | Construction | SignerInfos | Shared |
| --- | --- | --- | --- |
| `s1-ecdsa.p7s` | one classical signature (control) | 1 | — |
| `s2-mldsa65.p7s` | one ML-DSA-65 signature (control) | 1 | — |
| `c1-composite-mldsa65-p256.p7s` | composite, RFC 10082 | 1 | — |
| `c2-composite-mldsa87-p384.p7s` | composite, RFC 10082 | 1 | — |
| `c3-composite-ts.p7s` | composite, with an RFC 3161 time-stamp token | 1 | — |
| `p1-ecdsa-mldsa-same-ca.p7s` | parallel ECDSA + ML-DSA-65 | 2 | CA, digest SHA-512 |
| `p2-ecdsa-mldsa-two-cas.p7s` | parallel ECDSA + ML-DSA-65 | 2 | nothing: two CAs, SHA-256 and SHA-512 |
| `p3-three-same-ca-ts.p7s` | parallel ECDSA + ML-DSA-65 + SLH-DSA | 3 | CA, digest SHA-512, TSA and time |
| `p4-three-classic-ca.p7s` | parallel ECDSA + ML-DSA-65 + SLH-DSA | 3 | one classical CA for the three |
| `p5-three-diverse-ts.p7s` | the three of `p3`, each timestamp from another family: ECDSA and ML-DSA stamped by the SLH-DSA TSA, SLH-DSA by the ML-DSA TSA | 3 | CA, digest SHA-512 |
| `m1-three-multiple-signatures.p7s` | one signer, ECDSA + ML-DSA-65 + SLH-DSA, each `SignerInfo` carrying the RFC 5752 `multiple-signatures` attribute that points to the other two | 3 | CA, digest SHA-512 |
| `m2-one-signature-stripped.p7s` | `m1` with the SLH-DSA `SignerInfo` removed after signing; its certificate stays | 2 | CA, digest SHA-512 |
| `m3-mixed-digests.p7s` | as `m1`, with SHA-256, SHA-512 and SHA-256 digests | 3 | CA |
| `m4-one-hash-corrupted.p7s` | as `m1`, with one hash byte flipped in one value of the ECDSA `SignerInfo` before it is signed | 3 | CA, digest SHA-512 |
| `x1-certs-only.p7s` | control: the three certificates of `p3`, no signature | 0 | — |

`truth.json` and `truth.tsv` are the ground truth, written by `Make.java` as it signs. No lab number goes into the generated files. `p4` is the shared-dependency case: three algorithms, two of them post-quantum, all resting on one ECDSA P-384 CA.

The same contract as a one-page PDF 1.6 (Apache PDFBox 3.0.8), signed to the clause 6.3 items above (not run through a PAdES validator): each signature is a CMS `SignedData` in its own signature dictionary, with SubFilter `ETSI.CAdES.detached`, signing-certificate-v2 and no signing-time, the time in the dictionary's M entry. BouncyCastle also adds the CMS algorithm-protection attribute. The parallel cases are incremental updates: the second signature covers the first, and the third covers both.

| File | Construction | Signatures | Shared |
| --- | --- | --- | --- |
| `pdf-x2-unsigned.pdf` | control: the PDF, no signature | 0 | — |
| `pdf-s1-ecdsa.pdf` | one classical signature | 1 | — |
| `pdf-c1-composite-mldsa65-p256.pdf` | one composite signature, RFC 10082 | 1 | — |
| `pdf-p3-three-incremental-ts.pdf` | ECDSA, then ML-DSA-65, then SLH-DSA, incremental | 3 | CA, digest SHA-512, TSA and time |
| `pdf-p4-three-incremental-classic-ca.pdf` | the same three, incremental | 3 | one classical CA for the three |
| `pdf-p5-three-incremental-diverse-ts.pdf` | the same three, incremental, timestamps as in `p5` | 3 | CA, digest SHA-512 |

BouncyCastle has no generator for the RFC 5752 attribute, so `Make.java` builds it as section 4.4.1 describes: every `SignerInfo` gets one value per other `SignerInfo` of the signer, here all of them (its digest and signature algorithms, and the hash of its signed attributes), first with every hash a zero-length octet string; the signed attributes of that first pass are hashed, and a second pass signs again with the hashes filled in. The signing time is fixed so both passes give the same attributes. `m2` is the downgrade RFC 5752 is about: a `SignerInfo` taken out after signing. RFC 5752 speaks of one signer's signatures and leaves the matching of identities to the application (section 5.2), so the three certificates of the `m` files share one rfc822Name.

## The oracle

`Oracle.java` parses every file again and rebuilds, for each `SignerInfo`, its signer, signature-algorithm OID, digest OID, issuing CA and time-stamp authority. A `SignerInfo` only gets a CA when its certificate verifies under that CA, and a TSA and time only when the token verifies under the TSA and its imprint is the SHA-512 of that `SignerInfo`'s signature; the time is the token's `genTime`. For a PDF it does this for every signature dictionary, over the bytes its ByteRange names, and also checks the clause 6.3 items: SubFilter `ETSI.CAdES.detached`, an M entry, a ByteRange that leaves out exactly the `Contents` string, signing-certificate-v2 with the SHA-256 of the signer's certificate, no signing-time, and that the last signature covers the whole file but its `Contents`. Each file must then match `truth.tsv` row for row, the number of `SignerInfo`s included. For a `SignerInfo` with the `multiple-signatures` attribute it also counts the values, the other `SignerInfo`s present, and the values whose hash matches one of them, recomputed from that `SignerInfo`'s signed attributes with the hashes emptied (section 4.6). A value only matches when its algID is its own `SignerInfo`'s digest and its bodyHashAlg and signAlg are the other's. `m1` and `m3` give 2 values, 2 others and 2 matches for each `SignerInfo`. `m2` gives 2 values for 1 other, so by section 4.6 its two remaining signatures are not to be considered present. In `m4` the corrupted value matches nothing: 2 values, 2 others, 1 match. Result: **40 SignerInfos in 21 files, 0 files differ.** It also fails when a signed file is missing or a `.p7s` on disk is not in `truth.tsv`. `run.sh` then puts nine deliberate errors into a copy of `truth.tsv` (a wrong digest, a wrong CA, a missing time stamp, a missing `SignerInfo`, a missing PDF signature, a token from the wrong TSA, `m2` claimed complete, `m1` claimed without the attribute, `m4` claimed sound); each one makes one file differ, and the run stops if one is not caught.

A second, independent check with OpenSSL 4.1.1 (`openssl cms -verify`): the eleven classical, ML-DSA and SLH-DSA files verify. `m2` and `m4` are among them: `openssl cms -verify` accepts the file with a stripped signature and the one with a corrupted hash, so it does not enforce the `multiple-signatures` attribute. The three composite files fail at the certificate, because OpenSSL 4.1.1 does not know the composite public key. That is OpenSSL's coverage, not a fault in the files: BouncyCastle verifies them. The control `x1` fails with "no signers", as it should. For the PDFs, `pdf-extract.py` finds each ByteRange and `Contents` in the raw file, without PDFBox, and OpenSSL verifies each of the eleven signatures over its own bytes: the ten classical, ML-DSA and SLH-DSA ones verify, the composite one fails at the certificate for the same reason. In `pdf-p3`, `pdf-p4` and `pdf-p5` the three signatures cover about 2,000, 183,000 and 365,000 bytes, and only the third covers the whole file but its `Contents`.

## What we found

`results.txt` has the full output of `read-cboms.py`. In short:

**No CBOM records anything from any of the six PDFs.** None of the three CBOMs names a `.pdf` file: none of the three tools scans PDFs, so this is a question of scope, not a misreading. A PDF with one composite signature, one with three incremental signatures and one with no signature at all are equally absent. Everything below is about the CMS files.

**cdxgen (13.9.0 and the master of 4 December 2026) reads none of the fifteen `.p7s` files.** Zero assets carry a `.p7s` as their location. It reads only the loose certificates in `certs/`. This is its documented scope, not a parsing failure. The file search in `lib/cli/managedBom.js` (line 2912 at cdb9f7ae7) takes certificate, key and keystore files by extension (`.p7b` and `.p7c` among them, `.p7s` and `.pdf` not) and a few fixed names. `docs/CBOM_CERTIFICATES.md` describes the source scan as covering "certificate, key and keystore files". And `readPkcs7Entries` in `lib/inventory/certificateEntries.js` takes only the `certificates` set of a `SignedData`. Reading that code (not tested here), a `.p7b` copy of a signed file would give the certificates the file carries and still no `SignerInfo`. So, for cdxgen, a document with one signature, with a composite signature, with three parallel signatures and with no signature at all look the same: absent.

**CBOMkit-theia opens all fifteen `.p7s` files, but it lists the certificates inside them, not the signatures.** For every `.p7s` it lists each signer's certificate (29 of 29); in `m2` it also lists the certificate of the stripped signer, which stays in the file. With each certificate it gives the certificate's public-key algorithm and the CA's signature algorithm. It does not read the `SignerInfo`s:

- the signature algorithm of a `SignerInfo` is missing whenever it differs from the key's OID: `SHA512withECDSA` (1.2.840.10045.4.3.4) and `SHA256withECDSA` never appear; ML-DSA, SLH-DSA and the composites appear only because their signature OID is also their key OID;
- the digest of the content (`SignerInfo.digestAlgorithm`) appears for 0 of 29;
- the time-stamp tokens appear for 0 of 7 (the tokens carry no TSA certificate: the lab's time-stamp request did not set `certReq`); the token's own signature and digest algorithms are not listed either.

**Composite or parallel, from the CBOM:**

- *Composite* shows up as one OID, 1.3.6.1.5.5.7.6.45 or .49. The cdxgen master writes an algorithm named `MLDSA65-ECDSA-P256-SHA512`, primitive `signature`. cdxgen 13.9.0 writes no algorithm for it at all, only the certificate's public key, named with the bare OID. theia writes an algorithm named with the bare OID and no primitive. **None of the three lists the two parts** (ML-DSA-65 and ECDSA P-256) of a composite, so a query for "where is ECDSA P-256 used?" misses every composite signature.
- *Parallel* shows up, in theia only, as several certificates under one file location. **The control `x1-certs-only.p7s`, which holds the three certificates of `p3` and no signature at all, gets the same shape in theia's CBOM as `p3`, which holds three signatures**: the same 12 assets, one for one. Nothing in any of the three CBOMs says that certificates in a file are signatures over the same content, how many signatures a verifier should expect, or that losing one leaves the others valid. **Where the file itself says how many to expect, the CBOM still does not.** In theia, `m1` (three signatures bound by the RFC 5752 attribute), `m2` (one of them stripped) and `m4` (one hash corrupted) get the same 12 assets. The attribute's OID (1.2.840.113549.1.9.16.2.51) appears in none of the three CBOMs.
- *Links:* cdxgen links each loose certificate to its issuing CA (11 `dependencies` edges) and, through `relatedCryptographicAssets` under `certificateProperties`, to its public key and its CA's signature algorithm (13 + 13 entries). theia's `dependencies` only join algorithms to algorithms (20 edges, for example ECDSA-SHA384 to ECDSA and SHA384) and it has no `relatedCryptographicAssets`. None of these links joins two signatures.

**What parallel signatures share:**

- *CA:* for the signed files (theia), visible only by comparing `issuerName` strings across certificates. `p4` (three algorithms, one ECDSA P-384 CA) has the same shape as `p3` (the same three, one ML-DSA-87 CA): only the issuer name and the CA's algorithm, listed under each certificate, tell them apart. cdxgen does link a certificate to its CA, but only for the loose `.crt` files, not for anything inside a signed file. No CBOM says "these three signatures rest on one classical key".
- *Digest:* not visible (0 of 40 signatures, CMS and PDF, in every CBOM).
- *Time-stamp authority and time:* not visible (0 of 13 tokens). **So the CBOM cannot tell whether the time evidence is diverse.** In theia, `p3`, whose three tokens all come from the ECDSA TSA, and `p5`, whose tokens come from the SLH-DSA and ML-DSA TSAs, get the same 12 assets, one for one. The three TSA certificates are listed only where they sit as loose files in `certs/`, and nothing links them to the signatures they stamp. Both post-quantum TSAs are issued by the one ML-DSA-87 CA, so the tokens of `p5` come from two families but still rest on one lattice CA.

So the answer, for the CBOMs these three tools write today, is: **a signed PDF, the PAdES case of the discussion, is not in the CBOM at all. For CMS files, composite is told from not-composite only by recognizing the composite OID; parallel signatures are not told from the same certificates carried with no signature (the control), nor a complete set bound by RFC 5752 from one with a signature stripped, and the digest and the time stamp they share are not shown, nor whether the time stamps come from one algorithm family or several. Inside a signed file the shared CA is there only as text to compare.**

## Not tested

- Sonar, CodeQL and the other code scanners of note 013.

## Run it

```sh
sh run.sh /path/to/cdxgen-checkout-at-cdb9f7ae7 > results.txt 2>&1
```

Needs Java 17+ and, from Maven Central in `~/.m2`, the three BouncyCastle 1.87 jars (`bcprov`, `bcpkix`, `bcutil`), Apache PDFBox 3.0.8 (`pdfbox`, `pdfbox-io`, `fontbox`) and commons-logging 1.2; also OpenSSL 3.5+ and Docker. The scanners run with the network off. Keys are drawn fresh each run and never written; only certificates and signed files are.

## What is in the folder

- `Make.java`: the grid (CMS files and PDFs), `truth.json` and `truth.tsv`
- `Oracle.java`: rebuilds every SignerInfo, CA and time stamp and compares them with `truth.tsv`; `run.sh` also checks it catches nine planted errors
- `read-cboms.py`: compares each CBOM with `truth.json`
- `seen-csv.py`: writes `seen.csv`, one row per signature and whether each CBOM saw it (its digest, its time stamp, or a signature algorithm only the SignerInfo carries); added on 11 December 2026 from the same three CBOMs, 0 of 40 in each
- `pdf-extract.py`: pulls each signature and its signed bytes out of a PDF for the OpenSSL check
- `run.sh`: runs all of it; `results.txt` is the output of 8 December 2026
- `files/`: the certificates, signed files and PDFs; `cboms/`: the three CBOMs

## Credits

- The question: a discussion among PKI practitioners.
- BouncyCastle (Legion of the Bouncy Castle, Bouncy Castle licence) for composite ML-DSA, ML-DSA, SLH-DSA, CMS and RFC 3161.
- Apache PDFBox (Apache Software Foundation, Apache-2.0) for the PDFs and their incremental signatures.
- cdxgen (OWASP, Apache-2.0) and CBOMkit-theia (PQCA, Apache-2.0).
- The standards: RFC 10073, RFC 10082, RFC 5752, RFC 9955, ETSI TS 119 312, EN 319 142-1, EN 319 102-1, TS 119 172-1.

## AI use

The grid, the oracle, the reader and this text were written with Claude (Anthropic), from the standards' text and the measured output. Every number here comes from `results.txt`.
