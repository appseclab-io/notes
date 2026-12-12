# Lab 023: does the CBOM show which chains Chrome plans to stop trusting on 15 March 2027?

On 3 December 2026 the Chrome Security Team announced that "As of March 15, 2027, Chrome intends to stop trusting Certification Authority (CA) keys using ECDSA P-256 (secp256r1)" ([Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/), wording of 3 December). An update of 11 December extends that sentence with "in certificate chains that lead to a root included in the Chrome Root Store" (see "Locally installed roots"). A site whose certificate chains through such a CA to a Chrome Root Store root gets a full-page interstitial. The question reached the PKI Consortium PQC list as "why does Chrome refuse a P-256 CA and accept RSA-3072?"; Tomas Gustavsson answered that CNSA 1.0 asks for P-384 or RSA of at least 3072 bits. That is a policy line, not a technical break of P-256. And the announced rule is narrower than CNSA 1.0: only P-256 CA keys under Chrome Root Store roots are distrusted, so a chain through an RSA-2048 CA, outside CNSA 1.0, stays trusted and counts as "ok" here. The list thread is quoted from the message as received; it has no public link in this lab.

This lab asks: **can a team find, in a CBOM from an open tool, the chains that will break, before the date?** That needs the CBOM to record the key of each *CA* (intermediate and root), not only the leaf's, and to tie each certificate to its issuer.

## What the announcement says, and what it does not

From the lab-standards skill (source `chrome-p256-ca-distrust`, the post as retrieved on 04/12/2026; the update of 11/12 is source `chrome-p256-ca-distrust-update-2026-12-11`):

- **Which keys:** CA keys using ECDSA P-256. Operators should check "if any certificate in their chain has an ECDSA P-256 CA key": intermediates and roots alike.
- **The leaf:** a P-256 server key is not distrusted. The post "strongly encourage[s]" operators to migrate it.
- **The replacement:** a CA "that does not use an ECDSA P-256 key, ideally one that is CNSA 1.0 compliant". *Ideally* is a preference, not a rule.
- **Status:** an announced intent. On 04/12/2026 the Chrome Root Program Policy was still 1.8, with no algorithm rule.
- **Not said, on 3 December:** the post spoke of staying "trusted by default in Chrome" but did not say whether locally installed roots (enterprise, lab) were covered. The CCADB notice of 04/12 (source `chrome-p256-ccadb-2026-12`) limited the block to chains "that chain to a root in the Chrome Root Store", for Chrome 164 and later, and the post's update of 11/12 says locally trusted private PKIs are not blocked (see "Locally installed roots"). **Still not said** in any of these texts: what Chrome does when a cross-signed CA offers one path with a P-256 key and one without. The oracle reports such a case as **depends**; the browser was not tested on it.
- **CNSA 1.0** for ECDSA and RSA: "ECDSA and ECDH are used with the NIST P-384 curve" and "RSA and DH are used with a 3072-bit or 4096-bit modulus" ([RFC 9151](https://www.rfc-editor.org/rfc/rfc9151), section 3, the CNSA profile for TLS by D. Cooley of the NSA; Informational). The same paragraph asks for SHA-384, so the grid's RSA-3072 CAs, which sign with SHA-256, meet CNSA 1.0 by key size only.

## The grid

`make-chains.py` writes 94 cases, 282 certificates, with keys made for the run:

| Kind | Cases |
| --- | --- |
| Two levels (leaf ← root) | 16: leaf × root over P-256, P-384, RSA-2048, RSA-3072 |
| Three levels (leaf ← intermediate ← root) | 64: every combination |
| Four levels | 8: a P-256 key in each CA position, and controls |
| Cross-signed | 4: one intermediate key issued by two roots (P-256 and RSA-3072, and other pairs) |
| Hash | 2: a P-384 CA that signs with SHA-256, a P-256 CA that signs with SHA-384 |

Each case is written four ways: one PEM per certificate (`.crt`), one DER per certificate (`.cer`), a bundle (`fullchain.pem` with leaf and intermediates as a server sends it, `ca.pem` with the CAs), and a PKCS#12 keystore with the leaf key and the chain (password `changeit`, a test value). And twice: **named** (directories and CNs say the algorithm) and **neutral** (random names and CNs), because in lab 026 the file names changed the result.

## The oracle

`oracle.py` reads the DER bytes with a reader written here, no crypto library: key algorithm and curve or modulus size, issuer and subject bytes, SKI, AKI, basicConstraints. It links a certificate to an issuer only if the issuer's subject equals its issuer, the key identifiers agree when the certificate has an AKI, and **the signature verifies**, checked by the oracle itself (RSA PKCS#1 v1.5; ECDSA with its own P-256/P-384 arithmetic). A chain breaks when any CA key on it is P-256; a case breaks when every path breaks.

Result: 39 cases break, 53 do not, 2 depend on the path (the cross-signed intermediate with a P-256 root on one side). `check-oracle.py` confirms each verdict against the generator's intent and each path with `openssl verify -x509_strict` (OpenSSL 4.1.1), and each CA key against `openssl x509 -text`: no differences.

When the root is not in the repository, the oracle still names the size class of its key from the bytes of the certificate it signed: an RSA signature is as long as the modulus, and ECDSA r and s are below the group order, so r or s above 256 bits rules out P-256 (`issuer_key_from_signature`; a P-384 signature with both below 2^256 has probability about 2^-256). Right in 68 of 68 no-root cases. The oracle stops without a verdict ("no-path") when a certificate with the issuer's name is present but does not verify; it reads the signature only when no such certificate is there. Assumptions: the missing certificate is the issuer of the last one present, and the issuer is P-256, P-384 or RSA (a brainpoolP256r1 or secp256k1 issuer would read as P-256; RSA-PSS and EdDSA are not handled). Four of the no-root chains have a P-384 root that signs with SHA-256, where guessing the curve from the algorithm name fails.

`check-oracle.py` also runs negative tests: for 40 leaves, a wrong issuer with the same key type and a TBS with one bit flipped. `verify` refuses 80 of 80. In the `samename` and `rollover` sets the oracle gets all the set's certificates at once, both same-named roots included. Against the generator, it finds the same path and verdict in every stress case: noroot 68/68 (where the oracle infers the missing root from the signature), rollover 6/6 and samename 12/12 (where it must pick the issuer among same-named roots), noaki 64/64, container 8/8.

## The tools

cdxgen 13.9.0 (image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`), the cdxgen master of 10 December 2026 (commit `0f63d0f82`, run with the 13.9.0 image's Node and the checkout's own `node_modules`; it reports itself as 13.10.0), and CBOMkit-theia (image `a8ff14d`, pinned by digest; the CBOM calls itself version "edge"). All with the network off. `read-results.py` asks of each certificate: is it in the CBOM, where is its key's curve or size (a schema field, only a component name, only an EC key size, only inside embedded key bytes), and how is it tied to its issuer (an explicit link — a `dependencies` entry or `issuerSpkiSha256` — or only equal issuer and subject names). Then it decides each case from the CBOM alone, as a team would, and compares with the oracle.

## What we found

**The grid (both namings give the same numbers; file names changed nothing here):**

| | cdxgen 13.9.0 | cdxgen master | CBOMkit-theia |
| --- | --- | --- | --- |
| Certificates found, PEM / DER / bundle | 282 / 282 / 282 | 282 / 282 / 282 | 282 / 282 / 282 |
| Certificates found in a PKCS#12, with or without password | 0 (file listed, `keystoreReadable: false`) | 0 (same) | 0 (a `pkcs12-file` component) |
| CA curve P-256 vs P-384 | the key's component name (`ECDSA-P256`) and its `size` (256 or 384, which gives the size, not the curve); the algorithm is plain `ECDSA` | schema field `ellipticCurve: nist/P-256`, plus `cdx:crypto:cnsa:status` | only inside the base64 SPKI (`value`): the key is named `ECDSA`, no size |
| CA RSA size | `size` | `parameterSetIdentifier` and `size` | `size` |
| Issuer link | `dependencies` to the issuer certificate, and `cdx:crypto:issuerSpkiSha256` | the same | none; `issuerName` is the CN only |
| Verdict from the CBOM alone | 94/94 right | 94/94 right | 94/94 only by decoding the SPKI and matching CNs (unique in this grid); 25/94 from fields (the all-RSA chains) |

Both cdxgen builds tie each certificate to its issuer, including both issuers of a cross-signed intermediate, so the "depends" cases come out right.

**The stress test (neutral names only):**

- **No root in the repository** (68 chains as a server's `fullchain.pem`, four with a P-384 root signing with SHA-256). A server bundle carries no root: the root lives in the browser's store. No CBOM records the root's curve. cdxgen records the top intermediate's `authorityKeyId` (matchable against a trust store), `certRole: intermediate` and `selfSigned: false`; theia only `issuerName`. From the cdxgen CBOM, 17 chains can be decided (a P-256 intermediate) and 51 cannot, 12 of which break; from theia's fields, 0 (17 by decoding keys). A reader who ignores `selfSigned` and takes the top of the file for the root calls those 12 "ok". The oracle decides all 68 from the signature. Reading "ECDSA-SHA256 ⇒ P-256 issuer" off the signature algorithm is not safe either: the four P-384 roots that sign with SHA-256 show it.
- **Rollover: two CAs with the same name and different keys.** cdxgen's links (`dependencies`, AKI) pick the right one (6/6). Matching by name alone, which is all theia offers, gives two candidate issuers for every leaf and decides none of the 6 ("depends").
- **No SKI/AKI.** cdxgen still links all 64 chains; theia unchanged.
- **Same name, no SKI/AKI** (6 pairs of roots, a leaf from each, 12 cases): three pairs of different key types and three of the same type and curve (two P-384, two P-256, two RSA-3072), where only verifying the signature tells the roots apart. Both cdxgen builds link every leaf to its true root, 12 of 12, the same-type pairs included, so they verify the signature. Theia has no link: from its fields it decides 2 of 12 (the RSA pair), 8 with decoded keys, where both roots fall on the same side of the rule.
- **Other containers** (8 chains each): cdxgen reads `.p7b` and JKS truststores and DER bytes saved as `.pem`; it skips PEM saved as `.txt`, a file without extension, a PKCS#12 without a password, and PEM inside Java source. Theia reads `.p7b`, `.pem`, `.txt` and the file without extension; it skips JKS, the unencrypted PKCS#12 and the Java source.

## Locally installed roots

On the PKI Consortium PQC list (11/12/2026) Tomas Gustavsson asked whether the change reaches private PKI. The same day the post was updated (source `chrome-p256-ca-distrust-update-2026-12-11`; the note is dated 12/11/2026 and the page's `dateModified` is 2026-12-11T16:43Z): the change "affects only certificates that chain to a root included in the Chrome Root Store", and "Chrome will not block P-256 root or intermediate CAs in locally trusted private PKIs as a part of this change" ([Keeping HTTPS Connections Safe in Chrome](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). That is Chrome's official statement. It agrees with the code of the flag and with what the test in Chrome Canary 161 measured, below. The Edge post, read on 11/12/2026, says nothing equivalent; the Trusted Root Program announcements it links were not read.

The other written sources (in lab-standards, facts in `p256-ca-distrust-2026`):

- **Chrome, CCADB notice (04/12):** blocks TLS server certificates "that chain to a root in the Chrome Root Store if any CA certificate in the chain has an ECDSA P-256 (secp256r1) key", from 00:00:00 UTC on 15 March 2027, in "version 164 and higher".
- **Chrome Root Program Policy 1.8, introduction:** for an "enterprise", "private" or "locally trusted" CA, "the Chrome Root Program Policy does not apply to or impact your CA's PKI use cases". The P-256 rule is not in the policy text yet.
- **Edge (04/12):** "The Microsoft Trusted Root Program defines the root store that Edge uses"; the post names neither private nor locally installed roots. It also covers WebView2.
- **Firefox (dev-security-policy, 10/12):** "publicly trusted certificate chains".

**The code.** Two Chromium commits by Matt Mueller, reviewed by Lily Chen:

- `6d05418f` (main position 1762153, 03/12/2026), a reland of `58b23819`, adds the feature `RejectNonLeafEcdsaP256ForKnownRoots`, disabled by default; its message says it "applies to certificates issued by publicly trusted roots".
- `fe67a4f3` (main position 1770138, 11/12/2026, 18:29 UTC), "make RejectNonLeafEcdsaP256ForKnownRoots default-enabled and date-gated": the feature is now enabled by default, with the parameter `kRejectNonLeafEcdsaP256ForKnownRootsCutoffTime` = 1805068800 (2027-03-15 00:00:00 UTC), and the check runs only from that time on.

In `net/cert/cert_verify_proc_builtin.cc` the check runs only when `is_issued_by_known_root` is true. On the platforms that use the Chrome Root Store, macOS among them, `IsKnownRoot` in `net/cert/internal/system_trust_store.cc` is `trust_store_chrome_->Contains(trust_anchor)`, commented "a standard one (as opposed to a user-installed root)"; Fuchsia has its own, and test roots (`TestRootCerts`) also count as known. The loop starts at the first certificate above the leaf, so roots are checked too; each one with a P-256 key gets `kUnacceptablePublicKey`, which the browser reports as `ERR_CERT_WEAK_KEY`.

**The test** (`browser-test.sh`, `read-netlog.py`, result in `browser-results.txt`): Chrome Canary 161.0.8213.0 (main position 1768358, per chromiumdash: after the flag was added, before it was date-gated) on macOS, headless, a fresh profile per visit, the flag off and on, the verification result read per host from the net-log. Three public sites, whose chains `browser-test.sh chains` read with OpenSSL the same day into `browser-chains.txt` (the net-log result does not name the certificate that failed), and a local server whose root, intermediate and leaf are all P-256, with the root installed as trusted in the login keychain for the run and removed after.

| Chain | Flag off | Flag on |
|---|---|---|
| www.google.com: WE2 (P-256) under GTS Root R4 (P-384) | OK | `ERR_CERT_WEAK_KEY` |
| github.com: Sectigo Public Server Authentication CA DV E36 (P-256) under Root E46 (P-384) | OK | `ERR_CERT_WEAK_KEY` |
| www.wikipedia.org: YE1, Root YE, ISRG Root X2 (all P-384) | OK | OK |
| 127.0.0.1: P-256 root installed locally, P-256 intermediate | OK, `known_root=False` | OK, `known_root=False` |

**What this does not show:**

- what Chrome 164 will ship on 15 March 2027 (the code can change); a build from position 1770138 on does not reproduce this test before that date, since the flag is then on and date-gated;
- that the `ERR_CERT_WEAK_KEY` came from the P-256 intermediate: the chains were read apart, and the error code is the one the code sets for that case;
- a P-256 root in the Chrome Root Store (both public chains have a P-256 intermediate under a P-384 root);
- a root trusted in the admin domain, installed by an MDM profile or by enterprise policy, a root of the macOS system store outside the Chrome Root Store, and Chrome on other platforms: only one root, in the login keychain, was tested;
- the full-page interstitial (headless, error codes only), and Edge, whose root store and code are its own;
- more than one run per case: two sites with a P-256 CA, one without and one local root are a check of the rule, not a survey.

## Reading it

A CBOM from the cdxgen master already holds what a team needs when the chain is in the repository: the CA curve in a schema field and an explicit tie to the issuer. 13.9.0 holds the same facts, but the curve only in a name. Theia records the certificates but not the curve as a field and not the tie. What no CBOM can show is the key of a root that is not in the repository, which is how a server bundle ends; the signature of the last certificate would say its size class. Master's `cdx:crypto:cnsa:status` is not Chrome's rule: it also marks RSA-2048 keys and SHA-256 signatures `outside-cnsa`. Filter on the `ellipticCurve` of CA keys. Master stops linking issuers above 5,000 certificates (`ISSUER_LINK_LIMIT`); the largest scan here has 282.

## Files

`make-chains.py`, `make-stress.py` (inputs), `oracle.py`, `check-oracle.py` (oracle and its check), `run-tools.sh`, `read-results.py`, `read-stress.py`, `run.sh`, `results.txt`; `browser-test.sh`, `read-netlog.py`, `browser-results.txt`, `browser-chains.txt` (the Chrome flag test). `repos/`, `cboms/` and `work/` are generated.

## Credits

The question: the PKI Consortium PQC list; the CNSA 1.0 answer: Tomas Gustavsson. The announcement: the Chrome Security Team. The private-PKI question: Tomas Gustavsson; the link to Chrome's statement on the list: Mike Ounsworth. The flag: Matt Mueller and Lily Chen (Chromium). cdxgen: Prabhu Subramanian and the AppThreat team. CBOMkit-theia: the PQCA CBOMkit project. The EC arithmetic of the oracle is written from SP 800-186.
