# Upstream: cdxgen

What the lab of note 020 found in [cdxgen](https://github.com/cdxgen/cdxgen), reduced to the smallest files that show it, and the report written from it, posted on 1 December 2026 as [cdxgen issue 4929](https://github.com/cdxgen/cdxgen/issues/4929).

## What is in the folder

| File | What it is |
| --- | --- |
| `run.sh`, `results.txt` | Makes seven small folders with openssl, scans each alone three ways (13.9.0, the master, 13.9.0 with the plugin not available), and prints what each CBOM lists |
| `fixtures/no-null.crt` | The one file openssl cannot write: a self-signed certificate, valid until November 2036, whose key has no NULL parameters. `openssl verify` accepts it |
| `make-no-null.py` | How that certificate was made, with the lab's `der.py`. The key signs once and is never written |
| `reproduce.sh` | The commands printed in the report. `run.sh` runs them as printed (step 6) |
| `read-cases.py` | Prints what each CBOM lists, case by case |
| `cboms/` | The 21 CBOMs of the run: seven folders, three scans |
| `reply-4929.md` | The reply to the maintainer's comment on the issue, as posted |
| `reply-4929-2.md` | The second reply, which confirms the steps he proposed, as posted |
| `issue-skipped-certificates.md` | The report. Posted as [cdxgen issue 4929](https://github.com/cdxgen/cdxgen/issues/4929); the title and the body as posted |

No private key is in the folder or written by the run: every `openssl req` sends its key to `/dev/null`.

## Run it

```sh
sh run.sh /path/to/cdxgen > results.txt 2>&1
```

The path is a checkout of cdxgen at commit `bf8361d`. It needs Docker, jq, Python 3, OpenSSL 3.2 or later at `/opt/homebrew/bin/openssl`, and the labs of notes 011 and 019 beside the lab of note 020. Every container runs with the network off. A run takes about half a minute.

## Reading the output

Each folder is scanned alone (step 3). The release and the master list the same things.

| Folder | What is in it | 13.9.0 and the master | 13.9.0, plugin not available |
| --- | --- | --- | --- |
| `a-good` | One certificate, exponent 65,537 | listed | listed |
| `b-exponent` | One certificate, exponent 2^64 + 1 | **nothing** | listed |
| `c-no-null` | One certificate, `rsaEncryption` with no NULL parameters | **nothing** | listed |
| `d-chain` | `chain.pem`: a refused certificate, then a good one | the good one | both |
| `e-p7b` | The same two in a PKCS #7 bundle | the good one | **nothing** |
| `f-p12` | The same two in a PKCS #12 truststore | **neither**: a keystore entry marked unreadable | a keystore entry marked unreadable |
| `g-p12-control` | Two good certificates in a PKCS #12 truststore | both | a keystore entry marked unreadable |

- **Every certificate is valid** (step 2): `openssl verify` accepts each as its own issuer.
- **The scan says nothing** (step 4). In debug mode on the two single certificates, the CBOM has no certificate, the plugin's run is `completed`, and none of the 1,130 lines names either file.
- **cdxgen's own reader reads them** (step 5). `classifyCryptoFile` gives a record for every certificate of `a` to `d`. It answers `unknown` for the PKCS #7 bundle and `keystore PKCS12` for the two truststores.
- **The printed reproduction works as printed** (step 6): `good`, the `keystoreReadable` property, then `good` and `refused`.
- **Every CBOM is valid** (step 7), the ones with no component included.

## Where it is in the source

- **The plugin**, `thirdparty/trustinspector` at tag `v4.4.0` of [cdxgen-plugins-bin](https://github.com/cdxgen/cdxgen-plugins-bin), the same on `main` at `188189f`:
  - [`formats.go` L178](https://github.com/cdxgen/cdxgen-plugins-bin/blob/v4.4.0/thirdparty/trustinspector/formats.go#L178) keeps a certificate when `x509.ParseCertificate` returns no error, and has no branch for an error. The same shape is at L98, L105, L413, and L253 through L182.
  - [`keystores.go`](https://github.com/cdxgen/cdxgen-plugins-bin/blob/v4.4.0/thirdparty/trustinspector/keystores.go#L158) L158 reads a JKS store one entry at a time. L354 reads a PKCS #12 truststore with go-pkcs12's `DecodeTrustStore`, which fails for the whole store ([`pkcs12.go` L530](https://github.com/SSLMate/go-pkcs12/blob/v0.7.4/pkcs12.go#L530) at v0.7.4).
- **Go 1.27.4**, [`crypto/x509/parser.go`](https://go.googlesource.com/go/+/refs/tags/go1.27.4/src/crypto/x509/parser.go#317): L317 refuses a key with no NULL parameters, and L329 reads the exponent into an `int`. Read, not run.
- **cdxgen 13.9.0**, [`lib/cli/managedBom.js`](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/cli/managedBom.js#L2879):
  - L2885 lists every file the plugin was given, and L2900 keeps the JavaScript reader away from them.
  - The comment at L2879 says the loop exists so that no file name can hide a file.
  - `runTrustInspectorCertsMode` (L3236) returns what the plugin found, and nothing about what it could not parse.
- **The PKCS #7 bundle without the plugin**: `sniffDerContainer` ([`lib/inventory/certificates.js` L2371](https://github.com/cdxgen/cdxgen/blob/v13.9.0/lib/inventory/certificates.js#L2371)) returns unless the first element after an optional INTEGER is a SEQUENCE (L2385). A PKCS #7 file starts with the OID, so the file is classified `unknown`.

## What the project already says

The report keeps to what the project's documentation does not describe as a choice ([`docs/CBOM_CERTIFICATES.md`](https://github.com/cdxgen/cdxgen/blob/bf8361d7914ce18865317d9f825077b65e5f7d66/docs/CBOM_CERTIFICATES.md), read at `bf8361d`):

- **Plugin or parser, not both.** The table of producers says the plugin parses the files of a source scan, and cdxgen's own parser does otherwise. The report asks about a file the plugin was given and returned nothing for, which the document does not cover.
- **`keystoreReadable=false` is documented**: a keystore that cannot be read has that property and no certificates. The report says so, and asks about the cause: one certificate that Go refuses.
- **The fallback's limits are documented**: it cannot read PKCS #7, JKS or PKCS #12, and they are said to appear with `keystoreReadable=false`. The PKCS #12 files do. The PKCS #7 bundle gets no entry, which is the "Also seen" of the report.
- **A principle the project already follows.** For Kubernetes secrets, the document says a malformed document does not hide the others in a multi-document file ([pull request 4538](https://github.com/cdxgen/cdxgen/pull/4538)). The PKCS #12 case is the same shape.

Left out of the report on purpose:

- **A public key in a file of its own is never decoded.** Note 019 has it, and the report is about certificates.
- **The other ways to write a key that Go refuses** (a modulus with a zero octet too many or with no sign octet, a length with a leading zero, an unused bit). They are in the lab's grid. Two causes are enough to show the gap, and both of the report's exist outside a lab.
- **One fingerprint per way to write a key.** Hashing the key as written is the usual definition of an SPKI fingerprint.
- **JKS.** The lab measures it (the refused certificate goes, the issuer stays), but making one needs `keytool` or the lab's writer, and the chain and the bundle show the same thing.
- **The crash in badkeys.** It is another project's.

## Status

Written and posted on 1 December 2026, at 03:08 UTC: [cdxgen issue 4929](https://github.com/cdxgen/cdxgen/issues/4929), with the text of `issue-skipped-certificates.md`. The body on GitHub and the body of the file are the same, character for character.

- **Tracker.** On that day at 02:30 UTC, and again at 02:58 UTC, ten minutes before it was posted, cdxgen's tracker had no issue on these points. Searched: `trustinspector`, `ParseCertificate`, `keystoreReadable`, `"NULL parameters"`, `certificate skipped silently`, `certificate public exponent`, `pkcs12 truststore`. The 30 latest issues and pull requests of cdxgen-plugins-bin have none either.
- **Versions.** When it was posted, `master` was at `bf8361d`, 13.9.0 was the latest release, and the plugin's latest release was 4.4.0, with `main` at `188189f`.
- **Since.** At 10:24 UTC the issue had no comment, and the maintainer had added it to the project's board. `master` had moved to `2547b2e`, the merge of pull request 4927, on post-quantum TLS key exchange. This folder did not run that commit.
- **Not a security report.** The project's `SECURITY.md` lists what it treats as a security issue, and a gap in the inventory is not on the list. So this goes to the public tracker, as the earlier reports did.
- **Order.** It went out before the notes 019 and 020, which were not published. Its "Write-up" section says so.
- **The maintainer's answer.** At 12:25 UTC Prabhu Subramanian commented on the issue: an agent of his is looking at the reports, and he asked about the harness, the test infrastructure and the ground source of truth, and whether the founder would collaborate on a specification with an implementation plan. `reply-4929.md` is the answer, posted at 16:40 UTC as [a comment on the issue](https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7318007395): it describes the labs, says what care a finding gets before it goes out, says yes, and proposes to start small, with a short specification of the case format first and the cases as fixtures after it, by pull request. It asks where the draft should go and which area comes first.
- **Since.** The same day the maintainer opened two pull requests that cite the issue: [cdxgen 4931](https://github.com/cdxgen/cdxgen/pull/4931), which closes it and is meant for 13.10.0, and [cdxgen-plugins-bin 257](https://github.com/cdxgen/cdxgen-plugins-bin/pull/257). Both credit the report with a `Reported-by` line and carry the label `ai-auto`. By their descriptions, every certificate entry now gives one record: read, read in part with the reasons, or unreadable with a warning that names the file. And a new PKCS12 reader no longer fails a whole store for one certificate. At 21:20 UTC both were open, and the lab had not run them. At 18:30 UTC he answered the reply: wait a day or two, test again, look for the gaps that remain, and then send a suggested plan as a pull request to [cdxgen/.github](https://github.com/cdxgen/.github), whose `plans/` folder holds the template. `reply-4929-2.md` is the answer to that, posted at 22:57 UTC as [a comment on the issue](https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7328559816): the same three steps, in his order. The lab's part comes first: run its 1,024 files again on the two pull requests, and report on the issue what is still missing or wrong.
- **Merged.** On 2 December 2026 Prabhu Subramanian merged both pull requests, cdxgen-plugins-bin 257 at 00:51 UTC and cdxgen 4931 at 00:55 UTC, and closed the issue as completed. No release had them that day: cdxgen was still 13.9.0 and the plugin 4.4.0. This folder did not run them; the rerun of the lab's 1,024 files that the second reply promises is still to do.
- **Form.** It ends with a "Write-up" section and an "AI use" section, level `ai-copilot`, as issues 4896, 4917, 4918 and 4923 did.
- **Number signs.** The text writes PKCS7 and PKCS12: on GitHub, a number sign followed by 12 links to issue 12 of the repository.
