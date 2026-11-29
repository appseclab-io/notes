# Upstream: CBOMkit

What the lab of note 016 found that is CBOMkit's own, reduced to the smallest files that show it, and the two reports written from it for [cbomkit/cbomkit](https://github.com/cbomkit/cbomkit).

The rest of what the lab measured starts in the generator: an entry labelled `kdf` or `signature` where the algorithm is something else. That is [cdxgen issue 4917](https://github.com/cdxgen/cdxgen/issues/4917), and CBOMkit judges such an entry by the label it was given.

## What is in the folder

| File | What it is |
| --- | --- |
| `inputs/` | Eight CBOMs of one or two components, written by hand in CycloneDX 1.6 |
| `run.sh`, `results.txt` | The eight files given to the backend's own check, to the sample policy alone, to the backend with the sample policy, and to the frontend's local check; and our run |
| `issue-1-component-without-crypto-properties.md` | The first report: the backend's own check answers HTTP 500 for a CBOM that has a component without `cryptoProperties`. Posted as [CBOMkit issue 387](https://github.com/cbomkit/cbomkit/issues/387); the title and the body as posted |
| `issue-2-no-primitive-no-finding.md` | The second report: the sample policy gives no finding to an algorithm with no `primitive`, where the backend's own check says Unknown. Posted as [CBOMkit issue 388](https://github.com/cbomkit/cbomkit/issues/388); the title and the body as posted |

## Run it

It needs Docker, `jq`, `git`, Node.js 22 or newer and a clone of CBOMkit, with the three images of the lab. The policy runs with the network off; the backend, its database and its policy server run on a Docker network with no route out and no published port.

```bash
sh run.sh /tmp/cbomkit > results.txt 2>&1
```

## Reading the output

**A component without `cryptoProperties`.** The backend's own check of release 2.3.0 answers HTTP 500 to three of the eight files: one `library`, an RSA algorithm with a `library` beside it, and a `cryptographic-asset` with no `cryptoProperties`. The log has a `NullPointerException` at `BasicQuantumSafeComplianceService.java:168` for each. The backend answers the next request. The other two checks read the same three files: with the sample policy on a policy server the backend answers HTTP 200, and the frontend's local check gives no finding to the `library` and Unknown to the bare asset.

**An algorithm with no `primitive`.** Three files: RSA with no `primitive`, RSA with no `algorithmProperties`, and AES-256-GCM with no `primitive`.

| Check | What each of the three gets | `globalComplianceStatus` |
| --- | --- | --- |
| Sample policy alone, release 2.3.0 and `main` | No finding | |
| Backend with the sample policy of release 2.3.0 | No finding | `true` |
| Backend's own check | Unknown | `false` |
| Frontend's local check | Unknown | `false` |

Step 3 of `results.txt` shows why the policy is silent: its rule for everything that is not asymmetric applies, and the finding it builds takes the value of `primitive`, which is not there.

The two controls come out the same in all four: RSA with `pke` is quantum-vulnerable, and AES-256-GCM with `ae` is not applicable.

## What the project already says

- The README says the sample policy "replicates the behavior of the internal compliance service", that a component matching no rule gets no finding and is shown as unknown, and that a CBOM with no finding is taken as quantum-safe.
- [Issue 342](https://github.com/cbomkit/cbomkit/issues/342), open, asks that an empty list of findings not read as quantum-safe. Pull request 375, open since September 2026, changes that for the whole CBOM. It also adds a filter on `getCryptoProperties() != null` to the backend's own check, which would stop the HTTP 500, and adds `is_algorithm(component)` to the policy's rule for the rest. With the policy of that pull request, an algorithm with no `primitive` still gets no finding (run by hand on 29 November 2026, not in `results.txt`).
- [Issue 380](https://github.com/cbomkit/cbomkit/issues/380), open, is the other known difference between the policy and the backend's own check: post-quantum names and OIDs.
- [Issue 260](https://github.com/cbomkit/cbomkit/issues/260), closed in August 2025, was the same request failing on a null list of components.

The reports are written with that in mind. The first names a failure no issue names. The second is one step before issue 342: a component the policy could mark and does not.

## Status

Both reports were written and posted on 29 November 2026.

- The first is [CBOMkit issue 387](https://github.com/cbomkit/cbomkit/issues/387), with the text of `issue-1-component-without-crypto-properties.md`.
- The second is [CBOMkit issue 388](https://github.com/cbomkit/cbomkit/issues/388), with the text of `issue-2-no-primitive-no-finding.md`.

- The repository has no issue template and no rule on the use of AI. Both texts end with an "AI use" section, as the report to the same organization did ([sonar-cryptography issue 576](https://github.com/cbomkit/sonar-cryptography/issues/576)).
- Neither is a security report: the first is an unhandled error that leaves the backend running and shows no detail, as issue 260 was; the second is the behaviour issue 342 discusses in public.
- Before they were posted, the tracker had no issue on either point, and `main` was at b1bef14, where the files of the backend's own check are the same as at tag 2.3.0. A build of `main` was not run.
- Both end with a link to this lab and one to note 016, published on 29 November 2026.
