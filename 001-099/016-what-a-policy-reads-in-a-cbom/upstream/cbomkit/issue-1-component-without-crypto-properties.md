<!--
Not posted. Draft of 29 Nov 2026, for https://github.com/cbomkit/cbomkit/issues (the repository has no issue
template).
Every answer quoted below is in results.txt of this folder (run of 29 Nov 2026, UTC, on CBOMkit 2.3.0).
The sources were read at tag 2.3.0 (feace38) and compared with main at b1bef14 on 29 Nov 2026 (UTC): between the
two, no file under src/main/java/com/ibm/infrastructure/compliance differs. A build of main was not run.
On 29 Nov 2026 the tracker had no issue on this (the 386 issues and pull requests read, and searches for
NullPointerException, getAlgorithmProperties, cryptoProperties, "library component", "compliance 500"). Neighbours:
issue 260 (closed), the same request failing on a null list of components; pull request 375 (open), which adds a
null filter on these lines as part of a larger change.
The body ends with a link to the lab and one to note 016. Both answer 404 until the note is published: post after
the note is out, or post without the last two sentences of "Reproduce" and add them by an edit.
Title and body below the line.
-->

**Title:** Compliance check answers HTTP 500 for a CBOM that has a component without `cryptoProperties`

---

### Versions

CBOMkit 2.3.0, image `ghcr.io/cbomkit/cbomkit:2.3.0`, with the settings of the `prod` profile of `docker-compose.yaml` and no policy server, so the backend logs `Using internal basic compliance service`. 2.3.0 is the latest release. On `main` at b1bef14 the files of the internal compliance service are the same as at the tag; I did not run a build of `main`.

### What happens

`POST /api/v1/compliance/check?policyIdentifier=quantum_safe` answers HTTP 500 when the CBOM has a component with no `cryptoProperties`. One `library` component is enough:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:npm/jsonwebtoken@9.0.3",
      "name": "jsonwebtoken",
      "version": "9.0.3"
    }
  ]
}
```

The body of the answer is the page `500 - Internal Server Error` with an error id, and the log has:

```text
Caused by: java.lang.NullPointerException: Cannot invoke "org.cyclonedx.model.component.crypto.CryptoProperties.getAlgorithmProperties()" because "cryptoProperties" is null
	at com.ibm.infrastructure.compliance.service.BasicQuantumSafeComplianceService.evaluate(BasicQuantumSafeComplianceService.java:168)
```

Four files, each sent once:

| CBOM | Answer |
| --- | --- |
| One `library` | HTTP 500 |
| One algorithm, RSA with `primitive` `pke` | HTTP 200, `Not Quantum Safe` |
| The same algorithm and the `library` | HTTP 500 |
| One `cryptographic-asset` with no `cryptoProperties` | HTTP 500 |

The backend keeps answering after each of them.

With the sample policy on a policy server (the `ext-compliance` profile, Open Policy Agent 1.15.1, `opa/quantum_safe.rego` of 2.3.0), the same backend answers HTTP 200 for all four.

### Where it seems to come from

Read at tag 2.3.0, in [`BasicQuantumSafeComplianceService`](https://github.com/cbomkit/cbomkit/blob/feace38c0e9b4ea196d8d026bf20476ed0a80a08/src/main/java/com/ibm/infrastructure/compliance/service/BasicQuantumSafeComplianceService.java#L151-L168):

- `evaluate(PolicyIdentifier, CBOM)` maps every component of the BOM to a `CryptographicAsset` (line 155), whatever its type.
- `evaluate(CryptographicAsset)` then calls `cryptoProperties.getAlgorithmProperties()` (line 168) with no check that `cryptoProperties` is there.

The frontend's local check handles both cases: [`compliance-local.js`](https://github.com/cbomkit/cbomkit/blob/feace38c0e9b4ea196d8d026bf20476ed0a80a08/frontend/src/helpers/compliance-local.js#L35-L38) skips a component whose `type` is not `cryptographic-asset`, and gives Unknown to one that has no `cryptoProperties`. Run as a function under Node.js on the same four files, it returns no finding for the `library` and Unknown for the bare `cryptographic-asset`.

Related: #260 was this request failing on a null list of components. #375, still open, adds a filter on `getCryptoProperties() != null` in this method as part of a larger change.

### Why it matters

CycloneDX asks only for `type` and `name` on a component, and one BOM can list packages and cryptographic assets together. cdxgen does that with `--include-crypto`: the two CBOMs I started from, written by cdxgen 13.9.0, have 15 `library` components each beside 18 and 8 cryptographic ones, and both get HTTP 500. So a CBOM written by another generator cannot be checked by the default service.

Reading `frontend/src/helpers/api.js`, the frontend then falls back to its local check; I did not open the UI.

### What would help

Skip the components that are not cryptographic assets, as the frontend's check does, and answer Unknown for a cryptographic asset with no `cryptoProperties`. If you prefer another behaviour, tell me and I will run the files again.

### Reproduce

Save the JSON above as `library.json` and send it to a running backend:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' \
  --data-binary @library.json \
  'http://localhost:8081/api/v1/compliance/check?policyIdentifier=quantum_safe'
```

It prints `500`. I sent the requests from inside the backend's container, on a Docker network with no route out, with PostgreSQL 16 as the database.

The four files, the script that starts the backend and sends them, and its output are in the lab: https://github.com/appseclab-io/notes/tree/main/001-099/016-what-a-policy-reads-in-a-cbom/upstream/cbomkit

The full test, two CBOMs of cdxgen read by the three compliance checks of CBOMkit, is written up at https://www.appseclab.io/blog/016-what-a-policy-reads-in-a-cbom/

### AI use

The files, the reading of the sources and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run quoted here was executed on my machine.
