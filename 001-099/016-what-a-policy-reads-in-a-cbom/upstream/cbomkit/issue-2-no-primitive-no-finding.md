<!--
Not posted. Draft of 29 Nov 2026, for https://github.com/cbomkit/cbomkit/issues (the repository has no issue
template).
Every answer quoted below is in results.txt of this folder (run of 29 Nov 2026, UTC): the policy of tag
2.3.0 (feace38) and of main at b1bef14 on Open Policy Agent 1.15.1, and the backend of release 2.3.0 with and
without a policy server. The count of 13 in 26 is in ../../results.txt.
On 29 Nov 2026 the tracker had no issue on this (the 386 issues and pull requests read, and searches for
primitive, "no primitive", "primitive missing", "Unknown primitive", "no finding", symmetric_na). Neighbours, all
named in the body: issue 342 and pull request 375 (what an empty list of findings means for the whole CBOM), issue
380 (the other difference between the policy and the internal service), issue 378 (closed).
Pull request 375 adds is_algorithm(component) to the rule this report is about. Run by hand on 29 Nov 2026 with the
policy of its head (4dff3af), rsa-no-primitive.json still gets []; that run is not in results.txt.
The body ends with a link to the lab and one to note 016. Both answer 404 until the note is published: post after
the note is out, or post without the last two sentences of "Reproduce" and add them by an edit.
Title and body below the line.
-->

**Title:** `quantum_safe.rego`: an algorithm with no `primitive` gets no finding, where the internal service says Unknown

---

### Versions

`opa/quantum_safe.rego` at tag 2.3.0 and on `main` at b1bef14, with the same result, on Open Policy Agent 1.15.1, the version `docker-compose.yaml` names. Through the product: the backend of release 2.3.0 with that policy on a policy server (the `ext-compliance` profile), and the same backend with no policy server.

### What happens

An algorithm with no `algorithmProperties.primitive` gets no finding from the sample policy. The internal service and the frontend's local check give it Unknown.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "rsa",
      "name": "RSA",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": { "parameterSetIdentifier": "2048" }
      }
    }
  ]
}
```

`opa eval -d opa/ -i rsa-no-primitive.json 'data.policies.quantum_safe.findings' --format pretty` answers `[]`.

Five files, one component each, sent to `POST /api/v1/compliance/check?policyIdentifier=quantum_safe`:

| The only component | Sample policy, findings | Backend with the policy | `globalComplianceStatus` | Backend, internal service | `globalComplianceStatus` |
| --- | --- | --- | --- | --- | --- |
| RSA, no `primitive` | none | no finding | `true` | Unknown | `false` |
| RSA, no `algorithmProperties` | none | no finding | `true` | Unknown | `false` |
| AES-256-GCM, no `primitive` | none | no finding | `true` | Unknown | `false` |
| RSA, `primitive` `pke` (control) | `asymmetric_quantum_safe`: `quantum-vulnerable` | Not Quantum Safe | `false` | Not Quantum Safe | `false` |
| AES-256-GCM, `primitive` `ae` (control) | `symmetric_na`: `NA` | Not Applicable | `true` | Not Applicable | `true` |

### Where it seems to come from

The [rule for the rest](https://github.com/cbomkit/cbomkit/blob/feace38c0e9b4ea196d8d026bf20476ed0a80a08/opa/quantum_safe.rego#L115-L127), "Mark symmetric algorithms as na", applies to every component that is `not is_asymmetric`. It builds its finding with `"value": component.cryptoProperties.algorithmProperties.primitive`. With no `primitive` that reference is undefined, so the rule produces nothing. On the file above:

```text
data.policies.is_algorithm(input.components[0])  =>  true
not data.policies.is_asymmetric(input.components[0])  =>  true
{"value": input.components[0].cryptoProperties.algorithmProperties.primitive}  =>  undefined
```

So it is not that no rule applies: the rule applies, and its finding is not built.

### Why it matters

- `primitive` is optional in CycloneDX 1.6 and 1.7, and generators leave it out. In two CBOMs written by cdxgen 13.9.0, 13 of the 26 algorithm entries have none: the three ciphers, an HMAC and nine keys or key pairs, among them RSA, EC, Ed25519 and X25519. (The empty field is reported to that project as cdxgen/cdxgen#4917.)
- The README says the sample policy "replicates the behavior of the internal compliance service". Here the two differ: the internal service marks the component Unknown and the CBOM does not comply, and with the policy the component gets nothing and the CBOM complies. An RSA key pair with no label is the first row of the table.

Related: #342 and #375 are about what an empty list of findings means for the whole CBOM. This is one step before that, a component the policy could mark and does not. #380 is the other difference I know of between the policy and the internal service.

### What would help

A finding with the result `unknown` for an algorithm that has no `primitive`, as the internal service gives. The policy already answers `unknown` for the labels `unknown` and `other`. If you prefer another answer, tell me and I will run the files again.

### Reproduce

Save the JSON above as `rsa-no-primitive.json` beside a clone of this repository and run:

```bash
docker run --rm --network none \
  -v "$PWD/cbomkit:/w:ro" -v "$PWD:/in:ro" -w /w \
  openpolicyagent/opa:1.15.1 \
  eval -d opa/ -i /in/rsa-no-primitive.json 'data.policies.quantum_safe.findings' --format pretty
```

It prints `[]`. Through the product, the same file sent to a backend started with a policy server comes back with `"findings":[]` and `"globalComplianceStatus":true`.

The five files, the script that runs them three ways and its output are in the lab: https://github.com/appseclab-io/notes/tree/main/001-099/016-what-a-policy-reads-in-a-cbom/upstream/cbomkit

The full test, two CBOMs of cdxgen read by the three compliance checks of CBOMkit, is written up at https://www.appseclab.io/blog/016-what-a-policy-reads-in-a-cbom/

### AI use

The files, the reading of the policy and this text were written with an AI coding assistant (Claude) and reviewed by me. Every run quoted here was executed on my machine.
