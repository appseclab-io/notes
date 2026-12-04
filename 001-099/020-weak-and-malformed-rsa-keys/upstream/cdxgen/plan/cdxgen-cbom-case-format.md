# One case format and ground truth for CBOM tests

| | |
| --- | --- |
| Epic | To be opened by a maintainer; proposed as a sub-issue of https://github.com/cdxgen/cdxgen/issues/4973 |
| Owner | @arrudacelso for the specification, the cases and the retests; a maintainer for D2 and D3 |
| AI use | Copilot |
| Corpus | [cdxgen-cbom-case-format.corpus.json](cdxgen-cbom-case-format.corpus.json) |

## Why

The goal for the CBOM is to be complete by March 2027. "Complete" needs a test that says, file by file, what the CBOM must say and what it must not say, and a ground truth that does not come from the scanner. In cdxgen issue 4929 the maintainers asked about the harness, the test infrastructure and the ground truth behind the AppSecLab reports, and whether a specification with an implementation plan could come out of it. This is that plan.

Two sets of tests already exist and do not share a format:

- **In cdxgen**, each report brought its own folder and its own manifest. `test/data/cbom-js-rsa` keeps its expectations in a table, checked against Node.js by `lib/inventory/cbomRsaOracle.poku.js`. `test/data/cbom-nonconformant` has a manifest that maps a name to a SHA-256. `test/data/cbom-pq-grid` has a manifest with the runtime result and the expected component for each of its 59 folders, and is a "reduced, representative subset" of a 600-file grid that lives outside the repository. Three formats, three readers, and the full grids cannot be rebuilt from the repository.
- **In the AppSecLab labs** ([appseclab-io/notes](https://github.com/appseclab-io/notes), MIT), each published note has a generator, a manifest and an oracle. [Lab 018](https://github.com/appseclab-io/notes/tree/main/001-099/018-rsa-written-2048-ways) writes eight RSA calls 2,048 ways and `oracle.mjs` runs every case before any scan. [Lab 021](https://github.com/appseclab-io/notes/tree/main/001-099/021-ml-kem-written-768-ways) does the same for ML-KEM and ML-DSA, and `mutants.mjs` checks the oracle itself. [Lab 020](https://github.com/appseclab-io/notes/tree/main/001-099/020-weak-and-malformed-rsa-keys) writes 1,024 key and certificate files, each read by OpenSSL, LibreSSL, pyca/cryptography and Node.js before the scan. The manifests of these labs differ too.

The retest of issue 4929 on 3 December 2026 shows what a shared format buys ([comment](https://github.com/cdxgen/cdxgen/issues/4929#issuecomment-7399614186)): the whole grid ran against master and the new plugin, 1,024 of 1,024 files were listed, no value differed from the oracle, and the three gaps that remain came out each with its smallest file. Today that took a script written for that lab.

## Scope

A specification of one case format, a reader for it in cdxgen's tests, and the cases: the existing folders in cdxgen moved to the format, and the AppSecLab labs added to it, one area at a time.

Out of scope: changing what cdxgen writes. Every gap a case shows is reported as its own issue and fixed there; the case stays and records it. Scoring and the corpus of the post-quantum plan (D15, issue 4971) are left to that plan; this one gives it cases in a format it can read. Lab 016 (what a policy reads in a CBOM) is about consumers of a CBOM and stays out.

## Approach

**One entry per file.** Each case says what the file is, what it does when run (or, for a key or certificate, what its bytes hold), how the oracle proved that, and what a CBOM must say and must not say about it. The last two are lists of facts in CycloneDX terms (a component with this name, OID, parameter set, size, property), so the same case can be read by a poku test and by the golden runner.

**The ground truth is not the scanner.** For code, the oracle runs the case with keys made in memory and checks what it did (the padding, the digest, the key size, the parameter set read from the key's bytes). For keys and certificates, one library is not enough: several readers read each file and the key's numbers are checked directly. A case records which oracle and which version proved it. An oracle is itself tested: cases changed on purpose must fail it.

**Grids, not examples.** Cases come from a generator that writes every combination of a few axes (the call, the way to reach the function, the way to write the name; or the key, the byte form, the file kind). The generator, the oracle and the manifest are kept and named by digest, so the full grid can be made again. A small subset, one case per value of each axis, sits in `test/data` and runs on every pull request; the full grid runs where the maintainers choose.

**Controls.** Every grid has files that name the algorithm and do not use it, and files that are not code, so a case can say what the CBOM must not list.

**Known gaps stay as cases.** A case whose expected fact cdxgen does not write today is kept with a pointer to its issue, so the test shows the gap and turns green when the fix lands.

## Deliverables

### D1. The case format

A short specification in `docs/` and a JSON Schema: the fields of a case (file, digest or generator, axes, what it does, oracle and version, must, must not, open issue), the fields of a grid (axes and their values, generator, subset), and how a reader reports each case (right, wrong, missing, extra, open). Finished when the three folders of D3 and the labs of D4 and D5 can be written in it without a field of their own. Owner: @arrudacelso, reviewed by a maintainer.

### D2. A reader in cdxgen's tests

A poku helper that takes a manifest in the D1 format, scans the cases, and fails on a case that is wrong, missing or extra, and not on one marked open. Finished when it runs one folder of D3 with the same result as that folder's own test today. Owner: a maintainer, or @arrudacelso by pull request if preferred.

### D3. The existing folders in the format

`test/data/cbom-js-rsa`, `cbom-nonconformant` and `cbom-pq-grid` get a D1 manifest, and the full grid behind `cbom-pq-grid` gets its generator into the repository or the corpus. Finished when each folder runs through D2. Owner: a maintainer.

### D4. Certificates and keys, from lab 020

The 1,024-file grid as a D1 grid (16 keys, 8 byte forms, 8 file kinds), with its four readers as the oracle, a subset of 64 files in `test/data`, and the three gaps still open after issue 4929 as open cases: a PEM `PUBLIC KEY` block that does not parse gets no mark; trustinspector writes `cdx:crypto:algorithm=0` for RSA-PSS, Ed448 and SLH-DSA certificates; the plugin and the JavaScript reader describe the same certificate differently. Their smallest files are in the corpus. Owner: @arrudacelso, by pull request to cdxgen.

### D5. JavaScript calls, from labs 018 and 021

RSA (8 calls x 16 ways to reach the function x 16 ways to write the name) and ML-KEM (3 levels x 16 x 16, with the ML-DSA, TLS group and certificate cases around it) as D1 grids, each with its runtime oracle and its controls, and a subset in `test/data`. Owner: @arrudacelso, by pull request to cdxgen.

### D6. The other labs, one at a time

Lab 017 (where RSA is used: 31 cases by role), lab 015 (what a CBOM says about keys: origin and lifetime) and lab 013 (Java), in the order the maintainers find most useful. Owner: @arrudacelso.

### D7. A retest on each release

On each cdxgen release, the full grids of D4 to D6 run against it, and the result per case is published in the lab and summed up on this plan's epic. Owner: @arrudacelso.

## Risks and open questions

- **Where the format lives.** `docs/` in cdxgen, or a schema under `.github` shared with dep-scan's crypto corpus. For the maintainers.
- **Fit with the post-quantum plan.** D15 there (issue 4971) plans labelled fixtures and a scorer; this format could be its input, or it could absorb this plan. For the maintainers.
- **Runtime versions.** Oracles depend on the runtime: a Node.js that learns a new name changes what a case does. Each case records the version that proved it, and the retest notes when it changes.
- **Size.** The full grids are a few thousand small files. They are rebuilt from the generators, so only the generators, oracles, manifests and fixed files need storage.
- **One-sided cases.** Cases that only say what must be listed miss false positives; every grid needs its controls before it is merged.

## Outcome

Filled in when the work ends.
