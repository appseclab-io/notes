# Probe: purls cdxgen writes for the components of an embedded SBOM

A Python wheel can carry its own SBOM in `<dist>.dist-info/sboms/` ([PEP 770](https://peps.python.org/pep-0770/)). cdxgen 13.9.0 reads it and merges its components into the Python BOM. This probe asks one question: when the embedded document gives a component no purl, what purl does cdxgen write?

It came up in the QS08 probe (`probes/qs08-quantum-sbom/` on branch `probe/qs08-quantum-sbom`): the Pillow 13.0.0 wheel lists its bundled C libraries with no purl, and cdxgen wrote them as `pkg:pypi/freetype@2.14.3`, `pkg:pypi/zlib@2.3.3` and so on. This is not a lab note and claims no number.

## What is in the folder

| File | What it is |
| --- | --- |
| `build.py` | Writes the cases into `cases/` and the oracle, `oracle.json`, before any scan |
| `fixtures/pillow-13.0.0.cdx.json` | The SBOM the Pillow 13.0.0 wheel on PyPI ships, copied byte for byte (SHA-256 `fe1ca6e3…53fd44`) |
| `check.py` | Compares each component cdxgen wrote with what the document states |
| `jar.py` | The same question on cdxgen's other reader, a jar with a document under `META-INF/sbom/` (Quarkus) |
| `run.sh` | Builds, scans every case alone with the network off, writes `results.txt` |
| `sboms/` | What cdxgen wrote, one file per case and place, with the scan log |
| `results.txt` | Our run |
| `registry/` | What PyPI and OSV say about the 16 `pkg:pypi` purls written for Pillow (these two scripts use the network) |
| `upstream/cdxgen/issue-embedded-purl.md` | The report drafted for cdxgen, not posted |

## The cases

Twenty small cases and Pillow. Each small case is one distribution whose embedded SBOM lists one component, and each is written twice, as a wheel file and as an installed distribution under `.venv/lib/python3.12/site-packages/`, because cdxgen reads the two in different loops. Every copy is scanned alone.

| Cases | What varies |
| --- | --- |
| `c01`–`c14` | CycloneDX 1.6. No purl with no CPE, with a CPE, with a bom-ref that is a `pkg:generic` purl (Pillow's shape), with a group, with no version, with spaces in the name; component types `file`, `application`, `firmware`, `framework`. Controls with a `pkg:generic`, `pkg:github` and `pkg:pypi` purl |
| `s01`–`s03` | SPDX 2.3: no purl, a CPE only, a `pkg:generic` purl (control) |
| `t01`–`t03` | SPDX 3.0: a package with no purl, with a `pkg:generic` purl (control), a file with no purl (control) |
| `p01` | Pillow 13.0.0, with its own SBOM: 24 components, 8 with a purl |

The verdict is `kept` when the purl written is the purl stated (or both are absent), `invented` when the document states none and cdxgen wrote one, `changed` when cdxgen wrote another.

## Run it

It needs Python 3, Docker and the image of cdxgen 13.9.0 (`ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`; on Intel or AMD the tag ends in `-amd64`). Every container runs with the network off and the case folder mounted read-only. Nothing is installed.

```bash
sh run.sh
```

The registry checks are separate, because they ask pypi.org and api.osv.dev:

```bash
python3 -I registry/pypi_check.py registry/pypi-check.json
```

```bash
python3 -I registry/osv_check.py registry/osv-check.json
```

## Limits

- One version of cdxgen, 13.9.0. The files on the path (`lib/ecosystems/pep770.js`, `lib/cli/managedBom.js`, `lib/cli/bomAssembly.js`, `lib/inventory/sbomDocument.js`, `lib/inventory/embeddedSbom.js`) are the same on `master` at `bf8361d` (30 November 2026), read, not run.
- Default flags only. The QS08 probe ran `--profile research --deep --evidence` on the full venv with the same 16 purls.
- No scan with the network on. With license fetching on, cdxgen asks PyPI about each Python component; whether it then attaches metadata to these components was read in the code, not run.
- The registry answers are those of 30 November 2026.

## Credits

[cdxgen](https://github.com/cdxgen/cdxgen) (Apache-2.0), by Prabhu Subramanian and contributors. [Pillow](https://github.com/python-pillow/Pillow) (MIT-CMU), by Jeffrey A. Clark and contributors, wrote the SBOM in `fixtures/`. The registry answers come from [PyPI](https://pypi.org/) and [OSV](https://osv.dev/).
