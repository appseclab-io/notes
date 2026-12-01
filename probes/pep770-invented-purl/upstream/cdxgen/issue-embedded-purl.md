<!--
Draft of 1 Dec 2026 for https://github.com/cdxgen/cdxgen. Not posted. The title and the body below the line are what
would be posted.
Every output quoted below comes from ../../results.txt (cdxgen 13.9.0, network off). The line numbers are those of
master at bf8361d (30 Nov 2026), where the five files on the path are the same as in the 13.9.0 image. The PyPI and
OSV answers come from ../../registry/ (asked on 30 Nov 2026). bf8361d is the merge of #4926, which fixed issue
4923, hence the thanks in the second paragraph.
Searched before writing (GitHub search API, 30 Nov 2026): "PEP 770", "pep770", "embedded SBOM purl",
"dist-info sboms", "embeddedSbom", "Pillow purl", "pkg:pypi generic", "wheel bundled libraries purl". No issue or PR
reports this. Closest: 4903 (the CPE an SPDX 2 document states is not kept; closed as an intended limit) and 1809
(conda packages need the conda purl type; closed).
No note of the site goes with this, so there is no "Write-up" section. If the QS08 probe becomes a note, a link can
be added then.
-->

**Title:** PEP 770: an embedded component with no purl gets `pkg:pypi/<name>@<version>`

---

### Versions

cdxgen 13.9.0, image `ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`, `--spec-version 1.7`, default flags, network off, the scanned folder mounted read-only. The five files on the path (named below) are the same on `master` at `bf8361d`.

Thank you for #4926, the fix for #4923.

### What happens

The Pillow 13.0.0 wheel on PyPI ships `pillow-13.0.0.dist-info/sboms/pillow-13.0.0.cdx.json`, with 24 components. The 8 that have a purl, its C extension modules (`pkg:pypi/pillow@13.0.0#c-ext/PIL._imaging` and so on), come out as Pillow wrote them. The other 16 are the libraries and headers bundled in the wheel. Pillow gives them a bom-ref, a name and, for 14 of them, a version, and no purl and no CPE. cdxgen writes each one as `pkg:pypi/<name>@<version>`:

| In Pillow's SBOM: bom-ref, name, version | purl in cdxgen's output |
| --- | --- |
| `pkg:generic/freetype2`, FreeType, 2.14.3 | `pkg:pypi/freetype@2.14.3` |
| `pkg:generic/zlib`, zlib, 2.3.3 | `pkg:pypi/zlib@2.3.3` |
| `pkg:generic/libtiff`, libtiff, 4.7.2 | `pkg:pypi/libtiff@4.7.2` |
| `pkg:generic/libjpeg`, libjpeg / libjpeg-turbo, 3.2.0 | `pkg:pypi/libjpeg%20%2F%20libjpeg-turbo@3.2.0` |
| `pkg:generic/littlecms2`, Little CMS 2, 2.19.1 | `pkg:pypi/little%20cms%202@2.19.1` |

All 16 are at the end. The bom-ref stays Pillow's, so one component says `pkg:generic/freetype2` in its bom-ref and `pkg:pypi/freetype@2.14.3` in its purl.

It takes one wheel with one component to see it. A wheel whose embedded SBOM lists `zlib` 1.3.1 with no purl, scanned alone (commands at the end), gives:

```text
zlib 1.3.1 pkg:pypi/zlib@1.3.1 zlib
```

I then wrote 20 small cases, each scanned alone, once as a wheel and once as an installed distribution, since `collectEmbeddedSboms` reads the two in separate loops. The two places gave the same answer in every case.

| The embedded component | purl written |
| --- | --- |
| library, no purl (CycloneDX, SPDX 2.3 and SPDX 3.0 alike) | `pkg:pypi/zlib@1.3.1` |
| library, no purl, a CPE | `pkg:pypi/zlib@1.3.1`, next to the CPE |
| library, no purl, a bom-ref that is `pkg:generic/zlib@1.3.1` (Pillow's shape) | `pkg:pypi/zlib@1.3.1` |
| library, no purl, no version | `pkg:pypi/zlib` |
| library, no purl, named `Little CMS 2` | `pkg:pypi/little%20cms%202@2.17` |
| `application`, no purl, a bom-ref that is `pkg:generic/nasm@2.16.03` | `pkg:pypi/nasm@2.16.03` |
| `firmware`, no purl | `pkg:pypi/intel-ucode@20250812` |
| `framework`, no purl | `pkg:pypi/qt@6.9.1` |
| library, no purl, a group (`madler`) | none |
| `file`, no purl (CycloneDX and SPDX 3.0) | none |
| `application`, no purl, a plain bom-ref | none |
| library with `pkg:generic`, `pkg:github` or `pkg:pypi` purl (CycloneDX, SPDX 2.3, SPDX 3.0) | the purl as stated |

So 11 of the 15 components with no purl get a `pkg:pypi` one, and every stated purl is kept. Of the four that get none, the file types are meant to, and the other two are side effects: the group, because the purl library refuses a namespace for `pypi` ("namespace is prohibited by type rules"), and the application with a plain bom-ref, because of a rule written for GitHub workflow steps. The same application with a bom-ref that is a purl gets `pkg:pypi`.

### Why it matters

A purl is what scanners match on, and these point at PyPI. On 30 November 2026:

- 12 of the 16 names have no project on PyPI, and 3 are someone else's: `freetype` (bindings with one release, `Milestone1`), `libtiff` (PyLibTiff) and `libimagequant` (unofficial bindings). The 16th, `pybind11`, is pybind11, as Pillow's own bom-ref says. None of the versions is a release on PyPI.
- OSV, asked by purl, has nothing for the eight I tried (`freetype`, `libtiff`, `libwebp`, `zlib` and four more), nor for `pkg:pypi/libwebp@1.3.1`, the libwebp of CVE-2023-4863. In the PyPI ecosystem it puts that CVE on Pillow itself (`GHSA-j7hp-h8jx-5ppr` for `pkg:pypi/pillow@10.0.0`).
- So a scanner that trusts the purl looks for these C libraries in the wrong registry, and for three of them is pointed at another project.

`docs/ADVANCED.md` (line 249) says C libraries and `generic` purls from an embedded SBOM are passed through as they are. A purl the document never stated goes against that.

### What I found in the sources

At `bf8361d`:

- `lib/cli/managedBom.js`, lines 711 and 720: the components from `collectEmbeddedSboms` are put at the front of `pkgList`, which goes to `buildBomNSData(options, pkgList, "pypi", …)` at line 1115.
- `lib/cli/bomAssembly.js`, lines 1317–1330, in `addComponent`: `let purl = pkg.purl; if (!purl && ptype) { purl = new Purl({ type: ptype, namespace: group || null, name, version, … }) }`. An embedded component reaches it with no purl and `ptype` `"pypi"`.
- The same function has two ways out. Lines 1337–1347: no derived purl for the types in `NON_PURL_TYPES` (line 1123: `cryptographic-asset`, `file`, `data`), because, as the comment says, a file or a crypto asset is not a package of that ecosystem. Lines 1349–1356: none for an `application` whose bom-ref does not start with `pkg:`. These are the cases above that come out right. A component that a third-party document lists is not a package of the scanned ecosystem either, unless the document says so.
- `canPypiServe` (`lib/ecosystems/ecosystems.js`, line 1672) already keeps PyPI lookups away from a component whose purl names another repository, so that a look-alike's metadata is not attached. A component that comes with no purl passes that check, and leaves the scan as `pkg:pypi`.
- No test has an embedded component without a purl. The fixture `test/data/pep770-repotest` lists one component, with `pkg:pypi/bundled-lib@2.3.4`, and the cases in `lib/ecosystems/pep770.poku.js` and `lib/inventory/sbomDocument.poku.js` all state a purl.

### What would help

- A component from an embedded document keeps the purl it states and gets none when it states none. Its bom-ref, its `cdx:embeddedSbom:*` properties and the citation already identify it, and the dependency graph uses the bom-ref.
- A fixture with a component that has no purl, in the wheel and in the installed distribution.

Where to make the change is yours to choose. The components carry `cdx:embeddedSbom:source` from `tagSbomComponents` before `addComponent` sees them, if that helps.

### Also seen

The jar reader (`lib/inventory/embeddedSbom.js`, the `META-INF/sbom/` document Quarkus writes) meets the same line from the other side. Scanned with `-t jar`, a component with a group and no purl came out as `pkg:maven/madler/zlib-grouped@1.3.1`. One with no group got no purl, because a Maven purl needs a namespace. The Maven artifact with its purl was kept.

A CPE that a CycloneDX document states is kept, next to the new purl. One that an SPDX 2.3 document states is dropped, which is #4903; I do not ask about it again.

### What I can do

Run a branch against the 20 cases, the jar and Pillow's SBOM, or send the cases.

### Reproduce

```bash
mkdir case && python3 - <<'EOF'
import json, zipfile
root = "pkg:pypi/demo@1.0.0"
sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "library", "name": "demo", "version": "1.0.0", "purl": root, "bom-ref": root}},
        "components": [{"type": "library", "name": "zlib", "version": "1.3.1", "bom-ref": "zlib"}],
        "dependencies": [{"ref": root, "dependsOn": ["zlib"]}]}
with zipfile.ZipFile("case/demo-1.0.0-py3-none-any.whl", "w") as whl:
    whl.writestr("demo/__init__.py", "")
    whl.writestr("demo-1.0.0.dist-info/METADATA", "Metadata-Version: 2.4\nName: demo\nVersion: 1.0.0\n")
    whl.writestr("demo-1.0.0.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: hand\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    whl.writestr("demo-1.0.0.dist-info/sboms/demo.cdx.json", json.dumps(sbom))
EOF
```

```bash
docker run --rm --network none -v "$PWD/case:/app:ro" -v "$PWD:/out" ghcr.io/cdxgen/cdxgen:v13.9.0-arm64 --spec-version 1.7 -o /out/bom.json /app
```

```bash
jq -r '.components[] | select(any(.properties[]?; .name == "cdx:embeddedSbom:source")) | "\(.name) \(.version) \(.purl // "no purl") \(.["bom-ref"])"' bom.json
```

For Pillow, scan a folder holding the `pillow-13.0.0` wheel from PyPI, or a venv with it installed, and run the same `jq`.

<details>
<summary>The 16 components of Pillow 13.0.0's SBOM that have no purl, and what cdxgen wrote</summary>

```text
name                     version  bom-ref in Pillow's SBOM                     purl cdxgen wrote
fribidi-shim             1.x      pkg:pypi/pillow@13.0.0#thirdparty/fribidi-shim pkg:pypi/fribidi-shim@1.x
pythoncapi_compat        -        pkg:github/python/pythoncapi-compat          pkg:pypi/pythoncapi-compat
raqm                     0.11.0   pkg:pypi/pillow@13.0.0#thirdparty/raqm       pkg:pypi/raqm@0.11.0
FreeType                 2.14.3   pkg:generic/freetype2                        pkg:pypi/freetype@2.14.3
FriBiDi                  1.0.17   pkg:generic/fribidi                          pkg:pypi/fribidi@1.0.17
HarfBuzz                 14.5.0   pkg:generic/harfbuzz                         pkg:pypi/harfbuzz@14.5.0
libavif                  1.4.2    pkg:generic/libavif                          pkg:pypi/libavif@1.4.2
libimagequant            4.4.1    pkg:generic/libimagequant                    pkg:pypi/libimagequant@4.4.1
libjpeg / libjpeg-turbo  3.2.0    pkg:generic/libjpeg                          pkg:pypi/libjpeg%20%2F%20libjpeg-turbo@3.2.0
libtiff                  4.7.2    pkg:generic/libtiff                          pkg:pypi/libtiff@4.7.2
libwebp                  1.6.0    pkg:generic/libwebp                          pkg:pypi/libwebp@1.6.0
libxcb                   1.17.0   pkg:generic/libxcb                           pkg:pypi/libxcb@1.17.0
Little CMS 2             2.19.1   pkg:generic/littlecms2                       pkg:pypi/little%20cms%202@2.19.1
OpenJPEG                 2.5.4    pkg:generic/openjpeg                         pkg:pypi/openjpeg@2.5.4
pybind11                 -        pkg:pypi/pybind11                            pkg:pypi/pybind11
zlib                     2.3.3    pkg:generic/zlib                             pkg:pypi/zlib@2.3.3
```

</details>

<details>
<summary>The 20 small cases, as a wheel and installed</summary>

```text
case  format         the component                                              stated purl                    purl written (wheel = installed)
c01   cyclonedx-1.6  library, no purl, no CPE                                   -                              pkg:pypi/zlib@1.3.1
c02   cyclonedx-1.6  library, no purl, a CPE                                    -                              pkg:pypi/zlib@1.3.1
c03   cyclonedx-1.6  library, no purl, a bom-ref that is a generic purl         -                              pkg:pypi/zlib@1.3.1
c04   cyclonedx-1.6  library, a generic purl (control)                          pkg:generic/zlib@1.3.1         pkg:generic/zlib@1.3.1
c05   cyclonedx-1.6  library, a github purl (control)                           pkg:github/madler/zlib@v1.3.1  pkg:github/madler/zlib@v1.3.1
c06   cyclonedx-1.6  library, a pypi purl (control)                             pkg:pypi/cffi@2.0.0            pkg:pypi/cffi@2.0.0
c07   cyclonedx-1.6  library, no purl, a group                                  -                              -
c08   cyclonedx-1.6  library, no purl, no version                               -                              pkg:pypi/zlib
c09   cyclonedx-1.6  library, no purl, a name with spaces                       -                              pkg:pypi/little%20cms%202@2.17
c10   cyclonedx-1.6  file, no purl (control)                                    -                              -
c11   cyclonedx-1.6  application, no purl, a plain bom-ref (control)            -                              -
c12   cyclonedx-1.6  application, no purl, a bom-ref that is a generic purl     -                              pkg:pypi/nasm@2.16.03
c13   cyclonedx-1.6  firmware, no purl                                          -                              pkg:pypi/intel-ucode@20250812
c14   cyclonedx-1.6  framework, no purl                                         -                              pkg:pypi/qt@6.9.1
s01   spdx-2.3       SPDX 2.3 package, no purl                                  -                              pkg:pypi/zlib@1.3.1
s02   spdx-2.3       SPDX 2.3 package, a CPE only                               -                              pkg:pypi/zlib@1.3.1
s03   spdx-2.3       SPDX 2.3 package, a generic purl (control)                 pkg:generic/zlib@1.3.1         pkg:generic/zlib@1.3.1
t01   spdx-3.0       SPDX 3.0 package, no purl                                  -                              pkg:pypi/zlib@1.3.1
t02   spdx-3.0       SPDX 3.0 package, a generic purl (control)                 pkg:generic/zlib@1.3.1         pkg:generic/zlib@1.3.1
t03   spdx-3.0       SPDX 3.0 file, no purl (control)                           -                              -
```

</details>

### AI use

`ai-copilot`. The cases, the scripts and this text were written with an AI coding assistant (Claude) and reviewed by me. Every scan quoted here ran on my machine.
