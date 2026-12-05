# Retest of cdxgen issue 4928 on master (cdb9f7a)

The probe `probes/pep770-invented-purl` (notes tag `linked/pep770-cdxgen-issue-4928`, commit 498fdfb) found that cdxgen 13.9.0 writes a purl for a component that an embedded SBOM lists without one: [cdxgen issue 4928](https://github.com/cdxgen/cdxgen/issues/4928). The maintainer fixed it in [PR 4947](https://github.com/cdxgen/cdxgen/pull/4947), merged on 3 December 2026, and closed the issue.

This folder runs the probe's cases again on cdxgen master at cdb9f7a (4 December 2026, version 13.10.0, not released), which includes that merge (ab54cd31b). It adds two runs the probe did not have:

- the same cases with `FETCH_LICENSE=true`;
- a real venv with three embedded SBOMs.

It is a retest, not a lab note, and claims no number beyond these cases.

## What is in the folder

| File | What it is |
| --- | --- |
| `build.py`, `fixtures/`, `oracle.json` | The probe's, unchanged. `build.py` writes `cases/` and `cases-jar/` again, and `oracle.json` is byte for byte the probe's (`oracle.probe-498fdfb.json` is the probe's copy, kept to compare) |
| `check.py`, `jar.py` | The probe's checkers, unchanged |
| `check_nested.py`, `jar_nested.py` | The same checks, which also look at nested components and take the SBOM folder or file as an argument |
| `install-runner.sh` | Installs a cdxgen checkout's dependencies from its lockfile, once, with the network on |
| `run-master.sh` | The probe's cases on a cdxgen checkout |
| `run-fetch-license.sh` | The same cases with `FETCH_LICENSE=true`, on a checkout or on the 13.9.0 image |
| `qs08_oracle.py`, `qs08-oracle.json` | The oracle for a real venv, written from its embedded SBOMs before any scan |
| `qs08_check.py`, `run-qs08.sh` | The scans of that venv and their check |
| `sboms-cdb9f7a/`, `sboms-cdb9f7a-fetch-license/`, `sboms-v13.9.0-fetch-license/`, `qs08-cdb9f7a/` | What cdxgen wrote, with each scan's log |
| `results-cdb9f7a.txt`, `results-cdb9f7a-fetch-license.txt`, `results-v13.9.0-fetch-license.txt`, `results-qs08-cdb9f7a.txt` | The runs quoted below |

## How cdxgen ran

- **Source.** cdxgen at cdb9f7a, from a git worktree of a clone of cdxgen/cdxgen, with no local change.
- **Dependencies.** They come from the checkout's own lockfile, installed once by `install-runner.sh` with the network on:
  - pnpm 12.25.1, the version the `packageManager` field pins, run through the image's corepack;
  - `pnpm install --frozen-lockfile --prod --ignore-scripts` installed 169 packages, and pnpm reported "Lockfile is up to date";
  - this is why cdxgen does not run from the 13.9.0 image's own files: 12 of its dependencies have other versions on master.
- **Scans.**
  - Every scan runs in the 13.9.0 image (`ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`), only for its Node.js 26.12.1, with `--entrypoint node`.
  - The network is off, and the checkout and the case are mounted read-only.
  - Each case runs alone in its own container. The flags are `--spec-version 1.7`; the jar case adds `-t jar` and `SEARCH_MAVEN_ORG=false`.
- **The 13.9.0 control** with `FETCH_LICENSE=true` uses the image as it is.

## Results

| Run | 13.9.0 | master cdb9f7a |
| --- | --- | --- |
| Small cases whose document states no purl, with a purl written as a wheel and installed | 11 of 15 | 0 of 15 |
| Small cases with a stated purl (controls), kept in both places | 5 of 5 | 5 of 5 |
| Pillow 13.0.0's own SBOM: its 16 components without a purl, per place | 16 `pkg:pypi` purls | no purl |
| Pillow's 8 stated purls, per place | kept | kept |
| Jar reader, a component with a group and no purl | `pkg:maven/madler/zlib-grouped@1.3.1` | no purl |
| `FETCH_LICENSE=true`, network off: small cases whose document states no purl, with a purl written in both places | 15 of 15 | 0 of 15 |
| `FETCH_LICENSE=true`, network off: Pillow's 16 components without a purl, per place | 16 `pkg:pypi` purls | no purl |
| `FETCH_LICENSE=true`, network off: Pillow's 8 stated purls, per place | replaced | kept |
| Real venv, 173 components in 3 embedded SBOMs: purls written for the 16 without one | 16 | 0 |

The 13.9.0 numbers of the first five rows are the probe's `results.txt`; the last 13.9.0 row is the QS08 probe's own SBOM (`sboms/cdxgen-default.json` at b2a8373), checked with `qs08_check.py`.

**`FETCH_LICENSE=true`.** With it, cdxgen asks PyPI about Python components. With the network off every lookup fails, which runs the branch PR 4947 describes: 13.9.0 set a `pkg:pypi` purl "both when the lookup succeeded and when it failed". In both versions each scan took about 5 seconds longer than without the setting (c01 as a wheel: 0.3 s and 5.0 s on master, 5.8 s on 13.9.0, by the scan log), so the lookups ran.

- **13.9.0.** Every one of the 15 small cases without a purl got a `pkg:pypi` purl, in both places. That includes the two file components: `zlib.h` became `pkg:pypi/zlib-h@1.3.1`. A component without a version got `@latest` (`pkg:pypi/zlib@latest`). Pillow's 8 stated purls were replaced: `pkg:pypi/pillow@13.0.0#c-ext/PIL._avif` became `pkg:pypi/pil--avif@13.0.0`.
- **Master.** It keeps all 88. `canPypiServe` refuses a component that a document listed without a purl (`lib/ecosystems/ecosystems.js:1685`).
- The branch where PyPI answers was not run.

**The real venv** is the one of the QS08 probe (`probes/qs08-quantum-sbom/project` at the notes tag `linked/qs08-owasp-issue-69`): cirq-core 1.7.0, pennylane 0.45.1, qiskit 2.6.2 and pyqir 0.12.9 with their dependencies. Three distributions ship a PEP 770 SBOM: Pillow 13.0.0 (24 components, 8 with a purl), pyqir 0.12.9 (25 Rust crates) and rustworkx 0.18.1 (124 Rust crates). Together that is 173 components, 157 with a stated purl.

| Verdict | 13.9.0 | master cdb9f7a |
| --- | --- | --- |
| Kept as stated | 152 | 161 |
| Purl invented | 16 (Pillow) | 0 |
| Purl changed, by design (below) | 5 | 5 |
| Present once, under the other distribution (by design, below) | 0 | 7 |

The same numbers come out of the default scan and of `--profile research --deep --evidence`.

13.9.0 also writes each of the 7 shared crates once, at the top level, and there they count as kept. Counted the same way, master keeps 168, so the difference between the two columns is the 16 Pillow components.

## By design, so not counted as errors

- **Nesting.** Master nests the components of an embedded SBOM under the distribution that carries them (commits 99e17fa1d and 8b86307b9, cdxgen issue 4942). `check.py` would see them as missing, so `check_nested.py` and `jar_nested.py` look at nested components too. On the probe's 13.9.0 SBOMs they print the probe's `results.txt` line for line.
  - One group is not nested in the venv. pyqir is also named in the project's `requirements.txt`, and its 18 crates that rustworkx does not list stay at the top level: 148 of the 166 embedded components are nested.
  - The same pyqir distribution alone, without `requirements.txt`, gets all 25 nested (three scans, not in this folder).
  - The purls of those 18 are as stated, so no number here changes. Whether this is by design is not checked yet. It is not part of issue 4928, and it is checked on its own.
- **One crate, one place.** A crate that two documents list is nested once, under the first distribution (8b86307b9). In the venv, 7 crates that pyqir and rustworkx both list appear under rustworkx only, with the stated purl.
- **Purl repairs.** `repairPurl` drops a `download_url` qualifier that is a `file:` URL, because "it names a path on the machine that built the document" (`lib/inventory/sbomDocument.js:494`). It also escapes `+` in a version as `%2B`.
  - In the venv, the two local crates, pyqir's `qirlib` and rustworkx's `rustworkx-core`, lose `download_url=file://...`.
  - `wasi`, `wasip2` and `wasip3` get `%2B`.
  - 13.9.0 does the same.
- **SPDX CPE.** The SPDX 2.3 package that has only a CPE (`s02`) still loses its CPE. The maintainer called this an intended limit in cdxgen issue 4903.

## Not run

- **The branch where PyPI answers.** It needs the network. Only the failing lookup ran (above).
- **Documents fetched from a Transparency Exchange API server.** Read, not run: `applyTeaFetch` merges them with `trimComponents` (`lib/ecosystems/tea.js:740` and `:775`), not with `addComponent`, where the purl used to be derived (`lib/cli/bomAssembly.js:1334`).
- **A release.** 13.10.0 is not out, and a release may differ from cdb9f7a.

## Run it

It needs Python 3, Docker and the 13.9.0 image (on Intel or AMD the tag ends in `-amd64`). Install the checkout's dependencies once, with the network on:

```bash
sh install-runner.sh /path/to/cdxgen-checkout
```

Then the scans, each with the network off:

```bash
sh run-master.sh /path/to/cdxgen-checkout
```

```bash
sh run-fetch-license.sh /path/to/cdxgen-checkout
```

```bash
sh run-fetch-license.sh image
```

```bash
sh run-qs08.sh /path/to/qs08/project /path/to/cdxgen-checkout
```

The nested checkers on the probe's 13.9.0 SBOMs:

```bash
python3 -I check_nested.py /path/to/probe/sboms
```

```bash
python3 -I jar_nested.py check /path/to/probe/sboms/jar.json
```

## Credits

- [cdxgen](https://github.com/cdxgen/cdxgen) (Apache-2.0), by Prabhu Subramanian and contributors, wrote the fix (PR 4947) and the nesting (issue 4942, reported by Preet Chandrakar).
- [Pillow](https://github.com/python-pillow/Pillow) (MIT-CMU), by Jeffrey A. Clark and contributors, wrote the SBOM in `fixtures/` and the one in the venv.
- [pyqir](https://github.com/qir-alliance/pyqir) (MIT), by the QIR Alliance, and [rustworkx](https://github.com/Qiskit/rustworkx) (Apache-2.0), by Matthew Treinish and contributors, ship the other two SBOMs in the venv. Both were written by [cargo-cyclonedx](https://github.com/CycloneDX/cyclonedx-rust-cargo) 0.5.9 (Apache-2.0), by the CycloneDX project.
- [pnpm](https://github.com/pnpm/pnpm) (MIT) installed the checkout's dependencies.
