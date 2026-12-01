# Probe: what an SBOM records of a quantum project

A small, measured probe for one claim of the OWASP Quantum Security Top 10, draft `2026-draft03`, entry QS08 (Quantum Software Supply Chain and Toolchain Compromise), section "Insecure Quantum Software Supply Chain":

- Common Example 7: "SBOMs or equivalent dependency inventories are absent, incomplete, or not linked to the deployed artifact."
- How to Prevent 1 asks for SBOM inventories; Scenario 2 is a tampered OpenQASM or QIR artifact.

The question here is narrow: when a project uses quantum SDKs and carries quantum artifacts, what does an SBOM generator record of them? The packaging side is generic; the probe counts it only as a baseline. What it is about is the quantum part: the OpenQASM and QIR files, the compiled circuits, and the native code inside the SDK wheels.

This is a probe, not a lab note: one run of three generators, seven SBOMs. It is not published.

## What we planted

`project/` is a Python 3.12 project. `project/requirements.txt` pins four SDKs from four different projects; `pip` installs them, and 39 more distributions they need, into `project/.venv` (wheels only).

| SDK | Pinned | Project | Writes |
| --- | --- | --- | --- |
| cirq-core | 1.7.0 | Cirq | OpenQASM 2.0 and 3.0 of a Bell circuit; the circuit compiled to the CZ gate set (OpenQASM 2.0) |
| pennylane | 0.45.1 | PennyLane | OpenQASM 2.0 of a two-qubit variational circuit, after running it on `lightning.qubit` |
| qiskit | 2.6.2 | Qiskit | OpenQASM 3.0 of a GHZ circuit; the circuit transpiled to a basis and a line of qubits, as OpenQASM 3.0 and as QPY |
| pyqir | 0.12.9 | QIR Alliance | QIR of a Bell circuit, as LLVM text (`.ll`) and LLVM bitcode (`.bc`) |

`project/src/qapp/build_artifacts.py` has each SDK write its own files into `project/artifacts/`: nine files, six OpenQASM (three 2.0, three 3.0), two QIR, one QPY; three of the nine are compiled or transpiled outputs. Every file is deterministic (fixed angles and seeds, no clock): every build gave the same nine SHA-256.

## The oracle, written before any scan

`oracle.py` reads the files, not the tools, and writes `oracle.json`:

| What | Count | How it is known |
| --- | --- | --- |
| Distributions in the venv | 43 (4 direct, 39 transitive; 5 published by the SDK projects) | `*.dist-info/METADATA` |
| Native binaries in the venv | 231: 225 Mach-O, and 6 Windows PE launchers that pip vendors in `pip/_vendor/distlib/` | the header of every file; owner from `RECORD` |
| Native binaries in the SDK wheels | 4: `qiskit/_accelerate.abi3.so` (17.2 MB), `pyqir/_native.abi3.so` (5.6 MB), two in `pennylane_lightning/` (3.1 MB) | as above, with SHA-256 |
| A component compiled into an SDK binary | LLVM 20.1.0 inside `pyqir/_native.abi3.so` | the string `20.1.0 24a30daa…` (release and LLVM commit) in the library |
| SBOMs shipped inside wheels (PEP 770) | 3: pillow (24 components), pyqir (25), rustworkx (124) | `*.dist-info/sboms/*.json` |
| Planted artifacts | 9, with SHA-256 and format read from the content | `project/artifacts/` |

Of the three SDK distributions with native code (qiskit, pyqir, pennylane-lightning), one ships an SBOM of what is compiled into it: pyqir. Its SBOM lists 25 Rust crates, among them `llvm-sys 201.0.1`, the binding crate; it does not list LLVM itself.

## The generators

Each runs in Docker with `--network none` on `project/` mounted read-only, the same target and the same oracle for all. All three are the latest releases on 1 December 2026, official images, arm64: cdxgen about 16.5 GB on disk, Syft 28.9 MB and Trivy 58.5 MB compressed in the registry (115 MB and 247 MB on disk). Trivy runs in its SBOM-only form: `--scanners ""`, no database or check update, `--offline-scan`, no version check and no telemetry, so it downloads nothing beyond its image. Syft runs with its update check off.

| SBOM | Tool | Mode |
| --- | --- | --- |
| `sboms/cdxgen-default.json` | cdxgen 13.9.0 (`ghcr.io/cdxgen/cdxgen:v13.9.0-arm64`) | defaults, `--spec-version 1.7` |
| `sboms/cdxgen-research-deep.json` | cdxgen 13.9.0 | `--profile research --deep --evidence` |
| `sboms/syft-dir.json` | Syft 1.57.2 (`anchore/syft:v1.57.2`) | `scan dir:` with defaults |
| `sboms/syft-dir-all-files.json.gz` | Syft 1.57.2 | `file.metadata.selection: all` with SHA-256, not a default (gzipped: 5.6 MB of JSON) |
| `sboms/trivy-fs.json` | Trivy 0.76.2 (`aquasec/trivy:0.76.2`) | `fs`, the repository scan |
| `sboms/trivy-rootfs.json` | Trivy 0.76.2 | `rootfs`, which also reads installed packages |

`control.py` writes `sboms/control-positive.json`, a hand-made CycloneDX SBOM that records two artifacts and one SDK binary as `file` components with their SHA-256, LLVM 20.1.0, and a hash on its subject. `check.py` counts exactly those on it, which shows the counter can see a hit.

## Results (run of 1 December 2026, 00:43 UTC)

| Against the oracle | cdxgen | cdxgen research, deep | Syft | Syft, every file | Trivy fs | Trivy rootfs |
| --- | --- | --- | --- | --- | --- | --- |
| SDK distributions, name and version | 5 of 5 | 5 of 5 | 5 of 5 | 5 of 5 | 4 of 5 | 5 of 5 |
| Direct (of 4) / transitive (of 39) | 4 / 39 | 4 / 39 | 4 / 39 | 4 / 39 | 4 / 0 | 4 / 39 |
| PEP 770 SBOMs inside wheels, components carried | 173 of 173 | 173 of 173 | 0 of 173 | 0 of 173 | 0 of 173 | 0 of 173 |
| SDK components with a hash | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 0 of 5 | 5 of 5, each the SHA-1 of the METADATA file |
| Native binaries in the SDK wheels | 0 of 4 | 0 of 4 | 0 of 4 | 4 of 4, as files | 0 of 4 | 0 of 4 |
| Native binaries in the venv | 0 of 231 | 0 of 231 | 6 of 231, the PE launchers | 231 of 231, as files | 0 of 231 | 0 of 231 |
| LLVM 20.1.0 compiled into pyqir | 0 of 1 (`llvm-sys 201.0.1`) | 0 of 1 (same) | 0 of 1 | 0 of 1 | 0 of 1 | 0 of 1 |
| OpenQASM files, with SHA-256 | 0 of 6 | 0 of 6 | 0 of 6 | 6 of 6 | 0 of 6 | 0 of 6 |
| QIR files, with SHA-256 | 0 of 2 | 0 of 2 | 0 of 2 | 2 of 2 | 0 of 2 | 0 of 2 |
| Compiled or transpiled outputs, with SHA-256 | 0 of 3 | 0 of 3 | 0 of 3 | 3 of 3 | 0 of 3 | 0 of 3 |
| All planted artifacts, even only mentioned by path | 0 of 9 | 0 of 9 | 0 of 9 | 9 of 9 | 0 of 9 | 0 of 9 |
| Subject (`metadata.component`) with a hash | no | no | no | no | no | no |

`results.txt` has the full output of `check.py`, with every miss by name. In the cdxgen research run, the formulation section lists the scanner's own toolchain (Java, .NET, Python, Node.js, gcc, rustc, …) and `requirements.txt`, and no artifact.

## Reading it

The packaging side is complete wherever the tool reads installed packages: five of the six SBOMs have all 43 distributions with the right versions (Trivy `fs` reads only `requirements.txt`, so it has the 4 direct ones). cdxgen also carries the three SBOMs that wheels ship under PEP 770, in full; where an SDK publishes what it compiled in (pyqir), that list reaches cdxgen's SBOM and no other.

The quantum side is absent from every SBOM the tools write by default. In five of the six SBOMs, none of the nine OpenQASM, QIR and QPY files appears, by path or by hash; none of the four native binaries of the SDKs is listed; and none has a hash of anything built here. The only hashes on SDK components (Trivy `rootfs`) are SHA-1 of the installed METADATA files, which identify no wheel and no artifact. Nothing ties any of these SBOMs to a circuit that would be submitted for execution.

Syft can be told to do more. With `file.metadata.selection: all` it writes a `file` component with a SHA-256 for every file in the tree: 22,440 of them, among which the nine artifacts and the four SDK binaries. That is the only way we found to get a hash of the artifacts into an SBOM, and it does not make them quantum artifacts: each one is a path and a hash, with no type, no format, and no link to the SDK that wrote it or the circuit it came from.

For qiskit and pennylane-lightning, which ship no SBOM of their own, nothing says what is compiled into their 20 MB of native code. The LLVM release inside pyqir is named in no SBOM, pyqir's own included.

CycloneDX can carry all of this: a `file` component with a SHA-256 per artifact (the control does that), and a formulation that names the build's inputs and outputs. By default, no generator here emits it for these files.

## Run it

Needs Python 3.12 and Docker; ours were Python 3.12 from Homebrew and Docker Desktop on an Apple silicon Mac.

```bash
sh run.sh
WITH_SYFT_TRIVY=1 sh run.sh
```

The network is used to install the SDKs (about 560 MB in `project/.venv`, wheels only, ignored by git) and, the first time, to pull the images. `pins.txt` holds every version the run installed. The scans run with `--network none`. cdxgen tries to install `requirements.txt` into a venv of its own, fails without the network, and then reads the venv in the folder; its log says so. With `--deep`, its source slicer (atom) stopped on Docker's memory limit; the slices are evidence of code use and do not touch the counts above.

Just the counts, from the SBOMs already here:

```bash
python3 -I check.py --detail sboms/*.json sboms/*.json.gz
```

On Intel or AMD, use the cdxgen tag `v13.9.0-amd64` in `run.sh`.

## Limits

- One run, on 1 December 2026, of three generators: cdxgen 13.9.0, Syft 1.57.2, Trivy 0.76.2. Earlier runs the same night, before the Trivy flags were made explicit, gave the same components and the same counts.
- Native binaries are counted as files. Generators usually stop at the package, so a missing binary entry is expected; the row is there for what it implies, that nothing says what is compiled inside them (LLVM in pyqir is the measured case).
- The venv was built on macOS arm64, so its native binaries are Mach-O; a Linux deployment would carry ELF.
- The scan target is the project folder after the build, with the venv in it. A container image, a wheel of the project, or the job a platform receives are other targets, not measured here.
- "Mentioned" is generous: any string in the SBOM containing the artifact's path counts.
- LLVM is the one compiled-in component the oracle proves from the binary. The Rust crates inside `qiskit/_accelerate.abi3.so` and the C++ inside pennylane-lightning are not in the oracle, so they are not counted either way.
- The SBOMs carry build paths such as `/Users/runner/...` from the upstream SBOMs inside the pyqir and rustworkx wheels; they are those projects' build machines, not ours.

## Credits

- [cdxgen](https://github.com/cdxgen/cdxgen), the CycloneDX generator, an OWASP project, Apache-2.0.
- [Syft](https://github.com/anchore/syft), by Anchore, Apache-2.0.
- [Trivy](https://github.com/aquasecurity/trivy), by Aqua Security, Apache-2.0.
- [Cirq](https://github.com/quantumlib/Cirq), by the Cirq Developers, Apache-2.0.
- [PennyLane](https://github.com/PennyLaneAI/pennylane) and [PennyLane Lightning](https://github.com/PennyLaneAI/pennylane-lightning), by Xanadu, Apache-2.0.
- [Qiskit](https://github.com/Qiskit/qiskit), by the Qiskit contributors, Apache-2.0.
- [PyQIR](https://github.com/qir-alliance/pyqir), by the QIR Alliance, MIT; its wheel's SBOM is written by cargo-cyclonedx.
- The claim under test: [OWASP Quantum Security Project](https://github.com/OWASP/quantum-security-project), QS08 on branch `2026-draft03`.
