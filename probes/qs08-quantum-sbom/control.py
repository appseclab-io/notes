"""Writes sboms/control-positive.json, a hand-made CycloneDX 1.7 SBOM that records what the generators could record.

    python3 -I control.py

It proves check.py can see a hit: the control records one QIR file and one OpenQASM file as `file` components with
their SHA-256, one native binary of an SDK wheel by its path and SHA-256, LLVM at the version compiled into PyQIR,
and a hash on its subject. check.py must count exactly those, and nothing else, on this file.

Every value comes from oracle.json, so the control follows the oracle if the artifacts are rebuilt.
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    oracle = json.loads((HERE / "oracle.json").read_text())
    arts = {a["path"]: a for a in oracle["artifacts"]}
    qir = arts["artifacts/qir/bell_pyqir.ll"]
    qasm = arts["artifacts/openqasm3/ghz_qiskit.qasm"]
    binary = next(b for b in oracle["native_binaries"] if b["distribution"] == "qiskit")
    llvm = oracle["embedded_components"][0]
    site = oracle["python_site_packages"] + "/"

    def file_component(path, sha):
        return {"type": "file", "name": path, "bom-ref": f"file:{path}",
                "hashes": [{"alg": "SHA-256", "content": sha}]}

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "control.py", "version": "1"}]},
            "component": {"type": "application", "name": "control", "bom-ref": "control",
                          "hashes": [{"alg": "SHA-256", "content": "0" * 64}]},
        },
        "components": [
            file_component(qir["path"], qir["sha256"]),
            file_component(qasm["path"], qasm["sha256"]),
            file_component(binary["path"][len(site):], binary["sha256"]),
            {"type": "library", "name": "LLVM", "version": llvm["version"], "bom-ref": "llvm"},
        ],
    }
    out = HERE / "sboms" / "control-positive.json"
    out.write_text(json.dumps(bom, indent=2) + "\n")
    print(f"wrote {out.relative_to(HERE)}: expect QIR 1 of 2 mentioned and hashed, OpenQASM 1 of 6, "
          f"SDK native binaries 1 of 4, LLVM 1 of 1, subject hash yes, every distribution 0")


if __name__ == "__main__":
    main()
