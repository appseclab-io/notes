"""The oracle for a real venv: every component the embedded SBOMs of its distributions list, with the purl each
document states (or none). Written before any scan, from the documents alone, without cdxgen.

    python3 -I qs08_oracle.py <venv> > qs08-oracle.json

The venv is the one of the QS08 probe (probes/qs08-quantum-sbom/project/.venv at the notes tag
linked/qs08-owasp-issue-69): cirq-core, pennylane, qiskit and pyqir with their dependencies. Three of its
distributions ship a PEP 770 SBOM. Only CycloneDX JSON documents are read, because those three are CycloneDX.
"""

import hashlib
import json
import sys
from pathlib import Path


def walk(components, out, depth):
    for comp in components:
        out.append({
            "type": comp.get("type"),
            "group": comp.get("group") or None,
            "name": comp.get("name"),
            "version": comp.get("version") or None,
            "purl": comp.get("purl") or None,
            "bom-ref": comp.get("bom-ref"),
            "depth": depth,
        })
        walk(comp.get("components", []), out, depth + 1)


def main():
    venv = Path(sys.argv[1])
    docs = []
    for path in sorted(venv.glob("lib/python*/site-packages/*.dist-info/sboms/*")):
        if not path.is_file():
            continue
        raw = path.read_bytes()
        bom = json.loads(raw)
        if bom.get("bomFormat") != "CycloneDX":
            sys.exit(f"not CycloneDX, extend the oracle first: {path}")
        dist = path.parent.parent.name.removesuffix(".dist-info")
        comps = []
        walk(bom.get("components", []), comps, 0)
        meta = bom.get("metadata", {}).get("component") or {}
        docs.append({
            "distribution": dist,
            "document": str(path.relative_to(venv)),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "specVersion": bom.get("specVersion"),
            "metadata_component": {k: meta.get(k) for k in ("type", "group", "name", "version", "purl")},
            "components": comps,
        })
    total = sum(len(d["components"]) for d in docs)
    stated = sum(1 for d in docs for c in d["components"] if c["purl"])
    json.dump({"documents": docs, "components": total, "with_purl": stated, "without_purl": total - stated},
              sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main()
