"""Writes oracle.json: what is really in project/, read from the files themselves, before any SBOM generator runs.

    python3 -I oracle.py

It does not import anything from the project's venv. It reads:

  - every *.dist-info folder in the venv's site-packages: name and version from METADATA, the files from RECORD,
    and the SHA-1 and SHA-256 of the METADATA file itself (some generators put that hash on the component);
  - every native binary in site-packages (Mach-O, ELF or Windows PE, by its header), with its SHA-256 and the
    distribution whose RECORD lists it;
  - one component compiled into a native binary that no manifest names: the LLVM release inside PyQIR's
    _native.abi3.so, read from the version string and the LLVM commit the library carries;
  - the SBOMs some wheels ship in .dist-info/sboms/ (PEP 770), with what each one lists;
  - every file under project/artifacts/, with its SHA-256, its size and its format, read from its content.

Which distributions are "SDK" and which are "direct" is fixed here, by hand, before any scan.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE / "project"
SITE = next((PROJECT / ".venv" / "lib").glob("python3.*/site-packages"))

# The four SDK projects, each from a different vendor or community, and the distributions each one publishes.
SDK = {
    "cirq-core": "Cirq",
    "pennylane": "PennyLane",
    "pennylane-lightning": "PennyLane",
    "qiskit": "Qiskit",
    "pyqir": "PyQIR (QIR Alliance)",
}

MAGIC = {
    b"\xcf\xfa\xed\xfe": "Mach-O 64-bit",
    b"\xce\xfa\xed\xfe": "Mach-O 32-bit",
    b"\xca\xfe\xba\xbe": "Mach-O universal",
    b"\x7fELF": "ELF",
}


def binary_format(path):
    """Mach-O or ELF by the first four bytes; Windows PE by "MZ" and the "PE" signature its header points to."""
    with open(path, "rb") as fh:
        head = fh.read(64)
        if head[:4] in MAGIC:
            return MAGIC[head[:4]]
        if head[:2] == b"MZ" and len(head) == 64:
            fh.seek(int.from_bytes(head[0x3C:0x40], "little"))
            if fh.read(4) == b"PE\0\0":
                return "PE (Windows)"
    return None


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def sha256(path, algorithm="sha256"):
    h = hashlib.new(algorithm)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def meta(dist_info):
    name = version = None
    for line in (dist_info / "METADATA").read_text(encoding="utf-8", errors="replace").splitlines():
        if line.startswith("Name: ") and name is None:
            name = line[6:].strip()
        elif line.startswith("Version: ") and version is None:
            version = line[9:].strip()
        elif not line:
            break
    return name, version


def direct_requirements():
    out = {}
    for line in (PROJECT / "requirements.txt").read_text().splitlines():
        line = line.split("#")[0].strip()
        if "==" in line:
            n, v = line.split("==", 1)
            out[norm(n)] = v.strip()
    return out


def artifact_format(path):
    data = path.read_bytes()
    if data.startswith(b"BC\xc0\xde"):
        return "QIR (LLVM bitcode)"
    if data.startswith(b"QISKIT"):
        return "QPY (Qiskit binary circuit)"
    text = data.decode("utf-8", errors="replace")
    if "; ModuleID" in text and "__quantum__qis__" in text:
        return "QIR (LLVM text)"
    m = re.search(r"^OPENQASM (\d)\.0;", text, re.M)
    if m:
        return f"OpenQASM {m.group(1)}.0"
    return "unknown"


WRITER = {
    "bell_cirq": "cirq-core",
    "ry_cnot_pennylane": "pennylane",
    "ghz_qiskit": "qiskit",
    "bell_pyqir": "pyqir",
}


def main():
    direct = direct_requirements()
    dists = []
    owner = {}
    for di in sorted(SITE.glob("*.dist-info")):
        name, version = meta(di)
        key = norm(name)
        role = "direct" if key in direct else "transitive"
        dists.append({"name": name, "key": key, "version": version, "role": role, "sdk": SDK.get(key),
                      "metadata_file_hashes": [sha256(di / "METADATA", "sha1"), sha256(di / "METADATA")]})
        record = di / "RECORD"
        if record.exists():
            for line in record.read_text(encoding="utf-8").splitlines():
                rel = line.split(",")[0]
                owner[str((SITE / rel).resolve())] = key

    for k, v in direct.items():
        found = [d for d in dists if d["key"] == k]
        if not found or found[0]["version"] != v:
            sys.exit(f"requirements.txt pins {k}=={v} but the venv has {found}")

    binaries = []
    for f in sorted(SITE.rglob("*")):
        if not f.is_file() or f.is_symlink():
            continue
        fmt = binary_format(f)
        if fmt:
            key = owner.get(str(f.resolve()))
            binaries.append({
                "path": str(f.relative_to(PROJECT)),
                "name": f.name,
                "format": fmt,
                "distribution": key,
                "sdk": SDK.get(key) if key else None,
                "sha256": sha256(f),
                "bytes": f.stat().st_size,
            })

    native = next(SITE.glob("pyqir/_native*.so"))
    blob = native.read_bytes()
    m = re.search(rb"(\d+\.\d+\.\d+) ([0-9a-f]{40})", blob)
    embedded = []
    if m:
        embedded.append({
            "name": "LLVM",
            "version": m.group(1).decode(),
            "inside": str(native.relative_to(PROJECT)),
            "distribution": "pyqir",
            "evidence": f"the string '{m.group(0).decode()}' (release and LLVM commit) in the library",
        })

    # SBOMs that wheels carry in .dist-info/sboms/ (PEP 770): which distributions ship one, and what it lists.
    wheel_sboms = []
    for sbom in sorted(SITE.glob("*.dist-info/sboms/*.json")):
        name, version = meta(sbom.parent.parent)
        listed = []

        def rec(items):
            for c in items or []:
                if c.get("name"):
                    listed.append({"name": c["name"], "version": c.get("version")})
                rec(c.get("components"))

        rec(json.loads(sbom.read_text(encoding="utf-8")).get("components"))
        wheel_sboms.append({"distribution": norm(name), "version": version,
                            "file": str(sbom.relative_to(PROJECT)), "components": listed})

    artifacts = []
    for f in sorted((PROJECT / "artifacts").rglob("*")):
        if f.is_file():
            stem = f.stem.replace("_transpiled", "").replace("_cz", "")
            artifacts.append({
                "path": str(f.relative_to(PROJECT)),
                "name": f.name,
                "format": artifact_format(f),
                "compiled": f.parts[-2] == "compiled",
                "written_by": WRITER.get(stem),
                "sha256": sha256(f),
                "bytes": f.stat().st_size,
            })

    oracle = {
        "about": "What project/ really holds, read from the files before any SBOM generator ran.",
        "python_site_packages": str(SITE.relative_to(PROJECT)),
        "distributions": dists,
        "native_binaries": binaries,
        "embedded_components": embedded,
        "wheel_sboms": wheel_sboms,
        "artifacts": artifacts,
    }
    (HERE / "oracle.json").write_text(json.dumps(oracle, indent=2) + "\n")

    sdk_bins = [b for b in binaries if b["sdk"]]
    print(f"distributions: {len(dists)} ({sum(d['role'] == 'direct' for d in dists)} direct, "
          f"{sum(d['role'] == 'transitive' for d in dists)} transitive; {sum(bool(d['sdk']) for d in dists)} SDK)")
    print(f"native binaries: {len(binaries)} ({len(sdk_bins)} in SDK distributions, "
          f"{sum(b['distribution'] is None for b in binaries)} in no RECORD; "
          + ", ".join(f"{f} {sum(b['format'] == f for b in binaries)}"
                      for f in sorted({b["format"] for b in binaries})) + ")")
    for b in sdk_bins:
        print(f"  {b['distribution']:22} {b['name']:48} {b['bytes']:>9}  {b['sha256'][:12]}")
    for e in embedded:
        print(f"embedded: {e['name']} {e['version']} inside {e['inside']}")
    native_sdk = sorted({b["distribution"] for b in sdk_bins})
    print(f"SBOMs inside wheels (PEP 770): {len(wheel_sboms)}")
    for w in wheel_sboms:
        print(f"  {w['distribution']:22} {len(w['components']):>4} components  {w['file']}")
    print(f"SDK distributions with native code: {', '.join(native_sdk)}; with an SBOM inside: "
          f"{', '.join(d for d in native_sdk if any(w['distribution'] == d for w in wheel_sboms)) or 'none'}")
    print(f"artifacts: {len(artifacts)}")
    for a in artifacts:
        print(f"  {a['path']:42} {a['format']:28} {a['bytes']:>5}  {a['sha256'][:12]}")


if __name__ == "__main__":
    main()
