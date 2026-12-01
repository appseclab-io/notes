"""Prints, for each case folder and each scan, what the CBOM lists: the certificates by name, and whether a
keystore entry says it could not be read.

usage: python3 read-cases.py <folder with cbom-<scan>-<case>.json> <scan> [<scan> ...]
"""
import json
import pathlib
import sys

work = pathlib.Path(sys.argv[1])
scans = sys.argv[2:]
cases = sorted({p.name.split("-", 2)[2].removesuffix(".json") for p in work.glob("cbom-*-*.json")})
NAMES = {"release": "13.9.0", "merged": "master", "noplugin": "13.9.0, plugin not available"}


def listed(path):
    bom = json.loads(path.read_text())
    certs, other = [], []
    for c in bom.get("components", []):
        cp = c.get("cryptoProperties", {})
        if cp.get("assetType") == "certificate":
            certs.append(c["name"])
        elif cp.get("relatedCryptoMaterialProperties", {}).get("type") == "other":
            unreadable = any(p["name"] == "cdx:crypto:keystoreReadable" and p["value"] == "false" for p in c.get("properties", []))
            other.append(f"keystore entry{', keystoreReadable=false' if unreadable else ''}")
    return ", ".join(sorted(certs) + other) or "nothing"


width = max(len(c) for c in cases)
for case in cases:
    for i, scan in enumerate(scans):
        path = work / f"cbom-{scan}-{case}.json"
        if path.exists():
            print(f"{case if i == 0 else '':<{width}}  {NAMES[scan]:<29} {listed(path)}")
