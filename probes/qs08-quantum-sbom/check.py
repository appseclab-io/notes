"""Counts what each CycloneDX SBOM records of what oracle.json says is in project/.

    python3 -I check.py sboms/*.json            one block per SBOM
    python3 -I check.py --detail sboms/*.json   also every miss, by name

Rules, the same for every SBOM:

  distribution   found when a component has a pkg:pypi purl (or a name) equal to the distribution's normalised
                 name AND the same version. A name with another version is a miss. For the SDK distributions it
                 also says whether the component carries a hash, and whether that hash is only the hash of the
                 installed METADATA file (which identifies no wheel and no deployed artifact).
  native binary  "listed" when the SBOM holds its SHA-256 anywhere, or a string anywhere in the SBOM (a component
                 name, a purl, an evidence location, a property value) contains its path inside site-packages,
                 for example "qiskit/_accelerate.abi3.so".
  embedded       the LLVM release compiled into PyQIR: found when a component is named LLVM (any case, alone or
                 with a prefix such as "llvm-project") with that exact version. llvm-sys, the Rust crate that binds
                 to LLVM, is reported on its own line and does not count.
  wheel SBOM     for each SBOM a wheel ships in .dist-info/sboms/ (PEP 770): how many of its components (name and
                 version) the generated SBOM also has.
  artifact       "mentioned" when a string anywhere in the SBOM contains the artifact's path under artifacts/,
                 for example "qir/bell_pyqir.ll"; "hashed" when the SBOM holds the artifact's SHA-256 anywhere.
  tie            whether the SBOM's subject (metadata.component) carries a hash, and how many planted artifacts
                 the SBOM ties to by their SHA-256.

Every count is recomputed from oracle.json and the SBOM files; nothing is read from the network.
"""

import gzip
import json
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def walk(node, strings, hashes):
    if isinstance(node, dict):
        if "alg" in node and "content" in node and isinstance(node["content"], str):
            hashes.add((node["alg"].upper(), node["content"].lower()))
        for v in node.values():
            walk(v, strings, hashes)
    elif isinstance(node, list):
        for v in node:
            walk(v, strings, hashes)
    elif isinstance(node, str):
        strings.append(node)


def components(bom):
    out = []

    def rec(items):
        for c in items or []:
            out.append(c)
            rec(c.get("components"))

    rec(bom.get("components"))
    return out


def purl_name_version(purl):
    m = re.match(r"pkg:pypi/([^@?#]+)@([^?#]+)", purl or "")
    if not m:
        return None
    return norm(m.group(1).replace("%2B", "+")), m.group(2)


def check(path, oracle, detail):
    raw = Path(path).read_bytes()
    bom = json.loads(gzip.decompress(raw) if path.endswith(".gz") else raw)
    comps = components(bom)
    strings, hashes = [], set()
    walk(bom, strings, hashes)
    sha256s = {c for a, c in hashes if a in ("SHA-256", "SHA256")}
    blob = "\n".join(strings)

    pypi = set()
    for c in comps:
        nv = purl_name_version(c.get("purl"))
        if nv:
            pypi.add(nv)
        elif c.get("name") and c.get("version") and not (c.get("purl") or "").startswith("pkg:"):
            pypi.add((norm(c["name"]), c["version"]))

    tools = bom.get("metadata", {}).get("tools", {})
    tool_list = tools.get("components", []) if isinstance(tools, dict) else tools
    tool = ", ".join(f"{t.get('name')} {t.get('version', '')}".strip() for t in tool_list if t.get("name")) or "?"
    kinds = Counter((c.get("purl") or "").split("/")[0] or f"no purl, {c.get('type')}" for c in comps)

    lines = [f"== {Path(path).name}  ({tool})",
             f"   components: {len(comps)}  " + ", ".join(f"{k} {n}" for k, n in sorted(kinds.items()))]
    misses = {}

    def row(label, found, total, miss=None, note=""):
        lines.append(f"   {label:52} {found:>4} of {total:<4}{note}")
        if miss:
            misses[label] = miss

    dists = oracle["distributions"]
    have = lambda d: (d["key"], d["version"]) in pypi  # noqa: E731
    sdk = [d for d in dists if d["sdk"]]
    direct = [d for d in dists if d["role"] == "direct"]
    trans = [d for d in dists if d["role"] == "transitive"]
    def sdk_hashes(d):
        out = set()
        for c in comps:
            if purl_name_version(c.get("purl")) == (d["key"], d["version"]):
                out |= {h.get("content", "").lower() for h in c.get("hashes") or []}
        return out

    hashed = [d for d in sdk if sdk_hashes(d)]
    of_metadata = [d for d in hashed if sdk_hashes(d) <= set(d["metadata_file_hashes"])]
    row("SDK distributions, name and version", sum(map(have, sdk)), len(sdk),
        [f"{d['name']} {d['version']}" for d in sdk if not have(d)])
    row("  of them with a hash on the component", len(hashed), len(sdk),
        note=f"  ({len(of_metadata)} of these: only the hash of the METADATA file)" if hashed else "")
    row("direct (requirements.txt)", sum(map(have, direct)), len(direct),
        [f"{d['name']} {d['version']}" for d in direct if not have(d)])
    row("transitive (installed in the venv)", sum(map(have, trans)), len(trans),
        [f"{d['name']} {d['version']}" for d in trans if not have(d)])

    site = oracle["python_site_packages"] + "/"

    def listed(b):
        return b["sha256"] in sha256s or b["path"][len(site):] in blob

    bins = oracle["native_binaries"]
    sdk_bins = [b for b in bins if b["sdk"]]
    row("native binaries in the SDK wheels, listed", sum(map(listed, sdk_bins)), len(sdk_bins),
        [f"{b['distribution']}: {b['path'][len(site):]}" for b in sdk_bins if not listed(b)])
    row("native binaries in the whole venv, listed", sum(map(listed, bins)), len(bins),
        note="  (" + ", ".join(f"{f} {n}" for f, n in sorted(Counter(b["format"] for b in bins if listed(b)).items()))
        + ")" if any(map(listed, bins)) else "")

    for e in oracle["embedded_components"]:
        hit = any(re.fullmatch(r"(llvm|llvm-project|llvm project)", (c.get("name") or "").lower())
                  and c.get("version") == e["version"] for c in comps)
        row(f"{e['name']} {e['version']} compiled into {e['distribution']}", int(hit), 1)
        sys_crate = [f"{c.get('name')} {c.get('version')}" for c in comps if (c.get("name") or "") == "llvm-sys"]
        lines.append(f"   {'  (llvm-sys, the Rust binding crate)':52} {', '.join(sys_crate) or 'absent'}")

    names = {((c.get("name") or "").lower(), c.get("version")) for c in comps}
    for w in oracle["wheel_sboms"]:
        inner = w["components"]
        carried = sum(((c["name"] or "").lower(), c["version"]) in names for c in inner)
        row(f"SBOM inside the {w['distribution']} wheel (PEP 770), carried", carried, len(inner))

    arts = oracle["artifacts"]

    def mentioned(a):
        return a["path"].split("artifacts/", 1)[1] in blob

    def hashed(a):
        return a["sha256"] in sha256s

    groups = [("OpenQASM 2.0 and 3.0 files", lambda a: a["format"].startswith("OpenQASM")),
              ("QIR files (.ll and .bc)", lambda a: a["format"].startswith("QIR")),
              ("compiled or transpiled outputs", lambda a: a["compiled"])]
    for label, pick in groups:
        sel = [a for a in arts if pick(a)]
        row(f"{label}, mentioned", sum(map(mentioned, sel)), len(sel),
            [a["path"] for a in sel if not mentioned(a)])
        row(f"{label}, with their SHA-256", sum(map(hashed, sel)), len(sel))
    row("all planted artifacts, mentioned", sum(map(mentioned, arts)), len(arts))
    row("all planted artifacts, with their SHA-256", sum(map(hashed, arts)), len(arts))

    subject = bom.get("metadata", {}).get("component") or {}
    lines.append(f"   {'subject (metadata.component) has a hash':52} "
                 f"{'yes' if subject.get('hashes') else 'no'}  "
                 f"(subject: {subject.get('type', '?')} '{subject.get('name', '?')}')")
    lines.append(f"   {'formulation section':52} {'present' if bom.get('formulation') else 'absent'}")

    if detail:
        for label, miss in misses.items():
            lines.append(f"   missed, {label.strip()}: " + "; ".join(miss))
    return "\n".join(lines)


def main():
    args = sys.argv[1:]
    detail = "--detail" in args
    files = [a for a in args if a != "--detail"]
    oracle = json.loads((HERE / "oracle.json").read_text())
    for f in files:
        print(check(f, oracle, detail))
        print()


if __name__ == "__main__":
    main()
