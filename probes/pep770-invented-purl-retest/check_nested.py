"""Compares what cdxgen wrote for each embedded component with what the embedded document states.

    python3 -I check.py

A faithful copy keeps the document's purl, keeps its CPE, and adds no purl the document did not state. For each
component of each case, in each place (wheel, installed distribution), this prints the component as cdxgen wrote it
and a verdict:

  kept      the purl stated in the document is the purl written, or both are absent
  invented  the document states no purl and cdxgen wrote one
  changed   the document states a purl and cdxgen wrote another
  missing   the component is not in the output

It also says whether a stated CPE survived, and whether an invented pkg:pypi name is one PyPI could hold at all.
Exits 1 when a scan is missing or a component cannot be found, so a broken run is not read as a result.
"""

import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
ORACLE = json.loads((HERE / "oracle.json").read_text())
# The folder of SBOMs to judge: the first argument, or sboms/ beside this file.
SBOMS = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "sboms"
PLACES = ("wheel", "installed")
# The packaging specification's rule for a distribution name.
PYPI_NAME = re.compile(r"^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$", re.IGNORECASE)


def embedded(bom):
    """Components cdxgen took from an embedded SBOM, by name, at any depth.

    cdxgen 13.9.0 lists them at the top level; master (13.10.0) nests them under the distribution
    that carries the document. Only where they are looked for changes; the verdicts do not."""
    found = {}

    def walk(comps):
        for comp in comps:
            if any(p.get("name") == "cdx:embeddedSbom:source" for p in comp.get("properties", [])):
                found.setdefault(comp.get("name"), []).append(comp)
            walk(comp.get("components", []))

    walk(bom.get("components", []))
    return found


def pypi_name_ok(purl):
    if not purl or not purl.startswith("pkg:pypi/"):
        return None
    path = purl[len("pkg:pypi/"):].split("@")[0].split("?")[0].split("#")[0]
    return "/" not in path and bool(PYPI_NAME.match(unquote(path)))


def judge(want, comps):
    if len(comps) != 1:
        return None, "missing" if not comps else f"{len(comps)} found"
    comp = comps[0]
    written = comp.get("purl")
    if written == want["purl"]:
        verdict = "kept"
    elif want["purl"] is None:
        verdict = "invented"
    else:
        verdict = "changed"
    notes = []
    if want["cpe"]:
        notes.append("cpe kept" if comp.get("cpe") == want["cpe"] else "cpe dropped")
    if verdict == "invented":
        ok = pypi_name_ok(written)
        if ok is not None:
            notes.append("valid PyPI name" if ok else "not a valid PyPI name")
    return comp, verdict + (f" ({', '.join(notes)})" if notes else "")


def main():
    broken = 0
    tally = {}
    lines = []
    pillow = []
    for case, spec in ORACLE.items():
        for place in PLACES:
            out = SBOMS / f"{case}-{place}.json"
            found = embedded(json.loads(out.read_text())) if out.exists() else {}
            for want in spec["components"]:
                comp, verdict = judge(want, found.get(want["name"], []))
                key = verdict.split(" ")[0]
                tally[key] = tally.get(key, 0) + 1
                broken += key not in ("kept", "invented", "changed")
                row = (case, place, spec, want, comp, verdict)
                (pillow if case == "p01" else lines).append(row)

    print("One component per case, each case scanned alone, once as a wheel and once installed\n")
    print(f"{'case':<5} {'place':<10} {'format':<14} {'what the case varies':<58} {'stated purl':<31} "
          f"{'written purl':<32} {'bom-ref written':<27} verdict")
    for case, place, spec, want, comp, verdict in lines:
        print(f"{case:<5} {place:<10} {spec['format']:<14} {spec['varies'][:58]:<58} {(want['purl'] or '-'):<31} "
              f"{((comp or {}).get('purl') or '-'):<32} {((comp or {}).get('bom-ref') or '-')[:27]:<27} {verdict}")

    print("\nCase p01: Pillow 13.0.0's SBOM, as its PyPI wheel ships it\n")
    print(f"{'place':<10} {'name':<24} {'version':<8} {'stated purl':<40} {'written purl':<48} verdict")
    for case, place, spec, want, comp, verdict in pillow:
        print(f"{place:<10} {want['name'][:24]:<24} {((comp or {}).get('version') or '-'):<8} "
              f"{(want['purl'] or '-'):<40} {((comp or {}).get('purl') or '-'):<48} {verdict}")

    print()
    print("verdicts per component and place: " + ", ".join(f"{k} {v}" for k, v in sorted(tally.items())))
    small = [(c, s) for c, s in ORACLE.items() if c != "p01"]
    no_purl = [c for c, s in small if s["components"][0]["purl"] is None]
    invented = [c for c in no_purl if all(r[5].startswith("invented") for r in lines if r[0] == c)]
    print(f"small cases: {len(small)}; their document states no purl: {len(no_purl)}; "
          f"cdxgen wrote one in both places: {len(invented)} ({' '.join(invented)})")
    print(f"left without a purl as stated: {' '.join(c for c in no_purl if c not in invented)}; "
          f"controls with a purl kept in both places: "
          f"{sum(1 for c, s in small if s['components'][0]['purl'] and all(r[5] == 'kept' for r in lines if r[0] == c))}"
          f" of {sum(1 for c, s in small if s['components'][0]['purl'])}")
    p_wheel = [r for r in pillow if r[1] == "wheel"]
    print(f"Pillow, per place: {len(p_wheel)} components, {sum(1 for r in p_wheel if r[3]['purl'])} with a stated purl, "
          f"kept {sum(1 for r in p_wheel if r[5] == 'kept' and r[3]['purl'])}; "
          f"{sum(1 for r in p_wheel if not r[3]['purl'])} without, invented "
          f"{sum(1 for r in p_wheel if r[5].startswith('invented'))}; "
          f"places that agree: {all(a[5] == b[5] for a, b in zip(p_wheel, (r for r in pillow if r[1] == 'installed')))}")
    return 1 if broken else 0


if __name__ == "__main__":
    sys.exit(main())
