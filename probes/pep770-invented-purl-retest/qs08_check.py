"""Compares what cdxgen wrote for a real venv with qs08-oracle.json.

    python3 -I qs08_check.py qs08-oracle.json <cdxgen SBOM> [<cdxgen SBOM> ...]

A component of an embedded document is looked up in the whole tree (top level and nested), by the distribution
cdxgen names in cdx:embeddedSbom:source and by group, name and version. Verdicts:
  kept      the purl written is the purl stated, or both are absent
  invented  the document states no purl and cdxgen wrote one
  changed   cdxgen wrote another purl
  merged    not found under its own distribution, but a component with the stated purl is in the SBOM
            (two documents list the same crate, and cdxgen keeps one)
  missing   not in the SBOM at all
"""

import collections
import json
import sys

SOURCE = "cdx:embeddedSbom:source"


def tree(components, out):
    for comp in components:
        out.append(comp)
        tree(comp.get("components", []), out)
    return out


def sources(comp):
    return {p.get("value") for p in comp.get("properties", []) if p.get("name") == SOURCE}


def check(oracle, path):
    bom = json.load(open(path, encoding="utf-8"))
    comps = tree(bom.get("components", []), [])
    by_key = collections.defaultdict(list)
    purls = collections.Counter()
    for comp in comps:
        if comp.get("purl"):
            purls[comp["purl"]] += 1
        for src in sources(comp):
            by_key[(src, comp.get("group") or None, comp.get("name"), comp.get("version") or None)].append(comp)
    used = set()
    verdicts = collections.Counter()
    per_doc = collections.defaultdict(collections.Counter)
    rows = []
    for doc in oracle["documents"]:
        dist = doc["distribution"]
        for want in doc["components"]:
            key = (dist, want["group"], want["name"], want["version"])
            found = by_key.get(key, [])
            if found:
                used.update(id(c) for c in found)
                written = {c.get("purl") or None for c in found}
                if written == {want["purl"]}:
                    verdict = "kept"
                elif want["purl"] is None:
                    verdict = "invented"
                else:
                    verdict = "changed"
                shown = ", ".join(sorted(p or "-" for p in written))
            elif want["purl"] and purls[want["purl"]]:
                verdict, shown = "merged", want["purl"]
            else:
                verdict, shown = "missing", ""
            verdicts[verdict] += 1
            per_doc[dist][verdict] += 1
            if verdict != "kept":
                rows.append((dist, want["name"], want["version"] or "-", want["purl"] or "-", shown, verdict))
    extra = [c for c in comps if sources(c) and id(c) not in used]
    nested = sum(1 for c in bom.get("components", []) for _ in tree(c.get("components", []), []))
    tool = bom.get("metadata", {}).get("tools", {})
    tool = tool.get("components", tool) if isinstance(tool, dict) else tool
    version = next((t.get("version") for t in tool or [] if t.get("name") == "cdxgen"), "?")
    print(f"{path}: cdxgen {version}; components in the tree: {len(comps)} ({nested} nested)")
    print(f"  oracle: {oracle['components']} components in {len(oracle['documents'])} documents, "
          f"{oracle['with_purl']} with a stated purl, {oracle['without_purl']} without")
    print("  verdicts: " + ", ".join(f"{k} {v}" for k, v in sorted(verdicts.items())))
    for dist, counts in per_doc.items():
        print(f"  {dist}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    if rows:
        print(f"  {'distribution':<17} {'name':<24} {'version':<9} {'stated purl':<28} {'written purl':<36} verdict")
        for row in rows:
            print(f"  {row[0]:<17} {row[1]:<24} {row[2]:<9} {row[3]:<28} {row[4]:<36} {row[5]}")
    print(f"  components with an embedded source that match no oracle entry: {len(extra)}"
          + (" (" + ", ".join(sorted(f"{c.get('name')}@{c.get('version')}" for c in extra)[:8]) + ")" if extra else ""))
    return verdicts


def main():
    oracle = json.load(open(sys.argv[1], encoding="utf-8"))
    for path in sys.argv[2:]:
        check(oracle, path)
        print()


if __name__ == "__main__":
    main()
