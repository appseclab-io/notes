"""Reads the CBOM of each release against the lab's cases: is the key named, is the certificate
listed, and what does cdx:crypto:parseIssues say on each. Prints the tables, writes verdicts.csv.

  python3 -I tables.py <cases folder> <version>...
"""
import csv, json, sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
cases = sorted(p.stem for p in Path(sys.argv[1]).glob("*.json"))
versions = sys.argv[2:]
assert len(cases) == 44, len(cases)


def walk(components):
    for c in components or []:
        yield c
        yield from walk(c.get("components"))


def read(version):
    bom = json.loads((HERE / "cboms" / f"cbom-{version}.json").read_text())
    tool = next(c["version"] for c in bom["metadata"]["tools"]["components"] if c["name"] == "cdxgen")
    assert tool == version, (tool, version)
    out = defaultdict(lambda: dict(key="", listed=False, key_issues=set(), cert_issues=set()))
    for c in walk(bom["components"]):
        kind = c.get("cryptoProperties", {}).get("assetType")
        places = [o.get("location", "") for o in c.get("evidence", {}).get("occurrences", [])]
        places += [p["value"] for p in c.get("properties", []) if p["name"] == "internal:SrcFile"]
        issues = {i.strip() for p in c.get("properties", []) if p["name"] == "cdx:crypto:parseIssues" for i in p["value"].split(",")}
        matched = 0
        for case in cases:
            if kind == "certificate" and c["name"].endswith(f"lab 029 {case}"):
                out[case]["listed"] = True
                out[case]["cert_issues"] |= issues
                matched += 1
            if kind == "related-crypto-material" and any(p.endswith((f"{case}.crt", f"{case}.pub.pem")) for p in places):
                out[case]["key_issues"] |= issues
                matched += 1
                if c["name"] != "pem-public-key" and not c["name"].endswith(".pub.pem"):
                    out[case]["key"] = c["name"]
        assert matched == (kind in ("certificate", "related-crypto-material")), (version, c["name"], matched)
        assert matched or not issues, (version, c["name"], issues)
    return out


views = {v: read(v) for v in versions}
say = lambda s: ", ".join(sorted(s)) or "-"

print("release   certificates listed   cases with an issue   on the key   on the certificate")
for v in versions:
    r = [views[v][c] for c in cases]
    print(f"{v:<10}{sum(x['listed'] for x in r):>5} of 44{sum(bool(x['key_issues'] | x['cert_issues']) for x in r):>20}"
          f"{sum(bool(x['key_issues']) for x in r):>18}{sum(bool(x['cert_issues']) for x in r):>18}")

rows = []
for v in versions:
    print(f"\n{v}\n{'case':<31}{'name of the key':<18}{'certificate':<13}{'issue on the key':<24}issue on the certificate")
    for c in cases:
        x = views[v][c]
        print(f"{c:<31}{x['key'] or '(none)':<18}{'listed' if x['listed'] else 'missing':<13}{say(x['key_issues']):<24}{say(x['cert_issues'])}")
        rows.append([v, c, x["key"], "yes" if x["listed"] else "no", say(x["key_issues"]), say(x["cert_issues"])])

with open(HERE / "verdicts.csv", "w", newline="") as f:
    w = csv.writer(f, lineterminator="\n")
    w.writerow(["cdxgen", "case", "key_name", "certificate_listed", "key_issues", "certificate_issues"])
    w.writerows(rows)
