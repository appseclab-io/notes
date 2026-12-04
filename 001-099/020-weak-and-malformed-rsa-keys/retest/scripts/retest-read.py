"""Retest of lab 020: reads the CBOMs of five sets and checks every file against what was written.

usage: python3 -I retest-read.py <lab folder> [--csv out.csv]

Sets: release (13.9.0), noplugin (13.9.0, plugin not available), fixed (master + plugin of main),
fixedold (master + plugin 4.4.0), fixednoplugin (master, plugin not available).
The oracle is the manifest (n and e of each key), der.py (the SPKI as written) and the certificate file itself.
"""
import collections
import csv
import hashlib
import json
import pathlib
import re
import sys

LAB = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(LAB))
import der  # noqa: E402

WORK, GRID = LAB / "work", LAB / "grid"
PATH_RE = re.compile(r"(k\d\d-[a-z0-9-]+/f\d-[a-z0-9-]+/c\d-[a-z0-9-]+\.[a-z0-9]+)")
SETS = ["release", "noplugin", "fixed", "fixedold", "fixednoplugin"]
LABEL = {"release": "13.9.0", "noplugin": "13.9.0, no plugin", "fixed": "master + plugin main",
         "fixedold": "master + plugin 4.4.0", "fixednoplugin": "master, no plugin"}

manifest = json.loads((GRID / "manifest.json").read_text())
KEYS = [k["key"] for k in manifest["keys"]]
GROUP = {k["key"]: k["group"] for k in manifest["keys"]}
NUMBERS = {k["key"]: (int(k["n"], 16), int(k["e"], 16)) for k in manifest["keys"]}
FILES = manifest["files"]
FORMS = sorted({f["form"] for f in FILES})
CONTAINERS = sorted({f["container"] for f in FILES})
SHORT = {c: c.split("-", 1)[0] for c in CONTAINERS}


def subject(f):
    return f"CN=lab 020 {f['key']} {f['form']}"


def where(component):
    locations = [o.get("location", "") for o in component.get("evidence", {}).get("occurrences", [])]
    locations += [p["value"] for p in component.get("properties", []) if p["name"] == "internal:SrcFile"]
    return locations


def prop(component, name):
    return next((p["value"] for p in component.get("properties", []) if p["name"] == name), None)


def table(title, rows, header):
    print(f"\n{title}")
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows)]
    for row in [header, *rows]:
        print("  ".join(str(x).ljust(w) if i == 0 else str(x).rjust(w) for i, (x, w) in enumerate(zip(row, widths))))


# ---- the oracle ---------------------------------------------------------------------------------------------------

ORACLE = {}
for f in FILES:
    n, e = NUMBERS[f["key"]]
    cert_der = (GRID / f["key"] / f["form"] / "c3-certificate.der").read_bytes()
    spki = der.spki(n, e, f["form"])
    assert spki in cert_der, f["path"]
    ORACLE[f["path"]] = {"bits": n.bit_length(), "e": e, "cert": hashlib.sha256(cert_der).hexdigest(),
                         "spki": hashlib.sha256(spki).hexdigest()}


# ---- one CBOM ------------------------------------------------------------------------------------------------------

def read_set(s):
    out = {}
    for c in CONTAINERS:
        short = SHORT[c]
        bom = json.loads((WORK / f"cbom-{s}-{short}.json").read_text())
        components = bom["components"]
        by_ref = {x.get("bom-ref"): x for x in components}
        at = collections.defaultdict(list)
        for x in components:
            for hit in {h.group(1) for h in map(PATH_RE.search, where(x)) if h}:
                at[hit].append(x)
        for f in (f for f in FILES if f["container"] == c):
            r = {"verdict": "x", "ours": 0, "issuer": False, "keystore": None, "cert": None, "key": None}
            for comp in at.get(f["path"], []):
                cp = comp.get("cryptoProperties", {})
                rcm = cp.get("relatedCryptoMaterialProperties", {})
                if cp.get("assetType") == "certificate":
                    props = cp["certificateProperties"]
                    if props.get("subjectName") == subject(f):
                        r["ours"] += 1
                        r["verdict"] = "L"
                        r["cert"] = comp
                        ref = next((x["ref"] for x in props.get("relatedCryptographicAssets", []) if x["type"] == "publicKey"), None)
                        r["key"] = by_ref.get(ref)
                        r["keyref"] = ref
                    elif props.get("subjectName") == "CN=lab 020 issuer":
                        r["issuer"] = True
                elif short == "c1" and rcm.get("type") == "public-key":
                    r["ours"] += 1
                    r["verdict"] = "P"
                    r["key"] = comp
                elif rcm.get("type") == "other":
                    r["keystore"] = comp
            if r["verdict"] == "x" and r["keystore"] is not None:
                r["verdict"] = "U" if prop(r["keystore"], "cdx:crypto:keystoreReadable") == "false" else "K"
            out[f["path"]] = r
    return out


def facts(r):
    """What the entry says, flattened."""
    cert, key = r.get("cert"), r.get("key")
    d = {}
    if cert is not None:
        cp = cert["cryptoProperties"]["certificateProperties"]
        d["cert_fp"] = (cp.get("fingerprint") or {}).get("content")
        d["cert_alg"] = prop(cert, "cdx:crypto:algorithm")
        d["cert_strength"] = prop(cert, "cdx:crypto:keyStrength")
        d["cert_oid"] = prop(cert, "cdx:crypto:publicKeyAlgorithmOid")
        d["cert_spki"] = prop(cert, "cdx:crypto:spkiSha256")
        d["issues"] = prop(cert, "cdx:crypto:parseIssues")
    if key is not None:
        rcm = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
        d["key_name"] = key.get("name")
        d["key_size"] = rcm.get("size")
        d["key_fp"] = (rcm.get("fingerprint") or {}).get("content")
        d["key_e"] = prop(key, "cdx:crypto:rsaPublicExponent")
        d["key_issues"] = prop(key, "cdx:crypto:parseIssues")
        d["key_oid"] = prop(key, "cdx:crypto:publicKeyAlgorithmOid")
        d["key_spki"] = prop(key, "cdx:crypto:spkiSha256")
    return d


def main():
    data = {s: read_set(s) for s in SETS if (WORK / f"cbom-{s}-c1.json").exists()}
    sets = list(data)
    old_plugin = json.loads((WORK / "trustinspector.json").read_text())
    strict_ok = set()
    for m in old_plugin.get("materials", []):
        if m.get("kind") == "certificate" and "issuer" not in (m.get("subject") or ""):
            strict_ok.add(m.get("subject"))

    # 1. listed, by set and container
    rows = []
    for c in CONTAINERS:
        letter = "P" if SHORT[c] == "c1" else "L"
        rows.append([c] + [f"{sum(data[s][f['path']]['verdict'] == letter for f in FILES if f['container'] == c)}/128" for s in sets])
    rows.append(["all eight"] + [str(sum(data[s][f["path"]]["verdict"] in ("L", "P") for f in FILES)) + "/1024" for s in sets])
    rows.append(["c2-c7 (the six the plugin reads)"] + [
        str(sum(data[s][f["path"]]["verdict"] == "L" for f in FILES if SHORT[f["container"]] not in ("c1", "c8"))) + "/768" for s in sets])
    table("1. Files whose certificate (c1: public key) is listed, by set", rows, ["file", *[LABEL[s] for s in sets]])

    # 2. what the files not listed get
    print("\n2. What the files not listed get")
    for s in sets:
        kinds = collections.Counter((f["container"], data[s][f["path"]]["verdict"]) for f in FILES
                                    if data[s][f["path"]]["verdict"] not in ("L", "P"))
        words = {"U": "a keystore entry marked keystoreReadable false", "K": "a keystore entry", "x": "nothing"}
        print(f"  {LABEL[s]}: " + ("; ".join(f"{c} {n} {words[v]}" for (c, v), n in sorted(kinds.items())) or "none"))

    # 3. more than one entry for one certificate, issuer, keystore
    print("\n3. Entries per file")
    for s in sets:
        dup = [p for p, r in data[s].items() if r["ours"] > 1]
        two = [f for f in FILES if SHORT[f["container"]] in ("c4", "c5", "c7")]
        iss = sum(data[s][f["path"]]["issuer"] for f in two)
        ks = collections.Counter((SHORT[f["container"]], prop(data[s][f["path"]]["keystore"], "cdx:crypto:keystoreReadable"))
                                 for f in FILES if data[s][f["path"]]["keystore"] is not None)
        print(f"  {LABEL[s]}: files with our certificate listed twice or more: {len(dup)}; issuer listed from the files"
              f" with two certificates (c4, c5, c7): {iss}/{len(two)}; keystore entries (container, keystoreReadable):"
              f" {dict(sorted(ks.items(), key=str))}")

    # 4. the facts against the oracle
    print("\n4. What a listed entry says, against what was written (only entries that state the fact are counted)")
    problems = collections.defaultdict(list)
    for s in sets:
        n_fp = n_spki = n_size = n_e = n_strength = 0
        bad = collections.Counter()
        missing = collections.Counter()
        for f in FILES:
            r = data[s][f["path"]]
            if r["verdict"] not in ("L", "P"):
                continue
            d, o = facts(r), ORACLE[f["path"]]
            if r["verdict"] == "L":
                if d.get("cert_fp") is not None:
                    n_fp += 1
                    if d["cert_fp"].lower() != o["cert"]:
                        bad["certificate fingerprint"] += 1
                        problems[(s, "certificate fingerprint")].append(f["path"])
                if r["key"] is None:
                    bad["no key entry behind the certificate"] += 1
                    problems[(s, "no key entry")].append(f["path"])
                if d.get("cert_strength") is not None:
                    n_strength += 1
                    if int(d["cert_strength"]) != o["bits"]:
                        bad["keyStrength of the certificate"] += 1
                        problems[(s, "keyStrength")].append(f["path"])
            for name in ("cert_spki", "key_spki", "key_fp"):
                if d.get(name) is not None:
                    n_spki += 1
                    if d[name].lower() != o["spki"]:
                        bad[f"SPKI SHA-256 ({name})"] += 1
                        problems[(s, name)].append(f["path"])
            if d.get("key_size") is not None:
                n_size += 1
                if d["key_size"] != o["bits"]:
                    bad["size of the key entry"] += 1
                    problems[(s, "key size")].append(f["path"])
            elif r["key"] is not None:
                missing[f"{f['form']}: key entry with no size"] += 1
            if d.get("key_e") is not None:
                n_e += 1
                if int(d["key_e"]) != o["e"]:
                    bad["rsaPublicExponent"] += 1
                    problems[(s, "exponent")].append(f["path"])
            elif r["key"] is not None:
                missing[f"{f['form']}: key entry with no exponent"] += 1
        print(f"  {LABEL[s]}: certificate fingerprints stated {n_fp}, SPKI digests {n_spki}, key sizes {n_size},"
              f" exponents {n_e}, keyStrength {n_strength}; wrong: {dict(bad) or 'none'}")
        if s in ("fixed", "fixednoplugin"):
            for k, v in sorted(missing.items()):
                print(f"      {k}: {v}")

    # 5. shapes by form, the fixed sets
    for s in [x for x in ("release", "fixed", "fixedold", "fixednoplugin") if x in sets]:
        shapes = collections.defaultdict(collections.Counter)
        for f in FILES:
            if SHORT[f["container"]] == "c1":
                continue
            r = data[s][f["path"]]
            if r["verdict"] != "L":
                shapes[f["form"]][f"not listed ({r['verdict']})"] += 1
                continue
            d = facts(r)
            name = re.sub(r"\d{4}$", "<bits>", d.get("key_name") or "no key entry")
            shape = (f"key {name}, size {'yes' if d.get('key_size') else 'no'}, e {'yes' if d.get('key_e') else 'no'},"
                     f" cert algorithm {d.get('cert_alg')}, keyStrength {'yes' if d.get('cert_strength') else 'no'},"
                     f" parseIssues {d.get('issues') or '-'}" + (f", key parseIssues {d['key_issues']}" if d.get("key_issues") else ""))
            shapes[f["form"]][shape] += 1
        print(f"\n5. {LABEL[s]}: what the certificate and its key entry say, by form (c2-c8, 112 files a form)")
        for form in FORMS:
            for shape, n in shapes[form].most_common():
                print(f"  {form:<15} {n:>3}  {shape}")

    # 6. c1, the public key files
    for s in [x for x in ("release", "fixed") if x in sets]:
        shapes = collections.defaultdict(collections.Counter)
        for f in FILES:
            if SHORT[f["container"]] != "c1":
                continue
            d = facts(data[s][f["path"]])
            name = re.sub(r"\d{4}$", "<bits>", d.get("key_name") or "no entry")
            shapes[f["form"]][f"key {name}, size {'yes' if d.get('key_size') else 'no'}, e {'yes' if d.get('key_e') else 'no'},"
                              f" parseIssues {d.get('key_issues') or '-'}"] += 1
        print(f"\n6. {LABEL[s]}: the PUBLIC KEY files (c1), by form (16 a form)")
        for form in FORMS:
            for shape, n in shapes[form].most_common():
                print(f"  {form:<15} {n:>3}  {shape}")

    # 7. parseIssues against a strict parser (Go 1.27.4, the plugin 4.4.0 run alone)
    for s in [x for x in ("fixed", "fixedold", "fixednoplugin") if x in sets]:
        both = flagged_only = strict_only = neither = 0
        odd = []
        for f in FILES:
            if SHORT[f["container"]] == "c1":
                continue
            r = data[s][f["path"]]
            if r["verdict"] != "L":
                continue
            refused = subject(f) not in strict_ok
            flagged = bool(facts(r).get("issues"))
            if refused and flagged:
                both += 1
            elif refused:
                strict_only += 1
                odd.append(f["path"])
            elif flagged:
                flagged_only += 1
                odd.append(f["path"])
            else:
                neither += 1
        print(f"\n7. {LABEL[s]}: certificates Go's parser refuses and parseIssues: refused and marked {both}, refused and"
              f" not marked {strict_only}, marked and not refused {flagged_only}, neither {neither}")
        for p in odd[:6]:
            print(f"      {p}")

    # 8. the same file, the three fixed sets compared
    if all(x in sets for x in ("fixed", "fixedold", "fixednoplugin")):
        print("\n8. The same certificate, with the plugin of main and without a plugin: facts that differ (master)")
        diff = collections.Counter()
        example = {}
        for f in FILES:
            a, b = data["fixed"][f["path"]], data["fixednoplugin"][f["path"]]
            if a["verdict"] != b["verdict"]:
                diff[f"{SHORT[f['container']]}: listed as {a['verdict']} with the plugin, {b['verdict']} without"] += 1
                continue
            da, db = facts(a), facts(b)
            for k in sorted(set(da) | set(db)):
                if da.get(k) != db.get(k):
                    key = f"{SHORT[f['container']]} {k}: {'stated' if da.get(k) is not None else 'absent'} with the plugin, {'stated' if db.get(k) is not None else 'absent'} without"
                    if da.get(k) is not None and db.get(k) is not None:
                        key = f"{SHORT[f['container']]} {k}: two different values"
                    diff[key] += 1
                    example.setdefault(key, (f["path"], da.get(k), db.get(k)))
        for k, n in sorted(diff.items()):
            print(f"  {n:>4}  {k}" + (f"   e.g. {example[k][0]}: {str(example[k][1])[:40]} / {str(example[k][2])[:40]}" if k in example else ""))
        if not diff:
            print("  none")

    for (s, what), paths in sorted(problems.items()):
        print(f"\nWRONG {LABEL[s]}, {what}: {len(paths)} files, e.g. {paths[:4]}")

    if "--csv" in sys.argv:
        out_path = sys.argv[sys.argv.index("--csv") + 1]
        with open(out_path, "w", newline="") as fh:
            out = csv.writer(fh)
            out.writerow(["file", "key", "group", "form", "container", "strict_parser",
                          *[f"{s}_{k}" for s in sets for k in ("verdict", "key", "size", "e_stated", "issues")]])
            for f in FILES:
                row = [f["path"], f["key"], f["group"], f["form"], f["container"],
                       "n/a" if SHORT[f["container"]] == "c1" else ("reads" if subject(f) in strict_ok else "refuses")]
                for s in sets:
                    r = data[s][f["path"]]
                    d = facts(r)
                    row += [r["verdict"], d.get("key_name") or "", d.get("key_size") or "", "yes" if d.get("key_e") else "no",
                            d.get("issues") or d.get("key_issues") or ""]
                out.writerow(row)
        print(f"\n{out_path}: {len(FILES)} rows")


main()
