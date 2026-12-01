"""Reads every verdict of the run and prints the tables of results.txt; writes verdicts.csv, one row per file.

usage: python3 read-grid.py                      (after run.sh steps 1 to 5, from the files in work/)
       python3 read-grid.py --debug-log <file>   (step 8: which files a debug run names)
"""
import collections
import csv
import hashlib
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import der  # noqa: E402

WORK = HERE / "work"
GRID = HERE / "grid"
PATH_RE = re.compile(r"(k\d\d-[a-z0-9-]+/f\d-[a-z0-9-]+/c\d-[a-z0-9-]+\.[a-z0-9]+)")
EXTRA_RE = re.compile(r"((?:more/k\d\d-[a-z0-9-]+|negative|written|jks)/[a-z0-9-]+\.[a-z0-9]+)")
SET_NAMES = {"release": "the release", "merged": "the master", "noplugin": "the release without its plugin"}

manifest = json.loads((GRID / "manifest.json").read_text())
KEYS = [k["key"] for k in manifest["keys"]]
GROUP = {k["key"]: k["group"] for k in manifest["keys"]}
NUMBERS = {k["key"]: (int(k["n"], 16), int(k["e"], 16)) for k in manifest["keys"]}
FILES = manifest["files"]
FORMS = sorted({f["form"] for f in FILES})
CONTAINERS = sorted({f["container"] for f in FILES})
SHORT = {c: c.split("-", 1)[0] for c in CONTAINERS}


def load(name):
    p = WORK / name
    return json.loads(p.read_text()) if p.exists() else None


def subject(f):
    return f"CN=lab 020 {f['key']} {f['form']}"


def table(title, rows, header):
    print(f"\n{title}")
    widths = [max(len(str(x)) for x in col) for col in zip(header, *rows)]
    for row in [header, *rows]:
        print("  ".join(str(x).ljust(w) if i == 0 else str(x).rjust(w) for i, (x, w) in enumerate(zip(row, widths))))


# ---- the Go plugin, run alone -----------------------------------------------------------------------------------


def plugin_verdicts():
    listed = collections.defaultdict(dict)
    for m in load("trustinspector.json").get("materials", []):
        if m.get("kind") != "certificate":
            continue
        for p in m.get("paths", [m.get("path")]):
            hit = PATH_RE.search(p or "")
            if hit:
                listed[hit.group(1)][m.get("subject")] = m.get("keyName")
    out = {}
    for f in FILES:
        c = SHORT[f["container"]]
        if c in ("c1", "c8"):
            out[f["path"]] = "not given" if c == "c8" else "no report"
        else:
            name = listed.get(f["path"], {}).get(subject(f))
            out[f["path"]] = f"listed {name}" if name else "dropped"
    return out


# ---- the CBOMs, one scan per kind of file -----------------------------------------------------------------------


def where(component):
    locations = [o.get("location", "") for o in component.get("evidence", {}).get("occurrences", [])]
    locations += [p["value"] for p in component.get("properties", []) if p["name"] == "internal:SrcFile"]
    return locations


def prop(component, name):
    return next((p["value"] for p in component.get("properties", []) if p["name"] == name), None)


def cbom_verdicts(boms):
    """Per file, from the scan of its kind of file: P a public key entry, L a certificate with our subject (with the
    name and size of its key), K only a keystore entry (U when the entry says it could not be read), x nothing; and
    whether the issuer is listed from the file."""
    out = {}
    for c, bom in boms.items():
        components = bom["components"]
        by_ref = {x.get("bom-ref"): x for x in components}
        at = collections.defaultdict(list)
        for x in components:
            for loc in where(x):
                hit = PATH_RE.search(loc)
                if hit:
                    at[hit.group(1)].append(x)
        for f in (f for f in FILES if SHORT[f["container"]] == c):
            verdict, name, issuer, entry = "x", "", False, {}
            for comp in at.get(f["path"], []):
                cp = comp.get("cryptoProperties", {})
                rcm = cp.get("relatedCryptoMaterialProperties", {})
                if cp.get("assetType") == "certificate":
                    props = cp["certificateProperties"]
                    if props.get("subjectName") == subject(f):
                        verdict = "L"
                        ref = next((r["ref"] for r in props.get("relatedCryptographicAssets", []) if r["type"] == "publicKey"), None)
                        entry = by_ref.get(ref, {})
                        size = entry.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {}).get("size")
                        name = f"{entry.get('name', 'none')}/{size if size is not None else '-'}"
                    elif props.get("subjectName") == "CN=lab 020 issuer":
                        issuer = True
                elif c == "c1" and rcm.get("type") == "public-key" and verdict == "x":
                    verdict, entry = "P", comp
                elif rcm.get("type") == "other" and verdict == "x":
                    verdict = "U" if prop(comp, "cdx:crypto:keystoreReadable") == "false" else "K"
            out[f["path"]] = {"verdict": verdict, "name": name, "issuer": issuer, "entry": entry}
    return out


def entry_shape(entry):
    """What a key entry says about the key, names and fingerprints aside."""
    rcm = dict(entry.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {}))
    rcm.pop("fingerprint", None)
    return json.dumps({"name": entry.get("name"), "size": rcm.get("size"), "format": rcm.get("format")}, sort_keys=True)


def by_container_form(v, title):
    rows = []
    for c in CONTAINERS:
        letter = "P" if SHORT[c] == "c1" else "L"
        row = [c] + [sum(v[f["path"]]["verdict"] == letter for f in FILES if f["container"] == c and f["form"] == form)
                     for form in FORMS]
        row.append(f"{sum(row[1:])}/128")
        rows.append(row)
    table(title, rows, ["file", *[x.split("-", 1)[0] for x in FORMS], "all"])


def extras(sets):
    """What each CBOM lists for the files outside the grid."""
    found = {}
    for s in sets:
        bom = load(f"cbom-extra-{s}.json")
        at = collections.defaultdict(list)
        for c in bom["components"]:
            cp = c.get("cryptoProperties", {})
            kind = cp.get("assetType")
            if kind == "related-crypto-material":
                rcm = cp["relatedCryptoMaterialProperties"]
                kind = {"public-key": "a public key entry", "private-key": "a private key entry"}.get(rcm.get("type"), "a keystore entry")
                if prop(c, "cdx:crypto:keystoreReadable") == "false":
                    kind = "a keystore entry marked unreadable"
                if c.get("bom-ref", "").startswith("crypto/public-key/"):
                    kind = f"key {c.get('name')}"
            elif kind == "certificate":
                kind = f"certificate '{c.get('name')}'"
            else:
                continue
            for loc in where(c):
                hit = EXTRA_RE.search(loc)
                if hit:
                    at[hit.group(1)].append(kind)
        found[s] = at
    return found


def main():
    local, node, js = load("readers-local.json"), load("readers-node.json"), load("js-reader.json")
    plugin = plugin_verdicts()
    sets = [s for s in ("release", "merged", "noplugin") if (WORK / f"cbom-{s}-c1.json").exists()]
    boms = {s: {SHORT[c]: load(f"cbom-{s}-{SHORT[c]}.json") for c in CONTAINERS} for s in sets}
    cbom = {s: cbom_verdicts(boms[s]) for s in sets}

    readers = {
        "OpenSSL 4.1": lambda p: local[p]["openssl"],
        "LibreSSL": lambda p: local[p]["libressl"],
        "pyca": lambda p: local[p]["pyca"],
        "Node.js": lambda p: node[p],
        "Go plugin": lambda p: plugin[p],
        "cdxgen JS": lambda p: js[p]["verdict"],
    }
    applies = {
        "Go plugin": lambda f: SHORT[f["container"]] not in ("c1", "c8"),
        "cdxgen JS": lambda f: SHORT[f["container"]] != "c1",
    }

    def ok(name, f):
        v = readers[name](f["path"])
        return v == "same" or v.startswith("listed")

    def applicable(name, f):
        return readers[name](f["path"]) != "no reader" and applies.get(name, lambda _: True)(f)

    # ---- the readers ----
    rows = []
    for form in FORMS:
        row = [form]
        for name in readers:
            fs = [f for f in FILES if f["form"] == form and applicable(name, f)]
            row.append(f"{sum(ok(name, f) for f in fs)}/{len(fs)}")
        rows.append(row)
    table("A. Files whose key a reader takes as written, by form (the Go plugin and cdxgen's JS reader: the certificate"
          " is listed)", rows, ["form", *readers])
    print("   files each reader is given: OpenSSL, LibreSSL: all eight kinds; pyca: not TRUSTED CERTIFICATE (c6), which"
          " it has no loader for; Node.js: not PKCS #7 or PKCS #12 (c5, c7), same; Go plugin: the six certificate files"
          " a scan gives it (c2-c7); cdxgen JS: c2-c8")

    print("\nB. Every file a reader did not take as written, by reader and form")
    for name in readers:
        for form in FORMS:
            counts = collections.Counter(readers[name](f["path"]) for f in FILES
                                         if f["form"] == form and applicable(name, f) and not ok(name, f))
            if counts:
                print(f"  {name:<11} {form:<15} " + ", ".join(f"{v} {k}" for k, v in sorted(counts.items())))
    for t, label in (("openssl", "OpenSSL 4.1"), ("libressl", "LibreSSL")):
        other = [f for f in FILES if local[f["path"]][t] == "other"]
        cleared = sum(local[f["path"]][f"{t} read"]["n"] == "same"
                      and local[f["path"]][f"{t} read"]["e"] == NUMBERS[f["key"]][1] & ~1 for f in other)
        print(f"   {label} read another key in {len(other)} files: in {cleared} of them the same modulus, and the"
              " exponent we wrote with its last bit set to 0 (65,537 read as 65,536; 3 as 2; 1 as 0)")
    reasons = collections.Counter(local[f["path"]].get("pyca says") for f in FILES
                                  if local[f["path"]]["pyca"] in ("refused", "cert-only"))
    print("   what pyca/cryptography says when it refuses:")
    for reason, count in reasons.most_common():
        print(f"     {count:>4}  {reason}")

    rows = []
    for key in KEYS:
        row = [key, GROUP[key]]
        for name in readers:
            fs = [f for f in FILES if f["key"] == key and applicable(name, f)]
            row.append(f"{sum(ok(name, f) for f in fs)}/{len(fs)}")
        rows.append(row)
    table("C. Files whose key a reader takes as written, by key", rows, ["key", "group", *readers])

    # ---- the release ----
    v = cbom["release"]
    by_container_form(v, "D. The CBOM of the release, each kind of file scanned alone: keys listed of 16, by form (c1: a"
                         " public key entry; c2-c8: the certificate)")

    rows, groups = [], collections.defaultdict(lambda: [0, 0])
    for key in KEYS:
        certs = [f for f in FILES if f["key"] == key and SHORT[f["container"]] != "c1"]
        in_go = sum(v[f["path"]]["verdict"] == "L" for f in certs if SHORT[f["container"]] != "c8")
        in_k8s = sum(v[f["path"]]["verdict"] == "L" for f in certs if SHORT[f["container"]] == "c8")
        pub = sum(v[f["path"]]["verdict"] == "P" for f in FILES if f["key"] == key and SHORT[f["container"]] == "c1")
        groups[GROUP[key]][0] += in_go
        groups[GROUP[key]][1] += 48
        rows.append([key, GROUP[key], f"{in_go}/48", f"{in_k8s}/8", f"{pub}/8"])
    table("E. The CBOM of the release, by key: certificates listed from the six files the Go plugin reads (c2-c7, 8"
          " forms), from the Kubernetes secret (c8), and public key entries (c1)", rows, ["key", "group", "c2-c7", "c8", "c1"])
    for g, (n_listed, n_all) in groups.items():
        f1 = [f for f in FILES if GROUP[f["key"]] == g and f["form"] == "f1-der" and SHORT[f["container"]] not in ("c1", "c8")]
        print(f"   {g:<9} {n_listed}/{n_all} of the files c2-c7 listed ({100 * n_listed / n_all:.0f}%);"
              f" written as DER (f1): {sum(v[f['path']]['verdict'] == 'L' for f in f1)}/{len(f1)}")

    rows = []
    for c in ("c4-chain.pem", "c5-bundle.p7b", "c7-truststore.p12"):
        dropped = [f for f in FILES if f["container"] == c and v[f["path"]]["verdict"] != "L"]
        kept = [f for f in FILES if f["container"] == c and v[f["path"]]["verdict"] == "L"]
        rows.append([c, len(dropped), sum(v[f["path"]]["issuer"] for f in dropped),
                     sum(v[f["path"]]["verdict"] == "U" for f in dropped),
                     f"{sum(v[f['path']]['issuer'] for f in kept)}/{len(kept)}"])
    table("F. The CBOM of the release: files with two certificates (ours and its issuer's) whose certificate of ours is"
          " not listed", rows, ["file", "ours not listed", "issuer listed from it",
                               "only a keystore entry, marked keystoreReadable false", "issuer listed when ours is"])

    trio = [k for k in KEYS if k.split("-", 1)[1] in ("control", "rsa4096", "rsa1024")]
    rows = []
    for form in FORMS:
        row = [form]
        for c in ("c2-certificate.crt", "c8-secret.yaml"):
            names = {v[f["path"]]["name"] or "not listed" for f in FILES
                     if f["container"] == c and f["form"] == form and f["key"] in trio}
            row.append(", ".join(sorted(names)))
        rows.append(row)
    table(f"K. The CBOM of the release: the name/size of the key entry of {', '.join(trio)}, by form, from the .crt"
          " (the Go plugin) and from the Kubernetes secret (cdxgen's JS reader)", rows, ["form", "c2 .crt", "c8 secret"])

    shapes = collections.defaultdict(list)
    for key in KEYS:
        f = next(f for f in FILES if f["key"] == key and f["form"] == "f1-der" and SHORT[f["container"]] == "c8")
        shapes[entry_shape(v[f["path"]]["entry"])].append(key)
    print("\nL. The CBOM of the release: what the key entry of each key's DER certificate says, names and fingerprints"
          f" aside (from the Kubernetes secret, where all sixteen are listed): {len(shapes)} different entries")
    for shape, ks in shapes.items():
        d = json.loads(shape)
        print(f"   {d['name']}, size {d['size']}, format {d['format']}: {', '.join(ks)}")

    rows = []
    for c in CONTAINERS[1:]:
        per_key = []
        for key in KEYS:
            prints = {v[f["path"]]["entry"].get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {})
                      .get("fingerprint", {}).get("content")
                      for f in FILES if f["key"] == key and f["container"] == c and v[f["path"]]["verdict"] == "L"}
            forms = sum(v[f["path"]]["verdict"] == "L" for f in FILES if f["key"] == key and f["container"] == c)
            per_key.append((forms, len(prints - {None})))
        same = sum(forms == prints for forms, prints in per_key)
        rows.append([c, f"{min(f for f, _ in per_key)} to {max(f for f, _ in per_key)}",
                     f"{min(p for _, p in per_key)} to {max(p for _, p in per_key)}", f"{same}/16"])
    table("M. The CBOM of the release: one key written eight ways, and the fingerprints its key entries carry (the"
          " SHA-256 of the key as written)", rows, ["file", "forms listed, per key", "different fingerprints, per key",
                                                   "keys with one fingerprint per form listed"])

    # ---- the master ----
    if "merged" in sets:
        def plain(x):
            return {k: val for k, val in x.items() if k != "entry"}
        diff = [f["path"] for f in FILES if plain(cbom["release"][f["path"]]) != plain(cbom["merged"][f["path"]])]
        print(f"\nG. Files on which the release and the master disagree: {len(diff)} of {len(FILES)}")
        if diff:
            by_container_form(cbom["merged"], "   The CBOM of the master: keys listed of 16, by form")

    # ---- the release without its plugin ----
    if "noplugin" in sets:
        w = cbom["noplugin"]
        by_container_form(w, "N. The CBOM of the release when its certificate plugin is not available, each kind of file"
                             " scanned alone: keys listed of 16, by form")
        rows = []
        for c in CONTAINERS:
            kinds = collections.Counter(w[f["path"]]["verdict"] for f in FILES if f["container"] == c)
            total = len(boms["noplugin"][SHORT[c]]["components"])
            words = {"P": "a public key entry", "L": "the certificate", "U": "a keystore entry marked unreadable",
                     "K": "a keystore entry", "x": "nothing"}
            rows.append([c, total, ", ".join(f"{n} {words[k]}" for k, n in kinds.most_common())])
        table("   and what each file gets", rows, ["file", "entries in the CBOM", "of the 128 files"])
        gained = sum(w[f["path"]]["verdict"] == "L" and v[f["path"]]["verdict"] != "L" for f in FILES)
        lost = sum(w[f["path"]]["verdict"] != "L" and v[f["path"]]["verdict"] == "L" for f in FILES)
        print(f"   certificates listed without the plugin and not with it: {gained}; with it and not without it: {lost}")

    # ---- what could check a key later ----
    text = "".join((WORK / f"cbom-release-{SHORT[c]}.json").read_text() for c in CONTAINERS)
    values = sum(1 for c in CONTAINERS for x in boms["release"][SHORT[c]]["components"]
                 if x.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {}).get("value"))
    rows = []
    for key in KEYS:
        n, e = NUMBERS[key]
        nhex = format(n, "x")
        pieces = len(nhex) // 32
        found = sum(nhex[i * 32:(i + 1) * 32] in text for i in range(pieces))
        blocklist_id = hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).digest()[:15].hex()
        spki = hashlib.sha256(der.spki(n, e, "f1-der")).hexdigest()
        rows.append([key, f"{found}/{pieces}", "yes" if blocklist_id in text else "no", "yes" if spki in text else "no"])
    table("H. The release's CBOMs, all eight: what in them could check a key later (32-hex pieces of the modulus;"
          " badkeys' blocklist id, the first 15 bytes of the SHA-256 of the modulus; the SHA-256 of the key's SPKI"
          " as DER writes it)", rows, ["key", "modulus pieces", "blocklist id", "SPKI SHA-256"])
    print(f"   key entries with a \"value\": {values}")

    # ---- badkeys ----
    bk = load("badkeys.json")
    if bk:
        def words(x):
            if x["status"] != "reads":
                return f"{x['status']}: {x.get('says', '')}".rstrip(": ")
            return ", ".join(x["found"]) or "nothing"
        rows = []
        for key in KEYS:
            pub = bk["public key files"][f"{key}/f1-der/c1-public-key.pub"]
            rows.append([key, GROUP[key], words(pub), pub.get("recovered") or "-", words(bk["moduli"][key])])
        table("I. badkeys on each key's PUBLIC KEY file written as DER, what it recovered (checked here, not kept), and"
              " badkeys on the modulus alone", rows, ["key", "group", "the key", "recovered", "the modulus alone"])

        def breaks(x):
            return any(f.split()[0] in ("fermat", "smalld", "roca") for f in x["found"])
        rows = []
        for form in FORMS:
            row = [form]
            for part in ("public key files", "certificates"):
                items = [x for p, x in bk[part].items() if f"/{form}/" in p]
                row += [sum(x["status"] == "reads" for x in items), sum(breaks(x) for x in items),
                        sum(x["status"] == "cannot read" for x in items), sum(x["status"] == "crash" for x in items)]
            rows.append(row)
        table("   badkeys by form, of 16 keys: on the PUBLIC KEY file (c1), then on the certificate (c2). The four keys"
              " it can flag as broken are k08, k11, k12 and k14",
              rows, ["form", "c1 reads", "c1 flags", "c1 cannot read", "c1 crash", "c2 reads", "c2 flags", "c2 cannot read", "c2 crash"])
        crashes = collections.Counter(x["says"] for x in bk["certificates"].values() if x["status"] == "crash")
        for message, n_files in crashes.most_common():
            print(f"   crash, {n_files} certificates: {message}")
        b = bk["batch"]
        print(f"   one call with two certificates, {b['first']} then {b['second']}: exit code {b['exit']},"
              f" {b['answers']} answers; the second file is never checked")

    # ---- the files outside the grid ----
    found = extras(sets)
    written = load("readers-written.json") or {}
    extra_files = sorted(p.relative_to(HERE / "extra").as_posix() for p in (HERE / "extra").rglob("*") if p.is_file())

    def said(s, path):
        return ", ".join(sorted(set(found[s].get(path, [])))) or "nothing"
    print("\nJ. The files outside the grid")
    for s in [x for x in sets if x != "merged"]:
        kinds = collections.Counter((p.rsplit("/", 1)[1], said(s, p)) for p in extra_files if p.startswith("more/"))
        print(f"  {SET_NAMES[s]}, the 64 other ways to write a key:")
        for (name, what), n_files in sorted(kinds.items()):
            print(f"    more/*/{name:<22} {n_files:>2} of 16: {what}")
        print(f"  {SET_NAMES[s]}, the four files that are not RSA keys:")
        for p in (x for x in extra_files if x.startswith("negative/")):
            print(f"    {p:<29} {said(s, p)}")
    if "merged" in sets:
        same = sum(said("release", p) == said("merged", p) for p in extra_files)
        print(f"  the master says the same as the release for {same} of {len(extra_files)} of these files")
    rows = []
    for p in (x for x in extra_files if x.startswith("written/")):
        name = p.split("/")[1]
        stem = name.split(".")[0]
        row = [name, written.get(name, {}).get("openssl", "?"), written.get(name, {}).get("libressl", "?")]
        for s in [x for x in sets if x != "merged"]:
            row.append("listed" if f"certificate 'lab 020 {stem}'" in found[s].get(p, []) else "not listed")
        rows.append(row)
    table("   one sound certificate written eighteen ordinary ways", rows,
          ["file", "OpenSSL 4.1", "LibreSSL", *[SET_NAMES[s] for s in sets if s != "merged"]])
    for s in [x for x in sets if x != "merged"]:
        agree = sum((r[1] == "reads") == (r[3 + [x for x in sets if x != "merged"].index(s)] == "listed") for r in rows)
        print(f"   {SET_NAMES[s]} lists what OpenSSL 4.1 reads, and only that, in {agree} of {len(rows)}")
    print("   three Java truststores (JKS), each with one certificate of ours and the issuer's:")
    for p in (x for x in extra_files if x.startswith("jks/")):
        for s in [x for x in sets if x != "merged"]:
            print(f"    {p:<34} {SET_NAMES[s]:<31} {said(s, p)}")

    # ---- verdicts.csv ----
    with open(HERE / "verdicts.csv", "w", newline="") as fh:
        out = csv.writer(fh)
        out.writerow(["file", "key", "group", "form", "container", "openssl", "libressl", "pyca", "node", "go_plugin",
                      "cdxgen_js", *[f"cbom_{s}" for s in sets], *[f"cbom_{s}_key" for s in sets]])
        for f in FILES:
            p = f["path"]
            out.writerow([p, f["key"], f["group"], f["form"], f["container"], local[p]["openssl"], local[p]["libressl"],
                          local[p]["pyca"], node[p], plugin[p], js[p]["verdict"],
                          *[cbom[s][p]["verdict"] for s in sets], *[cbom[s][p]["name"] for s in sets]])
    print(f"\nverdicts.csv: {len(FILES)} rows")


def debug_log(path):
    text = pathlib.Path(path).read_text()
    v = cbom_verdicts({"c2": json.loads((WORK / "debug.json").read_text())})
    crt = [f["path"] for f in FILES if SHORT[f["container"]] == "c2"]
    dropped = [p for p in crt if v[p]["verdict"] != "L"]
    listed = [p for p in crt if v[p]["verdict"] == "L"]
    print(f".crt files: {len(crt)}, their certificate listed: {len(listed)}, not listed: {len(dropped)}")
    print(f"lines of the output: {len(text.splitlines())}")
    print(f"  files named in it, of those not listed: {sum(p in text for p in dropped)}; of those listed:"
          f" {sum(p in text for p in listed)}")
    m = re.search(r"\d+ completed +\d+ blocked +\d+ failed", text)
    print("  activities in the summary: " + (re.sub(r" +", " ", m.group(0)) if m else "not found"))


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--debug-log":
        debug_log(sys.argv[2])
    else:
        main()
