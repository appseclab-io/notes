"""Reads the readers' JSON lines (work/readers.jsonl), the run's private scalars (stdin,
the JSON of run-keys.py, kept in memory), and the CBOMs in cboms/. Prints the tables of
results.txt and writes verdicts.csv. Every library verdict is checked against oracle.py."""
import csv, json, sys
from collections import defaultdict
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import oracle as O

priv = json.load(sys.stdin)
cases = {c["id"]: c for c in (json.loads(f.read_text()) for f in sorted((HERE / "cases").glob("*.json")))}
rows = [json.loads(l) for l in (HERE / "work" / "readers.jsonl").read_text().splitlines() if l.strip()]
readers = list(dict.fromkeys(r["reader"] for r in rows))
by = {(r["reader"], r["case"]): r for r in rows}


def expected_secret(c):
    f = c["family"]
    if f == "X25519":
        return O.x25519(bytes.fromhex(priv["X25519"]["raw"]), bytes.fromhex(c["key"])).hex()
    if c.get("point") is None:
        return None
    cv = O.CURVES[f]
    Q = (int(c["point"][0], 16), int(c["point"][1], 16))
    R = O.ec_mul(cv, int(priv[f]["raw"], 16), Q)
    return None if R is None else R[0].to_bytes(cv["size"], "big").hex()


def verdict(c, r):
    """A short word for the table, and the long form for the CSV."""
    if r is None:
        return "-", "not run"
    if r["load"] == "refused":
        return "R", "refused at load: " + r.get("error", "")
    use, v = r.get("use"), r.get("value")
    if use == "error":
        return "E", "loaded, refused at use: " + r.get("error", "")
    if use == "secret":
        if v is None:
            return "E", "loaded, refused at use: " + r.get("error", "")
        exp = expected_secret(c)
        if v == "00" * (len(v) // 2):
            return "Z", "secret is all zero"
        if exp is not None and v == exp:
            if c["group"] in ("control", "published", "twist"):
                return "ok", "secret = oracle"
            return "P!", "secret = oracle on an invalid point (predictable)"
        return "X", f"secret differs from the oracle ({exp})"
    if use == "verify":
        if v:
            return "F!", "the forged signature verifies"
        err = r.get("error", "")
        plain = not err or any(t in err for t in ("InvalidSignature", "signature failure", "verify failure"))
        return ("ok" if plain else "E"), ("the forged signature is rejected" if plain else "loaded, refused at use: " + err)
    if use == "encaps":
        if v is None:
            return "E", "loaded, refused at use: " + r.get("error", "")
        k = O.mlkem_k_from_ciphertext_if_t_zero(bytes.fromhex(c["key"]), bytes.fromhex(r["ciphertext"])).hex()
        if k == v:
            return "K!", "the shared key reads off the ciphertext alone"
        return "ok", "encapsulates; the key does not read off the ciphertext"
    return "?", json.dumps(r)


# ---------- CBOMs ----------
FLAG = ("invalid", "weak", "small order", "small-order", "low order", "malformed", "compromis", "not on curve", "identity", "blocklist")


def cbom_view(path):
    d = json.loads(path.read_text())
    out = defaultdict(lambda: dict(key=None, cert=False, flag=False))
    for comp in d.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        cp = comp.get("cryptoProperties", {})
        locs = [o.get("location", "") for o in comp.get("evidence", {}).get("occurrences", [])]
        locs += [p["value"] for p in comp.get("properties", []) if p.get("name") == "internal:SrcFile"]
        text = __import__("urllib.parse").parse.unquote(json.dumps(comp)).replace("\\\\", "").lower()
        issues = sorted({pr["value"] for pr in comp.get("properties", []) if "issue" in pr.get("name", "").lower()})
        for cid in cases:  # the case names hold words like "invalid": they are not a warning
            text = text.replace(cid.lower(), "")
        for cid in cases:
            pub = any(l.endswith(f"{cid}.pub.pem") for l in locs)
            crt = any(l.endswith(f"{cid}.crt") for l in locs)
            if cp.get("assetType") == "certificate" and comp.get("name", "").endswith(f"lab 029 {cid}"):
                out[cid]["cert"] = True
            if cp.get("assetType") == "related-crypto-material" and (pub or crt):
                name = comp.get("name", "")
                if name not in ("pem-public-key",) and not name.endswith(".pub.pem"):
                    out[cid]["key"] = name
                elif out[cid]["key"] is None:
                    out[cid]["key"] = "(no algorithm)"
            mine = pub or crt or comp.get("name", "").endswith(f"lab 029 {cid}")
            if mine and issues:
                out[cid]["flag"] = ",".join(sorted(set(filter(None, str(out[cid]["flag"] or "").split(","))) | set(issues)))
            elif mine and any(w in text for w in FLAG) and not out[cid]["flag"]:
                out[cid]["flag"] = "word: " + next(w for w in FLAG if w in text)
    return out


cboms = {n: cbom_view(HERE / "cboms" / f"cbom-{n}.json") for n in ("release", "master", "theia")
         if (HERE / "cboms" / f"cbom-{n}.json").exists()}

# ---------- badkeys ----------
bk = {}
bkf = HERE / "work" / "badkeys.jsonl"
if bkf.exists():
    for l in bkf.read_text().splitlines():
        r = json.loads(l)
        bk[r["case"]] = r["verdict"]

# ---------- print ----------
print("Legend: ok = as the oracle says for a sound key; R = refused when loading; E = loaded, refused when used;")
print("        Z = secret all zero; P! = secret computed on an invalid point, equal to the oracle (predictable);")
print("        F! = the forged signature verifies; K! = the ML-KEM shared key reads off the ciphertext alone;")
print("        X = differs from the oracle; - = not run")
print()
fams = list(dict.fromkeys(c["family"] for c in cases.values()))
order = ["X25519", "Ed25519", "P-256", "P-384", "ML-KEM-768", "ML-DSA-65"]
w = 30
for fam in order:
    ids = [i for i, c in cases.items() if c["family"] == fam]
    print(f"== {fam}: the libraries")
    print("case".ljust(w) + "".join(r[:12].rjust(13) for r in readers))
    for i in ids:
        print(i.ljust(w) + "".join(verdict(cases[i], by.get((r, i)))[0].rjust(13) for r in readers))
    if fam == "Ed25519":
        print("oracle (RFC 8032 5.1.7) for the forged signature, strict / cofactored / y reduced mod p:")
        for i in ids:
            e = cases[i]["forged_verifies"]
            print("  " + i.ljust(w - 2) + f"{e['strict']!s:>6} {e['cofactored']!s:>6} {e['loose']!s:>6}")
    if fam == "ML-KEM-768":
        print("FIPS 203 7.2 input check (type and modulus) on each key:")
        for i in ids:
            print("  " + i.ljust(w - 2) + ("passes" if cases[i]["fips203_check"] else "fails"))
    print()

print("== The CBOMs: is the key in the CBOM (its .pub.pem or its certificate), under what name, and is anything flagged?")
print("   name = the name of the public-key entry; cert = the certificate is listed; flag = what the CBOM says is wrong with the key (cdx:crypto:parseIssues, or a word of warning)")
hdr = "case".ljust(w) + "".join(f"{n}: name / cert / flag".ljust(56) for n in cboms)
print(hdr)
for i in cases:
    line = i.ljust(w)
    for n, v in cboms.items():
        e = v.get(i, dict(key=None, cert=False, flag=False))
        line += f"{(e['key'] or 'absent')[:24]} / {'yes' if e['cert'] else 'no'} / {e['flag'] or 'no'}".ljust(56)
    print(line)
print()
print("== badkeys")
if bk:
    for i in cases:
        print(i.ljust(w) + bk.get(i, "-"))
else:
    print("not run: badkeys is not installed on this machine (see README)")

with open(HERE / "verdicts.csv", "w", newline="") as f:
    wr = csv.writer(f)
    wr.writerow(["case", "family", "group", "what"] + readers + [f"cbom-{n}" for n in cboms] + ["badkeys"])
    for i, c in cases.items():
        wr.writerow([i, c["family"], c["group"], c["what"]] + [verdict(c, by.get((r, i)))[1].replace(str(HERE) + "/", "") for r in readers]
                    + [json.dumps(cboms[n].get(i, {})) for n in cboms] + [bk.get(i, "not run")])
