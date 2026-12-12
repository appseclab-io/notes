"""Compares each CBOM with the oracle, case by case and field by field.

For every certificate the oracle sees, it asks the CBOM:
  found   the certificate is a component (cdxgen: by SHA-256 fingerprint; theia, which
          writes no fingerprint: by subject and issuer CN, which are unique in the grid)
  curve   where the CBOM says the key is P-256 / P-384 / RSA-n:
            field  in a schema field (algorithm ellipticCurve, parameterSetIdentifier,
                   or relatedCryptoMaterial size together with an RSA algorithm)
            name   only in a component name (e.g. "ECDSA-P256")
            size   only an EC key size of 256 or 384, read as P-256/P-384 (not proof of the curve)
            bytes  only inside an embedded key (theia's SPKI value), which a reader must decode
            none
  link    how the CBOM ties a certificate to its issuer's certificate:
            explicit  a dependencies entry, or issuerSpkiSha256 equal to a key fingerprint
            name      only issuerName equal to another certificate's subjectName
Then it decides each case from the CBOM alone, the way a team would: follow the links
from the leaf to the root, read each CA's curve, and say "breaks" when a CA is P-256.
Two readings: "fields" (field, name or size, no decoding) and "bytes" (also decode SPKI).
The verdict is compared with the oracle's.
"""
import base64, collections, hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = ["release", "master", "theia"]
FORMATS = ["pem", "der", "bundle", "p12"]


def cn(dn):
    for part in dn.split(","):
        if part.strip().startswith("CN="):
            return part.strip()[3:]
    return dn


def spki_curve(b64):
    b = base64.b64decode(b64)
    if bytes.fromhex("2a8648ce3d030107") in b:
        return "P-256"
    if bytes.fromhex("2b81040022") in b:
        return "P-384"
    if bytes.fromhex("2a864886f70d010101") in b:
        t, s, e = oracle.tlv(b, 0)
        ch = oracle.children(b, s, e)
        kb = b[ch[1][1] + 1:ch[1][2]]
        rk = oracle.children(kb, *oracle.tlv(kb, 0)[1:3])
        return f"RSA-{oracle.uint(kb[rk[0][1]:rk[0][2]]).bit_length()}"
    return None


def norm_curve(s):
    s = (s or "").upper().replace("NIST/", "")
    for k, v in (("P-256", "P-256"), ("P256", "P-256"), ("SECP256R1", "P-256"), ("P-384", "P-384"), ("P384", "P-384")):
        if k in s:
            return v
    return None


def records(cbom):
    comps = {c.get("bom-ref", f"no-ref-{i}"): c for i, c in enumerate(cbom.get("components", []))}
    deps = {d["ref"]: d.get("dependsOn", []) for d in cbom.get("dependencies", [])}
    keys_by_fp = {}
    for c in comps.values():
        rp = c.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {})
        if rp.get("fingerprint"):
            keys_by_fp[rp["fingerprint"]["content"]] = c["bom-ref"]
    out = {}
    for ref, c in comps.items():
        cp = c.get("cryptoProperties", {})
        if cp.get("assetType") != "certificate":
            continue
        cert = cp.get("certificateProperties", {})
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        keyref = cert.get("subjectPublicKeyRef")
        for r in cert.get("relatedCryptographicAssets", []):
            if r.get("type") == "publicKey":
                keyref = r["ref"]
        key = comps.get(keyref, {})
        kp = key.get("cryptoProperties", {}).get("relatedCryptoMaterialProperties", {})
        alg = comps.get(kp.get("algorithmRef"), {})
        ap = alg.get("cryptoProperties", {}).get("algorithmProperties", {})
        aname = (alg.get("name") or "").upper()
        curve = {"field": None, "name": None, "size": None, "bytes": None}
        if "EC" in aname and kp.get("size") in (256, 384):
            curve["size"] = f"P-{kp['size']}"   # an EC key size: 256 or 384 bits, read as P-256/P-384 (not proof of the curve)
        if ap.get("ellipticCurve"):
            curve["field"] = norm_curve(ap["ellipticCurve"])
        elif "RSA" in aname and ap.get("parameterSetIdentifier"):
            curve["field"] = f"RSA-{ap['parameterSetIdentifier']}"
        elif "RSA" in aname and kp.get("size"):
            curve["field"] = f"RSA-{kp['size']}"

        nm = key.get("name", "")
        curve["name"] = norm_curve(nm) or (f"RSA-{nm.split('-')[-1]}" if nm.upper().startswith("RSA-") else None)
        if kp.get("value"):
            curve["bytes"] = spki_curve(kp["value"])
        out[ref] = dict(ref=ref, fp=cert.get("fingerprint", {}).get("content") or props.get("cdx:crypto:fingerprint"),
                        subject=cn(cert.get("subjectName", "")), issuer=cn(cert.get("issuerName", "")),
                        curve=curve, deps=[d for d in deps.get(ref, []) if d in comps and d != ref],
                        issuer_spki=props.get("cdx:crypto:issuerSpkiSha256"), spki=props.get("cdx:crypto:spkiSha256") or kp.get("fingerprint", {}).get("content"),
                        value_sha=hashlib.sha256(base64.b64decode(kp["value"])).hexdigest() if kp.get("value") else None)
    # explicit links
    by_spki = collections.defaultdict(list)
    for r in out.values():
        if r["spki"]:
            by_spki[r["spki"]].append(r["ref"])
    by_subject = collections.defaultdict(list)
    for r in out.values():
        by_subject[r["subject"]].append(r["ref"])
    for r in out.values():
        exp = [d for d in r["deps"] if d in out]
        if r["issuer_spki"]:
            exp += [x for x in by_spki.get(r["issuer_spki"], []) if x != r["ref"] and x not in exp]
        r["explicit"] = exp
        r["byname"] = [x for x in by_subject.get(r["issuer"], []) if x != r["ref"]]
    return out


def cbom_paths(rec, start, mode, seen=()):
    r = rec[start]
    if r["issuer"] == r["subject"] and seen:
        return [[start]]                 # a self-signed root ends the path
    nxt = r["explicit"] if mode == "explicit" else (r["explicit"] or r["byname"])
    nxt = [x for x in nxt if x not in seen and x != start]
    if not nxt:
        return [[start]]
    out = []
    for x in nxt:
        out += [[start] + p for p in cbom_paths(rec, x, mode, seen + (start,))]
    return out


def cbom_verdict(rec, leaf, mode, reading):
    if leaf is None:
        return "missing"
    paths = cbom_paths(rec, leaf, mode)
    res = []
    for p in paths:
        cas = p[1:]
        if not cas:
            res.append(None); continue
        curves = []
        for x in cas:
            c = rec[x]["curve"]
            v = c["field"] or c["name"] or c["size"] or (c["bytes"] if reading == "bytes" else None)
            curves.append(v)
        top = rec[cas[-1]]
        if top["issuer"] != top["subject"]:
            curves.append(None)        # the chain stops below a root: its key is not in the CBOM
        if "P-256" in curves:
            res.append(True)
        elif None in curves:
            res.append(None)
        else:
            res.append(False)
    if all(x is None for x in res):
        return "unknown"
    if all(res):
        return "breaks"
    if not any(x for x in res if x is not None) and None not in res:
        return "ok"
    if None in res and not any(res):
        return "unknown"
    return "depends" if any(res) and not all(res) else "unknown"


def match(rec, ocert, tool):
    for r in rec.values():
        if tool != "theia" and r["fp"] == ocert["fp"]:
            return r["ref"]
        if tool == "theia" and r["subject"] == ocert["subject"] and r["issuer"] == ocert["issuer"]:
            return r["ref"]
    return None


def main():
    manifest = json.load(open(os.path.join(HERE, "work", "manifest.json")))
    summary = []
    detail = open(os.path.join(HERE, "work", "detail.tsv"), "w")
    detail.write("tool\tnaming\tformat\tcase\tkind\toracle\tcbom_explicit\tcbom_name_fields\tcbom_name_bytes\n")
    for naming in ("named", "neutral"):
        certs, out = oracle.run(os.path.join(HERE, "repos", naming, "der"))
        ocerts = {fp: dict(fp=fp, subject=cn(m["subject"]), issuer=cn(m["issuer"]))
                  for e in manifest[naming] for fp, m in e["certs"].items()}
        for tool in TOOLS:
            for fmt in FORMATS:
                path = os.path.join(HERE, "cboms", f"{tool}-{naming}-{fmt}.json")
                try:
                    rec = records(json.load(open(path)))
                except Exception as ex:
                    summary.append((tool, naming, fmt, f"no CBOM ({ex.__class__.__name__})")); continue
                st = collections.Counter()
                ca_curve = collections.Counter()
                for e in manifest[naming]:
                    leaf_fp = e["paths"][0][0]
                    ov = out[leaf_fp]["verdict"]
                    ids = {fp: match(rec, ocerts[fp], tool) for fp in e["certs"]}
                    st["certs"] += len(ids); st["found"] += sum(1 for v in ids.values() if v)
                    for fp, rid in ids.items():
                        if fp == leaf_fp or not rid:
                            continue
                        c = rec[rid]["curve"]
                        lvl = "field" if c["field"] else "name" if c["name"] else "size" if c["size"] else "bytes" if c["bytes"] else "none"
                        ok = (c["field"] or c["name"] or c["size"] or c["bytes"]) == certs[fp]["key"]
                        ca_curve[lvl + ("" if ok or lvl == "none" else "-WRONG")] += 1
                    lr = ids[leaf_fp]
                    if lr:
                        oi = {ids[p[1]] for p in out[leaf_fp]["paths"] if len(p) > 1}
                        st["leaf-explicit"] += bool(rec[lr]["explicit"])
                        st["leaf-explicit-right"] += bool(rec[lr]["explicit"]) and set(rec[lr]["explicit"]) == oi
                        st["leaf-byname-right"] += set(rec[lr]["byname"]) == oi
                    v1 = cbom_verdict(rec, lr, "explicit", "fields")
                    v2 = cbom_verdict(rec, lr, "name", "fields")
                    v3 = cbom_verdict(rec, lr, "name", "bytes")
                    for k, v in (("explicit", v1), ("name+fields", v2), ("name+bytes", v3)):
                        st[f"{k}:{'right' if v == ov else v}"] += 1
                    detail.write(f"{tool}\t{naming}\t{fmt}\t{e['case']['case']}\t{e['case']['kind']}\t{ov}\t{v1}\t{v2}\t{v3}\n")
                summary.append((tool, naming, fmt, dict(st), dict(ca_curve)))
    for s in summary:
        print("\t".join(map(str, s[:3])), *[json.dumps(x, sort_keys=True) for x in s[3:]])


if __name__ == "__main__":
    main()
