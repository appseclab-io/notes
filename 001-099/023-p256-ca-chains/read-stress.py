"""Reads the stress-test CBOMs (repos/stress/*) against the oracle.

The oracle works from the certificate bytes kept in work/stress.json. Where the root
is not in the repository (noroot), it names the root's key from the signature of the
top certificate (oracle.issuer_key_from_signature) and checks that against the key the
generator used. The CBOM side uses read-results.py: the same links and curve levels.
"""
import base64, collections, hashlib, importlib.util, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import oracle
spec = importlib.util.spec_from_file_location("rr", os.path.join(HERE, "read-results.py"))
rr = importlib.util.module_from_spec(spec); spec.loader.exec_module(rr)
ALG = {"P256": "P-256", "P384": "P-384", "R2048": "RSA-2048", "R3072": "RSA-3072"}


def oracle_case(e, s, entries):
    """The oracle sees what the repository holds: for rollover and samename, every
    certificate of the set (both same-named roots at once); in noroot, not the roots."""
    pool = entries if s in ("rollover", "samename") else [e]
    certs = {fp: oracle.parse_cert(bytes.fromhex(m["der"])) for x in pool for fp, m in x["certs"].items()
             if not (s == "noroot" and m["role"] == "root")}
    meta = {fp: m for x in pool for fp, m in x["certs"].items()}
    for fp, c in certs.items():
        assert c["key"] == ALG[meta[fp]["alg"]], (c["key"], meta[fp]["alg"])
    leaf = next(fp for fp, m in e["certs"].items() if m["role"] == "leaf")
    paths = oracle.paths_from(leaf, certs)
    return leaf, oracle.verdict(paths, certs), paths


def main():
    man = json.load(open(os.path.join(HERE, "work", "stress.json")))
    # the noroot oracle: check the signature reading against the generator
    wrong = 0
    for e in man["noroot"]:
        for fp, m in e["certs"].items():
            if m["role"] == "int1":
                c = oracle.parse_cert(bytes.fromhex(m["der"]))
                root = next(x for x in e["certs"].values() if x["role"] == "root")
                wrong += oracle.issuer_key_from_signature(c) != ALG[root["alg"]]
    n = len(man["noroot"])
    print(f"issuer key read from the signature: {n - wrong}/{n} right")
    # oracle vs generator: the path the generator wrote (minus a root not in the repository)
    # and its verdict. Independent where the oracle must find the issuer among others
    # (rollover, samename) or read it off the signature (noroot).
    for s, es in man.items():
        vd = pd = 0
        for e in es:
            leaf, ov, paths = oracle_case(e, s, es)
            gp = [fp for fp in e["paths"][0] if not (s == "noroot" and e["certs"][fp]["role"] == "root")]
            exp = "breaks" if any(m["alg"] == "P256" and m["role"] != "leaf" for m in e["certs"].values()) else "ok"
            vd += ov != exp
            pd += paths != [gp]
        print(f"oracle vs generator, {s}: verdict {len(es) - vd}/{len(es)}, path {len(es) - pd}/{len(es)}")
    for s in ("noroot", "rollover", "noaki", "samename", "container"):
        for tool in rr.TOOLS:
            try:
                rec = rr.records(json.load(open(os.path.join(HERE, "cboms", f"{tool}-stress-{s}.json"))))
            except Exception as ex:
                print(s, tool, "no CBOM", ex.__class__.__name__); continue
            st = collections.Counter()
            for e in man[s]:
                leaf, ov, paths = oracle_case(e, s, man[s])
                ids = {}
                for fp, m in e["certs"].items():
                    if s == "noroot" and m["role"] == "root":
                        continue
                    if tool == "theia":
                        cands = [r for r in rec.values() if r["subject"] == rr.cn(m["subject"]) and r["issuer"] == rr.cn(m["issuer"])]
                        same = [r for r in cands if r["value_sha"] == m["spki"]]
                        if same:
                            cands = same[:1]          # same certificate in several files, or same name and another key
                        ids[fp] = cands[0]["ref"] if len(cands) == 1 else (f"AMBIGUOUS{len(cands)}" if cands else None)
                    else:
                        ids[fp] = next((r["ref"] for r in rec.values() if r["fp"] == fp), None)
                st["certs"] += len(ids); st["found"] += sum(1 for v in ids.values() if v and not v.startswith("AMBIGUOUS"))
                st["ambiguous"] += sum(1 for v in ids.values() if v and v.startswith("AMBIGUOUS"))
                lr = ids.get(leaf)
                if s in ("rollover", "samename") and lr and not lr.startswith("AMBIGUOUS"):
                    root = ids.get(next(fp for fp, m in e["certs"].items() if m["role"] == "root"))
                    st["link-to-true-root"] += rec[lr]["explicit"] == [root]
                if lr and lr.startswith("AMBIGUOUS"):
                    lr = None
                for k, mode, reading in (("explicit", "explicit", "fields"), ("name+fields", "name", "fields"), ("name+bytes", "name", "bytes")):
                    v = rr.cbom_verdict(rec, lr, mode, reading)
                    st[f"{k}:{'right' if v == ov else ov + '->' + v}"] += 1
            print(s, tool, json.dumps(dict(sorted(st.items()))))
    # which container files produced a certificate component, per tool
    for tool in rr.TOOLS:
        try:
            cbom = json.load(open(os.path.join(HERE, "cboms", f"{tool}-stress-container.json")))
        except Exception:
            continue
        locs = collections.Counter()
        for c in cbom.get("components", []):
            if c.get("cryptoProperties", {}).get("assetType") == "certificate":
                for o in c.get("evidence", {}).get("occurrences", []):
                    loc = o["location"]
                    ext = os.path.splitext(loc)[1] or "(none)"
                    locs[ext] += 1
        print("container", tool, "certificate components by file type:", dict(sorted(locs.items())), "(8 files of each type)")


if __name__ == "__main__":
    main()
