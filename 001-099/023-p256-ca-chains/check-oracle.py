"""Checks oracle.py against two independent readings: the generator's manifest (what
make-chains.py meant to write) and OpenSSL 4.1 (openssl verify of each manifest path,
and openssl x509 -text for the key of each CA)."""
import json, os, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle
OSSL = "/opt/homebrew/bin/openssl"
m = json.load(open("work/manifest.json"))
bad = 0
for naming in ("named", "neutral"):
    certs, out = oracle.run(f"repos/{naming}/der")
    for e in m[naming]:
        leaf = e["paths"][0][0]
        brk = [any(e["certs"][x]["alg"] == "P256" for x in p[1:]) for p in e["paths"]]
        exp = "breaks" if all(brk) else ("ok" if not any(brk) else "depends")
        got = out[leaf]["verdict"]
        if sorted(map(tuple, out[leaf]["paths"])) != sorted(map(tuple, e["paths"])) or got != exp:
            bad += 1; print("MISMATCH", naming, e["case"]["case"], exp, got)
        for p in e["paths"]:
            pem = lambda fp: f"repos/{naming}/pem/" + e["certs"][fp]["files"]["pem"]
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as t:
                for x in p[1:-1]:
                    t.write(open(pem(x)).read())
            r = subprocess.run([OSSL, "verify", "-x509_strict", "-attime", "1797000000", "-CAfile", pem(p[-1]), "-untrusted", t.name, pem(p[0])],
                               capture_output=True, text=True) if len(p) > 2 else subprocess.run(
                               [OSSL, "verify", "-x509_strict", "-attime", "1797000000", "-CAfile", pem(p[-1]), pem(p[0])], capture_output=True, text=True)
            os.unlink(t.name)
            if r.returncode:
                bad += 1; print("OPENSSL", naming, e["case"]["case"], r.stdout, r.stderr)
            for x in p[1:]:
                txt = subprocess.run([OSSL, "x509", "-noout", "-text", "-in", pem(x)], capture_output=True, text=True).stdout
                k = "P-256" if "prime256v1" in txt else "P-384" if "secp384r1" in txt else ("RSA-" + txt.split("Public-Key: (")[1].split(" ")[0])
                if k != certs[x]["key"]:
                    bad += 1; print("KEY", naming, x, k, certs[x]["key"])
# Negative tests: verify() must refuse a wrong issuer and a changed TBS.
certs, out = oracle.run("repos/named/der")
neg = rej = 0
cas = [fp for fp, c in certs.items() if c["ca"]]
for leaf in list(out)[:40]:
    real = {p[1] for p in out[leaf]["paths"] if len(p) > 1}
    wrong = next(x for x in cas if x not in real and certs[x]["key"] == certs[next(iter(real))]["key"])
    neg += 1; rej += not oracle.verify(certs[leaf], certs[wrong])
    c = dict(certs[leaf]); t = bytearray(c["tbs"]); t[-5] ^= 1; c["tbs"] = bytes(t)
    neg += 1; rej += not oracle.verify(c, certs[next(iter(real))])
print(f"negative tests: {rej}/{neg} refused")
if rej != neg:
    bad += 1
print("check-oracle:", "ok" if not bad else f"{bad} problems")
sys.exit(1 if bad else 0)
