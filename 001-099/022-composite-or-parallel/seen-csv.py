# Lab 022: one row per signature (SignerInfo), and whether each CBOM saw it.
#   python3 -I seen-csv.py truth.json cboms > seen.csv
# A signature counts as seen when the CBOM records, under its file, something only the signature carries:
#   - its digest (a hash asset named like the SignerInfo's digest),
#   - its time stamp (a certificate of the time-stamp authority),
#   - its signature algorithm read from the SignerInfo: an algorithm with the SignerInfo's OID, when that OID is not
#     also the OID of the signer's key (ML-DSA, SLH-DSA and the composites share it, so it may come from the certificate).
# any_cbom is seen when at least one of the three CBOMs saw it.
# theia_certificate_listed says, for comparison, whether CBOMkit-theia lists the signer's certificate is listed under the file.
import csv, json, os, sys
truth = json.load(open(sys.argv[1])); d = sys.argv[2]
boms = {n: json.load(open(f"{d}/cbom-{n}.json")) for n in ("release", "master", "theia")}
def comps(bom):
    return [c for c in bom.get("components", []) if c.get("type") == "cryptographic-asset"]
def locs(c):
    return {os.path.basename(o.get("location", "")) for o in (c.get("evidence") or {}).get("occurrences", [])}
def seen(here, s):
    hashes = {c["name"] for c in here if c["cryptoProperties"].get("algorithmProperties", {}).get("primitive") == "hash"}
    oids = {c["cryptoProperties"].get("oid") for c in here if c["cryptoProperties"]["assetType"] == "algorithm"}
    digest = s["digest"].replace("-", "") in hashes
    stamp = bool(s["timestamp"]) and any(c["name"].startswith("tsa-") for c in here)
    algorithm = s["signature_oid"] in oids and s["signature_oid"] != s["certificate_key"]
    return digest or stamp or algorithm
out = csv.writer(sys.stdout, lineterminator="\n")
out.writerow(["file", "format", "signer", "signature_algorithm", "release", "master", "theia", "theia_certificate_listed", "any_cbom"])
for f, t in truth.items():
    name = os.path.basename(f)
    here = {n: [c for c in comps(b) if name in locs(c)] for n, b in boms.items()}
    for s in t["signers"]:
        certs = {c["name"] for c in here["theia"] if c["cryptoProperties"]["assetType"] == "certificate"}
        out.writerow([name, "pdf" if name.endswith(".pdf") else "cms", s["signer"], s["signature_algorithm"],
                      *("seen" if seen(here[n], s) else "not seen" for n in ("release", "master", "theia")),
                      "yes" if s["signer"] in certs else "no",
                      "seen" if any(seen(here[n], s) for n in boms) else "not seen"])
