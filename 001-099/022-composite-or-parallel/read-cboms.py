# Lab 022: what each CBOM says about each signed file, next to the ground truth.
#   python3 -I read-cboms.py truth.json cboms
import json, sys, os
truth = json.load(open(sys.argv[1])); d = sys.argv[2]
SIGOID = {"SHA256withECDSA": "1.2.840.10045.4.3.2", "SHA512withECDSA": "1.2.840.10045.4.3.4",
          "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "SLH-DSA-SHA2-128S": "2.16.840.1.101.3.4.3.20",
          "MLDSA65-ECDSA-P256-SHA512": "1.3.6.1.5.5.7.6.45", "MLDSA87-ECDSA-P384-SHA512": "1.3.6.1.5.5.7.6.49"}
def comps(bom):
    for c in bom.get("components", []):
        if c.get("type") == "cryptographic-asset": yield c
def locs(c):
    return {os.path.basename(o.get("location", "")) for o in (c.get("evidence") or {}).get("occurrences", [])}
print("== Per signed file: the truth, then what each CBOM lists with that file as its location")
boms = {n: json.load(open(f"{d}/cbom-{n}.json")) for n in ("release", "master", "theia") if os.path.exists(f"{d}/cbom-{n}.json")}
summary = {n: {"files_seen": 0, "signer_infos_seen": 0, "sig_alg_oids": 0, "digests": 0, "timestamps": 0, "relations": 0} for n in boms}
total = {"signer_infos": 0, "timestamps": 0}
for f, t in truth.items():
    name = os.path.basename(f)
    sig = [s["signature_algorithm"] for s in t["signers"]]
    total["signer_infos"] += t["signer_infos"]; total["timestamps"] += sum(1 for s in t["signers"] if s["timestamp"])
    print(f"\n{name}: {t['construction']}")
    print(f"  truth: {t['signer_infos']} SignerInfo(s): " + "; ".join(f"{s['signer']} {s['signature_algorithm']} digest {s['digest']} CA {s['issuer']}" + (f" TSA {s['timestamp']}" if s['timestamp'] else "") for s in t["signers"]))
    for n, b in boms.items():
        here = [c for c in comps(b) if name in locs(c)]
        certs = sorted({c["name"] for c in here if c["cryptoProperties"]["assetType"] == "certificate"})
        oids = sorted({c["cryptoProperties"].get("oid", "") for c in here if c["cryptoProperties"]["assetType"] == "algorithm"} - {""})
        want = {SIGOID[s] for s in sig}
        # a SignerInfo counts as seen only if its signer's certificate is listed under this file
        seen = sum(1 for s in t["signers"] if s["signer"] in certs)
        hashes = sorted({c["name"] for c in here if c["cryptoProperties"].get("algorithmProperties", {}).get("primitive") == "hash"})
        summary[n]["files_seen"] += bool(here); summary[n]["signer_infos_seen"] += seen
        summary[n]["sig_alg_oids"] += len(want & set(oids))
        summary[n]["digests"] += sum(1 for s in t["signers"] if s["digest"].replace("-", "") in hashes)
        summary[n]["timestamps"] += sum(1 for c in here if c["name"].startswith("tsa-"))
        print(f"  {n:7}: {len(here)} assets; certificates {certs or '-'}; algorithm OIDs {oids or '-'}; SignerInfo OIDs found {len(want & set(oids))}/{len(want)}; hashes {hashes or '-'}")
print(f"\n== Totals over the {len(truth)} files")
print(f"truth: {len(truth)} files (two of them controls with no signature), {total['signer_infos']} SignerInfos, {total['timestamps']} timestamp tokens")
for n, s in summary.items():
    print(f"{n:7}: files with any asset {s['files_seen']}/{len(truth)}; signers whose certificate is listed {s['signer_infos_seen']}/{total['signer_infos']}; "
          f"SignerInfo signature-algorithm OIDs {s['sig_alg_oids']}; SignerInfo digests {s['digests']}/{total['signer_infos']}; TSA certificates under the signed file {s['timestamps']}/{total['timestamps']}")
print("\n== Composite: every component with a composite OID, of any asset type; are the two parts listed?")
for n, b in boms.items():
    for c in comps(b):
        p = c["cryptoProperties"]
        if p.get("oid") in ("1.3.6.1.5.5.7.6.45", "1.3.6.1.5.5.7.6.49") or c.get("name") in ("1.3.6.1.5.5.7.6.45", "1.3.6.1.5.5.7.6.49"):
            ap = p.get("algorithmProperties") or {}
            print(f"{n:7}: {p['assetType']:23} {c['name']!r} oid {p.get('oid')} primitive {ap.get('primitive')} at {sorted(locs(c))}")
print("\n== Links: what the CBOM relates to what (dependencies by the asset types they join; relatedCryptographicAssets wherever it sits)")
for n, b in boms.items():
    kind = {c["bom-ref"]: c["cryptoProperties"]["assetType"] for c in comps(b)}
    pairs = {}
    for x in b.get("dependencies", []):
        for r in (x.get("dependsOn") or []) + (x.get("provides") or []):
            k = f"{kind.get(x['ref'], 'other')} -> {kind.get(r, 'other')}"; pairs[k] = pairs.get(k, 0) + 1
    rel = {}
    for c in comps(b):
        p = c["cryptoProperties"]
        for field in ("certificateProperties", "relatedCryptoMaterialProperties", "algorithmProperties", "protocolProperties"):
            for e in (p.get(field) or {}).get("relatedCryptographicAssets", []) or []:
                k = f"{p['assetType']}.{field} -> {e.get('type')}"; rel[k] = rel.get(k, 0) + 1
    # dependency edges between two certificates: which issuer does each point to
    certname = {c["bom-ref"]: c["name"] for c in comps(b) if c["cryptoProperties"]["assetType"] == "certificate"}
    cc = sorted({f"{certname[x['ref']]} -> {certname[r]}" for x in b.get("dependencies", []) for r in (x.get("dependsOn") or []) if x["ref"] in certname and r in certname})
    print(f"{n:7}: dependencies {pairs or '-'}; relatedCryptographicAssets {rel or '-'}")
    if cc: print(f"         certificate -> certificate edges ({len(cc)}): " + "; ".join(cc))
print("\n== Control x1-certs-only.p7s (three certificates, no signature) next to p3 (the same three certificates, three signatures)")
for n, b in boms.items():
    def shape(f):
        here = [c for c in comps(b) if f in locs(c)]
        return sorted({(c["cryptoProperties"]["assetType"], c["cryptoProperties"].get("oid", "") or c["name"].split("-by-")[0]) for c in here})
    a, p3 = shape("x1-certs-only.p7s"), shape("p3-three-same-ca-ts.p7s")
    print(f"{n:7}: x1 lists {len(a)} distinct (type, oid/name) pairs; p3 lists {len(p3)}; identical shape: {a == p3}")
    full = lambda f: sorted((c["cryptoProperties"]["assetType"], c["name"], c["cryptoProperties"].get("oid", "")) for c in comps(b) if f in locs(c))
    print(f"         as a full list of assets: x1 {len(full('x1-certs-only.p7s'))}, p3 {len(full('p3-three-same-ca-ts.p7s'))}, identical: {full('x1-certs-only.p7s') == full('p3-three-same-ca-ts.p7s')}")
print("\n== Timestamps: p3 (three tokens, all from the ECDSA TSA) next to p5 (tokens from the SLH-DSA and ML-DSA TSAs), as CMS files and as PDFs")
for n, b in boms.items():
    full = lambda f: sorted((c["cryptoProperties"]["assetType"], c["name"], c["cryptoProperties"].get("oid", "")) for c in comps(b) if f in locs(c))
    for x, y in (("p3-three-same-ca-ts.p7s", "p5-three-diverse-ts.p7s"), ("pdf-p3-three-incremental-ts.pdf", "pdf-p5-three-incremental-diverse-ts.pdf")):
        print(f"{n:7}: {x} {len(full(x))} assets, {y} {len(full(y))} assets, identical: {full(x) == full(y)}")
print("\n== RFC 5752: m1 (three SignerInfos bound by the multiple-signatures attribute) next to m2 (one stripped) and m4 (one hash corrupted)")
for n, b in boms.items():
    full = lambda f: sorted((c["cryptoProperties"]["assetType"], c["name"], c["cryptoProperties"].get("oid", "")) for c in comps(b) if f in locs(c))
    # the file names contain "multiple": search everything but the evidence locations
    raw = json.dumps([{k: v for k, v in c.items() if k != "evidence"} for c in b.get("components", [])] + [b.get("dependencies", [])])
    print(f"{n:7}: m1 {len(full('m1-three-multiple-signatures.p7s'))} assets, m2 {len(full('m2-one-signature-stripped.p7s'))} assets, identical: {full('m1-three-multiple-signatures.p7s') == full('m2-one-signature-stripped.p7s')}; "
          f"m1 identical to m4: {full('m1-three-multiple-signatures.p7s') == full('m4-one-hash-corrupted.p7s')}; attribute OID 1.2.840.113549.1.9.16.2.51 anywhere in the CBOM: {'1.2.840.113549.1.9.16.2.51' in raw}; 'multiple' anywhere: {'ultipleSignature' in raw or 'multiple-signature' in raw}")
