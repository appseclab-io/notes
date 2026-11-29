"""Writes the small inputs of the lab from the two CBOMs of note 015.

usage: python3 make-inputs.py <cbom-primitive.json> <cbom-keys.json> <folder>

crypto-only/  each CBOM with its cryptographic components only
min/          one component per file, cut to the fields the checks read
twin/         the cut component with the primitive its algorithm has
control/      components written by hand, with no OID
manifest.tsv  one line per entry of the two CBOMs
"""
import json
import os
import re
import sys

primitive_cbom, keys_cbom, out = sys.argv[1:4]
SOURCES = {"cbom-primitive": primitive_cbom, "cbom-keys": keys_cbom}

# name -> (the primitive the algorithm has, the verdict that follows from it).
# The checks sort an algorithm three ways: asymmetric and not post-quantum is
# quantum-vulnerable, asymmetric and post-quantum is quantum-safe, the rest is NA.
RIGHT = {
    "aes256-CBC": ("block-cipher", "NA"),
    "aes256-GCM": ("ae", "NA"),
    "chaCha20Poly1305": ("ae", "NA"),
    "ecPublicKey": ("signature", "quantum-vulnerable"),  # an EC key pair: any asymmetric label
    "ecdsaWithSHA256": ("signature", "quantum-vulnerable"),
    "ed25519": ("signature", "quantum-vulnerable"),
    "hkdfWithSha256": ("kdf", "NA"),
    "hmacWithSHA256": ("mac", "NA"),
    "hmacWithSHA384": ("mac", "NA"),
    "id-ecDH": ("key-agree", "quantum-vulnerable"),
    "ml-dsa-65": ("signature", "quantum-safe"),
    "ml-kem-768": ("kem", "quantum-safe"),
    "rsa": ("pke", "quantum-vulnerable"),  # an RSA key pair: any asymmetric label
    "sha256WithRSAEncryption": ("signature", "quantum-vulnerable"),
    "sha3-256": ("mac", "NA"),  # crypto.createHmac('sha3-256', key)
    "x25519": ("key-agree", "quantum-vulnerable"),
}
# An entry named after a digest: what it is depends on the call that produced it.
BY_LABEL = {
    ("sha-256", "hash"): ("hash", "NA"),
    ("sha-256", "signature"): (None, "depends on the key"),  # crypto.sign('sha256', data, key)
    ("sha-512", "signature"): (None, "depends on the key"),  # crypto.sign('sha512', data, key)
}


def slug(text):
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-")


def write(path, components):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"bomFormat": "CycloneDX", "specVersion": "1.7", "components": components}, handle, indent=2)
        handle.write("\n")


def cut(component, primitive):
    crypto = component["cryptoProperties"]
    kept = {"assetType": crypto["assetType"]}
    if "oid" in crypto:
        kept["oid"] = crypto["oid"]
    if "algorithmProperties" in crypto:
        kept["algorithmProperties"] = {} if primitive is None else {"primitive": primitive}
    return {
        "type": component["type"],
        "bom-ref": component["bom-ref"],
        "name": component["name"],
        "cryptoProperties": kept,
    }


def source_of(component):
    values = [p["value"] for p in component.get("properties", []) if p["name"] == "cdx:crypto:sourceType"]
    return "; ".join(sorted(v.replace("js-ast:", "") for v in values))


rows = []
for cbom, path in SOURCES.items():
    with open(path, encoding="utf-8") as handle:
        bom = json.load(handle)
    assets = [c for c in bom["components"] if c.get("type") == "cryptographic-asset"]
    only = dict(bom, components=assets)
    os.makedirs(os.path.join(out, "crypto-only"), exist_ok=True)
    with open(os.path.join(out, "crypto-only", cbom + ".json"), "w", encoding="utf-8") as handle:
        json.dump(only, handle, indent=2)
        handle.write("\n")
    for index, component in enumerate(assets, start=1):
        crypto = component["cryptoProperties"]
        primitive = crypto.get("algorithmProperties", {}).get("primitive")
        name = component["name"]
        right_primitive, right_verdict = BY_LABEL.get((name, primitive)) or RIGHT[name]
        base = "%02d-%s-%s" % (index, slug(name), primitive or "none")
        write(os.path.join(out, "min", cbom, base + ".json"), [cut(component, primitive)])
        twin = ""
        if right_primitive and right_primitive != primitive:
            twin = base + "--" + right_primitive
            write(os.path.join(out, "twin", cbom, twin + ".json"), [cut(component, right_primitive)])
        rows.append([
            cbom, "%02d" % index, name, primitive or "", crypto.get("oid", ""), component["bom-ref"],
            source_of(component), base, twin, right_primitive or "", right_verdict,
        ])

with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as handle:
    handle.write("cbom\tn\tname\tprimitive\toid\tbom-ref\tsource\tfile\ttwin\tright_primitive\tright_verdict\n")
    for row in rows:
        handle.write("\t".join(row) + "\n")


def algorithm(ref, name, primitive=None, properties=True):
    crypto = {"assetType": "algorithm"}
    if properties:
        crypto["algorithmProperties"] = {} if primitive is None else {"primitive": primitive}
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": name, "cryptoProperties": crypto}


CONTROLS = {
    "01-ecdh-key-agree": [algorithm("control-ecdh", "ECDH", "key-agree")],
    "02-rsa-pke": [algorithm("control-rsa", "RSA", "pke")],
    "03-aes-block-cipher": [algorithm("control-aes", "AES-256", "block-cipher")],
    "04-ml-kem-kem": [algorithm("control-ml-kem", "ml-kem", "kem")],
    "05-library": [{"type": "library", "bom-ref": "pkg:npm/jsonwebtoken@9.0.3", "name": "jsonwebtoken", "version": "9.0.3"}],
    "06-rsa-empty-algorithm-properties": [algorithm("control-rsa-empty", "RSA")],
    "07-rsa-no-algorithm-properties": [algorithm("control-rsa-bare", "RSA", properties=False)],
    "08-ecdh-kdf": [algorithm("control-ecdh-kdf", "ECDH", "kdf")],
    "09-hmac-sha256-signature": [algorithm("control-hmac-signature", "HMAC-SHA256", "signature")],
    "10-hmac-sha256-mac": [algorithm("control-hmac-mac", "HMAC-SHA256", "mac")],
}
for name, components in CONTROLS.items():
    write(os.path.join(out, "control", name + ".json"), components)

counts = {}
for folder in ("crypto-only", "min", "twin", "control"):
    counts[folder] = sum(len(files) for _, _, files in os.walk(os.path.join(out, folder)))
print("written: " + ", ".join("%s %d" % (k, v) for k, v in counts.items()) + ", manifest.tsv with %d entries" % len(rows))
