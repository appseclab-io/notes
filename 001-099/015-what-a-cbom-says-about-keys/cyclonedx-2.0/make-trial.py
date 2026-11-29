# Writes the trial documents: the two keys of lab 015 (keys/01 and keys/03) in CycloneDX 2.0.
import json, sys, os, copy
out = sys.argv[1]

def alg(ref, name, lines):
    return {
        "type": "cryptographic-asset", "refId": ref, "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
            "primitive": "key-agree", "algorithmFamily": "ECDH", "ellipticCurve": "x962/prime256v1",
            "cryptoFunctions": ["keygen", "keyagree"]}},
        "evidence": {"occurrences": [{"location": loc, "line": line, "symbol": "createECDH"} for loc, line in lines]},
    }

def key(ref, name, algref, loc, line, symbol):
    return {
        "type": "cryptographic-asset", "refId": ref, "name": name,
        "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
            "type": "private-key", "keyUsage": ["keyagree"],
            "relatedCryptographicAssets": [{"type": "algorithm", "ref": algref}]}},
        "evidence": {"occurrences": [{"location": loc, "line": line, "symbol": symbol}]},
    }

F1, F3 = "keys/01-ecdh-generate-per-call.js", "keys/03-ecdh-file.js"
subject = {"refId": "lab-015-keys", "type": "application", "name": "lab-015-keys"}
src = [{"type": "file", "refId": "src-01", "name": F1}, {"type": "file", "refId": "src-03", "name": F3}]
def doc(serial, comment, components, extra=None):
    d = {"$comment": comment, "specFormat": "CycloneDX", "specVersion": "2.0",
         "serialNumber": "urn:uuid:" + serial, "version": 1,
         "inventories": [{"subject": subject, "components": components}]}
    d.update(extra or {})
    return d

# 0. What a 1.7-style inventory gives: one algorithm entry, two key entries that read the same.
base = [*src, alg("alg-ecdh", "ECDH-prime256v1", [(F1, 5), (F3, 8)]),
        key("key-01", "private key of keys/01", "alg-ecdh", F1, 6, "generateKeys"),
        key("key-03", "private key of keys/03", "alg-ecdh", F3, 9, "setPrivateKey")]
docs = {"0-same-entry.json": doc("0f150000-0000-4000-8000-000000000000",
        "Baseline. One algorithm entry and two key entries. Apart from name, refId and source location, the two key entries are equal.", base)}

# A. The registry naming pattern ECDH[E][-{ellipticCurve}]: the E on the algorithm name.
a = [*src, alg("alg-ecdhe", "ECDHE-prime256v1", [(F1, 5)]), alg("alg-ecdh", "ECDH-prime256v1", [(F3, 8)]),
     key("key-01", "private key of keys/01", "alg-ecdhe", F1, 6, "generateKeys"),
     key("key-03", "private key of keys/03", "alg-ecdh", F3, 9, "setPrivateKey")]
docs["a-algorithm-name.json"] = doc("0f150000-0000-4000-8000-00000000000a",
        "Route A. The cryptography registry names the ECDH variants with the pattern ECDH[E][-{ellipticCurve}]. The key generated on every call points to ECDHE-prime256v1, the key read from disk to ECDH-prime256v1.", a)

# B. Behaviors in a blueprint: generatesKey on api-call against retrievesKey + readsFile at startup.
b = [*copy.deepcopy(base), {"type": "file", "refId": "keyfile-03", "name": "/etc/app/ecdh.key", "isExternal": True}]
blueprint = {"blueprints": [{
    "refId": "bp-keys", "name": "Where each private key gets its value", "modelTypes": ["behavioral"],
    "behaviors": {
        "instances": [
            {"refId": "bi-01-generate", "behavior": "security:cryptography:generatesKey", "acknowledgment": ["observed"],
             "trigger": "api-call", "actors": ["src-01"], "targets": ["key-01"]},
            {"refId": "bi-03-read", "behavior": "file:operations:readsFile", "acknowledgment": ["observed"],
             "trigger": "startup", "actors": ["src-03"], "targets": ["keyfile-03"]},
            {"refId": "bi-03-retrieve", "behavior": "security:cryptography:retrievesKey", "acknowledgment": ["observed"],
             "trigger": "startup", "actors": ["src-03"], "targets": ["key-03"]},
        ],
        "graphs": [{
            "refId": "bg-key-03", "name": "How the key of keys/03 gets its value", "kind": "activity",
            "subject": "key-03", "acknowledgment": ["observed"], "ordering": "sequential", "trigger": "startup",
            "nodes": [{"refId": "bn-03-read", "kind": "activity", "ordinal": 1, "ref": "bi-03-read"},
                      {"refId": "bn-03-retrieve", "kind": "activity", "ordinal": 2, "ref": "bi-03-retrieve"}],
        }],
    }}]}
docs["b-behaviors.json"] = doc("0f150000-0000-4000-8000-00000000000b",
        "Route B. One algorithm entry, as in the baseline. A blueprint says what happens to each key: keys/01 generates its key on every call; keys/03 reads a file at start-up and retrieves a stored key.", b, blueprint)

# C. The rotation object of the key entry: free text in mechanism.
r = copy.deepcopy(base)
r[3]["cryptoProperties"]["relatedCryptoMaterialProperties"]["rotation"] = {
    "automation": "automatic", "mechanism": "ephemeral: a new key pair on every call"}
r[4]["cryptoProperties"]["relatedCryptoMaterialProperties"].update({
    "rotation": {"automation": "manual", "mechanism": "file on disk, /etc/app/ecdh.key"},
    "securedBy": {"mechanism": "Software"}})
docs["c-rotation-mechanism.json"] = doc("0f150000-0000-4000-8000-00000000000d",
        "Route C. The rotation object of the key entry, as discussed in the review of pull request 947: free text in mechanism. A person can read it; two tools will not write the same words.", r)

# Control. The same statement as fields of the key entry: refused.
c = copy.deepcopy(base)
c[3]["cryptoProperties"]["relatedCryptoMaterialProperties"].update({"ephemeral": True, "origin": "generated"})
c[4]["cryptoProperties"]["relatedCryptoMaterialProperties"].update({"ephemeral": False, "origin": "file"})
docs["control-fields-on-the-key.json"] = doc("0f150000-0000-4000-8000-00000000000c",
        "Control. The same statement written as fields of the key entry. Expected: refused.", c)

for name, d in docs.items():
    with open(os.path.join(out, name), "w") as f:
        json.dump(d, f, indent=2); f.write("\n")
print(*docs, sep="\n")
