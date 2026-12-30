#!/usr/bin/env python3
"""The oracle checks itself: every case file holds what manifest.json says, and no negative
holds a private key. Runs in appseclab/fw-tools, network off: `python3 oracle.py WORK`.
Prints one line per failure and a count; exits 1 on any failure.

- PEM and DER private keys: OpenSSL reads the file (the encrypted ones with the lab's
  passphrase) and the PKCS#8 DER it writes has the manifest's SHA-256; and the file is in
  the form the manifest names, by its PEM label and its first DER bytes.
- Raw bytes, blobs, ELF programs and configs: the material is found in the file, and for
  blobs at the manifest's offset. For ELF programs, the PKCS#8 DER (or the PEM's DER) is
  in the program's bytes.
- Negatives: OpenSSL reads no private key from them.
- Every packed image unpacks to the same files as the tree (tar, cpio, squashfs; the update
  file holds the squashfs after its header).
"""
import base64, hashlib, json, os, re, subprocess, sys, tarfile, gzip, tempfile

W = sys.argv[1]
ROOT = os.path.join(W, "rootfs")
M = json.load(open(os.path.join(W, "manifest.json")))
fail = []


def sha(b):
    return hashlib.sha256(b).hexdigest()


def ossl(*a, data=None):
    p = subprocess.run(["openssl", *a], input=data, capture_output=True)
    return p.stdout if p.returncode == 0 else None


def pkcs8_from(data, inform):
    pem = ossl("pkey", "-inform", inform, "-passin", "pass:lab", data=data)
    return ossl("pkcs8", "-topk8", "-nocrypt", "-outform", "DER", data=pem) if pem else None


def der_form(der):
    """The structure, read from the first bytes and not by OpenSSL: a SEQUENCE with a version,
    then a SEQUENCE is PKCS#8 (RFC 5958), an INTEGER is PKCS#1 (RFC 8017), an OCTET STRING is
    SEC1 (RFC 5915). With no version and a SEQUENCE first, it is an encrypted PKCS#8."""
    if der[:1] != b"\x30":
        return None
    i = 2 + (der[1] & 0x7F if der[1] & 0x80 else 0)
    if der[i] == 0x30:
        return "encrypted"
    if der[i:i + 2] != b"\x02\x01":
        return None
    return {0x30: "pkcs8", 0x02: "traditional", 0x04: "traditional"}.get(der[i + 3])


LABEL = {"pem-pkcs8": (b"PRIVATE KEY", "pkcs8"), "pem-key-and-cert": (b"PRIVATE KEY", "pkcs8"),
         "pem-pkcs8-encrypted": (b"ENCRYPTED PRIVATE KEY", "encrypted"), "blob-pem": (b"PRIVATE KEY", "pkcs8"),
         "elf-pem": (b"PRIVATE KEY", "pkcs8"), "pem-traditional": (None, "traditional")}


def in_form(c, data):
    """The key is written in the form the manifest names: its PEM label and its DER structure."""
    f = c["form"]
    if f in LABEL:
        m = re.search(rb"-----BEGIN ([A-Z ]*PRIVATE KEY)-----(.*?)-----END \1-----", data, re.S)
        label = LABEL[f][0] or {"rsa2048": b"RSA PRIVATE KEY", "p256": b"EC PRIVATE KEY"}[c["alg"]]
        return m is not None and m.group(1) == label and der_form(base64.b64decode(m.group(2))) == LABEL[f][1]
    if f.startswith("der-"):
        return der_form(data) == f[4:]
    return True  # raw values have no structure; in blob-der and elf-der the bytes are the PKCS#8 the manifest hashes


for c in M["cases"]:
    data = open(os.path.join(ROOT, c["path"]), "rb").read()
    f, want = c["form"], c["material_sha256"]
    if c["kind"] == "private":
        if f.startswith("pem-"):
            got = pkcs8_from(data, "PEM")
            ok = got is not None and sha(got) == want
        elif f.startswith("der-"):
            got = pkcs8_from(data, "DER")
            ok = got is not None and sha(got) == want
        elif f in ("raw-beside-cert", "blob-raw"):
            seg = data[c["offset"]:c["offset"] + c["length"]] if f == "raw-beside-cert" else None
            if f == "blob-raw":
                # payload = cert DER then raw; the raw is the last `length - len(cert)` bytes
                # of the payload: find it by hash in a window after the offset.
                win = data[c["offset"]:c["offset"] + c["length"]]
                ok = any(sha(win[i:]) == want for i in range(len(win)))
                # and the cert before it parses
                ok = ok and ossl("x509", "-inform", "DER", "-noout", data=win) is not None
            else:
                ok = sha(seg) == want and ossl("x509", "-inform", "DER", "-noout", data=data[:c["offset"]]) is not None
        elif f in ("blob-pem", "elf-pem"):
            m = re.search(rb"-----BEGIN PRIVATE KEY-----.*?-----END PRIVATE KEY-----\n", data, re.S)
            got = pkcs8_from(m.group(0), "PEM") if m else None
            ok = got is not None and sha(got) == want
        elif f in ("blob-der", "elf-der"):
            ok = any(sha(data[i:i + c["length"]]) == want and der_form(data[i:i + c["length"]]) == "pkcs8"
                     for i in range(len(data) - c["length"] + 1))
        else:
            ok = False
        ok = ok and in_form(c, data)
    elif c["kind"] == "shared":
        L = c["length"]
        if f == "blob-raw":
            ok = sha(data[c["offset"]:c["offset"] + L]) == want
        elif f in ("config-hex", "config-base64"):
            v = re.search(rb"^(?:device_key|secret_key)=(\S+)$", data, re.M).group(1)
            raw = bytes.fromhex(v.decode()) if f == "config-hex" else base64.b64decode(v)
            ok = sha(raw) == want
        elif f == "elf-array":
            ok = any(sha(data[i:i + L]) == want for i in range(len(data) - L + 1))
        else:
            ok = False
    else:
        ok = pkcs8_from(data, "PEM") is None and pkcs8_from(data, "DER") is None
        if c["kind"] in ("public", "certificate", "csr"):
            what = {"public": ("pkey", "-pubin", "-noout"), "certificate": ("x509", "-noout"), "csr": ("req", "-noout")}[c["kind"]]
            ok = ok and ossl(*what, "-inform", "DER" if f.endswith("-der") else "PEM", data=data) is not None
    if not ok:
        fail.append(f"{c['id']} {c['kind']} {c['alg']} {f}: does not hold what the manifest says")

# The packed images hold the tree.
tree = {}
for r, _, fs in os.walk(ROOT):
    for x in fs:
        p = os.path.join(r, x)
        tree[os.path.relpath(p, ROOT)] = sha(open(p, "rb").read())
I = os.path.join(W, "images")


def unpacked(name):
    """The files an image holds, path -> SHA-256, or None if it does not unpack."""
    p = os.path.join(I, name)
    with tempfile.TemporaryDirectory() as d:
        if name.endswith((".tar", ".tar.gz")):
            with tarfile.open(p) as t:
                return {m.name: sha(t.extractfile(m).read()) for m in t.getmembers() if m.isfile()}
        if name.endswith(".cpio.gz"):
            subprocess.run(["cpio", "-id", "--quiet"], cwd=d, input=gzip.open(p).read(), check=True)
            out = d
        else:
            src = p
            if name.endswith("-update.bin"):
                b = open(p, "rb").read()
                n = int.from_bytes(b[8:12], "little")
                if 128 + n + 8 != len(b) or b[128 + n:] != b"LABEND\x00\x00" or hashlib.sha256(b[128:128 + n]).digest()[:16] != b[12:28]:
                    fail.append(f"{name}: the header does not describe the file")
                src = os.path.join(d, "x.sq")
                open(src, "wb").write(b[128:128 + n])
            out = os.path.join(d, "u")
            if subprocess.run(["unsquashfs", "-q", "-n", "-d", out, src], capture_output=True).returncode:
                fail.append(f"{name}: does not unpack")
                return None
        return {os.path.relpath(os.path.join(r, x), out): sha(open(os.path.join(r, x), "rb").read()) for r, _, fs in os.walk(out) for x in fs}


for name in sorted(M["images"]):
    want = tree if name.startswith("rootfs") else {k: v for k, v in tree.items() if k.startswith("etc/")}
    got = unpacked(name)
    if got is not None and got != want:
        fail.append(f"{name}: not the tree" + ("" if name.startswith("rootfs") else "'s etc/"))

for x in fail:
    print(x)
print(f"oracle: {len(M['cases'])} cases and {len(M['images'])} images checked, {len(fail)} failures")
sys.exit(1 if fail else 0)
