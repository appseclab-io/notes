#!/usr/bin/env python3
"""Checks the oracle: each mutant plants one mistake in a copy of WORK, and oracle.py
must fail on exactly the case or image it plants. Runs in appseclab/fw-tools.
  python3 mutants.py WORK"""
import json, os, shutil, subprocess, sys, tempfile

W = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
M = json.load(open(os.path.join(W, "manifest.json")))
first = lambda **kw: next(c for c in M["cases"] if all(c[k] == v for k, v in kw.items()))


def flip(path, at):
    b = bytearray(open(path, "rb").read()); b[at] ^= 1; open(path, "wb").write(b)


def mut_manifest(d, cid, key, value):
    m = json.load(open(os.path.join(d, "manifest.json")))
    for c in m["cases"]:
        if c["id"] == cid:
            c[key] = value
    json.dump(m, open(os.path.join(d, "manifest.json"), "w"))


MUTANTS = []
def mutant(name, expect):
    def deco(f):
        MUTANTS.append((name, expect, f)); return f
    return deco


c1 = first(kind="private", form="pem-pkcs8", alg="mldsa44")
@mutant("M1 a PEM key replaced by another key of the same kind", c1["id"])
def _(d):
    src = first(kind="private", form="pem-pkcs8", alg="mldsa44", note="fw")
    shutil.copy(os.path.join(d, "rootfs", src["path"]), os.path.join(d, "rootfs", c1["path"]))

c2 = first(kind="private", form="der-pkcs8", alg="ed25519")
@mutant("M2 one byte of a DER key changed", c2["id"])
def _(d): flip(os.path.join(d, "rootfs", c2["path"]), 20)

c3 = first(kind="private", form="raw-beside-cert", alg="p256")
@mutant("M3 the raw key's offset off by one", c3["id"])
def _(d): mut_manifest(d, c3["id"], "offset", c3["offset"] + 1)

c4 = first(kind="shared", form="blob-raw", alg="aes128")
@mutant("M4 the shared secret's offset off by one", c4["id"])
def _(d): mut_manifest(d, c4["id"], "offset", c4["offset"] - 1)

c5 = first(kind="public", form="public-pem", alg="rsa2048")
@mutant("M5 a negative replaced by a private key", c5["id"])
def _(d):
    shutil.copy(os.path.join(d, "rootfs", first(kind="private", form="pem-pkcs8", alg="rsa2048")["path"]),
                os.path.join(d, "rootfs", c5["path"]))

c6 = first(kind="shared", form="config-hex", alg="hmac-sha256")
@mutant("M6 a config secret changed", c6["id"])
def _(d):
    p = os.path.join(d, "rootfs", c6["path"]); s = open(p).read()
    i = s.index("device_key=") + len("device_key=")
    s = s[:i] + ("0" if s[i] != "0" else "1") + s[i + 1:]; open(p, "w").write(s)

c7 = first(kind="private", form="pem-pkcs8-encrypted", alg="p256")
@mutant("M7 an encrypted key under another passphrase", c7["id"])
def _(d):
    p = os.path.join(d, "rootfs", c7["path"])
    plain = subprocess.run(["openssl", "pkey", "-passin", "pass:lab"], input=open(p, "rb").read(), capture_output=True, check=True).stdout
    enc = subprocess.run(["openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", "pass:other"], input=plain, capture_output=True, check=True).stdout
    open(p, "wb").write(enc)

c8 = first(kind="private", form="elf-der", alg="rsa2048")
@mutant("M8 the ELF program rebuilt without the key", c8["id"])
def _(d):
    shutil.copy(os.path.join(d, "rootfs", first(kind="random", form="elf-plain")["path"]), os.path.join(d, "rootfs", c8["path"]))

@mutant("M9 the tar image misses a file", "rootfs.tar")
def _(d):
    import tarfile
    p = os.path.join(d, "images", "rootfs.tar"); q = p + ".new"
    with tarfile.open(p) as t, tarfile.open(q, "w") as o:
        for i, m in enumerate(t.getmembers()):
            if i != 3:
                o.addfile(m, t.extractfile(m) if m.isfile() else None)
    os.replace(q, p)

@mutant("M10 the update file's header gives a wrong length", "rootfs-update.bin")
def _(d):
    p = os.path.join(d, "images", "rootfs-update.bin"); b = bytearray(open(p, "rb").read())
    n = int.from_bytes(b[8:12], "little") - 4096; b[8:12] = n.to_bytes(4, "little"); open(p, "wb").write(b)

c11 = first(kind="private", form="der-pkcs8", alg="rsa2048")
@mutant("M11 a DER PKCS#8 key written in the algorithm's own form", c11["id"])
def _(d):
    p = os.path.join(d, "rootfs", c11["path"])
    own = subprocess.run(["openssl", "pkey", "-inform", "DER", "-traditional", "-outform", "DER"], input=open(p, "rb").read(), capture_output=True, check=True).stdout
    open(p, "wb").write(own)

TREE = {n: True for n, _, _ in MUTANTS if n.split()[0] in ("M1", "M2", "M5", "M6", "M7", "M8", "M11")}
caught = 0
for name, expect, f in MUTANTS:
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(W, d, dirs_exist_ok=True, ignore=shutil.ignore_patterns("targets", "raw", "scan*", "probe"))
        f(d)
        p = subprocess.run([sys.executable, os.path.join(HERE, "oracle.py"), d], capture_output=True, text=True)
        lines = [l for l in p.stdout.splitlines() if not l.startswith("oracle:")]
        named = {l.split()[0].rstrip(":") for l in lines}
        # a mutant that changes a file of the tree also makes every packed image differ from it
        allowed = {expect} | (set(M["images"]) if expect.startswith(("k", "n", "s")) and TREE.get(name) else set())
        hit = p.returncode == 1 and expect in named and named <= allowed
        caught += bool(hit)
        print(f"{name}: {'caught' if hit else 'SURVIVED'} ({'; '.join(lines) or 'no failure'})")
print(f"mutants: {caught} of {len(MUTANTS)} caught")
sys.exit(0 if caught == len(MUTANTS) else 1)
