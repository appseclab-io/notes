#!/usr/bin/env python3
"""Make the lab's synthetic firmware: a root file system with keys, secrets and
negatives in known places and forms, then pack it, and its etc/ alone, five ways each.

Runs inside appseclab/fw-tools (Alpine 3.22, OpenSSL 3.5.10) with the network
off: `python3 generate.py OUT`. Every key is made here, for this run, and lives
only in OUT (kept out of git). manifest.json is the oracle: one row per case,
with the SHA-256 of what was written and never the material itself.
"""
import base64, gzip, hashlib, json, os, random, re, shutil, subprocess, sys, tarfile

OUT = sys.argv[1]
ROOT = os.path.join(OUT, "rootfs")
IMG = os.path.join(OUT, "images")
TMP = os.path.join(OUT, "tmp")
for d in (ROOT, IMG, TMP):
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)

rng = random.Random(20261213)  # filler and layout only; keys come from OpenSSL
cases = []


def sh(*args, data=None):
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


def sha(b):
    return hashlib.sha256(b).hexdigest()


def put(rel, data, mode=0o644):
    p = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.chmod(p, mode)


def case(cid, rel, kind, alg, form, material, offset=None, length=None, note=""):
    """kind: private (asymmetric private key), shared (fixed symmetric secret),
    public, certificate, csr, random, decoy. material: the bytes the oracle
    knows (PKCS#8 DER for a private key, the secret's bytes for a shared one)."""
    cases.append({
        "id": cid, "path": rel, "kind": kind, "alg": alg, "form": form,
        "positive": kind in ("private", "shared"),
        "material_sha256": sha(material) if material is not None else None,
        "offset": offset, "length": length, "note": note,
    })


KEYGEN = {
    "rsa2048": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "ed25519": ["-algorithm", "ED25519"],
    "mldsa44": ["-algorithm", "ML-DSA-44"],
}
RAWFIELD = {"rsa2048": "privateExponent", "p256": "priv", "ed25519": "priv", "mldsa44": "seed"}
TRADITIONAL = ("rsa2048", "p256")


def newkey(alg):
    pem = sh("openssl", "genpkey", *KEYGEN[alg])
    # "pkey -outform DER" would write PKCS#1 for RSA and SEC1 for P-256; this writes PKCS#8 for all.
    der8 = sh("openssl", "pkcs8", "-topk8", "-nocrypt", "-outform", "DER", data=pem)
    text = sh("openssl", "pkey", "-text", "-noout", data=pem).decode()
    m = re.search(RAWFIELD[alg] + r":\s*\n((?:\s+[0-9a-f:]+\n)+)", text)
    raw = bytes.fromhex(re.sub(r"[^0-9a-f]", "", m.group(1)))
    if alg in ("p256", "ed25519", "mldsa44"):
        raw = raw[-32:]  # OpenSSL may print a leading 00
    keyfile = os.path.join(TMP, alg + ".pem")
    open(keyfile, "wb").write(pem)
    cert_der = sh("openssl", "req", "-new", "-x509", "-key", keyfile, "-subj", "/CN=lab device " + alg,
                  "-days", "3650", "-outform", "DER")
    pub_pem = sh("openssl", "pkey", "-pubout", data=pem)
    return {"pem8": pem, "der8": der8, "raw": raw, "cert_der": cert_der, "pub_pem": pub_pem, "file": keyfile}


def der2pem(der, label):
    b = base64.encodebytes(der).replace(b"\n", b"")
    lines = b"\n".join(b[i:i + 64] for i in range(0, len(b), 64))
    return b"-----BEGIN " + label + b"-----\n" + lines + b"\n-----END " + label + b"-----\n"


def blob(payload, size=65536):
    """A firmware-like blob: a header, filler, the payload at a fixed offset."""
    off = 0x4000
    head = b"LABFW\x00\x01\x00" + size.to_bytes(4, "little") + b"\x00" * 4
    body = bytearray(rng.randbytes(size))
    body[:len(head)] = head
    body[off:off + len(payload)] = payload
    return bytes(body), off


PLACES = {"std": "etc/ssl/private", "srv": "etc/nginx/ssl", "fw": "lib/firmware/acme"}
n = 0


def nid(p):
    global n
    n += 1
    return f"{p}{n:03d}"


# Every case gets its own key (and its own secret), so a finding inside a packed image
# names one case by the SHA-256 of what it matched.
FORMS = ["pem-pkcs8", "der-pkcs8", "pem-pkcs8-encrypted", "pem-key-and-cert", "raw-beside-cert",
         "pem-traditional", "der-traditional"]


def forms_of(k, TRAD=False):
    return {
        "pem-pkcs8": (k["pem8"], ".pem"),
        "der-pkcs8": (k["der8"], ".der"),
        "pem-pkcs8-encrypted": (sh("openssl", "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", "pass:lab",
                                    data=k["pem8"]), ".pem"),
        "pem-key-and-cert": (k["pem8"] + der2pem(k["cert_der"], b"CERTIFICATE"), ".pem"),
        "raw-beside-cert": (k["cert_der"] + k["raw"], ".bin"),
    } if not TRAD else {
        "pem-traditional": (sh("openssl", "pkey", "-traditional", data=k["pem8"]), ".pem"),
        "der-traditional": (sh("openssl", "pkey", "-traditional", "-outform", "DER", data=k["pem8"]), ".der"),
    }


# 1. Private keys as loose files, in three places.
for alg in KEYGEN:
    for form in FORMS:
        if form.endswith("-traditional") and alg not in TRADITIONAL:
            continue
        for place, d in PLACES.items():
            k = newkey(alg)
            data, ext = forms_of(k, form.endswith("-traditional"))[form]
            cid = nid("k")
            rel = f"{d}/{cid}{ext}"
            put(rel, data, 0o600)
            mat = k["raw"] if form == "raw-beside-cert" else k["der8"]
            off = len(k["cert_der"]) if form == "raw-beside-cert" else None
            case(cid, rel, "private", alg, form, mat, off, len(mat) if off else None, place)

# 2. Private keys inside a firmware blob and inside an ELF program.
for alg in KEYGEN:
    for form in ("blob-pem", "blob-der", "blob-raw"):
        k = newkey(alg)
        payload = {"blob-pem": k["pem8"], "blob-der": k["der8"], "blob-raw": k["cert_der"] + k["raw"]}[form]
        cid = nid("k")
        data, off = blob(payload)
        rel = f"lib/firmware/acme/{cid}.bin"
        put(rel, data)
        mat = k["raw"] if form == "blob-raw" else k["der8"]
        case(cid, rel, "private", alg, form, mat, off, len(payload), "fw")
    for form in ("elf-pem", "elf-der"):
        k = newkey(alg)
        payload = k["pem8"] if form == "elf-pem" else k["der8"]
        cid = nid("k")
        src = os.path.join(TMP, cid + ".c")
        arr = ",".join(str(b) for b in payload)
        open(src, "w").write(
            "#include <stdio.h>\n"
            f"static const unsigned char blob[{len(payload)}] = {{{arr}}};\n"
            "int main(void){ unsigned s=0; for(unsigned i=0;i<sizeof blob;i++) s+=blob[i];"
            " printf(\"%u\\n\", s); return 0; }\n")
        exe = os.path.join(TMP, cid)
        sh("gcc", "-O0", "-s", "-o", exe, src)
        rel = f"usr/bin/{cid}"
        put(rel, open(exe, "rb").read(), 0o755)
        case(cid, rel, "private", alg, form, k["der8"], None, len(payload), "elf")

# 3. Fixed shared secrets: an AES-128 key and an HMAC-SHA256 key, the same in every device.
for alg, size in (("aes128", 16), ("hmac-sha256", 32)):
    s = os.urandom(size)
    cid = nid("s"); data, off = blob(b"KEY0" + s)
    rel = f"lib/firmware/acme/{cid}.bin"; put(rel, data)
    case(cid, rel, "shared", alg, "blob-raw", s, off + 4, size, "fw")
    s = os.urandom(size)
    cid = nid("s"); rel = f"etc/acme/{cid}.conf"
    put(rel, f"# device settings\nmode=1\ndevice_key={s.hex()}\n".encode())
    case(cid, rel, "shared", alg, "config-hex", s, None, size, "etc")
    s = os.urandom(size)
    cid = nid("s"); rel = f"etc/acme/{cid}.conf"
    put(rel, f"# device settings\nmode=1\nsecret_key={base64.b64encode(s).decode()}\n".encode())
    case(cid, rel, "shared", alg, "config-base64", s, None, size, "etc")
    s = os.urandom(size)
    cid = nid("s"); src = os.path.join(TMP, cid + ".c")
    arr = ",".join(f"0x{b:02x}" for b in s)
    fn = "AES_set_encrypt_key" if alg == "aes128" else "HMAC"
    open(src, "w").write(
        "#include <stdio.h>\n"
        f"static const unsigned char device_key[{size}] = {{{arr}}};\n"
        f"/* used with {fn} by the real program */\n"
        "int main(void){ unsigned s=0; for(unsigned i=0;i<sizeof device_key;i++) s+=device_key[i];"
        " printf(\"%u\\n\", s); return 0; }\n")
    exe = os.path.join(TMP, cid); sh("gcc", "-O0", "-s", "-o", exe, src)
    rel = f"usr/bin/{cid}"; put(rel, open(exe, "rb").read(), 0o755)
    case(cid, rel, "shared", alg, "elf-array", s, None, size, "elf")

# 4. Negatives: nothing secret in them (the key of each is made and dropped).
for alg in KEYGEN:
    k = newkey(alg)
    pub_der = sh("openssl", "pkey", "-pubin", "-outform", "DER", data=k["pub_pem"])
    for form, data, ext, kind in (
        ("public-pem", k["pub_pem"], ".pem", "public"),
        ("public-der", pub_der, ".der", "public"),
        ("cert-pem", der2pem(k["cert_der"], b"CERTIFICATE"), ".pem", "certificate"),
        ("cert-der", k["cert_der"], ".der", "certificate"),
    ):
        for place in ("std", "fw"):
            k = newkey(alg)
            pub_der = sh("openssl", "pkey", "-pubin", "-outform", "DER", data=k["pub_pem"])
            data = {"public-pem": k["pub_pem"], "public-der": pub_der,
                    "cert-pem": der2pem(k["cert_der"], b"CERTIFICATE"), "cert-der": k["cert_der"]}[form]
            cid = nid("n"); rel = f"{PLACES[place]}/{cid}{ext}"; put(rel, data)
            case(cid, rel, kind, alg, form, None, note=place)
    cid = nid("n"); csr = sh("openssl", "req", "-new", "-key", k["file"], "-subj", "/CN=lab csr")
    rel = f"{PLACES['fw']}/{cid}.csr"; put(rel, csr); case(cid, rel, "csr", alg, "csr-pem", None, note="fw")
for size in (16, 32):
    cid = nid("n"); data, off = blob(b"KEY0" + os.urandom(size))
    rel = f"lib/firmware/acme/{cid}.bin"; put(rel, data)
    case(cid, rel, "random", "none", "blob-random", None, note="fw: the same layout as a secret, but a nonce")
    cid = nid("n"); rel = f"etc/acme/{cid}.conf"
    put(rel, f"# device settings\nmode=1\nboot_nonce={os.urandom(size).hex()}\n".encode())
    case(cid, rel, "random", "none", "config-hex", None, note="etc")
for place in ("std", "fw"):
    cid = nid("n"); rel = f"{PLACES[place]}/{cid}.pem"
    fake = base64.encodebytes(os.urandom(600)).decode()
    put(rel, f"-----BEGIN PRIVATE KEY-----\n{fake}-----END PRIVATE KEY-----\n".encode())
    case(cid, rel, "decoy", "none", "pem-header-random-body", None, note=place + ": a private-key label on random bytes")
cid = nid("n"); rel = "usr/bin/" + cid
src = os.path.join(TMP, cid + ".c")
open(src, "w").write('#include <stdio.h>\nint main(void){ puts("hello"); return 0; }\n')
sh("gcc", "-O0", "-s", "-o", os.path.join(TMP, cid), src); put(rel, open(os.path.join(TMP, cid), "rb").read(), 0o755)
case(cid, rel, "random", "none", "elf-plain", None, note="elf with no key")

# A little Linux around them, so the tree looks like a root file system.
put("etc/os-release", b'NAME="Lab firmware"\nID=labfw\nVERSION_ID=1.0\n')
put("etc/hostname", b"device\n")

# 5. Pack the tree: tar, tar.gz, cpio.gz (initramfs), squashfs (xz), and a vendor
# update file: a header, then the squashfs, then a trailer. Fixed times, sorted names.
for root, dirs, files in os.walk(ROOT):
    for x in dirs + files:
        os.utime(os.path.join(root, x), (1765584000, 1765584000), follow_symlinks=False)
names = sorted(os.path.relpath(os.path.join(r, f), ROOT) for r, _, fs in os.walk(ROOT) for f in fs)


def pack(prefix, keep):
    """Write <prefix>.tar, .tar.gz, the cpio.gz, the squashfs and the update file of
    the files of the tree whose path `keep` accepts."""
    sel = [n for n in names if keep(n)]
    tarp = os.path.join(IMG, prefix + ".tar")
    with tarfile.open(tarp, "w", format=tarfile.GNU_FORMAT) as t:
        for rel in sel:
            ti = t.gettarinfo(os.path.join(ROOT, rel), rel)
            ti.uid = ti.gid = 0; ti.uname = ti.gname = "root"; ti.mtime = 1765584000
            with open(os.path.join(ROOT, rel), "rb") as f:
                t.addfile(ti, f)
    with open(tarp, "rb") as f, gzip.GzipFile(tarp + ".gz", "wb", mtime=0) as g:
        g.write(f.read())
    cp = subprocess.run(["cpio", "-o", "-H", "newc", "--reproducible", "-R", "0:0"], cwd=ROOT,
                        input="\n".join(sel).encode() + b"\n", capture_output=True, check=True).stdout
    with gzip.GzipFile(os.path.join(IMG, prefix + ".cpio.gz"), "wb", mtime=0) as g:
        g.write(cp)
    src = ROOT
    if len(sel) != len(names):
        src = os.path.join(OUT, "tmp-" + prefix)
        shutil.rmtree(src, ignore_errors=True)
        for rel in sel:
            os.makedirs(os.path.dirname(os.path.join(src, rel)), exist_ok=True)
            shutil.copy2(os.path.join(ROOT, rel), os.path.join(src, rel))
    sq = os.path.join(IMG, prefix + ".squashfs")
    sh("mksquashfs", src, sq, "-comp", "xz", "-all-root", "-noappend", "-mkfs-time", "1765584000",
       "-all-time", "1765584000", "-quiet")
    if src != ROOT:
        shutil.rmtree(src)
    sqb = open(sq, "rb").read()
    head = b"LABUPD\x00\x01" + len(sqb).to_bytes(4, "little") + bytes.fromhex(sha(sqb))[:16] + b"\x00" * 100
    open(os.path.join(IMG, prefix + "-update.bin"), "wb").write(head + sqb + b"LABEND\x00\x00")


# The whole tree (1.2 to 2.1 MB an image), and its etc/ alone (no blobs or programs: the loose
# PEM, DER and raw keys of etc/ssl/private and etc/nginx/ssl, the configs, their negatives), so
# that every image of it is under 1 MiB, the largest file CBOMkit-theia reads.
pack("rootfs", lambda n: True)
pack("etc", lambda n: n.startswith("etc/"))
shutil.rmtree(TMP)
images = {f: {"size": os.path.getsize(os.path.join(IMG, f)), "sha256": sha(open(os.path.join(IMG, f), "rb").read())}
          for f in sorted(os.listdir(IMG))}
json.dump({"cases": cases, "images": images}, open(os.path.join(OUT, "manifest.json"), "w"), indent=1)
pos = sum(c["positive"] for c in cases)
print(f"{len(cases)} cases: {pos} positive ({sum(c['kind']=='private' for c in cases)} private, "
      f"{sum(c['kind']=='shared' for c in cases)} shared), {len(cases)-pos} negative; {len(images)} images")
