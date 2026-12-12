"""The oracle of lab 023: which chains Chrome would stop trusting on 15 March 2027.

Reads certificates from their own bytes, with a DER reader written here and no crypto
library (hashlib only for SHA-2). For each certificate: the subject public key
algorithm, the named curve or the RSA modulus size, issuer and subject as DER bytes,
SKI, AKI and basicConstraints. It links each certificate to the certificate whose
subject bytes equal its issuer bytes and whose SKI equals its AKI, and then checks the
signature itself (RSA PKCS#1 v1.5 by FIPS 186-5 / RFC 8017, ECDSA by FIPS 186-5 with
the P-256 and P-384 arithmetic of SP 800-186), so a link is only made if it verifies.

The rule, from the Chrome announcement of 3 December 2026: a chain breaks when any CA
key in it (intermediate or root) is ECDSA P-256 (secp256r1). The leaf key does not count.
A case with several paths (cross-signed) breaks only if every path breaks; if some
path avoids P-256 the outcome depends on which path the client builds ("depends").

The P-256/P-384 curve constants and EC arithmetic are written here, with no crypto library.
"""
import hashlib, os, sys

OID_EC = "1.2.840.10045.2.1"
OID_RSA = "1.2.840.113549.1.1.1"
CURVE_OIDS = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384"}
SIG = {"1.2.840.10045.4.3.2": ("ecdsa", "sha256"), "1.2.840.10045.4.3.3": ("ecdsa", "sha384"),
       "1.2.840.113549.1.1.11": ("rsa", "sha256"), "1.2.840.113549.1.1.12": ("rsa", "sha384")}
DIGESTINFO = {"sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
              "sha384": bytes.fromhex("3041300d060960864801650304020205000430")}
OID_BC, OID_SKI, OID_AKI = "2.5.29.19", "2.5.29.14", "2.5.29.35"


# ---------- DER (X.690) ----------
def tlv(b, i):
    tag = b[i]; i += 1
    ln = b[i]; i += 1
    if ln & 0x80:
        k = ln & 0x7F
        if k == 0 or k > 4 or b[i] == 0:
            raise ValueError("not DER length")
        ln = int.from_bytes(b[i:i + k], "big"); i += k
    return tag, i, i + ln  # tag, start of value, end


def children(b, s, e):
    out = []
    while s < e:
        t, vs, ve = tlv(b, s)
        out.append((t, vs, ve, s))
        s = ve
    return out


def oid(v):
    first = v[0]
    arcs = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    n = 0
    for x in v[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(n); n = 0
    return ".".join(map(str, arcs))


def uint(v):
    return int.from_bytes(v, "big")


def parse_cert(der):
    t, s, e = tlv(der, 0)
    cert = children(der, s, e)
    tbs_t, tbs_s, tbs_e, tbs_start = cert[0]
    sigalg = oid(der[slice(*children(der, cert[1][1], cert[1][2])[0][1:3])])
    sigbits = der[cert[2][1] + 1:cert[2][2]]  # BIT STRING, skip unused-bits byte
    f = children(der, tbs_s, tbs_e)
    k = 1 if f[0][0] == 0xA0 else 0
    issuer = der[f[k + 2][3]:f[k + 2][2]]
    subject = der[f[k + 4][3]:f[k + 4][2]]
    spki = children(der, f[k + 5][1], f[k + 5][2])
    algseq = children(der, spki[0][1], spki[0][2])
    kalg = oid(der[algseq[0][1]:algseq[0][2]])
    keybits = der[spki[1][1] + 1:spki[1][2]]
    info = dict(sigalg=sigalg, tbs=der[tbs_start:tbs_e], sig=sigbits, issuer=issuer, subject=subject,
                ca=False, ski=None, aki=None)
    if kalg == OID_EC:
        info["key"] = CURVE_OIDS.get(oid(der[algseq[1][1]:algseq[1][2]]), "EC-other")
        n = (len(keybits) - 1) // 2
        info["pub"] = (uint(keybits[1:1 + n]), uint(keybits[1 + n:]))
    elif kalg == OID_RSA:
        rk = children(keybits, *tlv(keybits, 0)[1:3])
        nmod, eexp = uint(keybits[rk[0][1]:rk[0][2]]), uint(keybits[rk[1][1]:rk[1][2]])
        info["key"] = f"RSA-{nmod.bit_length()}"
        info["pub"] = (nmod, eexp)
    else:
        info["key"] = kalg
    for fld in f[k + 6:]:
        if fld[0] != 0xA3:
            continue
        exts = children(der, *tlv(der, fld[1])[1:3])
        for _, es, ee, _ in exts:
            parts = children(der, es, ee)
            eoid = oid(der[parts[0][1]:parts[0][2]])
            val = der[parts[-1][1]:parts[-1][2]]
            if eoid == OID_BC:
                inner = children(val, *tlv(val, 0)[1:3])
                info["ca"] = bool(inner) and inner[0][0] == 0x01 and val[inner[0][1]] != 0
            elif eoid == OID_SKI:
                info["ski"] = val[2:]
            elif eoid == OID_AKI:
                inner = children(val, *tlv(val, 0)[1:3])
                for it, s2, e2, _ in inner:
                    if it == 0x80:
                        info["aki"] = val[s2:e2]
    return info


# ---------- signatures ----------
CURVES = {
    "P-256": dict(p=2**256 - 2**224 + 2**192 + 2**96 - 1,
                  n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
                  gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
                  gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    "P-384": dict(p=2**384 - 2**128 - 2**96 + 2**32 - 1,
                  n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
                  gx=0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
                  gy=0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
}


def ec_add(c, P, Q):
    p = c["p"]
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 % p == x2 % p:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, p - 2, p) % p
    else:
        lam = (y2 - y1) * pow(x2 - x1, p - 2, p) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def ec_mul(c, k, P):
    R = None
    while k:
        if k & 1:
            R = ec_add(c, R, P)
        P = ec_add(c, P, P)
        k >>= 1
    return R


def verify(child, issuer):
    kind, h = SIG[child["sigalg"]]
    digest = hashlib.new(h, child["tbs"]).digest()
    if kind == "rsa":
        if not issuer["key"].startswith("RSA-"):
            return False
        n, e = issuer["pub"]
        k = (n.bit_length() + 7) // 8
        em = pow(uint(child["sig"]), e, n).to_bytes(k, "big")
        t = DIGESTINFO[h] + digest
        return em == b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    if issuer["key"] not in CURVES:
        return False
    c = CURVES[issuer["key"]]
    n = c["n"]
    seq = children(child["sig"], *tlv(child["sig"], 0)[1:3])
    r, s = uint(child["sig"][seq[0][1]:seq[0][2]]), uint(child["sig"][seq[1][1]:seq[1][2]])
    if not (0 < r < n and 0 < s < n):
        return False
    z = uint(digest[:(n.bit_length() + 7) // 8])  # FIPS 186-5 6.4.2: leftmost bits of the hash
    w = pow(s, -1, n)
    R = ec_add(c, ec_mul(c, z * w % n, (c["gx"], c["gy"])), ec_mul(c, r * w % n, issuer["pub"]))
    return R is not None and R[0] % n == r


# ---------- chains ----------
def load_dir(d):
    """Every .cer (DER) file under d, keyed by SHA-256 of its bytes."""
    certs = {}
    for root, _, files in os.walk(d):
        for f in files:
            if f.endswith(".cer"):
                b = open(os.path.join(root, f), "rb").read()
                c = parse_cert(b)
                c["file"] = os.path.relpath(os.path.join(root, f), d)
                certs[hashlib.sha256(b).hexdigest()] = c
    return certs


def issuers_of(c, certs):
    out = []
    for fp, x in certs.items():
        if x["subject"] == c["issuer"] and x["ca"] and (c["aki"] is None or c["aki"] == x["ski"]) and verify(c, x):
            out.append(fp)
    return out


def paths_from(fp, certs, seen=()):
    c = certs[fp]
    if c["issuer"] == c["subject"] and verify(c, c):
        return [[fp]]
    out = []
    for i in issuers_of(c, certs):
        if i not in seen:
            out += [[fp] + p for p in paths_from(i, certs, seen + (fp,))]
    if out:
        return out
    if any(x["subject"] == c["issuer"] for x in certs.values()):
        return []      # a certificate with the issuer's name is here but does not verify, or loops: no guess
    return [[fp]]      # the issuer is not here at all: the path stops, verdict() reads it off the signature


def issuer_key_from_signature(c):
    """When the issuer certificate is not there (a root kept in the browser's store), the
    signature still says what signed it: an RSA signature is as long as the modulus, and
    ECDSA r and s are below the group order n. If r or s has more than 256 bits the issuer
    is not P-256; if both fit in 256 bits, the issuer is P-256 unless it is P-384 and both
    fell below 2^256 by chance (probability about 2^-256)."""
    kind, _ = SIG[c["sigalg"]]
    if kind == "rsa":
        return f"RSA-{len(c['sig']) * 8}"
    seq = children(c["sig"], *tlv(c["sig"], 0)[1:3])
    bits = max(uint(c["sig"][a:b]).bit_length() for _, a, b, _ in seq)
    return "P-256" if bits <= 256 else "P-384"


def verdict(paths, certs):
    def keys(p):
        ks = [certs[x]["key"] for x in p[1:]]
        top = certs[p[-1]]
        if top["issuer"] != top["subject"]:
            ks.append(issuer_key_from_signature(top))
        return ks
    if not paths:
        return "no-path"
    breaks = ["P-256" in keys(p) for p in paths]
    return "breaks" if all(breaks) else ("ok" if not any(breaks) else "depends")


def run(d):
    certs = load_dir(d)
    leaves = [fp for fp, c in certs.items() if not c["ca"]]
    out = {}
    for fp in leaves:
        ps = paths_from(fp, certs)
        out[fp] = dict(file=certs[fp]["file"], paths=ps, verdict=verdict(ps, certs),
                       ca_keys=sorted({certs[x]["key"] for p in ps for x in p[1:]}))
    return certs, out


def selftest():
    # Known answers: a P-256 and a P-384 key pair from the generator and n.
    for name, c in CURVES.items():
        G = (c["gx"], c["gy"])
        assert ec_mul(c, c["n"], G) is None, name
        assert ec_mul(c, c["n"] - 1, G) == (c["gx"], (-c["gy"]) % c["p"]), name


if __name__ == "__main__":
    selftest()
    d = sys.argv[1]
    certs, out = run(d)
    from collections import Counter
    print(f"{d}: {len(certs)} certificates, {len(out)} leaves,", dict(Counter(v["verdict"] for v in out.values())))
